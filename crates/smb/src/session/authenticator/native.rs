use super::Authenticator;
use crate::{
    Error,
    connection::{AuthMethodsConfig, connection_info::ConnectionInfo},
    crypto::KeyToDerive,
};
use maybe_async::maybe_async;
use secrecy::ExposeSecret;
use smb_sspi_native::{Packages, SecurityContext, WindowsCredentials};
use sspi::{AuthIdentity, UsernameParts};

/// Authenticates with NTLM or Kerberos, negotiated through SPNEGO, using Windows' own SSPI.
///
/// [`SecurityContext`] makes the checks that `SspiAuthenticator` makes itself: no NTLM token
/// if NTLM is disabled, and no NTLM without the server's SPNEGO MIC.
#[derive(Debug)]
pub(crate) struct NativeAuthenticator {
    /// Taken while a step runs, and lost if the step is cancelled.
    context: Option<SecurityContext>,
    /// The token of the server's NEGOTIATE response, until the first step uses it.
    ///
    /// MS-SMB2 3.2.4.2.3 allows to ignore it, but then Windows sends NTLM outside SPNEGO when it
    /// can't use Kerberos, as for an IP address, and nothing verifies the server.
    negotiate_token: Option<Vec<u8>>,
}

impl NativeAuthenticator {
    pub fn build(
        credentials: &WindowsCredentials,
        conn_info: &ConnectionInfo,
    ) -> crate::Result<Self> {
        let packages = Self::packages(&conn_info.config.auth_methods)?;
        log::debug!("Authenticating with Windows' SSPI, using {packages:?}.");
        Ok(Self {
            context: Some(credentials.context(packages, &conn_info.server_name)?),
            negotiate_token: Some(conn_info.negotiation.auth_buffer.clone()),
        })
    }

    /// Windows' credentials for a user name and a password. Quick: Windows contacts no server.
    pub fn password_credentials(identity: &AuthIdentity) -> crate::Result<WindowsCredentials> {
        let (user_name, domain) = match identity.username.parts() {
            // Windows takes a user principal name whole, without a domain.
            UsernameParts::UserPrincipalName(name) => (name.upn(), None),
            UsernameParts::DownLevelLogonName(name) => (name.account_name(), name.netbios_domain()),
        };
        Ok(WindowsCredentials::password(
            user_name,
            domain,
            identity.password.expose_secret(),
        )?)
    }

    fn packages(config: &AuthMethodsConfig) -> crate::Result<Packages> {
        match (config.kerberos, config.ntlm) {
            (true, true) => Ok(Packages::All),
            (true, false) => Ok(Packages::Kerberos),
            (false, true) => Ok(Packages::Ntlm),
            (false, false) => Err(Error::InvalidConfiguration(
                "Both NTLM and Kerberos are disabled.".into(),
            )),
        }
    }

    fn context(&self) -> crate::Result<&SecurityContext> {
        self.context.as_ref().ok_or_else(Self::no_context)
    }

    fn no_context() -> Error {
        Error::InvalidState("An authentication step was cancelled or panicked.".into())
    }
}

#[maybe_async(AFIT)]
impl Authenticator for NativeAuthenticator {
    async fn next(&mut self, gss_token: &[u8]) -> crate::Result<Vec<u8>> {
        let mut context = self.context.take().ok_or_else(Self::no_context)?;
        let token = match self.negotiate_token.take() {
            Some(negotiate_token) if gss_token.is_empty() => negotiate_token,
            _ => gss_token.to_vec(),
        };

        // Windows may contact a domain controller, and has no asynchronous API for user mode.
        #[cfg(feature = "async")]
        let (context, result) = tokio::task::spawn_blocking(move || {
            let result = context.next(&token);
            (context, result)
        })
        .await?;
        #[cfg(not(feature = "async"))]
        let result = context.next(&token);

        self.context = Some(context);
        Ok(result?)
    }

    fn authentication_completed(&self) -> crate::Result<bool> {
        Ok(self.context()?.is_completed())
    }

    fn has_session_key(&self) -> crate::Result<bool> {
        Ok(self.context()?.session_key().is_some())
    }

    fn session_key(&self) -> crate::Result<KeyToDerive> {
        let full_key = self
            .context()?
            .session_key()
            .ok_or_else(|| Error::InvalidState("Windows has no session key yet.".into()))?;
        // MS-SMB2 3.2.5.3.1: the first 16 bytes, padded with zeros on the right.
        let mut key = KeyToDerive::default();
        let len = full_key.len().min(key.len());
        key[..len].copy_from_slice(&full_key[..len]);
        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use super::super::AnyAuthenticator;
    use super::*;
    use crate::{
        Credentials,
        connection::{ConnectionConfig, connection_info::tests::conn_info_for_test},
    };
    use std::sync::Arc;

    fn conn_info(auth_methods: AuthMethodsConfig) -> ConnectionInfo {
        conn_info_for_test(ConnectionConfig::default().with_auth_methods(auth_methods))
    }

    /// Password logons use Windows' SSPI, unless it is turned off or can't handle them. An
    /// identity that Windows already has always uses it.
    #[test]
    fn backend_is_chosen_by_credentials_and_config() {
        let password = |user, password: &str| Credentials::password(user, password.into()).unwrap();
        let nt_hash = format!("{}{}", sspi::NTLM_HASH_PREFIX, "0".repeat(32));
        let current = || WindowsCredentials::current().unwrap().into();
        #[rustfmt::skip]
        let cases = [
            // credentials, `native_sspi`, uses Windows' SSPI
            (password("user", "password"), true, true),
            (password("user@example.com", "password"), true, true),
            (password("DOMAIN\\user", "password"), true, true),
            (password("user", "password"), false, false),
            (password("/guest", ""), true, false),
            (password("user", &nt_hash), true, false),
            (current(), true, true),
            (current(), false, true),
        ];
        for (credentials, native_sspi, expected) in cases {
            let name = credentials.to_string();
            let config = AuthMethodsConfig::default().with_native_sspi(native_sspi);
            let authenticator =
                AnyAuthenticator::build(credentials, &Arc::new(conn_info(config))).unwrap();
            let native = matches!(authenticator, AnyAuthenticator::Native(_));
            assert_eq!(native, expected, "{name}, native_sspi={native_sspi}");
        }
    }

    #[test]
    fn packages_follow_auth_methods() {
        for (kerberos, ntlm, expected) in [
            (true, true, Some(Packages::All)),
            (true, false, Some(Packages::Kerberos)),
            (false, true, Some(Packages::Ntlm)),
            (false, false, None),
        ] {
            let config = AuthMethodsConfig::default()
                .with_kerberos(kerberos)
                .with_ntlm(ntlm);
            assert_eq!(NativeAuthenticator::packages(&config).ok(), expected);
        }
    }

    /// A down-level name is split, because Windows takes the domain apart. A user principal
    /// name isn't.
    #[test]
    fn password_credentials_name_the_user() {
        for (user, expected) in [
            ("DOMAIN\\user", "user@DOMAIN"),
            ("user@example.com", "user@example.com"),
        ] {
            let Credentials::Password(identity) = Credentials::password(user, "".into()).unwrap()
            else {
                unreachable!()
            };
            let credentials = NativeAuthenticator::password_credentials(&identity).unwrap();
            assert_eq!(credentials.account_name(), Some(expected));
        }
    }

    /// The first input is the server's NEGOTIATE token. Without it, Windows sends NTLM outside
    /// SPNEGO for an IP address, and nothing verifies the server.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn ntlm_is_sent_inside_spnego() {
        let credentials = WindowsCredentials::current().unwrap();
        let mut info = conn_info(AuthMethodsConfig::default().with_kerberos(false));
        info.server_name = "127.0.0.1".into();
        // From a Windows server (see `smb_msg::negotiate`'s tests): it offers NTLM and NEGOEX.
        info.negotiation.auth_buffer = vec![
            0x60, 0x28, 0x6, 0x6, 0x2b, 0x6, 0x1, 0x5, 0x5, 0x2, 0xa0, 0x1e, 0x30, 0x1c, 0xa0,
            0x1a, 0x30, 0x18, 0x6, 0xa, 0x2b, 0x6, 0x1, 0x4, 0x1, 0x82, 0x37, 0x2, 0x2, 0x1e, 0x6,
            0xa, 0x2b, 0x6, 0x1, 0x4, 0x1, 0x82, 0x37, 0x2, 0x2, 0xa,
        ];
        let mut authenticator = NativeAuthenticator::build(&credentials, &info).unwrap();
        let token = authenticator.next(&[]).await.unwrap();
        assert!(!token.is_empty() && !token.starts_with(b"NTLMSSP\0"));
    }

    /// Nothing is sent to a server without Kerberos (here, one that is an IP address) if NTLM
    /// is disabled.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn disabled_ntlm_produces_no_token() {
        let credentials = WindowsCredentials::current().unwrap();
        let mut info = conn_info(AuthMethodsConfig::default().with_ntlm(false));
        info.server_name = "127.0.0.1".into();
        let mut authenticator = NativeAuthenticator::build(&credentials, &info).unwrap();
        let result = authenticator.next(&[]).await;
        assert!(
            matches!(result, Err(Error::NativeSspiError(_))),
            "{result:?}"
        );
        assert!(!authenticator.authentication_completed().unwrap());
        assert!(!authenticator.has_session_key().unwrap());
    }
}
