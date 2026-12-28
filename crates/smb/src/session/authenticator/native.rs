use super::{SspiContext, Step};
use crate::{
    AuthenticationError, Error,
    connection::{AuthMethodsConfig, connection_info::ConnectionInfo},
};
use maybe_async::maybe_async;
use secrecy::ExposeSecret;
use smb_sspi_native::{Packages, SecurityContext, WindowsCredentials};
use sspi::{AuthIdentity, UsernameParts};

/// NTLM or Kerberos, negotiated through SPNEGO, using Windows' own SSPI.
pub(crate) struct NativeContext {
    /// Taken while a step runs, and lost if the step is cancelled.
    context: Option<SecurityContext>,
    /// The token of the server's NEGOTIATE response, until the first step uses it.
    ///
    /// MS-SMB2 3.2.4.2.3 allows to ignore it, but then Windows sends NTLM outside SPNEGO when it
    /// can't use Kerberos, as for an IP address, and nothing verifies the server.
    negotiate_token: Vec<u8>,
}

impl NativeContext {
    pub fn new(
        credentials: &WindowsCredentials,
        conn_info: &ConnectionInfo,
    ) -> crate::Result<Self> {
        let packages = Self::packages(&conn_info.config.auth_methods)?;
        log::debug!("Authenticating with Windows' SSPI, using {packages:?}.");
        Ok(Self {
            context: Some(credentials.context(packages, &conn_info.server_name)?),
            negotiate_token: conn_info.negotiation.auth_buffer.clone(),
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

    fn packages(methods: &AuthMethodsConfig) -> crate::Result<Packages> {
        match (methods.kerberos, methods.ntlm) {
            (true, true) => Ok(Packages::All),
            (true, false) => Ok(Packages::Kerberos),
            (false, true) => Ok(Packages::Ntlm),
            (false, false) => Err(Error::InvalidConfiguration(
                "Both NTLM and Kerberos are disabled.".into(),
            )),
        }
    }
}

#[maybe_async(AFIT)]
impl SspiContext for NativeContext {
    async fn step(&mut self, token: &[u8]) -> crate::Result<Step> {
        let mut context = self
            .context
            .take()
            .ok_or(AuthenticationError::AlreadyEnded)?;
        let token = if token.is_empty() {
            std::mem::take(&mut self.negotiate_token)
        } else {
            token.to_vec()
        };

        // Windows may contact a domain controller, and has no asynchronous API for user mode.
        #[cfg(feature = "async")]
        let (context, result) = tokio::task::spawn_blocking(move || {
            let result = context.step(&token);
            (context, result)
        })
        .await?;
        #[cfg(not(feature = "async"))]
        let result = context.step(&token);

        let step = result?;
        self.context = Some(context);
        let (completed, session_key) = match step.completed {
            Some(completed) => (
                Some(completed.package),
                Some(Step::key_to_derive(&completed.session_key)?),
            ),
            None => (None, None),
        };
        Ok(Step {
            token: step.token,
            completed,
            session_key,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{NEGOTIATE_TOKEN, info};
    use super::*;
    use crate::Credentials;
    use smb_sspi_native::WindowsIdentity;

    #[test]
    fn packages_follow_auth_methods() {
        for (kerberos, ntlm, expected) in [
            (true, true, Some(Packages::All)),
            (true, false, Some(Packages::Kerberos)),
            (false, true, Some(Packages::Ntlm)),
            (false, false, None),
        ] {
            let methods = AuthMethodsConfig::default()
                .with_kerberos(kerberos)
                .with_ntlm(ntlm);
            assert_eq!(NativeContext::packages(&methods).ok(), expected);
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
            let credentials = NativeContext::password_credentials(&identity).unwrap();
            assert_eq!(credentials.account_name(), Some(expected));
        }
    }

    /// The first input is the server's NEGOTIATE token. Without it, Windows sends NTLM outside
    /// SPNEGO for an IP address, and nothing verifies the server.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn ntlm_is_sent_inside_spnego() {
        let credentials = WindowsCredentials::new(WindowsIdentity::CurrentUser).unwrap();
        for (negotiate_token, in_spnego) in [(NEGOTIATE_TOKEN, true), (&[], false)] {
            let mut info = info(AuthMethodsConfig::default().with_kerberos(false));
            info.negotiation.auth_buffer = negotiate_token.to_vec();
            let mut context = NativeContext::new(&credentials, &info).unwrap();
            let token = context.step(&[]).await.unwrap().token;
            assert!(!token.is_empty());
            assert_eq!(!token.starts_with(b"NTLMSSP\0"), in_spnego);
        }
    }

    /// Nothing is sent to a server without Kerberos (here, one that is an IP address) if NTLM
    /// is disabled.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn disabled_ntlm_produces_no_token() {
        let credentials = WindowsCredentials::new(WindowsIdentity::CurrentUser).unwrap();
        let info = info(AuthMethodsConfig::default().with_ntlm(false));
        let mut context = NativeContext::new(&credentials, &info).unwrap();
        let result = context.step(&[]).await;
        assert!(result.is_err());
    }
}
