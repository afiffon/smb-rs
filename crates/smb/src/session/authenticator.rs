use std::sync::Arc;

use super::Credentials;
use crate::Error;
use crate::connection::AuthMethodsConfig;
use crate::connection::connection_info::ConnectionInfo;
use crate::crypto::KeyToDerive;
use maybe_async::maybe_async;
use secrecy::ExposeSecret;
use sspi::{
    AcquireCredentialsHandleResult, AuthIdentity, BufferType, ClientRequestFlags, CredentialUse,
    DataRepresentation, InitializeSecurityContextResult, Negotiate, SecurityBuffer, Sspi,
    ntlm::NtlmConfig,
};
use sspi::{CredentialsBuffers, NegotiateConfig, SspiImpl};

#[cfg(all(windows, feature = "native-auth"))]
mod native;
#[cfg(all(windows, feature = "native-auth"))]
use native::NativeAuthenticator;

/// The client side of an authentication exchange, as the session setup uses it: a security
/// context that turns the server's tokens into the client's, and ends with a session key.
#[maybe_async(AFIT)]
pub(crate) trait Authenticator {
    /// Processes the server's token (empty in the first round), and returns the next one to
    /// send. Fails if the authentication has already completed.
    async fn next(&mut self, gss_token: &[u8]) -> crate::Result<Vec<u8>>;

    fn authentication_completed(&self) -> crate::Result<bool>;

    /// Whether a session key is available. Before [`Self::authentication_completed`], it may
    /// not be the final one: Kerberos replaces the ticket's key with the acceptor's subkey
    /// once it processes the server's AP-REP.
    fn has_session_key(&self) -> crate::Result<bool>;

    /// The session key. Only final once [`Self::authentication_completed`].
    fn session_key(&self) -> crate::Result<KeyToDerive>;
}

/// The [`Authenticator`] that suits the credentials, the configuration and the system.
#[derive(Debug)]
pub(crate) enum AnyAuthenticator {
    Sspi(Box<SspiAuthenticator>),
    #[cfg(all(windows, feature = "native-auth"))]
    Native(NativeAuthenticator),
}

impl AnyAuthenticator {
    pub fn build(credentials: Credentials, conn_info: &Arc<ConnectionInfo>) -> crate::Result<Self> {
        log::debug!("Authenticating user {credentials}.");
        match credentials {
            #[cfg(all(windows, feature = "native-auth"))]
            Credentials::Windows(credentials) => {
                NativeAuthenticator::build(&credentials, conn_info).map(Self::Native)
            }
            #[cfg(all(windows, feature = "native-auth"))]
            Credentials::Password(identity)
                if conn_info.config.auth_methods.native_sspi
                    && !SspiAuthenticator::is_required_for(&identity) =>
            {
                let credentials = NativeAuthenticator::password_credentials(&identity)?;
                NativeAuthenticator::build(&credentials, conn_info).map(Self::Native)
            }
            Credentials::Password(identity) => Ok(Self::Sspi(Box::new(SspiAuthenticator::build(
                identity, conn_info,
            )?))),
        }
    }
}

#[maybe_async(AFIT)]
impl Authenticator for AnyAuthenticator {
    async fn next(&mut self, gss_token: &[u8]) -> crate::Result<Vec<u8>> {
        match self {
            Self::Sspi(authenticator) => authenticator.next(gss_token).await,
            #[cfg(all(windows, feature = "native-auth"))]
            Self::Native(authenticator) => authenticator.next(gss_token).await,
        }
    }

    fn authentication_completed(&self) -> crate::Result<bool> {
        match self {
            Self::Sspi(authenticator) => authenticator.authentication_completed(),
            #[cfg(all(windows, feature = "native-auth"))]
            Self::Native(authenticator) => authenticator.authentication_completed(),
        }
    }

    fn has_session_key(&self) -> crate::Result<bool> {
        match self {
            Self::Sspi(authenticator) => authenticator.has_session_key(),
            #[cfg(all(windows, feature = "native-auth"))]
            Self::Native(authenticator) => authenticator.has_session_key(),
        }
    }

    fn session_key(&self) -> crate::Result<KeyToDerive> {
        match self {
            Self::Sspi(authenticator) => authenticator.session_key(),
            #[cfg(all(windows, feature = "native-auth"))]
            Self::Native(authenticator) => authenticator.session_key(),
        }
    }
}

/// Authenticates with NTLM or Kerberos, negotiated through SPNEGO, using [`sspi`].
#[derive(Debug)]
pub(crate) struct SspiAuthenticator {
    server_hostname: String,
    /// Whether the user is [`Self::GUEST_USER`].
    guest_user: bool,

    ssp: Negotiate,
    cred_handle: AcquireCredentialsHandleResult<Option<CredentialsBuffers>>,
    current_state: Option<InitializeSecurityContextResult>,
}

impl SspiAuthenticator {
    /// The user name that logs on as a guest. SSPI doesn't require the server's SPNEGO MIC for
    /// it, because there is no password to prove the knowledge of.
    const GUEST_USER: &str = "/GUEST";

    pub fn build(identity: AuthIdentity, conn_info: &Arc<ConnectionInfo>) -> crate::Result<Self> {
        let client_computer_name = conn_info
            .config
            .client_name
            .as_ref()
            .unwrap_or(&String::from("smb-rs"))
            .clone();
        let mut negotiate_ssp = Negotiate::new_client(NegotiateConfig::new(
            Box::new(NtlmConfig::default()),
            Some(Self::get_available_ssp_pkgs(&conn_info.config.auth_methods)),
            client_computer_name,
        ))?;

        let cred_handle = negotiate_ssp
            .acquire_credentials_handle()
            .with_credential_use(CredentialUse::Outbound)
            .with_auth_data(&sspi::Credentials::AuthIdentity(identity.clone()))
            .execute(&mut negotiate_ssp)?;

        Ok(Self {
            server_hostname: conn_info.server_name.clone(),
            guest_user: Self::is_guest(&identity),
            ssp: negotiate_ssp,
            cred_handle,
            current_state: None,
        })
    }

    fn is_guest(identity: &AuthIdentity) -> bool {
        identity
            .username
            .inner()
            .eq_ignore_ascii_case(Self::GUEST_USER)
    }

    /// Whether only this authenticator can log on with `identity`, and not Windows' SSPI: a
    /// guest, or an NT hash instead of a password.
    #[cfg(all(windows, feature = "native-auth"))]
    fn is_required_for(identity: &AuthIdentity) -> bool {
        Self::is_guest(identity)
            || identity
                .password
                .expose_secret()
                .starts_with(sspi::NTLM_HASH_PREFIX)
    }

    fn make_sspi_target_name(server_fqdn: &str) -> String {
        format!("cifs/{server_fqdn}")
    }

    /// `USE_SESSION_KEY` must not be set: it asks for Kerberos user-to-user authentication
    /// (a TGT-REQ instead of an AP-REQ), which is not how a client logs on to a service.
    fn get_context_requirements() -> ClientRequestFlags {
        ClientRequestFlags::DELEGATE
            | ClientRequestFlags::MUTUAL_AUTH
            | ClientRequestFlags::INTEGRITY
            | ClientRequestFlags::FRAGMENT_TO_FIT
    }

    const SSPI_REQ_DATA_REPRESENTATION: DataRepresentation = DataRepresentation::Native;

    /// This method, despite being very similar to [`sspi::generator::Generator::resolve_with_async_client`],
    /// adds the `Send` bound to the network client, which is required for our async code.
    ///
    /// See [<https://github.com/Devolutions/sspi-rs/issues/526>] for more details.
    #[cfg(all(feature = "kerberos", feature = "async"))]
    async fn _resolve_with_async_client(
        generator: &mut sspi::generator::GeneratorInitSecurityContext<'_>, // Generator returned from `sspi-rs`.
        network_client: &mut super::sspi_network_client::ReqwestNetworkClient, // Your custom network client.
    ) -> sspi::Result<InitializeSecurityContextResult> {
        let mut state = generator.start();

        use sspi::generator::GeneratorState::*;
        loop {
            match state {
                Suspended(ref request) => {
                    state = generator.resume(network_client.send(request).await);
                }
                Completed(client_state) => {
                    return client_state;
                }
            }
        }
    }

    /// Fails if NTLM completed without the server's SPNEGO `mechListMIC`, which proves that
    /// the server knows the password (MS-SPNG 3.3.5.1). It is what authenticates the server
    /// of a guest session, whose final response isn't signed.
    ///
    /// SSPI requires the MIC once the server selects NTLM, but a server can avoid that by
    /// leaving `supportedMech` out of its challenge, although RFC 4178 (4.2.2) requires it.
    /// NTLM then completes with the AUTHENTICATE message, before the server's last token.
    fn _check_ntlm_mic(&self, status: sspi::SecurityStatus, output: &[u8]) -> crate::Result<()> {
        if status == sspi::SecurityStatus::Ok
            && self.ssp.negotiated_protocol().is_ntlm()
            && !output.is_empty()
            && !self.guest_user
        {
            return Err(Error::InvalidMessage(
                "The server's NTLM challenge does not select NTLM, so SPNEGO can't verify the server.".into(),
            ));
        }
        Ok(())
    }

    fn get_available_ssp_pkgs(config: &AuthMethodsConfig) -> String {
        let krb_pku2u_config = if cfg!(feature = "kerberos") && config.kerberos {
            "kerberos,!pku2u"
        } else {
            "!kerberos,!pku2u"
        };
        let ntlm_config = if config.ntlm { "ntlm" } else { "!ntlm" };
        format!("{ntlm_config},{krb_pku2u_config}")
    }
}

#[maybe_async(AFIT)]
impl Authenticator for SspiAuthenticator {
    async fn next(&mut self, gss_token: &[u8]) -> crate::Result<Vec<u8>> {
        if self.authentication_completed()? {
            return Err(Error::InvalidState("Authentication already done.".into()));
        }

        let mut output_buffer = vec![SecurityBuffer::new(Vec::new(), BufferType::Token)];
        let target_name = Self::make_sspi_target_name(&self.server_hostname);
        let mut builder = self
            .ssp
            .initialize_security_context()
            .with_credentials_handle(&mut self.cred_handle.credentials_handle)
            .with_context_requirements(Self::get_context_requirements())
            .with_target_data_representation(Self::SSPI_REQ_DATA_REPRESENTATION)
            .with_output(&mut output_buffer);

        if cfg!(feature = "kerberos") {
            builder = builder.with_target_name(&target_name)
        }

        let mut input_buffers = vec![];
        input_buffers.push(SecurityBuffer::new(gss_token.to_owned(), BufferType::Token));
        builder = builder.with_input(&mut input_buffers);

        let result = {
            let mut generator = self.ssp.initialize_security_context_impl(&mut builder)?;
            // Kerberos requires a network client to be set up.
            // We avoid compiling with the network client if kerberos is not enabled,
            // so be sure to avoid using it in that case.
            // while default, sync network client is supported in sspi,
            // an implementation of the async one had to be added in this module.
            #[cfg(feature = "kerberos")]
            {
                use super::sspi_network_client::ReqwestNetworkClient;
                #[cfg(feature = "async")]
                {
                    Self::_resolve_with_async_client(
                        &mut generator,
                        &mut ReqwestNetworkClient::new(),
                    )
                    .await?
                }
                #[cfg(not(feature = "async"))]
                {
                    generator.resolve_with_client(&ReqwestNetworkClient {})?
                }
            }
            #[cfg(not(feature = "kerberos"))]
            {
                generator.resolve_to_result()?
            }
        };

        log::debug!(
            "SSPI authentication step ({}): {:?}",
            self.ssp.negotiated_protocol().protocol_name(),
            result.status
        );
        let output_buffer = output_buffer
            .pop()
            .ok_or_else(|| Error::InvalidState("SSPI output buffer is empty.".to_string()))?
            .buffer;

        self._check_ntlm_mic(result.status, &output_buffer)?;
        self.current_state = Some(result);
        // Reject unsupported SSPI statuses before an output token can be sent.
        self.authentication_completed()?;

        Ok(output_buffer)
    }

    fn authentication_completed(&self) -> crate::Result<bool> {
        match self.current_state.as_ref().map(|state| state.status) {
            None | Some(sspi::SecurityStatus::ContinueNeeded) => Ok(false),
            Some(sspi::SecurityStatus::Ok) => Ok(true),
            Some(status) => Err(Error::InvalidState(format!(
                "Unexpected SSPI authentication status: {status:?}."
            ))),
        }
    }

    fn has_session_key(&self) -> crate::Result<bool> {
        match self.ssp.query_context_session_key() {
            Ok(_) => Ok(true),
            Err(error) if error.error_type == sspi::ErrorKind::OutOfSequence => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    fn session_key(&self) -> crate::Result<KeyToDerive> {
        // Use the first 16 bytes of the session key.
        let key_info = self.ssp.query_context_session_key()?;
        key_info
            .session_key
            .expose_secret()
            .first_chunk::<16>()
            .copied()
            .ok_or_else(|| Error::InvalidState("SSPI session key is shorter than 16 bytes.".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sspi::{Credentials, ErrorKind, SecurityStatus, ServerRequestFlags, Username};

    /// What the client gets instead of the real server's tokens.
    #[derive(PartialEq)]
    enum ServerToken {
        Real,
        CorruptMic,
        OmitMic,
        OmitSupportedMech,
    }

    /// A DER element.
    fn der(tag: u8, content: &[u8]) -> Vec<u8> {
        let len = content.len();
        let header = match len {
            0..0x80 => vec![tag, len as u8],
            0x80..0x100 => vec![tag, 0x81, len as u8],
            _ => vec![tag, 0x82, (len >> 8) as u8, len as u8],
        };
        [&header, content].concat()
    }

    /// A NegTokenResp (RFC 4178) with the NTLM message in `challenge`, but no supportedMech.
    fn without_supported_mech(challenge: &[u8]) -> Vec<u8> {
        let ntlm = challenge
            .windows(8)
            .position(|w| w == b"NTLMSSP\0")
            .unwrap();
        let state = [0xa0, 3, 0x0a, 1, 1]; // accept-incomplete
        let token = der(0xa2, &der(0x04, &challenge[ntlm..]));
        der(0xa1, &der(0x30, &[&state[..], &token].concat()))
    }

    // Exercise the real SSPI client/server state machines with the same request
    // flags as SMB, without requiring a Samba server or storing captured tokens.
    #[maybe_async::maybe_async]
    async fn check_spnego_exchange(server_token: ServerToken) {
        let identity = AuthIdentity {
            username: Username::parse("test_user@example.com").unwrap(),
            password: "test_password".to_string().into(),
        };
        let config = || {
            NegotiateConfig::new(
                Box::new(NtlmConfig::default()),
                Some("ntlm,!kerberos,!pku2u".into()),
                "smb-rs".into(),
            )
        };
        let credentials = Credentials::AuthIdentity(identity.clone());
        let mut ssp = Negotiate::new_client(config()).unwrap();
        let cred_handle = ssp
            .acquire_credentials_handle()
            .with_credential_use(CredentialUse::Outbound)
            .with_auth_data(&credentials)
            .execute(&mut ssp)
            .unwrap();
        let mut client = SspiAuthenticator {
            server_hostname: "127.0.0.1".into(),
            guest_user: false,
            ssp,
            cred_handle,
            current_state: None,
        };
        let mut server = Negotiate::new_server(config(), vec![identity]).unwrap();
        let mut server_credentials = server
            .acquire_credentials_handle()
            .with_credential_use(CredentialUse::Inbound)
            .with_auth_data(&credentials)
            .execute(&mut server)
            .unwrap();
        let mut server_step = |token: Vec<u8>| {
            let mut input = [SecurityBuffer::new(token, BufferType::Token)];
            let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];
            let builder = server
                .accept_security_context()
                .with_credentials_handle(&mut server_credentials.credentials_handle)
                .with_context_requirements(ServerRequestFlags::empty())
                .with_target_data_representation(DataRepresentation::Native)
                .with_input(&mut input)
                .with_output(&mut output);
            let result = server
                .accept_security_context_impl(builder)
                .unwrap()
                .resolve_to_result()
                .unwrap();
            (result.status, std::mem::take(&mut output[0].buffer))
        };

        let negotiate = client.next(&[]).await.unwrap();
        assert!(!client.has_session_key().unwrap());
        assert!(!client.authentication_completed().unwrap());
        let (status, challenge) = server_step(negotiate);
        assert_eq!(status, SecurityStatus::ContinueNeeded);

        if server_token == ServerToken::OmitSupportedMech {
            let result = client.next(&without_supported_mech(&challenge)).await;
            assert!(
                matches!(result, Err(Error::InvalidMessage(_))),
                "{result:?}"
            );
            assert!(!client.authentication_completed().unwrap());
            return;
        }
        let authenticate = client.next(&challenge).await.unwrap();
        assert!(!authenticate.is_empty());
        assert!(client.has_session_key().unwrap());
        assert!(!client.authentication_completed().unwrap());
        assert_eq!(
            client.current_state.as_ref().unwrap().status,
            SecurityStatus::ContinueNeeded
        );
        let key_before_final_token = client.session_key().unwrap();
        let (status, mut final_token) = server_step(authenticate);
        assert_eq!(status, SecurityStatus::Ok);
        assert!(!final_token.is_empty());

        if server_token == ServerToken::CorruptMic {
            // The final field is the MIC OCTET STRING; change its last byte,
            // preserving the DER structure so this tests signature verification.
            *final_token.last_mut().unwrap() ^= 1;
        } else if server_token == ServerToken::OmitMic {
            // NegTokenResp containing only negState = accept-completed.
            final_token = vec![0xa1, 7, 0x30, 5, 0xa0, 3, 0x0a, 1, 0];
        }
        let result = client.next(&final_token).await;
        if server_token == ServerToken::CorruptMic {
            assert!(
                matches!(result, Err(Error::Authentication(crate::AuthenticationError::Sspi(error))) if error.error_type == ErrorKind::MessageAltered)
            );
            assert!(!client.authentication_completed().unwrap());
        } else {
            assert!(result.unwrap().is_empty());
            assert_eq!(
                client.authentication_completed().unwrap(),
                server_token == ServerToken::Real
            );
            assert_eq!(client.session_key().unwrap(), key_before_final_token);
        }
    }

    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn session_key_precedes_spnego_completion() {
        check_spnego_exchange(ServerToken::Real).await;
    }

    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn final_spnego_mic_is_verified() {
        check_spnego_exchange(ServerToken::CorruptMic).await;
    }

    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn missing_final_spnego_mic_does_not_complete_authentication() {
        check_spnego_exchange(ServerToken::OmitMic).await;
    }

    /// Without `USE_SESSION_KEY`, SSPI completes NTLM without a MIC if the server's challenge
    /// has no `supportedMech`, so a server that doesn't know the password could offer a guest
    /// session.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn challenge_without_supported_mech_is_rejected() {
        check_spnego_exchange(ServerToken::OmitSupportedMech).await;
    }

    /// #255: `USE_SESSION_KEY` makes Kerberos start with a user-to-user TGT-REQ, which a
    /// domain controller answers with another exchange, and Samba with a logon failure.
    #[test]
    fn kerberos_user_to_user_is_not_requested() {
        let requirements = SspiAuthenticator::get_context_requirements();
        assert!(!requirements.contains(ClientRequestFlags::USE_SESSION_KEY));
        assert!(requirements.contains(ClientRequestFlags::MUTUAL_AUTH));
    }
}
