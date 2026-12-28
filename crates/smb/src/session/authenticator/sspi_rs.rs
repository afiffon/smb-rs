use super::{SspiContext, Step};
use crate::{
    Error,
    connection::{AuthMethodsConfig, connection_info::ConnectionInfo},
};
use maybe_async::maybe_async;
use secrecy::ExposeSecret;
use sspi::{
    AcquireCredentialsHandleResult, AuthIdentity, BufferType, ClientRequestFlags, CredentialUse,
    CredentialsBuffers, DataRepresentation, ErrorKind, Negotiate, NegotiateConfig, SecurityBuffer,
    SecurityStatus, Sspi, SspiImpl, ntlm::NtlmConfig,
};

/// NTLM or Kerberos, negotiated through SPNEGO, using [`sspi`].
pub(crate) struct SspiRsContext {
    target_name: String,
    ssp: Negotiate,
    cred_handle: AcquireCredentialsHandleResult<Option<CredentialsBuffers>>,
}

impl SspiRsContext {
    pub fn new(identity: AuthIdentity, conn_info: &ConnectionInfo) -> crate::Result<Self> {
        let client_computer_name = conn_info
            .config
            .client_name
            .clone()
            .unwrap_or_else(|| "smb-rs".into());
        let mut ssp = Negotiate::new_client(NegotiateConfig::new(
            Box::new(NtlmConfig::default()),
            Some(Self::package_list(&conn_info.config.auth_methods)?),
            client_computer_name,
        ))?;
        let cred_handle = ssp
            .acquire_credentials_handle()
            .with_credential_use(CredentialUse::Outbound)
            .with_auth_data(&sspi::Credentials::AuthIdentity(identity))
            .execute(&mut ssp)?;
        Ok(Self {
            target_name: format!("cifs/{}", conn_info.server_name),
            ssp,
            cred_handle,
        })
    }

    /// Whether the password is an NT hash, which only `sspi-rs` can log on with.
    #[cfg(all(windows, feature = "native-auth"))]
    pub fn is_nt_hash(identity: &AuthIdentity) -> bool {
        identity
            .password
            .expose_secret()
            .starts_with(sspi::NTLM_HASH_PREFIX)
    }

    fn package_list(methods: &AuthMethodsConfig) -> crate::Result<String> {
        let kerberos = methods.kerberos && cfg!(feature = "kerberos");
        if !kerberos && !methods.ntlm {
            return Err(Error::InvalidConfiguration(
                "No authentication method is enabled. Kerberos with sspi-rs needs the `kerberos` feature.".into(),
            ));
        }
        let ntlm = if methods.ntlm { "ntlm" } else { "!ntlm" };
        let kerberos = if kerberos { "kerberos" } else { "!kerberos" };
        Ok(format!("{ntlm},{kerberos},!pku2u"))
    }

    /// `USE_SESSION_KEY` must not be set: it asks for Kerberos user-to-user authentication
    /// (a TGT-REQ instead of an AP-REQ), which is not how a client logs on to a service.
    fn context_requirements() -> ClientRequestFlags {
        ClientRequestFlags::DELEGATE
            | ClientRequestFlags::MUTUAL_AUTH
            | ClientRequestFlags::INTEGRITY
            | ClientRequestFlags::FRAGMENT_TO_FIT
    }

    /// This method, despite being very similar to [`sspi::generator::Generator::resolve_with_async_client`],
    /// adds the `Send` bound to the network client, which is required for our async code.
    ///
    /// See [<https://github.com/Devolutions/sspi-rs/issues/526>] for more details.
    #[cfg(all(feature = "kerberos", feature = "async"))]
    async fn _resolve_with_async_client(
        generator: &mut sspi::generator::GeneratorInitSecurityContext<'_>, // Generator returned from `sspi-rs`.
        network_client: &mut crate::session::sspi_network_client::ReqwestNetworkClient, // Your custom network client.
    ) -> sspi::Result<sspi::InitializeSecurityContextResult> {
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
}

#[maybe_async(AFIT)]
impl SspiContext for SspiRsContext {
    async fn step(&mut self, token: &[u8]) -> crate::Result<Step> {
        let mut input = [SecurityBuffer::new(token.to_vec(), BufferType::Token)];
        let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];
        let mut builder = self
            .ssp
            .initialize_security_context()
            .with_credentials_handle(&mut self.cred_handle.credentials_handle)
            .with_context_requirements(Self::context_requirements())
            .with_target_data_representation(DataRepresentation::Native)
            .with_input(&mut input)
            .with_output(&mut output);
        if cfg!(feature = "kerberos") {
            builder = builder.with_target_name(&self.target_name)
        }

        let result = {
            let mut generator = self.ssp.initialize_security_context_impl(&mut builder)?;
            // Kerberos requires a network client to be set up.
            // We avoid compiling with the network client if kerberos is not enabled,
            // so be sure to avoid using it in that case.
            // while default, sync network client is supported in sspi,
            // an implementation of the async one had to be added in this module.
            #[cfg(feature = "kerberos")]
            {
                use crate::session::sspi_network_client::ReqwestNetworkClient;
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

        let package = self.ssp.negotiated_protocol().protocol_name();
        log::debug!("SSPI authentication step ({package}): {:?}", result.status);
        let completed = match result.status {
            SecurityStatus::ContinueNeeded => None,
            SecurityStatus::Ok => Some(package.to_string()),
            status => {
                return Err(Error::InvalidState(format!(
                    "Unexpected SSPI authentication status: {status:?}."
                )));
            }
        };
        let session_key = match self.ssp.query_context_session_key() {
            Ok(keys) => Some(Step::key_to_derive(keys.session_key.expose_secret())?),
            Err(error) if error.error_type == ErrorKind::OutOfSequence => None,
            Err(error) => return Err(error.into()),
        };
        let [output] = output;
        Ok(Step {
            token: output.buffer,
            completed,
            session_key,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #255: `USE_SESSION_KEY` makes Kerberos start with a user-to-user TGT-REQ, which a
    /// domain controller answers with another exchange, and Samba with a logon failure.
    #[test]
    fn kerberos_user_to_user_is_not_requested() {
        let requirements = SspiRsContext::context_requirements();
        assert!(!requirements.contains(ClientRequestFlags::USE_SESSION_KEY));
        assert!(requirements.contains(ClientRequestFlags::MUTUAL_AUTH));
    }
}
