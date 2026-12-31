use std::sync::Arc;

use crate::Error;
use crate::connection::AuthMethodsConfig;
use crate::connection::connection_info::ConnectionInfo;
use crate::crypto::KeyToDerive;
use maybe_async::maybe_async;
use sspi::{
    AcquireCredentialsHandleResult, AuthIdentity, BufferType, ClientRequestFlags, CredentialUse,
    DataRepresentation, InitializeSecurityContextResult, Negotiate, SecurityBuffer, Sspi,
    ntlm::NtlmConfig,
};
use sspi::{CredentialsBuffers, NegotiateConfig, SspiImpl};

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
        log::debug!("Authenticating user {}.", identity.username.inner());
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
            guest_user: identity
                .username
                .inner()
                .eq_ignore_ascii_case(Self::GUEST_USER),
            ssp: negotiate_ssp,
            cred_handle,
            current_state: None,
        })
    }

    fn make_sspi_target_name(server_fqdn: &str) -> String {
        format!("cifs/{server_fqdn}")
    }

    /// `USE_SESSION_KEY` must not be set: it asks for Kerberos user-to-user authentication
    /// (a TGT-REQ instead of an AP-REQ), which is not how a client logs on to a service.
    ///
    /// Nor `DELEGATE`: it asks for forwardable tickets and `GSS_C_DELEG_FLAG`, which would
    /// let every server the client logs on to, DFS referral targets included, act as the
    /// user elsewhere. An SMB logon doesn't need it.
    fn get_context_requirements() -> ClientRequestFlags {
        ClientRequestFlags::MUTUAL_AUTH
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
    /// the server knows the password (RFC 4178, section 5). It is what authenticates the
    /// server of a guest session, whose final response isn't signed.
    ///
    /// The server can only make the MIC after the client's AUTHENTICATE message. So NTLM must
    /// not complete in the step that makes that message, and the session key: `had_session_key`
    /// is whether there was a key before this step. SSPI allows it if the server's challenge
    /// has no `supportedMech`, although RFC 4178 (4.2.2) requires it.
    fn _check_ntlm_mic(
        &self,
        status: sspi::SecurityStatus,
        had_session_key: bool,
    ) -> crate::Result<()> {
        if status == sspi::SecurityStatus::Ok
            && self.ssp.negotiated_protocol().is_ntlm()
            && !had_session_key
            && !self.guest_user
        {
            return Err(Error::InvalidMessage(
                "NTLM completed before the server could send its SPNEGO MIC, so the server is not verified.".into(),
            ));
        }
        Ok(())
    }

    /// Fails if `gss_token` has an NTLM CHALLENGE whose TargetInfo has an AV pair that only
    /// the client may send (MS-NLMP 2.2.2.1).
    ///
    /// SSPI copies the CHALLENGE's pairs into the AUTHENTICATE message's, which the NTLMv2
    /// proof covers, ahead of its own `MsvAvFlags`. So a server could make the client vouch
    /// for the server's flags (no MIC), channel bindings or target name, which matters if
    /// the exchange is relayed to another server. A server sends the names and
    /// `MsvAvTimestamp` (MS-NLMP 3.2.5.1.1), and at most `MsvAvFlags` = 0x1, constrained
    /// authentication (2.2.2.1).
    ///
    /// The CHALLENGE is found by its signature rather than by parsing SPNEGO, so a token that
    /// SSPI's DER parser reads differently can't hide it. Every pair up to the end of
    /// TargetInfo is checked, also past an `MsvAvEOL`, because SSPI reads them all.
    fn check_ntlm_challenge(gss_token: &[u8]) -> crate::Result<()> {
        const SIGNATURE: &[u8] = b"NTLMSSP\0";
        const CHALLENGE_MESSAGE: u32 = 2;
        const AV_FLAGS: u16 = 6;
        const AV_FLAGS_CONSTRAINED: u32 = 0x1;
        const CLIENT_ONLY: [u16; 3] = [
            8,  // MsvAvSingleHost
            9,  // MsvAvTargetName
            10, // MsvAvChannelBindings
        ];
        let u16_at = |b: &[u8], i: usize| b.get(i..i + 2).map(|v| u16::from_le_bytes([v[0], v[1]]));
        let u32_at = |b: &[u8], i: usize| {
            b.get(i..i + 4)
                .map(|v| u32::from_le_bytes([v[0], v[1], v[2], v[3]]))
        };

        for start in (0..gss_token.len()).filter(|&i| gss_token[i..].starts_with(SIGNATURE)) {
            let message = &gss_token[start..];
            if u32_at(message, 8) != Some(CHALLENGE_MESSAGE) {
                continue;
            }
            // TargetInfoFields: Len (2), MaxLen (2), BufferOffset (4), from the message start.
            let (Some(len), Some(offset)) = (u16_at(message, 40), u32_at(message, 44)) else {
                continue;
            };
            let Some(target_info) = (offset as usize)
                .checked_add(len.into())
                .and_then(|end| message.get(offset as usize..end))
            else {
                // Out of bounds even of the whole token: SSPI can't read it either.
                continue;
            };
            let mut pairs = target_info;
            while let (Some(av_id), Some(av_len)) = (u16_at(pairs, 0), u16_at(pairs, 2)) {
                let value = pairs.get(4..4 + usize::from(av_len)).unwrap_or(&pairs[4..]);
                let forbidden = CLIENT_ONLY.contains(&av_id)
                    || (av_id == AV_FLAGS && value != AV_FLAGS_CONSTRAINED.to_le_bytes());
                if forbidden {
                    return Err(Error::NtlmChallengeAvPair { av_id });
                }
                pairs = &pairs[(4 + value.len()).min(pairs.len())..];
            }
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
        let had_session_key = self.has_session_key()?;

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

        Self::check_ntlm_challenge(gss_token)?;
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

        self._check_ntlm_mic(result.status, had_session_key)?;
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
        KeyToDerive::new(self.ssp.query_context_session_key()?.session_key)
            .ok_or_else(|| Error::InvalidState("SSPI session key is shorter than 16 bytes.".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sspi::{Credentials, ErrorKind, SecurityStatus, ServerRequestFlags, Username};

    /// What the client gets instead of the real server's tokens.
    enum ServerToken {
        Real,
        CorruptMic,
        OmitMic,
        /// With this `negState`.
        OmitSupportedMech(u8),
        /// The real CHALLENGE, with `info` of its TargetInfo as its TargetInfo. The client
        /// refuses it with [`Error::NtlmChallengeAvPair`] for `rejects`, or else answers it
        /// with an AUTHENTICATE message.
        TargetInfo {
            info: Box<dyn Fn(&[u8]) -> Vec<u8>>,
            rejects: Option<u16>,
        },
    }

    const AV_EOL: u16 = 0;
    const AV_NB_COMPUTER_NAME: u16 = 1;
    const AV_NB_DOMAIN_NAME: u16 = 2;
    const AV_DNS_COMPUTER_NAME: u16 = 3;
    const AV_DNS_DOMAIN_NAME: u16 = 4;
    const AV_DNS_TREE_NAME: u16 = 5;
    const AV_FLAGS: u16 = 6;
    const AV_TIMESTAMP: u16 = 7;
    const AV_SINGLE_HOST: u16 = 8;
    const AV_TARGET_NAME: u16 = 9;
    const AV_CHANNEL_BINDINGS: u16 = 10;

    /// An AV_PAIR (MS-NLMP 2.2.2.1).
    fn av(id: u16, value: &[u8]) -> Vec<u8> {
        let len = value.len() as u16;
        [&id.to_le_bytes()[..], &len.to_le_bytes(), value].concat()
    }

    fn utf16(name: &str) -> Vec<u8> {
        name.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// The NTLM message in `token`.
    fn ntlm_message(token: &[u8]) -> Vec<u8> {
        let at = token.windows(8).position(|w| w == b"NTLMSSP\0").unwrap();
        token[at..].to_vec()
    }

    /// The TargetInfo of the NTLM CHALLENGE in `challenge`.
    fn target_info(challenge: &[u8]) -> Vec<u8> {
        let ntlm = ntlm_message(challenge);
        let len = u16::from_le_bytes([ntlm[40], ntlm[41]]) as usize;
        let offset = u32::from_le_bytes(ntlm[44..48].try_into().unwrap()) as usize;
        ntlm[offset..offset + len].to_vec()
    }

    /// The pair `id` of `info`, whole.
    fn find_av(info: &[u8], id: u16) -> Vec<u8> {
        let mut rest = info;
        while !rest.is_empty() {
            let len = u16::from_le_bytes([rest[2], rest[3]]) as usize;
            if u16::from_le_bytes([rest[0], rest[1]]) == id {
                return rest[..4 + len].to_vec();
            }
            rest = &rest[4 + len..];
        }
        panic!("no AV pair {id}");
    }

    /// A NegTokenResp (RFC 4178) for NTLM, with the CHALLENGE in `challenge` but `info` as
    /// its TargetInfo.
    fn with_target_info(challenge: &[u8], info: &[u8]) -> Vec<u8> {
        let mut ntlm = ntlm_message(challenge);
        let len = (info.len() as u16).to_le_bytes();
        let offset = (ntlm.len() as u32).to_le_bytes();
        ntlm[40..42].copy_from_slice(&len);
        ntlm[42..44].copy_from_slice(&len);
        ntlm[44..48].copy_from_slice(&offset);
        ntlm.extend(info);
        const ACCEPT_INCOMPLETE: [u8; 5] = [0xa0, 3, 0x0a, 1, 1];
        // supportedMech: NTLMSSP, 1.3.6.1.4.1.311.2.2.10.
        let mech = [0xa1, 12, 0x06, 10, 0x2b, 6, 1, 4, 1, 0x82, 0x37, 2, 2, 10];
        let token = der(0xa2, &der(0x04, &ntlm));
        der(
            0xa1,
            &der(0x30, &[&ACCEPT_INCOMPLETE[..], &mech, &token].concat()),
        )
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
    fn without_supported_mech(challenge: &[u8], neg_state: u8) -> Vec<u8> {
        let ntlm = challenge
            .windows(8)
            .position(|w| w == b"NTLMSSP\0")
            .unwrap();
        let state = [0xa0, 3, 0x0a, 1, neg_state];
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

        if let ServerToken::OmitSupportedMech(neg_state) = server_token {
            let result = client
                .next(&without_supported_mech(&challenge, neg_state))
                .await;
            assert!(
                matches!(result, Err(Error::InvalidMessage(_))),
                "{result:?}"
            );
            assert!(!client.authentication_completed().unwrap());
            return;
        }
        let challenge = match &server_token {
            ServerToken::TargetInfo { info, rejects } => {
                let challenge = with_target_info(&challenge, &info(&target_info(&challenge)));
                let result = client.next(&challenge).await;
                match *rejects {
                    Some(av_id) => assert!(
                        matches!(result, Err(Error::NtlmChallengeAvPair { av_id: id }) if id == av_id),
                        "{result:?}"
                    ),
                    // The SSPI server can't verify it: the NTLM MIC covers the CHALLENGE it sent.
                    None => {
                        assert!(!result.unwrap().is_empty());
                        assert!(client.has_session_key().unwrap());
                    }
                }
                assert!(!client.authentication_completed().unwrap());
                return;
            }
            _ => challenge,
        };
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

        if matches!(server_token, ServerToken::CorruptMic) {
            // The final field is the MIC OCTET STRING; change its last byte,
            // preserving the DER structure so this tests signature verification.
            *final_token.last_mut().unwrap() ^= 1;
        } else if matches!(server_token, ServerToken::OmitMic) {
            // NegTokenResp containing only negState = accept-completed.
            final_token = vec![0xa1, 7, 0x30, 5, 0xa0, 3, 0x0a, 1, 0];
        }
        let result = client.next(&final_token).await;
        if matches!(server_token, ServerToken::CorruptMic) {
            assert!(
                matches!(result, Err(Error::SspiError(error)) if error.error_type == ErrorKind::MessageAltered)
            );
            assert!(!client.authentication_completed().unwrap());
        } else {
            assert!(result.unwrap().is_empty());
            assert_eq!(
                client.authentication_completed().unwrap(),
                matches!(server_token, ServerToken::Real)
            );
            assert_eq!(
                client.session_key().unwrap().full_session_key(),
                key_before_final_token.full_session_key()
            );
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
        const ACCEPT_COMPLETED: u8 = 0;
        const ACCEPT_INCOMPLETE: u8 = 1;
        for neg_state in [ACCEPT_COMPLETED, ACCEPT_INCOMPLETE] {
            check_spnego_exchange(ServerToken::OmitSupportedMech(neg_state)).await;
        }
    }

    /// What a Windows or Samba server puts in its CHALLENGE (MS-NLMP 3.2.5.1.1): the names,
    /// the timestamp of `real` and, for a constrained account, `MsvAvFlags` = 0x1.
    fn server_target_info(real: &[u8], flags: Option<u32>) -> Vec<u8> {
        let mut info = [
            av(AV_NB_DOMAIN_NAME, &utf16("DOMAIN")),
            av(AV_NB_COMPUTER_NAME, &utf16("SERVER")),
            av(AV_DNS_DOMAIN_NAME, &utf16("domain.example.com")),
            av(AV_DNS_COMPUTER_NAME, &utf16("server.domain.example.com")),
            av(AV_DNS_TREE_NAME, &utf16("domain.example.com")),
        ]
        .concat();
        if let Some(flags) = flags {
            info.extend(av(AV_FLAGS, &flags.to_le_bytes()));
        }
        info.extend(find_av(real, AV_TIMESTAMP));
        info.extend(av(AV_EOL, &[]));
        info
    }

    /// The client answers a CHALLENGE like a Windows or Samba server's. The SSPI server's
    /// own CHALLENGE, with the same pairs but empty names, completes the exchange in
    /// [`session_key_precedes_spnego_completion`].
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn usual_challenge_av_pairs_authenticate() {
        for flags in [None, Some(0x1)] {
            check_spnego_exchange(ServerToken::TargetInfo {
                info: Box::new(move |real| server_target_info(real, flags)),
                rejects: None,
            })
            .await;
        }
    }

    /// SSPI copies the CHALLENGE's AV pairs into the AUTHENTICATE message's, which the
    /// client's NTLMv2 proof covers, ahead of its own `MsvAvFlags`. The client refuses those
    /// that only a client may send, also after an `MsvAvEOL`.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn challenge_with_client_only_av_pairs_is_rejected() {
        let no_mic = || av(AV_FLAGS, &0u32.to_le_bytes());
        let channel_bindings = || av(AV_CHANNEL_BINDINGS, &[0xcb; 16]);
        // Each is put ahead of the usual pairs, unless `after` is set.
        let cases: [(Vec<u8>, u16, bool); 6] = [
            ([no_mic(), channel_bindings()].concat(), AV_FLAGS, false),
            (channel_bindings(), AV_CHANNEL_BINDINGS, false),
            (
                av(AV_TARGET_NAME, &utf16("cifs/other")),
                AV_TARGET_NAME,
                false,
            ),
            (av(AV_SINGLE_HOST, &[0; 48]), AV_SINGLE_HOST, false),
            (av(AV_FLAGS, &0x2u32.to_le_bytes()), AV_FLAGS, false),
            (no_mic(), AV_FLAGS, true),
        ];
        for (pairs, av_id, after) in cases {
            check_spnego_exchange(ServerToken::TargetInfo {
                info: Box::new(move |real| {
                    let usual = server_target_info(real, None);
                    match after {
                        false => [&pairs[..], &usual].concat(),
                        true => [&usual[..], &pairs].concat(),
                    }
                }),
                rejects: Some(av_id),
            })
            .await;
        }
    }

    #[test]
    fn delegation_is_not_requested() {
        let requirements = SspiAuthenticator::get_context_requirements();
        assert!(!requirements.contains(ClientRequestFlags::DELEGATE));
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
