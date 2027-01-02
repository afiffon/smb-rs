use crate::connection::{SigningMode, worker::WorkerImpl};
use crate::session::authenticator::{Authenticator, SspiAuthenticator};

use super::*;
use binrw::BinRead;
use smb_msg::Header;
use std::io::Cursor;

/// Session setup processor.
///
/// This is an internal structure.
/// Internal state relies on the invariants of the in-crate implementations of T.
/// Responses from the server must be validated before they update that state.
///
/// `T` is the kind of setup: a new session, or a binding. `A` authenticates the user.
pub(crate) struct SessionSetup<T, A = SspiAuthenticator>
where
    T: SessionSetupProperties,
    A: Authenticator,
{
    /// The server's last challenge, consumed once by the next authentication step.
    last_setup_response: Option<SessionSetupResponse>,
    flags: Option<SessionFlags>,

    handler: Option<ChannelMessageHandler>,

    preauth_hash: PreauthHashState,

    session_state: Option<Arc<RwLock<SessionAndChannel>>>,
    /// Whether `session_state` is registered with the connection's worker.
    registered: bool,

    authenticator: A,
    upstream: ChannelUpstream,
    conn_info: Arc<ConnectionInfo>,
    new_channel_id: u32,

    _phantom: std::marker::PhantomData<T>,
}

#[maybe_async]
impl<T> SessionSetup<T, SspiAuthenticator>
where
    T: SessionSetupProperties,
{
    pub async fn new(
        identity: sspi::AuthIdentity,
        upstream: &ChannelUpstream,
        conn_info: &Arc<ConnectionInfo>,
        new_channel_id: u32,
        primary_session: Option<&Arc<RwLock<SessionAndChannel>>>,
    ) -> crate::Result<Self> {
        Self::_check_signing(conn_info)?;
        let authenticator = SspiAuthenticator::build(identity, conn_info)?;
        Self::with_authenticator(
            authenticator,
            upstream,
            conn_info,
            new_channel_id,
            primary_session,
        )
        .await
    }

    /// Fails before any credentials are sent to a server that this client won't, or
    /// can't, sign for.
    ///
    /// Every session that gets keys needs the connection's signer: setup installs it as
    /// the channel's signer (MS-SMB2 3.2.5.3.1), and checks the server's signed final
    /// response with it. Without it, setup would fail only after sending credentials.
    fn _check_signing(conn_info: &ConnectionInfo) -> crate::Result<()> {
        if conn_info.negotiation.server_requires_signing()
            && conn_info.config.signing_mode == SigningMode::Disabled
        {
            return Err(SecurityPolicyError::ServerRequiresSigning.into());
        }
        if !conn_info.can_sign() {
            return Err(SecurityPolicyError::SigningUnavailable {
                algorithm: Some(conn_info.signing_algorithm()),
            }
            .into());
        }
        Ok(())
    }
}

#[maybe_async]
impl<T, A> SessionSetup<T, A>
where
    T: SessionSetupProperties,
    A: Authenticator,
{
    async fn with_authenticator(
        authenticator: A,
        upstream: &ChannelUpstream,
        conn_info: &Arc<ConnectionInfo>,
        new_channel_id: u32,
        primary_session: Option<&Arc<RwLock<SessionAndChannel>>>,
    ) -> crate::Result<Self> {
        let mut setup = Self {
            last_setup_response: None,
            flags: None,
            session_state: None,
            registered: false,
            handler: None,
            preauth_hash: conn_info.preauth_hash.clone(),
            authenticator,
            upstream: upstream.clone(),
            conn_info: conn_info.clone(),
            new_channel_id,
            _phantom: std::marker::PhantomData,
        };

        if let Some(primary_session) = primary_session {
            let primary_session = primary_session.read().await?;

            let session = primary_session.session.clone();

            let channel = primary_session
                .channel
                .as_ref()
                .expect("a Session exists only after setup installed its channel, and nothing clears it")
                .clone();
            #[cfg(feature = "ksmbd-multichannel-compat")]
            let channel = channel.with_binding(true);

            setup.set_session(session).await?;
            // The primary channel signs the binding requests, and verifies the responses
            // until the final one.
            setup.session_state()?.write().await?.set_channel(channel);
            setup.register_session().await?;
        }

        Ok(setup)
    }

    /// Common session setup logic.
    ///
    /// This function sets up a session against a connection, and it is somewhat abstract.
    /// by calling impl functions, this function's behavior is modified to support both new sessions and binding to existing sessions.
    pub(crate) async fn setup(&mut self) -> crate::Result<Arc<RwLock<SessionAndChannel>>> {
        let result = self._setup_loop().await;
        match result {
            Ok(()) => Ok(self.session_state.take().expect(
                "_setup_loop only succeeds after the final exchange, which requires session_state",
            )),
            Err(e) => {
                log::error!("Failed to setup session: {}", e);
                if let Err(ce) = T::error_cleanup(self).await {
                    log::error!("Failed to cleanup after setup error: {}", ce);
                }
                Err(e)
            }
        }
    }

    /// *DO NOT OVERLOAD*
    ///
    /// Performs the session setup negotiation.
    ///
    /// This function loops until the authentication is complete, requesting GSS tokens
    /// and passing them to the server.
    async fn _setup_loop(&mut self) -> crate::Result<()> {
        loop {
            // Generate the next client token, from the server's last one if there is one.
            let token = match self.last_setup_response.take() {
                Some(response) => self.authenticator.next(&response.buffer).await?,
                None => self.authenticator.next(&[]).await?,
            };
            if token.is_empty() {
                return Err(Error::InvalidState(
                    "SSPI produced no token for a session setup request.".into(),
                ));
            }

            let request = self.send_setup_request(token).await?;
            let response = self.receive_setup_response(request.msg_id).await?;
            // The server's status, not the state of the security context, says whether this
            // was the last exchange. It may be any one, including the first: NTLM takes two,
            // while Kerberos usually takes one (AP-REQ, answered by SUCCESS with an AP-REP).
            if response.message.header.status == Status::Success as u32 {
                self.complete_setup(response).await?;
                break;
            }

            // MORE_PROCESSING_REQUIRED: only these responses extend the preauthentication
            // transcript.
            if self.authenticator.authentication_completed()? {
                return Err(Error::UnexpectedMessageStatus(
                    response.message.header.status,
                ));
            }
            self.ensure_session(response.message.header.session_id)
                .await?;
            self.next_preauth_hash(&response.raw);
            self.last_setup_response = Some(response.message.content.to_sessionsetup()?);
        }

        Ok(())
    }

    /// Completes the setup with the server's STATUS_SUCCESS response, in the order of
    /// MS-SMB2 3.2.5.3.1: process its token, take the session key, derive the
    /// channel's keys, and verify the response's signature with them.
    ///
    /// The transformer can't verify this response, because its keys may depend on its own
    /// token (Kerberos: the AP-REP carries the subkey). Until its signature is verified
    /// here, nothing it says is used except its token, which the security context
    /// authenticates by itself, and nothing outside this setup changes.
    ///
    /// First, the server must have set up the kind of session the client logged on for
    /// ([`Authenticator::is_guest_or_anonymous`]). Then only a new guest or anonymous session
    /// has no signature to verify.
    async fn complete_setup(&mut self, response: IncomingMessage) -> crate::Result<()> {
        let setup_response = response.message.content.as_sessionsetup()?;
        let flags = setup_response.session_flags;
        self.ensure_session(response.message.header.session_id)
            .await?;

        // MS-SMB2 2.2.6, 3.2.5.3.1: the guest and null session flags make a session without
        // keys. A named user never gets one, and a guest or anonymous logon never gets
        // another. The flags aren't verified yet, so a mismatch isn't trusted either way:
        // it fails the setup, whether the response is signed or not.
        let guest_or_null = flags.is_guest_or_null_session();
        if guest_or_null != self.authenticator.is_guest_or_anonymous() {
            let violation = SecurityViolation::SessionKindMismatch { guest_or_null };
            return Err(self.setup_handler()?.report_violation(violation).await);
        }

        // MS-SMB2 3.2.5.3.1: the final response of an authenticated session is signed.
        // So is that of any binding, whatever its flags (3.3.5.5.3). Encryption doesn't replace
        // the signature here: this session has no keys yet, so another one's decrypted it.
        let signed = self.is_signed(&response);
        if !signed && (T::BINDING || !guest_or_null) {
            let violation = SecurityViolation::UnsignedMessage {
                command: Command::SessionSetup,
            };
            return Err(self.setup_handler()?.report_violation(violation).await);
        }

        // The preauthentication hash ends with the last request, without this response.
        self.preauth_hash = self.preauth_hash.clone().finish();
        self.complete_authentication(&setup_response.buffer).await?;

        let channel = self.make_channel().await?;
        if signed {
            // Not `response.message.header`: the worker updates its credits after an interim
            // response.
            let raw_header = response.raw.first().ok_or_else(|| {
                Error::InvalidMessage("Session setup response has no data.".into())
            })?;
            let mut header = Header::read_le(&mut Cursor::new(&raw_header[..]))?;
            match channel
                .signer()?
                .clone()
                .verify_signature(&mut header, &response.raw)
            {
                Ok(()) => log::debug!("Final session setup response verified."),
                Err(Error::SecurityViolation(violation)) => {
                    return Err(self.setup_handler()?.report_violation(violation).await);
                }
                Err(e) => return Err(e),
            }
        }

        // The response is authentic: the session may now be used.
        self.session_state()?.write().await?.set_channel(channel);
        self.flags = Some(flags);
        // Before registering, because it may still reject the session.
        T::on_setup_success(self).await?;
        self.register_session().await
    }

    /// Whether the server signed this response.
    fn is_signed(&self, response: &IncomingMessage) -> bool {
        // ksmbd signs binding responses without setting the flag. See
        // `Transformer::is_message_signed_ksmbd`.
        #[cfg(feature = "ksmbd-multichannel-compat")]
        if T::BINDING && response.message.header.signature != 0 {
            return true;
        }
        response.message.header.flags.signed()
    }

    /// Passes the server's last token to the security context, which must complete with it.
    async fn complete_authentication(&mut self, token: &[u8]) -> crate::Result<()> {
        // Without a token for it to consume, the context may already be complete.
        if !self.authenticator.authentication_completed()? {
            // Consumed locally: another setup request would restart a completed exchange.
            let output = self.authenticator.next(token).await?;
            if !output.is_empty() {
                return Err(Error::InvalidState(
                    "SSPI produced another token after SMB session setup succeeded.".into(),
                ));
            }
        }
        if !self.authenticator.authentication_completed()? {
            return Err(Error::InvalidState(
                "SMB session setup succeeded before SSPI authentication completed.".into(),
            ));
        }
        Ok(())
    }

    /// Creates the session the server assigned `session_id` to, if this setup has none yet.
    async fn ensure_session(&mut self, session_id: u64) -> crate::Result<()> {
        if self.session_state.is_none() {
            log::trace!("Creating session state with id {session_id}.");
            let session = T::init_session(self, session_id).await?;
            self.set_session(session).await?;
        }
        Ok(())
    }

    /// Sets the session this setup sets up: a new one, or, when binding, the ready primary
    /// session a new channel is bound to.
    async fn set_session(&mut self, session: Arc<RwLock<SessionInfo>>) -> crate::Result<()> {
        let session_id = session.read().await?.id();
        let session = Arc::new(RwLock::new(SessionAndChannel::new(session_id, session)));
        let handler =
            ChannelMessageHandler::make_for_setup(&session, &self.upstream, T::BINDING).await?;
        self.handler = Some(handler);
        self.session_state = Some(session);
        Ok(())
    }

    /// Registers the session with the connection's worker, which signs, verifies, encrypts
    /// and decrypts its messages from then on.
    ///
    /// A new session is registered last, once it is authentic and ready, so that a failed
    /// setup never touches the worker's sessions. Fails if the worker already has another
    /// ready session with this ID.
    async fn register_session(&mut self) -> crate::Result<()> {
        if self.registered {
            return Ok(());
        }
        self.worker()?
            .session_started(self.session_state()?)
            .await?;
        self.registered = true;
        Ok(())
    }

    /// Removes the session from the connection's worker, if it was registered.
    async fn unregister_session(&mut self) -> crate::Result<()> {
        if !std::mem::take(&mut self.registered) {
            return Ok(());
        }
        self.worker()?.session_ended(self.session_state()?).await
    }

    fn worker(&self) -> crate::Result<&Arc<WorkerImpl>> {
        self.upstream
            .worker()
            .ok_or_else(|| Error::InvalidState("Worker not available!".to_string()))
    }

    fn session_state(&self) -> crate::Result<&Arc<RwLock<SessionAndChannel>>> {
        self.session_state
            .as_ref()
            .ok_or_else(|| Error::InvalidState("Session setup has no session yet.".into()))
    }

    fn setup_handler(&self) -> crate::Result<&ChannelMessageHandler> {
        self.handler
            .as_ref()
            .ok_or_else(|| Error::InvalidState("Session setup has no session yet.".into()))
    }

    /// Receives the response to a setup request: MORE_PROCESSING_REQUIRED or SUCCESS, with
    /// a session ID that matches the session's, if there is one already.
    ///
    /// The signature of a SUCCESS is not verified yet. See [`Self::complete_setup`].
    async fn receive_setup_response(&mut self, for_msg_id: u64) -> crate::Result<IncomingMessage> {
        let roptions = ReceiveOptions::default()
            .with_status(&[Status::MoreProcessingRequired, Status::Success])
            .with_cmd(Some(Command::SessionSetup))
            .with_msg_id(for_msg_id)
            // A server may answer STATUS_PENDING first, if it is slow to authenticate the user.
            .with_allow_async(true);

        let response = match &self.handler {
            Some(handler) => {
                log::trace!("setup loop: receiving with channel handler");
                // A client that rejects guest sessions expects a session with keys, so once
                // it has a key it also rejects an unsigned failure, such as a forged
                // STATUS_LOGON_FAILURE.
                let failure_must_be_signed = self.conn_info.config.signing_mode
                    == SigningMode::Required
                    && self.authenticator.has_session_key()?;
                handler
                    .recvo_session_setup(roptions, failure_must_be_signed)
                    .await?
            }
            None => {
                log::trace!("setup loop: receiving with upstream handler");
                self.upstream.handler.recvo(roptions).await?
            }
        };
        if response.message.header.session_id == 0 {
            return Err(Error::InvalidMessage(
                "Session setup response has no session ID.".into(),
            ));
        }
        Ok(response)
    }

    async fn send_setup_request(&mut self, buf: Vec<u8>) -> crate::Result<SendMessageResult> {
        // Include each request before deriving the keys that validate its response.
        let request = T::make_request(self, buf).await?;

        let send_result = if let Some(handler) = self.handler.as_ref() {
            log::trace!("setup loop: sending with channel handler");
            handler.sendo(request).await?
        } else {
            log::trace!("setup loop: sending with upstream handler");
            self.upstream.sendo(request).await?
        };

        let raw = send_result.raw.as_ref().expect(
            "setup requests are built with return_raw_data, so the sent bytes are returned",
        );
        self.next_preauth_hash(raw);
        Ok(send_result)
    }

    /// Derives the channel that results from the current session setup, after calling
    /// `T::on_session_key_exchanged`. Requires a completed authentication.
    async fn make_channel(&mut self) -> crate::Result<ChannelInfo> {
        T::on_session_key_exchanged(self).await?;
        log::trace!("Session keys are set.");

        ChannelInfo::new(
            self.new_channel_id,
            &self.session_key()?,
            &self.preauth_hash_value(),
            &self.conn_info,
        )
    }

    fn session_key(&self) -> crate::Result<KeyToDerive> {
        self.authenticator.session_key()
    }

    fn preauth_hash_value(&self) -> Option<PreauthHashValue> {
        self.preauth_hash.unwrap_final_hash().copied()
    }

    fn next_preauth_hash(&mut self, data: &IoVec) -> &PreauthHashState {
        self.preauth_hash = self.preauth_hash.clone().next(data);
        &self.preauth_hash
    }

    pub fn upstream(&self) -> &ChannelUpstream {
        &self.upstream
    }

    pub fn conn_info(&self) -> &Arc<ConnectionInfo> {
        &self.conn_info
    }
}

#[maybe_async(AFIT)]
pub(crate) trait SessionSetupProperties: Sized {
    /// Whether this binds a new channel to an existing session.
    const BINDING: bool;

    /// This function is called when setup error is encountered, to perform any necessary cleanup.
    async fn error_cleanup<A>(setup: &mut SessionSetup<Self, A>) -> crate::Result<()>
    where
        A: Authenticator;

    fn _make_default_request(buffer: Vec<u8>, conn_info: &ConnectionInfo) -> OutgoingMessage {
        let dfs = conn_info.negotiation.caps.dfs();
        let security_mode = conn_info
            .config
            .signing_mode
            .session_setup_security_mode(conn_info.can_sign());
        OutgoingMessage::new(
            SessionSetupRequest::new(
                buffer,
                security_mode,
                SetupRequestFlags::new(),
                NegotiateCapabilities::new().with_dfs(dfs),
            )
            .into(),
        )
        .with_return_raw_data(true)
        // The preauthentication hash covers the request as the server sees it, decompressed.
        .with_compress(false)
    }

    async fn make_request<A>(
        _setup: &mut SessionSetup<Self, A>,
        buffer: Vec<u8>,
    ) -> crate::Result<OutgoingMessage>
    where
        A: Authenticator,
    {
        Ok(Self::_make_default_request(buffer, _setup.conn_info()))
    }

    async fn init_session<A>(
        _setup: &'_ SessionSetup<Self, A>,
        _session_id: u64,
    ) -> crate::Result<Arc<RwLock<SessionInfo>>>
    where
        A: Authenticator;

    async fn on_session_key_exchanged<A>(_setup: &mut SessionSetup<Self, A>) -> crate::Result<()>
    where
        A: Authenticator,
    {
        // Default implementation does nothing.
        Ok(())
    }

    async fn on_setup_success<A>(_setup: &mut SessionSetup<Self, A>) -> crate::Result<()>
    where
        A: Authenticator;
}

pub(crate) struct SmbSessionBind;

impl SmbSessionBind {
    pub(super) fn _make_binding_request(
        buffer: Vec<u8>,
        conn_info: &ConnectionInfo,
    ) -> OutgoingMessage {
        let mut request = Self::_make_default_request(buffer, conn_info);
        request
            .message
            .content
            .as_mut_sessionsetup()
            .expect("_make_default_request builds a session setup request")
            .flags
            .set_binding(true);
        // MS-SMB2 3.3.5.5: the server fails an unsigned binding request.
        request.message.header.flags.set_signed(true);
        request
    }
}

#[maybe_async(AFIT)]
impl SessionSetupProperties for SmbSessionBind {
    const BINDING: bool = true;

    async fn make_request<A>(
        _setup: &mut SessionSetup<Self, A>,
        buffer: Vec<u8>,
    ) -> crate::Result<OutgoingMessage>
    where
        A: Authenticator,
    {
        // TODO: what about DFS in previous session?
        Ok(Self::_make_binding_request(buffer, _setup.conn_info()))
    }

    async fn error_cleanup<A>(setup: &mut SessionSetup<Self, A>) -> crate::Result<()>
    where
        A: Authenticator,
    {
        setup.unregister_session().await
    }

    async fn init_session<A>(
        _setup: &SessionSetup<Self, A>,
        _session_id: u64,
    ) -> crate::Result<Arc<RwLock<SessionInfo>>>
    where
        A: Authenticator,
    {
        unreachable!(
            "a bind gets its session in SessionSetup::new, and init_session is only called without one"
        );
    }

    async fn on_setup_success<A>(setup: &mut SessionSetup<Self, A>) -> crate::Result<()>
    where
        A: Authenticator,
    {
        // MS-SMB2 3.2.5.3.3. The server never binds such a session (3.3.5.5).
        if setup
            .flags
            .is_some_and(|flags| flags.is_guest_or_null_session())
        {
            return Err(Error::SessionBindRejected(
                BindRejection::GuestOrAnonymousSession,
            ));
        }
        Ok(())
    }
}

pub(crate) struct SmbSessionNew;

#[maybe_async(AFIT)]
impl SessionSetupProperties for SmbSessionNew {
    const BINDING: bool = false;

    async fn error_cleanup<A>(setup: &mut SessionSetup<Self, A>) -> crate::Result<()>
    where
        A: Authenticator,
    {
        let Some(session) = setup.session_state.as_ref() else {
            log::trace!("No session to cleanup in setup.");
            return Ok(());
        };

        log::trace!("Invalidating session before cleanup.");
        {
            let session_lock = session.read().await?;
            session_lock.session.write().await?.invalidate();
        }

        setup.unregister_session().await
    }

    async fn on_session_key_exchanged<A>(setup: &mut SessionSetup<Self, A>) -> crate::Result<()>
    where
        A: Authenticator,
    {
        // Only on new sessions we need to initialize the session state with the keys.
        log::trace!("Session keys exchanged. Setting up session state.");
        setup
            .session_state
            .as_ref()
            .expect("complete_setup ensures there is a session")
            .read()
            .await?
            .session
            .write()
            .await?
            .setup(
                &setup.session_key()?,
                &setup.preauth_hash_value(),
                &setup.conn_info,
            )
    }

    async fn on_setup_success<A>(setup: &mut SessionSetup<Self, A>) -> crate::Result<()>
    where
        A: Authenticator,
    {
        log::trace!("Session setup successful");
        let result = setup
            .session_state
            .as_ref()
            .expect("complete_setup ensures there is a session")
            .read()
            .await?;
        let mut session = result.session.write().await?;
        let flags = setup
            .flags
            .expect("complete_setup sets flags before setup succeeds");
        session.ready(flags, &setup.conn_info)
    }

    async fn init_session<A>(
        _setup: &SessionSetup<Self, A>,
        session_id: u64,
    ) -> crate::Result<Arc<RwLock<SessionInfo>>>
    where
        A: Authenticator,
    {
        let session_info = SessionInfo::new(session_id);
        let session_info = Arc::new(RwLock::new(session_info));

        Ok(session_info)
    }
}

#[cfg(test)]
mod tests {
    use super::{SessionSetup, SessionSetupProperties, SmbSessionBind, SmbSessionNew};
    use crate::{
        Error, SecurityPolicyError,
        connection::{ConnectionConfig, SigningMode, connection_info::tests::conn_info_for_test},
        crypto::SIGNING_ALGOS,
    };
    use smb_msg::{Dialect, SigningAlgorithmId};

    /// Session setup fails before sending credentials if the server requires signing and
    /// the mode is `Disabled`, or if the build lacks the algorithm the connection signs with:
    /// HMAC-SHA256 on SMB 2.x, AES-CMAC on 3.0.x, the negotiated one on 3.1.1.
    #[test]
    fn setup_checks_signing_before_credentials() {
        use SigningMode::*;
        #[rustfmt::skip]
        let cases = [
            // mode, dialect, negotiated algorithm, server requires signing
            (Disabled, Dialect::Smb0302, None, true),
            (Disabled, Dialect::Smb021, None, false),
            (Enabled, Dialect::Smb021, None, true),
            (Required, Dialect::Smb0302, None, false),
            (Required, Dialect::Smb0311, Some(SigningAlgorithmId::AesGmac), false),
            (Required, Dialect::Smb0311, Some(SigningAlgorithmId::HmacSha256), false),
        ];
        for (mode, dialect, negotiated, server_requires_signing) in cases {
            let mut info = conn_info_for_test(ConnectionConfig {
                signing_mode: mode,
                ..Default::default()
            });
            info.negotiation.selected_dialect = dialect;
            info.dialect = crate::dialects::DialectImpl::new(dialect);
            info.negotiation.signing_algo = negotiated;
            info.negotiation
                .security_mode
                .set_signing_required(server_requires_signing);
            let algorithm = negotiated.unwrap_or(info.dialect.default_signing_algo());

            let actual = SessionSetup::<SmbSessionNew>::_check_signing(&info);
            let expected = if mode == Disabled && server_requires_signing {
                Some(SecurityPolicyError::ServerRequiresSigning)
            } else if !SIGNING_ALGOS.contains(&algorithm) {
                Some(SecurityPolicyError::SigningUnavailable {
                    algorithm: Some(algorithm),
                })
            } else {
                None
            };
            match (actual, expected) {
                (Ok(()), None) => {}
                (Err(Error::SecurityPolicy(actual)), Some(expected)) => {
                    assert_eq!(actual, expected, "{mode:?}, {dialect:?}")
                }
                (actual, expected) => panic!("{mode:?}, {dialect:?}: {actual:?}, {expected:?}"),
            }
        }
    }

    /// SESSION_SETUP requests set SIGNING_ENABLED when the build can sign, and
    /// SIGNING_REQUIRED only for [`SigningMode::Required`] (MS-SMB2 3.2.4.2.3), as NEGOTIATE
    /// does. A binding request is always signed (3.3.5.5).
    #[test]
    fn setup_request_signing_by_mode() {
        use SigningMode::*;
        for mode in [Disabled, Enabled, RequiredUnlessGuest, Required] {
            let info = conn_info_for_test(ConnectionConfig {
                signing_mode: mode,
                ..Default::default()
            });
            let can_sign = info.can_sign();
            let new = SmbSessionNew::_make_default_request(vec![1], &info);
            let bind = SmbSessionBind::_make_binding_request(vec![1], &info);
            for (request, signed) in [(&new, false), (&bind, true)] {
                let content = request.message.content.as_sessionsetup().unwrap();
                let actual = (
                    content.security_mode.signing_enabled(),
                    content.security_mode.signing_required(),
                );
                assert_eq!(actual, (can_sign, can_sign && mode == Required), "{mode:?}");
                assert_eq!(request.message.header.flags.signed(), signed, "{mode:?}");
                assert!(!request.compress);
            }
            assert!(
                bind.message
                    .content
                    .as_sessionsetup()
                    .unwrap()
                    .flags
                    .binding()
            );
        }
    }
}

#[cfg(all(test, feature = "sign_cmac"))]
mod exchange_tests;
