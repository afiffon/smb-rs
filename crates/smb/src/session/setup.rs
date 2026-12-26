use crate::connection::{SigningMode, worker::WorkerImpl};
use crate::session::authenticator::Authenticator;

use super::*;

/// Session setup processor.
///
/// This is an internal structure.
/// Internal state relies on the invariants of the in-crate implementations of T.
/// Responses from the server must be validated before they update that state.
pub(crate) struct SessionSetup<T>
where
    T: SessionSetupProperties,
{
    /// The server's last challenge, consumed once by the next authentication step.
    last_setup_response: Option<SessionSetupResponse>,
    flags: Option<SessionFlags>,

    handler: Option<ChannelMessageHandler>,

    preauth_hash: PreauthHashState,

    session_state: Option<Arc<RwLock<SessionAndChannel>>>,
    /// Whether `session_state` is registered with the connection's worker.
    registered: bool,

    authenticator: Authenticator,
    upstream: ChannelUpstream,
    conn_info: Arc<ConnectionInfo>,
    new_channel_id: u32,

    _phantom: std::marker::PhantomData<T>,
}

#[maybe_async]
impl<T> SessionSetup<T>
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
        let authenticator = Authenticator::build(identity, conn_info)?;
        Self::with_authenticator(
            authenticator,
            upstream,
            conn_info,
            new_channel_id,
            primary_session,
        )
        .await
    }

    async fn with_authenticator(
        authenticator: Authenticator,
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

    /// Fails before any credentials are sent to a server that this client won't, or
    /// can't, sign for.
    ///
    /// Every session that gets keys needs the connection's signer: setup installs it as
    /// the channel's signer (MS-SMB2 3.2.5.3.1), and checks the server's signed final
    /// response with it. Without it, setup would fail only after sending credentials.
    fn _check_signing(conn_info: &ConnectionInfo) -> crate::Result<()> {
        if conn_info.negotiation.server_requires_signing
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

    /// Common session setup logic.
    ///
    /// This function sets up a session against a connection, and it is somewhat abstract.
    /// by calling impl functions, this function's behavior is modified to support both new sessions and binding to existing sessions.
    pub(crate) async fn setup(&mut self) -> crate::Result<Arc<RwLock<SessionAndChannel>>> {
        log::debug!(
            "Setting up session for user {}.",
            self.authenticator.user_name().inner()
        );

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

        log::trace!("setup success, finishing up.");
        T::on_setup_success(self).await?;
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
    async fn complete_setup(&mut self, response: IncomingMessage) -> crate::Result<()> {
        let setup_response = response.message.content.as_sessionsetup()?;
        let flags = setup_response.session_flags;
        self.ensure_session(response.message.header.session_id)
            .await?;

        // MS-SMB2 3.2.5.3.1: the final response of an authenticated session is signed.
        let signed = self.is_signed(&response);
        if !signed && !response.form.encrypted && !flags.is_guest_or_null_session() {
            let violation = SecurityViolation::UnsignedMessage {
                command: Command::SessionSetup,
            };
            return Err(self.setup_handler()?.report_violation(violation).await);
        }

        // The preauthentication hash ends with the last request, without this response.
        self.preauth_hash = self.preauth_hash.clone().finish();
        self.complete_authentication(&setup_response.buffer).await?;

        let channel = self.make_channel().await?;
        if signed && !response.form.signed_or_encrypted() {
            let mut header = response.message.header.clone();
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
        self.register_session().await?;
        self.flags = Some(flags);
        Ok(())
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
    /// A new session is registered only once the server has proven that it owns the session
    /// ID: registering replaces any session with the same ID.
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
            .with_msg_id(for_msg_id);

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
pub(crate) trait SessionSetupProperties {
    /// Whether this binds a new channel to an existing session.
    const BINDING: bool;

    /// This function is called when setup error is encountered, to perform any necessary cleanup.
    async fn error_cleanup<T>(setup: &mut SessionSetup<T>) -> crate::Result<()>
    where
        T: SessionSetupProperties;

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
    }

    async fn make_request<T>(
        _setup: &mut SessionSetup<T>,
        buffer: Vec<u8>,
    ) -> crate::Result<OutgoingMessage>
    where
        T: SessionSetupProperties,
    {
        Ok(Self::_make_default_request(buffer, _setup.conn_info()))
    }

    async fn init_session<T>(
        _setup: &'_ SessionSetup<T>,
        _session_id: u64,
    ) -> crate::Result<Arc<RwLock<SessionInfo>>>
    where
        T: SessionSetupProperties;

    async fn on_session_key_exchanged<T>(_setup: &mut SessionSetup<T>) -> crate::Result<()>
    where
        T: SessionSetupProperties,
    {
        // Default implementation does nothing.
        Ok(())
    }

    async fn on_setup_success<T>(_setup: &mut SessionSetup<T>) -> crate::Result<()>
    where
        T: SessionSetupProperties;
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

    async fn make_request<T>(
        _setup: &mut SessionSetup<T>,
        buffer: Vec<u8>,
    ) -> crate::Result<OutgoingMessage>
    where
        T: SessionSetupProperties,
    {
        // TODO: what about DFS in previous session?
        Ok(Self::_make_binding_request(buffer, _setup.conn_info()))
    }

    async fn error_cleanup<T>(setup: &mut SessionSetup<T>) -> crate::Result<()>
    where
        T: SessionSetupProperties,
    {
        setup.unregister_session().await
    }

    async fn init_session<T>(
        _setup: &SessionSetup<T>,
        _session_id: u64,
    ) -> crate::Result<Arc<RwLock<SessionInfo>>>
    where
        T: SessionSetupProperties,
    {
        unreachable!(
            "a bind gets its session in SessionSetup::new, and init_session is only called without one"
        );
    }

    async fn on_setup_success<T>(_setup: &mut SessionSetup<T>) -> crate::Result<()>
    where
        T: SessionSetupProperties,
    {
        Ok(())
    }
}

pub(crate) struct SmbSessionNew;

#[maybe_async(AFIT)]
impl SessionSetupProperties for SmbSessionNew {
    const BINDING: bool = false;

    async fn error_cleanup<T>(setup: &mut SessionSetup<T>) -> crate::Result<()>
    where
        T: SessionSetupProperties,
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

    async fn on_session_key_exchanged<T>(setup: &mut SessionSetup<T>) -> crate::Result<()>
    where
        T: SessionSetupProperties,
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

    async fn on_setup_success<T>(setup: &mut SessionSetup<T>) -> crate::Result<()>
    where
        T: SessionSetupProperties,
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

    async fn init_session<T>(
        _setup: &SessionSetup<T>,
        session_id: u64,
    ) -> crate::Result<Arc<RwLock<SessionInfo>>>
    where
        T: SessionSetupProperties,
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
            info.negotiation.dialect_rev = dialect;
            info.dialect = crate::dialects::DialectImpl::new(dialect);
            info.negotiation.signing_algo = negotiated;
            info.negotiation.server_requires_signing = server_requires_signing;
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

/// Whole session setups against a loopback server that hashes and signs like a real one, with
/// a scripted security context.
#[cfg(all(test, feature = "sign_cmac"))]
mod exchange_tests {
    use super::*;
    use crate::{
        connection::{
            ConnectionConfig,
            connection_info::tests::conn_info_for_test,
            tests::handler_for_test,
            transformer::tests::{has_session, session_with_channel},
            worker::tests::{frame, message, response, start_worker},
        },
        dialects::DialectImpl,
        session::authenticator::script::ScriptStep,
    };
    use smb_msg::{Dialect, ErrorResponse, SessionSetupResponse};
    use std::{
        io::{Read, Write},
        net::{SocketAddr, TcpListener},
        thread::JoinHandle,
    };

    const SESSION: u64 = 0x50;
    /// The key of the primary session in [`session_with_channel`].
    const PRIMARY: [u8; 16] = [0x11; 16];
    /// A key that is available before the exchange ends, but isn't the final one.
    const TICKET: [u8; 16] = [0x22; 16];
    const KEY: [u8; 16] = [0x33; 16];
    /// Where [`Tampered`] changes a response: in its header, which setup doesn't look at.
    const TREE_ID_OFFSET: usize = 36;
    const MORE: Status = Status::MoreProcessingRequired;
    const SUCCESS: Status = Status::Success;

    #[derive(Clone, Copy, PartialEq)]
    enum Sign {
        No,
        With([u8; 16]),
        /// Signed, then changed on the way.
        Tampered([u8; 16]),
    }
    use Sign::*;

    #[derive(Clone, Copy)]
    struct Reply {
        status: Status,
        token: &'static [u8],
        sign: Sign,
        flags: SessionFlags,
        session_id: u64,
    }

    fn reply(status: Status, token: &'static [u8], sign: Sign) -> Reply {
        Reply {
            status,
            token,
            sign,
            flags: SessionFlags::new(),
            session_id: SESSION,
        }
    }

    fn step(
        input: &'static [u8],
        output: &'static [u8],
        key: Option<[u8; 16]>,
        completed: bool,
    ) -> ScriptStep {
        ScriptStep {
            input,
            output,
            key,
            completed,
        }
    }

    /// SMB 3.0.2 derives its keys without the preauthentication hash, 3.1.1 with it.
    fn info(dialect: Dialect, signing_mode: SigningMode) -> Arc<ConnectionInfo> {
        let mut config = ConnectionConfig {
            signing_mode,
            ..Default::default()
        };
        // The context is scripted. Building a real one would look the KDC up in the DNS.
        config.auth_methods_mut().set_kerberos(false);
        let mut info = conn_info_for_test(config);
        info.negotiation.dialect_rev = dialect;
        info.dialect = DialectImpl::new(dialect);
        if dialect != Dialect::Smb0311 {
            info.preauth_hash = PreauthHashState::unsupported();
        }
        Arc::new(info)
    }

    /// Answers one setup request with each of `replies`. Returns the requests.
    fn serve_setup(
        info: Arc<ConnectionInfo>,
        replies: Vec<Reply>,
    ) -> (SocketAddr, JoinHandle<Vec<Vec<u8>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut hash = info.preauth_hash.clone();
            let mut requests = vec![];
            for reply in replies {
                let mut len = [0; 4];
                socket.read_exact(&mut len).unwrap();
                let mut request = vec![0; u32::from_be_bytes(len) as usize];
                socket.read_exact(&mut request).unwrap();
                hash = hash.next(&IoVec::from(request.clone()));
                let message_id = u64::from_le_bytes(request[24..32].try_into().unwrap());
                requests.push(request);

                let content: ResponseContent = if [MORE, SUCCESS].contains(&reply.status) {
                    SessionSetupResponse {
                        session_flags: reply.flags,
                        buffer: reply.token.to_vec(),
                    }
                    .into()
                } else {
                    ErrorResponse { error_data: vec![] }.into()
                };
                let command = Command::SessionSetup;
                let mut response = response(command, message_id, reply.session_id, content);
                response.header.status = reply.status as u32;
                response.header.flags.set_signed(reply.sign != No);
                let mut raw = IoVec::from(message(&response));
                if let With(key) | Tampered(key) = reply.sign {
                    // An interim response is signed only in a binding, by the primary session.
                    let hash = (info.negotiation.dialect_rev == Dialect::Smb0311)
                        .then(|| hash.clone().finish().unwrap_final_hash().copied())
                        .flatten();
                    let channel = ChannelInfo::new(1, &key, &hash, &info).unwrap();
                    let mut signer = channel.signer().unwrap().clone();
                    signer.sign_message(&mut response.header, &mut raw).unwrap();
                }
                let mut raw = raw.consolidate().clone();
                if let Tampered(_) = reply.sign {
                    raw[TREE_ID_OFFSET] ^= 1;
                }
                if reply.status == MORE {
                    hash = hash.next(&IoVec::from(raw.clone()));
                }
                socket.write_all(&frame(raw)).unwrap();
            }
            // Keep the connection open until the client closes it.
            socket.read_to_end(&mut vec![]).ok();
            requests
        });
        (addr, server)
    }

    /// The result of a setup, and what it left behind.
    struct Outcome {
        result: crate::Result<Arc<RwLock<SessionAndChannel>>>,
        /// Whether the worker has a session with the ID [`SESSION`].
        registered: bool,
        requests: Vec<Vec<u8>>,
    }

    #[maybe_async]
    async fn run<T: SessionSetupProperties>(
        info: &Arc<ConnectionInfo>,
        steps: Vec<ScriptStep>,
        replies: Vec<Reply>,
        primary: Option<&Arc<RwLock<SessionAndChannel>>>,
    ) -> Outcome {
        let (addr, server) = serve_setup(info.clone(), replies);
        let worker = start_worker(addr).await;
        worker.negotaite_complete(info).await.unwrap();
        let upstream = handler_for_test(worker.clone());
        let authenticator = Authenticator::scripted(info, steps);
        let mut setup =
            SessionSetup::<T>::with_authenticator(authenticator, &upstream, info, 7, primary)
                .await
                .unwrap();

        let result = setup.setup().await;
        let registered = has_session(worker.transformer(), SESSION).await;
        // Fails if a violation already dropped the connection.
        worker.stop().await.ok();
        drop((setup, upstream, worker));
        Outcome {
            result,
            registered,
            requests: server.join().unwrap(),
        }
    }

    /// Kerberos: one round. The key changes with the server's token.
    fn one_round() -> Vec<ScriptStep> {
        vec![
            step(b"", b"ap-req", Some(TICKET), false),
            step(b"ap-rep", b"", Some(KEY), true),
        ]
    }

    /// NTLM: two rounds, and a final token (the SPNEGO MIC) that keeps the key.
    fn two_rounds() -> Vec<ScriptStep> {
        vec![
            step(b"", b"negotiate", None, false),
            step(b"challenge", b"authenticate", Some(KEY), false),
            step(b"mic", b"", Some(KEY), true),
        ]
    }

    /// #255: the server ends the setup, in any round, whatever the state of the security
    /// context was before its last token. Setup used to take the first available key for the
    /// final one, and to refuse a success in the first round.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn setup_completes_in_any_round() {
        #[rustfmt::skip]
        let cases = || [
            ("one round", one_round(), vec![reply(SUCCESS, b"ap-rep", With(KEY))]),
            ("two rounds", two_rounds(), vec![
                reply(MORE, b"challenge", No),
                reply(SUCCESS, b"mic", With(KEY)),
            ]),
            ("three rounds, with an early key", vec![
                step(b"", b"tgt-req", None, false),
                step(b"tgt-rep", b"ap-req", Some(TICKET), false),
                step(b"ap-rep", b"mic", Some(KEY), true),
            ], vec![
                reply(MORE, b"tgt-rep", No),
                reply(MORE, b"ap-rep", No),
                reply(SUCCESS, b"", With(KEY)),
            ]),
        ];
        for dialect in [Dialect::Smb0302, Dialect::Smb0311] {
            let info = info(dialect, SigningMode::Required);
            for (name, steps, replies) in cases() {
                let rounds = replies.len();
                let outcome = run::<SmbSessionNew>(&info, steps, replies, None).await;
                let session = outcome
                    .result
                    .unwrap_or_else(|e| panic!("{name}, {dialect:?}: {e:?}"));
                assert_eq!(outcome.requests.len(), rounds, "{name}, {dialect:?}");
                assert!(outcome.registered, "{name}, {dialect:?}");
                let session = session.read().await.unwrap();
                assert_eq!(session.session_id, SESSION);
                assert_eq!(session.channel.as_ref().unwrap().id(), 7);
                let session = session.session.read().await.unwrap();
                assert!(session.is_ready());
            }
        }
    }

    /// A success that isn't authentic, or that the security context doesn't agree with, fails
    /// the setup and leaves no session behind.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn unacceptable_success_is_rejected() {
        fn invalid_signature(e: &Error) -> bool {
            matches!(
                e,
                Error::SecurityViolation(SecurityViolation::InvalidSignature { .. })
            )
        }
        fn unsigned(e: &Error) -> bool {
            matches!(
                e,
                Error::SecurityViolation(SecurityViolation::UnsignedMessage { .. })
            )
        }
        fn invalid_state(e: &Error) -> bool {
            matches!(e, Error::InvalidState(_))
        }
        fn invalid_message(e: &Error) -> bool {
            matches!(e, Error::InvalidMessage(_))
        }
        let ap_rep = |sign| vec![reply(SUCCESS, b"ap-rep", sign)];
        let no_session_id = Reply {
            session_id: 0,
            ..reply(SUCCESS, b"ap-rep", With(KEY))
        };
        let other_session_id = Reply {
            session_id: SESSION + 1,
            ..reply(SUCCESS, b"mic", With(KEY))
        };

        type Case = (
            &'static str,
            Vec<ScriptStep>,
            Vec<Reply>,
            fn(&Error) -> bool,
        );
        #[rustfmt::skip]
        let cases: Vec<Case> = vec![
            ("unsigned", one_round(), ap_rep(No), unsigned),
            ("signed with the early key", one_round(), ap_rep(With(TICKET)), invalid_signature),
            ("tampered", one_round(), ap_rep(Tampered(KEY)), invalid_signature),
            ("tampered, two rounds", two_rounds(),
                vec![reply(MORE, b"challenge", No), reply(SUCCESS, b"mic", Tampered(KEY))],
                invalid_signature),
            ("no session ID", one_round(), vec![no_session_id], invalid_message),
            ("another session ID", two_rounds(),
                vec![reply(MORE, b"challenge", No), other_session_id], invalid_message),
            ("context incomplete",
                vec![step(b"", b"a", Some(KEY), false), step(b"b", b"", Some(KEY), false)],
                vec![reply(SUCCESS, b"b", With(KEY))], invalid_state),
            ("context has more to send",
                vec![step(b"", b"a", Some(KEY), false), step(b"b", b"c", Some(KEY), true)],
                vec![reply(SUCCESS, b"b", With(KEY))], invalid_state),
            ("more processing after the context completed",
                vec![step(b"", b"a", Some(KEY), true)], vec![reply(MORE, b"b", No)],
                |e| matches!(e, Error::UnexpectedMessageStatus(s) if *s == MORE as u32)),
        ];
        let info = info(Dialect::Smb0311, SigningMode::Required);
        for (name, steps, replies, expected) in cases {
            let outcome = run::<SmbSessionNew>(&info, steps, replies, None).await;
            match outcome.result {
                Ok(_) => panic!("{name}: accepted"),
                Err(e) => assert!(expected(&e), "{name}: {e:?}"),
            }
            assert!(!outcome.registered, "{name}: the session is registered");
        }
    }

    /// A forged success can't replace a session that has the ID it names, nor can its
    /// cleanup remove that session.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn forged_success_does_not_affect_another_session() {
        let info = info(Dialect::Smb0302, SigningMode::Required);
        let replies = vec![reply(SUCCESS, b"ap-rep", With(TICKET))];
        let (addr, _server) = serve_setup(info.clone(), replies);
        let worker = start_worker(addr).await;
        worker.negotaite_complete(&info).await.unwrap();
        let existing = session_with_channel(SESSION, SessionFlags::new(), &info);
        worker.session_started(&existing).await.unwrap();
        let upstream = handler_for_test(worker.clone());
        let authenticator = Authenticator::scripted(&info, one_round());
        let mut setup = SessionSetup::<SmbSessionNew>::with_authenticator(
            authenticator,
            &upstream,
            &info,
            7,
            None,
        )
        .await
        .unwrap();

        let result = setup.setup().await;
        assert!(result.is_err());
        let registered = has_session(worker.transformer(), SESSION).await;
        assert!(registered);
        let existing = existing.read().await.unwrap();
        let existing = existing.session.read().await.unwrap();
        assert!(existing.is_ready());
    }

    /// The server doesn't sign the final response of a guest session, so its flags decide
    /// (MS-SMB2 3.2.5.3.1), if the signing mode accepts guests.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn unsigned_guest_success_by_signing_mode() {
        let guest = Reply {
            flags: SessionFlags::new().with_is_guest(true),
            ..reply(SUCCESS, b"mic", No)
        };
        for (mode, accepted) in [
            (SigningMode::RequiredUnlessGuest, true),
            (SigningMode::Required, false),
        ] {
            let info = info(Dialect::Smb0302, mode);
            let replies = vec![reply(MORE, b"challenge", No), guest];
            let outcome = run::<SmbSessionNew>(&info, two_rounds(), replies, None).await;
            match outcome.result {
                Ok(_) => assert!(accepted, "{mode:?}"),
                Err(e) => assert!(
                    !accepted
                        && matches!(
                            e,
                            Error::SecurityPolicy(SecurityPolicyError::GuestSessionRejected)
                        ),
                    "{mode:?}: {e:?}"
                ),
            }
            assert_eq!(outcome.registered, accepted, "{mode:?}");
        }
    }

    /// Once there is a key, an unsigned failure, such as a forged STATUS_LOGON_FAILURE, is
    /// rejected only by a client that rejects guest sessions (`SigningMode::Required`). The
    /// other modes can't tell it from a guest setup's reply. Before a session exists, such as
    /// in the first round, nothing could sign it, so the status is reported.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn unsigned_setup_failure_reply_by_signing_mode() {
        let failure = reply(Status::LogonFailure, b"", No);
        for (mode, rejected) in [
            (SigningMode::Enabled, false),
            (SigningMode::RequiredUnlessGuest, false),
            (SigningMode::Required, true),
        ] {
            let info = info(Dialect::Smb0302, mode);
            let is_status = |e: &Error| {
                matches!(e, Error::ReceivedErrorMessage(status, _)
                    | Error::UnexpectedMessageStatus(status)
                    if *status == Status::LogonFailure as u32)
            };

            let replies = vec![reply(MORE, b"challenge", No), failure];
            let outcome = run::<SmbSessionNew>(&info, two_rounds(), replies, None).await;
            let error = outcome.result.err().unwrap();
            if rejected {
                assert!(
                    matches!(
                        error,
                        Error::SecurityViolation(SecurityViolation::UnsignedMessage { .. })
                    ),
                    "{mode:?}: {error:?}"
                );
            } else {
                assert!(is_status(&error), "{mode:?}: {error:?}");
            }

            let outcome = run::<SmbSessionNew>(&info, one_round(), vec![failure], None).await;
            let error = outcome.result.err().unwrap();
            assert!(is_status(&error), "{mode:?}, first round: {error:?}");
        }
    }

    /// Binding a channel: the primary session's key signs the requests and the interim
    /// responses, and the new channel's key the final one (MS-SMB2 3.2.5.1.3, 3.3.5.5.3), in
    /// any round. The primary session stays ready whatever the outcome.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn binding_responses_are_verified_with_their_keys() {
        #[rustfmt::skip]
        let cases = [
            ("two rounds", two_rounds(), vec![
                reply(MORE, b"challenge", With(PRIMARY)),
                reply(SUCCESS, b"mic", With(KEY)),
            ], true),
            ("one round", one_round(), vec![reply(SUCCESS, b"ap-rep", With(KEY))], true),
            ("final response signed by the primary", one_round(),
                vec![reply(SUCCESS, b"ap-rep", With(PRIMARY))], false),
            ("unsigned final response", one_round(),
                vec![reply(SUCCESS, b"ap-rep", No)], false),
            ("unsigned interim response", two_rounds(), vec![reply(MORE, b"challenge", No)], false),
        ];
        let info = info(Dialect::Smb0302, SigningMode::Required);
        for (name, steps, replies, accepted) in cases {
            let primary = session_with_channel(SESSION, SessionFlags::new(), &info);
            let outcome = run::<SmbSessionBind>(&info, steps, replies, Some(&primary)).await;
            match outcome.result {
                Ok(session) => {
                    assert!(accepted, "{name}: accepted");
                    let session = session.read().await.unwrap();
                    assert_eq!(session.channel.as_ref().unwrap().id(), 7, "{name}");
                }
                Err(e) => assert!(
                    !accepted && matches!(e, Error::SecurityViolation(_)),
                    "{name}: {e:?}"
                ),
            }
            assert_eq!(outcome.registered, accepted, "{name}");
            for request in outcome.requests {
                assert_ne!(request[48..64], [0; 16], "{name}: unsigned request");
            }
            let primary = primary.read().await.unwrap();
            assert_eq!(primary.channel.as_ref().unwrap().id(), 1, "{name}");
            let primary = primary.session.read().await.unwrap();
            assert!(primary.is_ready(), "{name}");
        }
    }
}
