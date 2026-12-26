use crate::connection::SigningMode;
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
    /// A validated response, consumed once by the next authentication step.
    last_setup_response: Option<SessionSetupResponse>,
    flags: Option<SessionFlags>,

    handler: Option<ChannelMessageHandler>,

    preauth_hash: PreauthHashState,

    session_state: Option<Arc<RwLock<SessionAndChannel>>>,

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

        let mut setup = Self {
            last_setup_response: None,
            flags: None,
            session_state: None,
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

            setup.set_session(session, true).await?;
            setup
                .session_state
                .as_ref()
                .expect("set_session sets session_state when it succeeds")
                .write()
                .await?
                .channel = Some(channel);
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
            // Generate the next client token and determine the only valid SMB reply.
            let token = match self.last_setup_response.take() {
                Some(response) => self.authenticator.next(&response.buffer).await?,
                None => self.authenticator.next(&[]).await?,
            };
            if token.is_empty() {
                return Err(Error::InvalidState(
                    "SSPI produced no token for a session setup request.".into(),
                ));
            }

            // The final response is signed. Install keys after hashing the request,
            // even if SSPI still needs that response's SPNEGO MIC to complete.
            // TODO: Success on the first setup response remains unsupported. A new
            // session needs the server-assigned ID before we can register its state,
            // install the channel, and validate the signed success response. Supporting
            // that flow requires deferred signature validation after reading the ID;
            // until then, fail explicitly before sending a request we cannot validate.
            let expecting_final_exchange = self.expected_setup_status()? == Status::Success;
            if expecting_final_exchange && self.session_state.is_none() {
                return Err(Error::InvalidState(
                    "Session keys became available before a session ID was assigned.".into(),
                ));
            }

            let request = self.send_setup_request(token).await?;
            if expecting_final_exchange {
                self.preauth_hash = self.preauth_hash.clone().finish();
                self.make_channel().await?;
            }

            let response = self.receive_setup_response(request.msg_id).await?;
            self.validate_setup_response(&response).await?;
            self.last_setup_response = Some(response.message.content.to_sessionsetup()?);

            if !expecting_final_exchange {
                // Only challenge responses extend the preauthentication transcript.
                if self.session_state.is_none() {
                    let session_id = response.message.header.session_id;
                    log::trace!("Creating session state with id {session_id}.");
                    self.set_session(T::init_session(self, session_id).await?, false)
                        .await?;
                }
                self.next_preauth_hash(&response.raw);
                continue;
            }

            self.complete_authentication().await?;
            break;
        }

        log::trace!("setup success, finishing up.");
        T::on_setup_success(self).await?;
        Ok(())
    }

    /// A key commits us to the final exchange: the preauthentication hash has
    /// been finalized and cannot accept another challenge/response round.
    fn expected_setup_status(&self) -> crate::Result<Status> {
        match (
            self.authenticator.authentication_completed()?,
            self.authenticator.has_session_key()?,
        ) {
            (_, true) => Ok(Status::Success),
            (false, false) => Ok(Status::MoreProcessingRequired),
            (true, false) => Err(Error::InvalidState(
                "SSPI completed authentication without a session key.".into(),
            )),
        }
    }

    async fn validate_setup_response(&self, response: &IncomingMessage) -> crate::Result<()> {
        if response.message.header.status != self.expected_setup_status()? as u32 {
            return Err(Error::UnexpectedMessageStatus(
                response.message.header.status,
            ));
        }

        let session_id = response.message.header.session_id;
        if session_id == 0 {
            return Err(Error::InvalidMessage(
                "Session setup response has no session ID.".into(),
            ));
        }
        if self
            .handler
            .as_ref()
            .is_some_and(|handler| handler.session_id() != session_id)
        {
            return Err(Error::InvalidMessage(
                "Session setup response has a mismatched session ID.".into(),
            ));
        }

        let setup_response = response.message.content.as_sessionsetup()?;
        // MS-SMB2 3.2.5.3.1: the final response of an authenticated session is signed.
        if response.message.header.status == Status::Success as u32
            && !setup_response.session_flags.is_guest_or_null_session()
            && !response.form.signed_or_encrypted()
        {
            let violation = SecurityViolation::UnsignedMessage {
                command: Command::SessionSetup,
            };
            // A success reply is only received through the channel handler.
            let handler = self.handler.as_ref().ok_or_else(|| {
                Error::InvalidState("Session setup succeeded without a channel handler.".into())
            })?;
            return Err(handler.report_violation(violation).await);
        }
        Ok(())
    }

    async fn complete_authentication(&mut self) -> crate::Result<()> {
        let response = self
            .last_setup_response
            .take()
            .ok_or_else(|| Error::InvalidState("Missing final session setup response.".into()))?;
        if response.session_flags.is_guest_or_null_session() {
            self.flags = Some(response.session_flags);
            return Ok(());
        }
        let session_key = self.authenticator.session_key()?;
        // A successful SMB reply may carry the last SPNEGO token. Consume it
        // locally; sending another setup request would restart a completed exchange.
        if !self.authenticator.authentication_completed()? {
            let output = self.authenticator.next(&response.buffer).await?;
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
        if self.authenticator.session_key()? != session_key {
            return Err(Error::InvalidState(
                "SSPI changed the session key after the channel was installed.".into(),
            ));
        }
        self.flags = Some(response.session_flags);
        Ok(())
    }

    /// Registers the session this setup sets up: a new one, or, when `binding`, the ready
    /// primary session a new channel is bound to.
    async fn set_session(
        &mut self,
        session: Arc<RwLock<SessionInfo>>,
        binding: bool,
    ) -> crate::Result<()> {
        let session_id = session.read().await?.id();
        let result = SessionAndChannel::new(session_id, session);
        let session = Arc::new(RwLock::new(result));

        let setup_handler =
            ChannelMessageHandler::make_for_setup(&session, &self.upstream, binding).await?;
        self.handler = Some(setup_handler);

        self.upstream
            .worker()
            .ok_or_else(|| Error::InvalidState("Worker not available!".to_string()))?
            .session_started(&session)
            .await?;

        self.session_state = Some(session);

        Ok(())
    }

    async fn receive_setup_response(&mut self, for_msg_id: u64) -> crate::Result<IncomingMessage> {
        let expected_status = self.expected_setup_status()?;
        let expected_statuses = [expected_status];
        let roptions = ReceiveOptions::default()
            .with_status(&expected_statuses)
            .with_cmd(Some(smb_msg::Command::SessionSetup))
            .with_msg_id(for_msg_id);

        let channel_set_up = match &self.session_state {
            Some(session_state) => session_state.read().await?.channel.is_some(),
            None => false,
        };
        let skip_security_validation =
            expected_status == Status::MoreProcessingRequired && !channel_set_up;
        if let Some(handler) = &self.handler {
            log::trace!(
                "setup loop: receiving with channel handler; skip_security_validation={skip_security_validation}"
            );
            handler
                .recvo_session_setup(roptions, skip_security_validation)
                .await
        } else {
            if !skip_security_validation {
                return Err(Error::InvalidState(
                    "Cannot validate session setup success without a channel handler.".into(),
                ));
            }
            log::trace!("setup loop: receiving with upstream handler");
            self.upstream.handler.recvo(roptions).await
        }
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

    /// Initializes the channel that is resulted from the current session setup.
    /// - Calls `T::on_session_key_exchanged` before setting up the channel.
    /// - Sets the instantiated channel into the session state.
    /// - Calls `T::on_channel_set_up` after setting up the channel.
    async fn make_channel(&mut self) -> crate::Result<()> {
        T::on_session_key_exchanged(self).await?;
        log::trace!("Session keys are set.");

        let channel_info = ChannelInfo::new(
            self.new_channel_id,
            &self.session_key()?,
            &self.preauth_hash_value(),
            &self.conn_info,
        )?;

        self.session_state
            .as_ref()
            .expect("the final exchange only starts once session_state is set")
            .write()
            .await?
            .set_channel(channel_info);

        log::trace!("Channel for current setup has been initialized");
        Ok(())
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
        let Some(session) = setup.session_state.as_ref() else {
            log::warn!("No session to cleanup in binding.");
            return Ok(());
        };
        setup
            .upstream
            .worker()
            .ok_or_else(|| Error::InvalidState("Worker not available!".to_string()))?
            .session_ended(session)
            .await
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

        setup
            .upstream
            .worker()
            .ok_or_else(|| Error::InvalidState("Worker not available!".to_string()))?
            .session_ended(session)
            .await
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
            .expect("the final exchange only starts once session_state is set")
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
            .expect("the final exchange only starts once session_state is set")
            .read()
            .await?;
        let mut session = result.session.write().await?;
        let flags = setup
            .flags
            .expect("complete_authentication sets flags before setup succeeds");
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
