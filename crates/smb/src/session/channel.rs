use super::*;
use smb_msg::Command;

pub(crate) type ChannelUpstream = HandlerReference<ConnectionMessageHandler>;

pub struct Channel {
    channel_id: u32,

    pub(crate) handler: HandlerReference<ChannelMessageHandler>,
    pub(crate) conn_info: Arc<ConnectionInfo>,
}

impl Channel {
    #[maybe_async]
    pub(crate) async fn new(
        upstream: &ChannelUpstream,
        conn_info: &Arc<ConnectionInfo>,
        setup_result: &Arc<RwLock<SessionAndChannel>>,
    ) -> crate::Result<Self> {
        let (session_id, channel_id) = {
            let setup_result = setup_result.read().await?;
            let session = setup_result.session.read().await?;
            let channel = setup_result
                .channel
                .as_ref()
                .ok_or_else(|| Error::InvalidState("Channel not set in setup result".into()))?;
            (session.id(), channel.id())
        };
        let handler = ChannelMessageHandler::new(session_id, channel_id, upstream, setup_result);
        Ok(Self {
            channel_id,
            handler,
            conn_info: conn_info.clone(),
        })
    }

    /// Returns the Session ID of this session.
    ///
    /// This ID is the same as the SMB's session id,
    /// so it is unique-per-connection, and may be seen on the wire as well.
    #[inline]
    pub fn session_id(&self) -> u64 {
        self.handler.session_id()
    }

    #[inline]
    pub fn channel_id(&self) -> u32 {
        self.channel_id
    }
}

/// Message handler a specific channel.
///
/// This only makes sense, since sessions are not actually able to send data
/// as "themselves", but rather, through a channel.
pub struct ChannelMessageHandler {
    session_id: u64,
    channel_id: u32,
    upstream: ChannelUpstream,

    session_state: Arc<RwLock<SessionAndChannel>>,
}

#[maybe_async(AFIT)]
impl ChannelMessageHandler {
    fn new(
        session_id: u64,
        channel_id: u32,
        upstream: &ChannelUpstream,
        setup_result: &Arc<RwLock<SessionAndChannel>>,
    ) -> HandlerReference<ChannelMessageHandler> {
        HandlerReference::new(ChannelMessageHandler {
            session_id,
            channel_id,
            upstream: upstream.clone(),
            session_state: setup_result.clone(),
        })
    }

    pub(crate) async fn make_for_setup(
        setup_result: &Arc<RwLock<SessionAndChannel>>,
        upstream: &ChannelUpstream,
    ) -> crate::Result<Self> {
        let session_id = setup_result.read().await?.session.read().await?.id();
        Ok(Self {
            session_id,
            channel_id: u32::MAX,
            upstream: upstream.clone(),
            session_state: setup_result.clone(),
        })
    }

    /// (Internal)
    ///
    /// Verifies an [`IncomingMessage`] for the current session.
    /// This is trustworthy only since we trust the [`Transformer`][crate::connection::transformer::Transformer] implementation
    /// to provide the correct IDs and verify signatures and encryption.
    ///
    /// # Arguments
    /// * `incoming` - The incoming message to verify.
    /// # Returns
    /// An empty [`crate::Result`] if the message is valid, or an error if the message is invalid.
    #[maybe_async]
    async fn _verify_incoming(&self, incoming: &IncomingMessage) -> crate::Result<()> {
        self._verify_session_id(incoming)?;

        let session = self.session_state.read().await?;
        let session = session.session.read().await?;
        if session.should_encrypt()? && !incoming.form.encrypted {
            return Err(Error::InvalidMessage(
                "Message not encrypted, but encryption is required for the session!".into(),
            ));
        }

        // STATUS_PENDING is exempt from signature verification (MS-SMB2 3.2.5.1.3).
        let status = incoming.message.header.status;
        if status != Status::Pending as u32 {
            // SMB 3.x shares advertise their encryption requirements in this reply.
            // Require integrity before the tree handler relies on those flags.
            let protect_tree_connect = status == Status::Success as u32
                && self.tree_connect_needs_integrity(incoming.message.header.command, &session)?;
            if session.signing_required()? || protect_tree_connect {
                Self::_require_integrity(incoming)?;
            }
        }

        Ok(())
    }

    fn tree_connect_needs_integrity(
        &self,
        command: Command,
        session: &SessionInfo,
    ) -> crate::Result<bool> {
        // Signing is mandatory in SMB 3.1.1. Also sign on older SMB 3.x
        // dialects so the server can authenticate the share flags in its reply.
        Ok(command == Command::TreeConnect
            && self.conn_info()?.negotiation.dialect_rev.is_smb3()
            && !session.is_guest_or_null()?)
    }

    fn _require_integrity(incoming: &IncomingMessage) -> crate::Result<()> {
        if !incoming.form.signed_or_encrypted() {
            return Err(Error::InvalidMessage(
                "Message not signed or encrypted, but signing is required for the session!".into(),
            ));
        }
        Ok(())
    }

    fn _verify_session_id(&self, incoming: &IncomingMessage) -> crate::Result<()> {
        // Make sure that it's our session.
        if incoming.message.header.session_id == 0 {
            return Err(Error::InvalidMessage(
                "No session ID in message that got to session!".to_string(),
            ));
        }
        if incoming.message.header.session_id != self.session_id {
            return Err(Error::InvalidMessage(
                "Message not for this session!".to_string(),
            ));
        }
        Ok(())
    }

    /// **Insecure! Insecure! Insecure!**
    ///
    /// Receives a SESSION_SETUP response while authentication is being established.
    /// Security validation may only be skipped before the session has keys.
    /// # Arguments
    /// * `options` - The options for receiving the message.
    /// * `skip_security_validation` - Whether to skip security validation of the incoming message.
    ///   This shall only be used when authentication is still being set up.
    /// # Returns
    /// An [`IncomingMessage`] if the message is valid, or an error if the message is invalid.
    #[maybe_async]
    pub(crate) async fn recvo_session_setup(
        &self,
        options: ReceiveOptions<'_>,
        skip_security_validation: bool,
    ) -> crate::Result<IncomingMessage> {
        assert_eq!(
            options.cmd,
            Some(smb_msg::Command::SessionSetup),
            "Session setup receive requires a SESSION_SETUP command filter"
        );
        let incoming = self._recv_upstream(&options).await?;

        if !skip_security_validation {
            self._verify_session_id(&incoming)?;
            let session = self.session_state.read().await?;
            let session = session.session.read().await?;
            if session.is_ready() {
                // Channel binding uses the existing session signing key, even when
                // ordinary traffic can be unsigned or must be encrypted.
                if !incoming.form.signed {
                    return Err(Error::InvalidMessage(
                        "Expected a signed channel binding response.".into(),
                    ));
                }
            } else {
                if !session.is_setting_up() {
                    return Err(Error::InvalidState("Session has no setup keys.".into()));
                }
                // Successful new sessions are checked in validate_setup_response,
                // which can distinguish named sessions from guest and null sessions.
                let conn_info = self.conn_info()?;
                if incoming.message.header.status != Status::Success as u32
                    && (conn_info.config.signing_mode == crate::SigningMode::Required
                        || conn_info.negotiation.server_requires_signing)
                {
                    Self::_require_integrity(&incoming)?;
                }
            }
        } else {
            // Note: this is performed here for extra security,
            // while we could have just checked the session state, let's require
            // the caller to explicitly state that it is okay to skip security validation.
            let session = self.session_state.read().await?;
            let session = session.session.read().await?;
            assert!(
                session.is_initial(),
                "Incorrect internal state: security checks are never skipped, unless the session is still being set up!"
            );
        }

        incoming.check_status(&options)
    }

    async fn _recv_upstream(&self, options: &ReceiveOptions<'_>) -> crate::Result<IncomingMessage> {
        // Defer status checks until this channel authenticates the reply. Lost-session
        // errors are handled first because the server may no longer have its keys.
        let incoming = self
            .upstream
            .recvo(options.clone().with_skip_status_check(true))
            .await?;
        self._check_session_status(incoming)
    }

    fn _check_session_status(&self, incoming: IncomingMessage) -> crate::Result<IncomingMessage> {
        // Report lost sessions before requiring their former protection keys.
        // This is a narrow error-reporting policy, not an exhaustive list of
        // signature-verification exceptions. MS-SMB2 3.2.5.1.3 separately covers
        // decrypted messages, STATUS_PENDING and unsolicited messages; 3.2.5.1.6
        // specifies session-expiration handling.
        // https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/36172e53-ac81-48fb-b2e3-caa3761b9157
        // https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/717222e4-72c6-40e7-9121-a9646d874058
        if incoming.message.header.status == Status::NetworkSessionExpired as u32
            || incoming.message.header.status == Status::UserSessionDeleted as u32
        {
            self._verify_session_id(&incoming)?;
            return Err(incoming.into_status_error());
        }
        Ok(incoming)
    }

    /// (Internal)
    ///
    /// Assures the sessions may not be used anymore.
    async fn _invalidate(&self) -> crate::Result<()> {
        self.upstream
            .worker()
            .ok_or_else(|| Error::InvalidState("Worker not available!".to_string()))?
            .session_ended(&self.session_state)
            .await
    }

    fn conn_info(&self) -> crate::Result<&ConnectionInfo> {
        self.upstream
            .handler
            .conn_info()
            .map(Arc::as_ref)
            .ok_or_else(|| Error::InvalidState("Connection has not negotiated SMB.".into()))
    }

    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    pub fn channel_id(&self) -> u32 {
        self.channel_id
    }

    pub fn session_state(&self) -> &Arc<RwLock<SessionAndChannel>> {
        &self.session_state
    }
}

#[maybe_async(AFIT)]
impl MessageHandler for ChannelMessageHandler {
    async fn sendo(&self, mut msg: OutgoingMessage) -> crate::Result<SendMessageResult> {
        {
            let session = self.session_state.read().await?;
            let session = session.session.read().await?;
            if session.is_invalid() {
                return Err(Error::InvalidState("Session is invalid".to_string()));
            }

            let binding = msg
                .message
                .content
                .as_sessionsetup()
                .is_ok_and(|setup| setup.flags.binding());
            if binding {
                if !session.is_ready() || session.is_guest_or_null()? {
                    return Err(Error::InvalidState(
                        "Channel binding requires an established authenticated session.".into(),
                    ));
                }
                // MS-SMB2 3.2.5.3.1 requires signing, and 3.2.4.1.4 forbids encryption.
                msg.encrypt = false;
                msg.message.header.flags.set_signed(true);
            } else if session.is_ready() {
                msg.encrypt |= session.should_encrypt()?;
                let sign = !msg.encrypt
                    && (session.signing_required()?
                        || self
                            .tree_connect_needs_integrity(msg.message.header.command, &session)?);
                msg.message.header.flags.set_signed(sign);
            } else if msg.encrypt || msg.message.header.flags.signed() {
                return Err(Error::InvalidState(
                    "Session is not ready to protect outgoing messages.".into(),
                ));
            }
        }
        msg.message.header.session_id = self.session_id;
        self.upstream.sendo(msg).await
    }

    async fn recvo(&self, options: ReceiveOptions<'_>) -> crate::Result<IncomingMessage> {
        let incoming = self._recv_upstream(&options).await?;

        self._verify_incoming(&incoming).await?;

        incoming.check_status(&options)
    }

    async fn notify(&self, msg: IncomingMessage) -> crate::Result<()> {
        self._verify_incoming(&msg).await?;
        // This notification can invalidate a session. Require authenticated
        // transport even when signing is optional for ordinary replies.
        Self::_require_integrity(&msg)?;

        match &msg.message.content {
            ResponseContent::ServerToClientNotification(s2c_notification) => {
                match s2c_notification.notification {
                    // TODO: Move this to primary session
                    Notification::NotifySessionClosed(_) => self._invalidate().await,
                }
            }
            _ => {
                log::warn!(
                    "Received unexpected message in session handler: {:?}",
                    msg.message.content
                );
                Ok(())
            }
        }
    }
}
