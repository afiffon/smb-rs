use super::*;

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
            return Err(SecurityViolation::EncryptionRequired.into());
        }

        // MS-SMB2 3.2.5.1.3 excludes interim and unsolicited messages.
        let header = &incoming.message.header;
        if session.signing_required()?
            && header.status != Status::Pending as u32
            && header.message_id != u64::MAX
            && !incoming.form.signed_or_encrypted()
        {
            return Err(SecurityViolation::IntegrityRequired.into());
        }
        Ok(())
    }

    fn _verify_session_id(&self, incoming: &IncomingMessage) -> crate::Result<()> {
        let actual = incoming.message.header.session_id;
        if actual == 0 || actual != self.session_id {
            return Err(SecurityViolation::UnexpectedSessionId {
                expected: self.session_id,
                actual,
            }
            .into());
        }
        Ok(())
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
        self.session_state
            .read()
            .await?
            .session
            .write()
            .await?
            .invalidate();
        self.upstream
            .worker()
            .ok_or_else(|| Error::InvalidState("Worker not available!".to_string()))?
            .session_ended(&self.session_state)
            .await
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

            if session.is_ready() {
                msg.encrypt |= session.should_encrypt()?;
                let sign = !msg.encrypt
                    && (session.signing_required()? || msg.message.header.flags.signed());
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
