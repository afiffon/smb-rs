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

    /// Whether this handler belongs to a session binding setup (multichannel), the only
    /// flow in which a ready session receives SESSION_SETUP responses.
    binding: bool,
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
            binding: false,
        })
    }

    /// The handler a session setup sends and receives through. `binding` is whether the
    /// setup binds a new channel to the ready session in `setup_result`.
    pub(crate) async fn make_for_setup(
        setup_result: &Arc<RwLock<SessionAndChannel>>,
        upstream: &ChannelUpstream,
        binding: bool,
    ) -> crate::Result<Self> {
        let session_id = setup_result.read().await?.session.read().await?.id();
        Ok(Self {
            session_id,
            channel_id: u32::MAX,
            upstream: upstream.clone(),
            session_state: setup_result.clone(),
            binding,
        })
    }

    /// (Internal)
    ///
    /// Verifies an [`IncomingMessage`] for the current session: checks the session ID,
    /// that the message is encrypted if the session encrypts, and that it is signed or
    /// encrypted if the session requires signing.
    /// This is trustworthy only since we trust the [`Transformer`][crate::connection::transformer::Transformer] implementation
    /// to provide the correct IDs and verify signatures and encryption.
    ///
    /// An unsolicited message ([`UNSOLICITED_MESSAGE_ID`]) need not be signed: MS-SMB2
    /// 3.2.5.1.3 skips signature verification for it, and the server signs only responses
    /// to signed requests (3.3.4.1.1), so it sends notifications unsigned (example in
    /// 4.11). It must still be encrypted on a session that encrypts.
    #[maybe_async]
    async fn _verify_protection(&self, incoming: &IncomingMessage) -> crate::Result<()> {
        // While setting up, a client that signs its setup requests (it rejects guest
        // sessions, so it expects keys) also rejects an unsigned failure reply, such as a
        // forged STATUS_LOGON_FAILURE. A success reply is checked by session setup, which
        // knows whether the server made it a guest session.
        let command = incoming.message.header.command;
        let (signing_required, encryption_required, unexpected_setup_response) = {
            let session = self.session_state.read().await?;
            let session = session.session.read().await?;
            let ready = session.is_ready();
            if self.binding && !ready {
                return Err(Error::InvalidState(
                    "Session binding on a session that is not ready".into(),
                ));
            }
            // A binding request is signed and never encrypted (MS-SMB2 3.2.4.1.8), so the
            // server doesn't encrypt its reply (3.3.4.1.4) and signs it instead (3.3.4.1.1;
            // the final one MUST be signed, 3.3.5.5.3). The transformer verifies it with
            // the setup's channel: the primary channel's key, which is
            // `Session.SigningKey`, until the final exchange installs the new channel's
            // key for the STATUS_SUCCESS reply (3.2.5.1.3).
            let binding_response = self.binding && command == Command::SessionSetup;
            // Outside a binding, a ready session never expects a SESSION_SETUP response:
            // smb-rs doesn't reauthenticate, so it answers no request of ours.
            let unexpected_setup_response =
                ready && command == Command::SessionSetup && !self.binding;
            let signing_required = if binding_response {
                true
            } else if ready {
                session.signing_required()?
            } else {
                session.is_setting_up()
                    && session.should_sign()?
                    && incoming.message.header.status != Status::Success as u32
            };
            let encryption_required = ready && !binding_response && session.should_encrypt()?;
            (
                signing_required,
                encryption_required,
                unexpected_setup_response,
            )
        };

        self._verify_session_id(incoming)?;
        let violation = if unexpected_setup_response {
            Some(SecurityViolation::UnexpectedSessionSetupResponse)
        }
        // Make sure encryption is used when required,
        else if !incoming.form.encrypted && encryption_required {
            Some(SecurityViolation::UnencryptedMessage { command })
        }
        // and signed, if the session requires it, unless unsolicited (MS-SMB2 3.2.5.1.3).
        // 3.2.5.1.3 also exempts STATUS_PENDING, but an interim response doesn't get
        // here: the worker waits past it for the final one.
        else if signing_required
            && !incoming.form.signed_or_encrypted()
            && incoming.message.header.message_id != UNSOLICITED_MESSAGE_ID
        {
            Some(SecurityViolation::UnsignedMessage { command })
        } else {
            None
        };
        match violation {
            Some(violation) => Err(self.report_violation(violation).await),
            None => Ok(()),
        }
    }

    /// Reports a [`SecurityViolation`] found in a message for this channel to the
    /// connection's worker, which drops the connection if the violation should end it
    /// ([`Worker::security_violation`]). Returns the error for the caller.
    #[maybe_async]
    pub(crate) async fn report_violation(&self, violation: SecurityViolation) -> Error {
        match self.upstream.worker() {
            Some(worker) => worker.security_violation(violation).await,
            None => {
                log::debug!("No worker to disconnect for: {violation}");
                violation.into()
            }
        }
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
        if options.cmd != Some(smb_msg::Command::SessionSetup) {
            return Err(Error::InvalidState(
                "Session setup receive requires a SESSION_SETUP command filter".into(),
            ));
        }
        let incoming = self._recv_upstream(&options).await?;

        if !skip_security_validation {
            self._verify_protection(&incoming).await?;
        } else {
            // Note: this is performed here for extra security,
            // while we could have just checked the session state, let's require
            // the caller to explicitly state that it is okay to skip security validation.
            let session = self.session_state.read().await?;
            let session = session.session.read().await?;
            if !session.is_initial() {
                return Err(Error::InvalidState(
                    "Security checks are only skipped while the session is still being set up"
                        .into(),
                ));
            }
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

            // A session binding request is signed (MS-SMB2 3.3.5.5 fails an unsigned one) and
            // never encrypted (3.2.4.1.8), whoever built it.
            let binding = matches!(
                &msg.message.content,
                RequestContent::SessionSetup(request) if request.flags.binding()
            );
            if binding {
                msg.message.header.flags.set_signed(true);
                msg.encrypt = false;
            }
            // Any other request is encrypted if the session encrypts. Encryption supersedes
            // signing (MS-SMB2 3.2.4.1.1): the transformer doesn't sign an encrypted message,
            // even one whose own code set `SIGNED`.
            else if session.is_ready() && session.should_encrypt()? {
                msg.encrypt = true;
            }
            // A lower level may also request encryption, which needs a ready session.
            if msg.encrypt {
                if !session.is_ready() {
                    return Err(Error::InvalidState(
                        "Session is not ready, cannot encrypt message".to_string(),
                    ));
                }
            }
            // Otherwise sign as the session's policy says. A `SIGNED` flag that the
            // request's own code set (a 3.1.1 TREE_CONNECT) is kept.
            else if (session.is_ready() || session.is_setting_up()) && session.should_sign()? {
                msg.message.header.flags.set_signed(true);
            }
        }
        msg.message.header.session_id = self.session_id;
        self.upstream.sendo(msg).await
    }

    async fn recvo(&self, options: ReceiveOptions<'_>) -> crate::Result<IncomingMessage> {
        let incoming = self._recv_upstream(&options).await?;

        self._verify_protection(&incoming).await?;

        incoming.check_status(&options)
    }

    /// Handles an unsolicited SERVER_TO_CLIENT_NOTIFICATION for the current session.
    ///
    /// It is verified like a response. Being unsolicited, it need not be signed (see
    /// `_verify_protection`); the session ID and, when the session encrypts,
    /// encryption are still required. The transformer has already checked that an
    /// encrypted notification belongs to the session whose keys decrypted it (MS-SMB2
    /// 3.2.5.1.1.1).
    async fn notify(&self, msg: IncomingMessage) -> crate::Result<()> {
        let header = &msg.message.header;
        if header.message_id != UNSOLICITED_MESSAGE_ID
            || !header.flags.server_to_redir()
            || !matches!(
                msg.message.content,
                ResponseContent::ServerToClientNotification(_)
            )
        {
            return Err(Error::InvalidMessage(format!(
                "Expected a server-to-client notification with message ID {:#x}, got {} with message ID {:#x}",
                UNSOLICITED_MESSAGE_ID, header.command, header.message_id
            )));
        }
        {
            let session = self.session_state.read().await?;
            if !session.session.read().await?.is_ready() {
                return Err(Error::InvalidState(
                    "Notification for a session that is not ready".to_string(),
                ));
            }
        }
        self._verify_protection(&msg).await?;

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

#[cfg(test)]
mod tests {
    use super::ChannelMessageHandler;
    use crate::{
        Error, SecurityViolation,
        connection::{
            SigningMode,
            tests::handler_for_test,
            transformer::{
                Transformer,
                tests::{conn_info, has_session, ready_session},
            },
            worker::{
                Worker, WorkerImpl,
                tests::{
                    ECHO_BODY, Step, plain_response, serve, session_closed_notification,
                    start_worker,
                },
            },
        },
        msg_handler::{IncomingMessage, MessageHandler, OutgoingMessage},
    };
    use smb_msg::{Command, SessionFlags};
    use std::time::Duration;

    /// Parses a plain, unsigned message as the transformer would deliver it.
    #[maybe_async::maybe_async]
    async fn incoming(message: Vec<u8>) -> IncomingMessage {
        let incoming = Transformer::default().transform_incoming(message).await;
        incoming.unwrap()
    }

    /// What a check of an incoming message ends with.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Outcome {
        Accepted,
        Unsigned(Command),
        Unencrypted(Command),
    }

    /// The outcome of a check, or the unexpected error.
    fn outcome(result: crate::Result<()>) -> Result<Outcome, Error> {
        match result {
            Ok(()) => Ok(Outcome::Accepted),
            Err(Error::SecurityViolation(SecurityViolation::UnsignedMessage { command })) => {
                Ok(Outcome::Unsigned(command))
            }
            Err(Error::SecurityViolation(SecurityViolation::UnencryptedMessage { command })) => {
                Ok(Outcome::Unencrypted(command))
            }
            Err(e) => Err(e),
        }
    }

    /// Whether the worker still takes requests, after the checks in a test.
    ///
    /// By default the first violation drops the connection, and later calls report it.
    /// With `minimal-security-checks`, a violation fails only its message.
    #[maybe_async::maybe_async]
    async fn assert_disconnected_by(worker: &WorkerImpl, violation: Option<SecurityViolation>) {
        let send = worker
            .send(OutgoingMessage::new(smb_msg::EchoRequest::default().into()))
            .await;
        match violation {
            Some(expected) if !cfg!(feature = "minimal-security-checks") => assert!(
                matches!(send, Err(Error::SecurityViolation(actual)) if actual == expected),
                "{send:?}"
            ),
            _ => assert!(send.is_ok(), "{send:?}"),
        }
        let stop = worker.stop().await;
        // `SingleWorker` already released a dropped connection, and reports why.
        assert!(
            matches!(stop, Ok(()) | Err(Error::SecurityViolation(_))),
            "{stop:?}"
        );
    }

    /// MS-SMB2 3.2.5.1.3: an unsolicited SERVER_TO_CLIENT_NOTIFICATION is accepted unsigned
    /// on a session that requires signing, and SmbNotifySessionClosed then ends the session.
    /// The exemption follows the message's ID, not the caller: the shared check accepts it
    /// too. An unsigned response is still rejected there, and a session that encrypts still
    /// rejects a plaintext notification.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn unsigned_notification_on_a_signing_required_session() {
        let worker = start_worker(serve(vec![Step::Pause(Duration::from_secs(10))])).await;
        let info = conn_info(SigningMode::Required);
        worker.negotaite_complete(&info).await.unwrap();
        let upstream = handler_for_test(worker.clone());
        let signed = SessionFlags::new();
        let echo = |session_id| plain_response(Command::Echo, 1, session_id, &ECHO_BODY);

        #[rustfmt::skip]
        #[cfg_attr(not(feature = "encrypt_aes128ccm"), allow(unused_mut))]
        let mut cases = vec![
            // name, session ID, session flags, message, is a notification, expected
            ("notification, signing required", 0x10, signed,
                session_closed_notification(0x10), true, Outcome::Accepted),
            ("notification through the shared check", 0x13, signed,
                session_closed_notification(0x13), false, Outcome::Accepted),
            ("response, signing required", 0x11, signed,
                echo(0x11), false, Outcome::Unsigned(Command::Echo)),
        ];
        // A session can encrypt only with a cipher (SMB 3.0.2 uses AES-128-CCM).
        #[cfg(feature = "encrypt_aes128ccm")]
        cases.push((
            "plaintext notification, session encrypts",
            0x12,
            SessionFlags::new().with_encrypt_data(true),
            session_closed_notification(0x12),
            true,
            Outcome::Unencrypted(Command::ServerToClientNotification),
        ));
        for (name, session_id, flags, message, is_notification, expected) in cases {
            let session = ready_session(session_id, flags, &info);
            worker.session_started(&session).await.unwrap();
            let channel = ChannelMessageHandler::new(session_id, 1, &upstream, &session);
            let message = incoming(message).await;

            let result = if is_notification {
                channel.notify(message).await
            } else {
                channel._verify_protection(&message).await
            };
            let actual =
                outcome(result).unwrap_or_else(|e| panic!("{name}: unexpected error {e:?}"));
            assert_eq!(actual, expected, "{name}");
            // Only an accepted SmbNotifySessionClosed ends the session.
            let ended = is_notification && expected == Outcome::Accepted;
            let registered = has_session(worker.transformer(), session_id).await;
            assert_eq!(registered, !ended, "{name}");
        }
        let first = SecurityViolation::UnsignedMessage {
            command: Command::Echo,
        };
        assert_disconnected_by(&worker, Some(first)).await;
    }

    /// MS-SMB2 3.2.4.1.8: a session binding request is never encrypted, even on a session
    /// that encrypts everything else, and it keeps the `SIGNED` flag its builder set
    /// (3.3.5.5). The handler used to add encryption to it, sending it signed and
    /// encrypted (a `debug_assert!` panic in the transformer).
    #[cfg(all(feature = "encrypt_aes128ccm", feature = "sign_cmac"))]
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn binding_request_on_an_encrypting_session_is_signed_not_encrypted() {
        use crate::{
            connection::transformer::tests::session_with_channel, session::setup::SmbSessionBind,
        };
        const SESSION: u64 = 0x30;
        let worker = start_worker(serve(vec![Step::Pause(Duration::from_secs(10))])).await;
        let info = conn_info(SigningMode::Required);
        worker.negotaite_complete(&info).await.unwrap();
        let session =
            session_with_channel(SESSION, SessionFlags::new().with_encrypt_data(true), &info);
        worker.session_started(&session).await.unwrap();
        let upstream = handler_for_test(worker.clone());
        // Session binding sends through a setup handler over the primary, ready session.
        let channel = ChannelMessageHandler::make_for_setup(&session, &upstream, true)
            .await
            .unwrap();
        let encrypts = {
            let state = session.read().await.unwrap();
            let info = state.session.read().await.unwrap();
            info.should_encrypt().unwrap()
        };
        assert!(encrypts);

        let request = SmbSessionBind::_make_binding_request(vec![1], &info);
        let sent = channel.sendo(request).await.unwrap();
        let mut raw = sent.raw.unwrap();
        let raw = raw.consolidate();
        assert_eq!(&raw[..4], b"\xfeSMB", "not a plain SMB2 message");
        const SIGNED: u32 = 8;
        let flags = u32::from_le_bytes(raw[16..20].try_into().unwrap());
        assert_ne!(flags & SIGNED, 0, "not signed: flags {flags:#x}");
        assert_ne!(&raw[48..64], &[0; 16], "no signature");

        assert_disconnected_by(&worker, None).await;
    }

    /// MS-SMB2 3.2.4.1.8 exempts only a binding SESSION_SETUP from encryption. Any other
    /// SESSION_SETUP on a session that encrypts is encrypted, and a binding request is
    /// signed even if its builder didn't set `SIGNED`. The handler used to exempt every
    /// SESSION_SETUP, and sent both of these in plaintext, unsigned.
    #[cfg(all(feature = "encrypt_aes128ccm", feature = "sign_cmac"))]
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn only_binding_setup_requests_skip_encryption() {
        use crate::{
            connection::transformer::tests::session_with_channel,
            session::setup::{SessionSetupProperties, SmbSessionBind, SmbSessionNew},
        };
        const SESSION: u64 = 0x33;
        let info = conn_info(SigningMode::Required);
        let mut unflagged_binding = SmbSessionBind::_make_binding_request(vec![1], &info);
        unflagged_binding.message.header.flags.set_signed(false);

        #[rustfmt::skip]
        let cases = [
            // name, request, binding (sent signed, not encrypted)
            ("non-binding setup", SmbSessionNew::_make_default_request(vec![1], &info), false),
            ("binding without SIGNED", unflagged_binding, true),
        ];
        for (name, request, binding) in cases {
            // A connection per request: the handler starts with one credit, and the test
            // server grants none.
            let worker = start_worker(serve(vec![Step::Pause(Duration::from_secs(10))])).await;
            worker.negotaite_complete(&info).await.unwrap();
            let session =
                session_with_channel(SESSION, SessionFlags::new().with_encrypt_data(true), &info);
            worker.session_started(&session).await.unwrap();
            let upstream = handler_for_test(worker.clone());
            let channel = ChannelMessageHandler::make_for_setup(&session, &upstream, binding)
                .await
                .unwrap();

            let sent = channel.sendo(request).await.unwrap();
            let mut raw = sent.raw.unwrap();
            let raw = raw.consolidate();
            if !binding {
                assert_eq!(&raw[..4], b"\xfdSMB", "{name}: not encrypted");
            } else {
                assert_eq!(&raw[..4], b"\xfeSMB", "{name}: not a plain SMB2 message");
                const SIGNED: u32 = 8;
                let flags = u32::from_le_bytes(raw[16..20].try_into().unwrap());
                assert_ne!(flags & SIGNED, 0, "{name}: not signed: flags {flags:#x}");
                assert_ne!(&raw[48..64], &[0; 16], "{name}: no signature");
            }
            assert_disconnected_by(&worker, None).await;
        }
    }

    /// The server answers a binding request signed, not encrypted (MS-SMB2 3.3.4.1.1,
    /// 3.3.4.1.4), even on a session that encrypts everything else. The setup handler
    /// accepts a signed reply, interim or final, and rejects an unsigned one. It used to
    /// require encryption, so binding to an encrypted session always failed.
    #[cfg(all(feature = "encrypt_aes128ccm", feature = "sign_cmac"))]
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn binding_response_on_an_encrypting_session_must_be_signed() {
        use crate::connection::{
            transformer::tests::session_with_channel,
            worker::tests::{message, response_header},
        };
        use smb_msg::Status;
        use smb_transport::IoVec;
        const SESSION: u64 = 0x32;
        // An SMB2 SESSION_SETUP response body (MS-SMB2 2.2.6): StructureSize 9, no flags,
        // a one-byte security buffer at offset 72.
        const SETUP_BODY: [u8; 9] = [9, 0, 0, 0, 72, 0, 1, 0, 0xaa];
        let worker = start_worker(serve(vec![Step::Pause(Duration::from_secs(10))])).await;
        let info = conn_info(SigningMode::Required);
        worker.negotaite_complete(&info).await.unwrap();
        let session =
            session_with_channel(SESSION, SessionFlags::new().with_encrypt_data(true), &info);
        worker.session_started(&session).await.unwrap();
        let upstream = handler_for_test(worker.clone());
        let channel = ChannelMessageHandler::make_for_setup(&session, &upstream, true)
            .await
            .unwrap();
        // A signer signs one message; each reply gets a clone.
        let signer = {
            let state = session.read().await.unwrap();
            state.channel.as_ref().unwrap().signer().unwrap().clone()
        };
        let more = Status::MoreProcessingRequired as u32;
        let success = Status::Success as u32;

        #[rustfmt::skip]
        let cases = [
            // name, status, signed, expected
            ("signed interim reply", more, true, Outcome::Accepted),
            ("signed final reply", success, true, Outcome::Accepted),
            // Last: by default, the violation drops the connection.
            ("unsigned interim reply", more, false, Outcome::Unsigned(Command::SessionSetup)),
        ];
        for (message_id, (name, status, signed, expected)) in (1..).zip(cases) {
            let mut header = response_header(Command::SessionSetup, message_id, SESSION);
            header.status = status;
            header.flags.set_signed(signed);
            let mut raw = IoVec::from(message(&header, &SETUP_BODY));
            if signed {
                let mut signer = signer.clone();
                signer.sign_message(&mut header, &mut raw).unwrap();
            }
            let reply = worker
                .transformer()
                .transform_incoming(raw.consolidate().clone())
                .await
                .unwrap();
            assert_eq!(reply.form.signed, signed, "{name}");

            let result = channel._verify_protection(&reply).await;
            let actual =
                outcome(result).unwrap_or_else(|e| panic!("{name}: unexpected error {e:?}"));
            assert_eq!(actual, expected, "{name}");
        }
        let first = SecurityViolation::UnsignedMessage {
            command: Command::SessionSetup,
        };
        assert_disconnected_by(&worker, Some(first)).await;
    }

    /// Outside a session binding, a SESSION_SETUP response on a ready session answers no
    /// request (smb-rs doesn't reauthenticate), so it is a violation however it is
    /// protected. The handler used to take any such response for a binding reply, and
    /// accepted it signed but in plaintext on a session that encrypts.
    #[cfg(all(feature = "encrypt_aes128ccm", feature = "sign_cmac"))]
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn setup_response_outside_a_binding_is_a_violation() {
        use crate::connection::{
            transformer::tests::session_with_channel,
            worker::tests::{message, response_header},
        };
        use smb_transport::IoVec;
        // An SMB2 SESSION_SETUP response body (MS-SMB2 2.2.6): StructureSize 9, no flags,
        // a one-byte security buffer at offset 72.
        const SETUP_BODY: [u8; 9] = [9, 0, 0, 0, 72, 0, 1, 0, 0xaa];
        let worker = start_worker(serve(vec![Step::Pause(Duration::from_secs(10))])).await;
        let info = conn_info(SigningMode::Required);
        worker.negotaite_complete(&info).await.unwrap();
        let upstream = handler_for_test(worker.clone());
        let unexpected = SecurityViolation::UnexpectedSessionSetupResponse;

        #[rustfmt::skip]
        let cases = [
            // name, session ID, session flags, signed
            ("signed, session encrypts", 0x34, SessionFlags::new().with_encrypt_data(true), true),
            ("unsigned, session signs", 0x35, SessionFlags::new(), false),
        ];
        for (name, session_id, flags, signed) in cases {
            let session = session_with_channel(session_id, flags, &info);
            worker.session_started(&session).await.unwrap();
            let channel = ChannelMessageHandler::new(session_id, 1, &upstream, &session);
            let mut header = response_header(Command::SessionSetup, 1, session_id);
            header.flags.set_signed(signed);
            let mut raw = IoVec::from(message(&header, &SETUP_BODY));
            if signed {
                let state = session.read().await.unwrap();
                let mut signer = state.channel.as_ref().unwrap().signer().unwrap().clone();
                signer.sign_message(&mut header, &mut raw).unwrap();
            }
            let reply = worker
                .transformer()
                .transform_incoming(raw.consolidate().clone())
                .await
                .unwrap();
            assert_eq!(reply.form.signed, signed, "{name}");

            let result = channel._verify_protection(&reply).await;
            assert!(
                matches!(result, Err(Error::SecurityViolation(v)) if v == unexpected),
                "{name}: {result:?}"
            );
        }
        assert_disconnected_by(&worker, Some(unexpected)).await;
    }

    /// Encryption supersedes signing (MS-SMB2 3.2.4.1.1): a request whose own code set
    /// `SIGNED` is encrypted, not signed, when a lower layer asks to encrypt it or the
    /// session encrypts. The handler used to refuse the first and send the second signed,
    /// in plaintext.
    #[cfg(feature = "encrypt_aes128ccm")]
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn explicitly_signed_request_is_encrypted_instead() {
        const SESSION: u64 = 0x31;
        let info = conn_info(SigningMode::Required);

        #[rustfmt::skip]
        let cases = [
            // name, a lower layer asks to encrypt
            ("asked to encrypt", true),
            ("session encrypts", false),
        ];
        for (name, encrypt) in cases {
            // A connection per request: the handler starts with one credit, and the test
            // server grants none.
            let worker = start_worker(serve(vec![Step::Pause(Duration::from_secs(10))])).await;
            worker.negotaite_complete(&info).await.unwrap();
            let session =
                ready_session(SESSION, SessionFlags::new().with_encrypt_data(true), &info);
            worker.session_started(&session).await.unwrap();
            let upstream = handler_for_test(worker.clone());
            let channel = ChannelMessageHandler::new(SESSION, 1, &upstream, &session);
            let mut request = OutgoingMessage::new(smb_msg::EchoRequest::default().into())
                .with_encrypt(encrypt)
                .with_return_raw_data(true);
            request.message.header.flags.set_signed(true);

            let sent = channel.sendo(request).await;
            let mut raw = sent
                .unwrap_or_else(|e| panic!("{name}: {e:?}"))
                .raw
                .unwrap();
            assert_eq!(&raw.consolidate()[..4], b"\xfdSMB", "{name}: not encrypted");
            assert_disconnected_by(&worker, None).await;
        }
    }

    /// While a session sets up, an unsigned failure reply, such as a forged
    /// STATUS_LOGON_FAILURE, is rejected only by a client that signs its setup requests
    /// (`SigningMode::Required`). The other modes can't tell it from a guest setup's reply,
    /// and MS-SMB2 3.2.5.1.3 verifies only when `Session.SigningRequired`, which isn't set
    /// until setup completes (3.2.5.3.1).
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn unsigned_setup_failure_reply_by_signing_mode() {
        use crate::{
            connection::worker::tests::{message, response_header},
            session::{SessionAndChannel, SessionInfo},
            sync_helpers::RwLock,
        };
        use smb_msg::Status;
        use std::sync::Arc;
        let worker = start_worker(serve(vec![Step::Pause(Duration::from_secs(10))])).await;
        worker
            .negotaite_complete(&conn_info(SigningMode::Required))
            .await
            .unwrap();
        let upstream = handler_for_test(worker.clone());
        // An SMB2 ERROR response body (MS-SMB2 2.2.2): StructureSize 9, no error data.
        const ERROR_BODY: [u8; 9] = [9, 0, 0, 0, 0, 0, 0, 0, 0];
        let rejected = Outcome::Unsigned(Command::SessionSetup);

        #[rustfmt::skip]
        let cases = [
            (SigningMode::Disabled, Outcome::Accepted),
            (SigningMode::Enabled, Outcome::Accepted),
            (SigningMode::RequiredUnlessGuest, Outcome::Accepted),
            // Last: by default, the violation drops the connection.
            (SigningMode::Required, rejected),
        ];
        for (session_id, (mode, expected)) in (0x40..).zip(cases) {
            let info = conn_info(mode);
            let mut session = SessionInfo::new(session_id);
            session.setup(&[0x11; 16], &None, &info).unwrap();
            let session = Arc::new(RwLock::new(SessionAndChannel::new(
                session_id,
                Arc::new(RwLock::new(session)),
            )));
            let channel = ChannelMessageHandler::make_for_setup(&session, &upstream, false)
                .await
                .unwrap();
            let mut header = response_header(Command::SessionSetup, 1, session_id);
            header.status = Status::LogonFailure as u32;
            let reply = incoming(message(&header, &ERROR_BODY)).await;

            let result = channel._verify_protection(&reply).await;
            let actual =
                outcome(result).unwrap_or_else(|e| panic!("{mode:?}: unexpected error {e:?}"));
            assert_eq!(actual, expected, "{mode:?}");
        }
        let first = SecurityViolation::UnsignedMessage {
            command: Command::SessionSetup,
        };
        assert_disconnected_by(&worker, Some(first)).await;
    }

    /// #202: a named session accepts an unsigned response when neither side requires
    /// signing (MS-SMB2 3.2.5.1.3 verifies only if Session.SigningRequired), and rejects it
    /// when either side does.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn unsigned_response_by_signing_policy() {
        let worker = start_worker(serve(vec![Step::Pause(Duration::from_secs(10))])).await;
        // The transformer doesn't depend on the policy, which each session takes from its info.
        worker
            .negotaite_complete(&conn_info(SigningMode::Required))
            .await
            .unwrap();
        let upstream = handler_for_test(worker.clone());
        let named = SessionFlags::new();
        let echo = |session_id| plain_response(Command::Echo, 1, session_id, &ECHO_BODY);
        let unsigned = Outcome::Unsigned(Command::Echo);

        #[rustfmt::skip]
        let cases = [
            // mode, server requires signing, expected
            (SigningMode::Disabled, false, Outcome::Accepted),
            (SigningMode::Enabled, false, Outcome::Accepted),
            (SigningMode::Enabled, true, unsigned),
            (SigningMode::RequiredUnlessGuest, false, unsigned),
            (SigningMode::Required, false, unsigned),
        ];
        for (session_id, (mode, server_requires_signing, expected)) in (0x20..).zip(cases) {
            let mut info = conn_info(mode);
            info.negotiation.server_requires_signing = server_requires_signing;
            let session = ready_session(session_id, named, &info);
            worker.session_started(&session).await.unwrap();
            let channel = ChannelMessageHandler::new(session_id, 1, &upstream, &session);
            let message = incoming(echo(session_id)).await;

            let result = channel._verify_protection(&message).await;
            let actual =
                outcome(result).unwrap_or_else(|e| panic!("{mode:?}: unexpected error {e:?}"));
            assert_eq!(
                actual, expected,
                "{mode:?}, server requires signing: {server_requires_signing}"
            );
        }
        let first = SecurityViolation::UnsignedMessage {
            command: Command::Echo,
        };
        assert_disconnected_by(&worker, Some(first)).await;
    }
}
