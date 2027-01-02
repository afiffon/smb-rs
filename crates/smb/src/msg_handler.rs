use maybe_async::*;
use smb_msg::{
    Command, FileId, FsctlRequest, IoctlRequest, IoctlRequestFlags, PlainRequest, PlainResponse,
    RequestContent, ResponseContent, Status,
};
use smb_transport::IoVec;
#[cfg(not(feature = "async"))]
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, PoisonError};
#[cfg(feature = "async")]
use tokio_util::sync::CancellationToken;

/// The MessageId of an unsolicited server message, an OPLOCK_BREAK notification or a
/// SERVER_TO_CLIENT_NOTIFICATION (MS-SMB2 3.2.5.20): `0xFFFFFFFFFFFFFFFF`. It answers
/// no request, so no request uses it, and the client never verifies its signature
/// (MS-SMB2 3.2.5.1.3).
pub(crate) const UNSOLICITED_MESSAGE_ID: u64 = u64::MAX;

#[derive(Debug)]
pub struct OutgoingMessage {
    pub message: PlainRequest,

    pub return_raw_data: bool,

    /// Ask the sender to compress the message before sending, if possible.
    pub compress: bool,
    /// Ask the sender to encrypt the message before sending, if possible.
    pub encrypt: bool,
    // Signing is set through message/header/flags/signed.
    /// Whether this request also expects a response.
    /// This value defaults to true.
    pub has_response: bool,

    /// Zero copy support
    pub additional_data: Option<Arc<[u8]>>,

    /// Channel ID to use for this message, if any.
    pub channel_id: Option<u32>,
}

impl OutgoingMessage {
    pub fn new(content: RequestContent) -> OutgoingMessage {
        OutgoingMessage {
            message: PlainRequest::new(content),
            return_raw_data: false,
            compress: true,
            encrypt: false,
            has_response: true,
            additional_data: None,
            channel_id: None,
        }
    }

    pub fn with_additional_data(mut self, data: Arc<[u8]>) -> Self {
        self.additional_data = Some(data);
        self
    }

    pub fn with_return_raw_data(mut self, return_raw_data: bool) -> Self {
        self.return_raw_data = return_raw_data;
        self
    }

    pub fn with_encrypt(mut self, encrypt: bool) -> Self {
        self.encrypt = encrypt;
        self
    }

    pub fn with_compress(mut self, compress: bool) -> Self {
        self.compress = compress;
        self
    }

    pub fn with_channel_id(mut self, channel_id: Option<u32>) -> Self {
        self.channel_id = channel_id;
        self
    }
}

#[derive(Debug)]
#[must_use = "a response that arrives after this is dropped is discarded"]
pub struct SendMessageResult {
    // The message ID for the sent message.
    pub msg_id: u64,
    // If finalized, this is set.
    pub raw: Option<IoVec>,
    /// Keeps the request registered with the worker. Keep this result until the response is
    /// received: once it is dropped, a response that arrives later is discarded.
    _in_flight: Option<Box<dyn std::any::Any + Send + Sync>>,
}

impl SendMessageResult {
    pub fn new(msg_id: u64, raw: Option<IoVec>) -> SendMessageResult {
        SendMessageResult {
            msg_id,
            raw,
            _in_flight: None,
        }
    }

    /// Ties the worker's record of the request to this result. See `_in_flight`.
    #[cfg(not(feature = "single_threaded"))]
    pub(crate) fn with_in_flight(
        mut self,
        in_flight: Box<dyn std::any::Any + Send + Sync>,
    ) -> Self {
        self._in_flight = Some(in_flight);
        self
    }
}

#[derive(Debug)]
pub struct IncomingMessage {
    pub message: PlainResponse,
    /// The raw message received from the server, after applying transformations (e.g. decompression).
    pub raw: IoVec,

    // How did the message arrive?
    pub form: MessageForm,

    pub source_channel_id: Option<u32>,
}

impl IncomingMessage {
    /// Check the response status using the caller's receive policy.
    pub(crate) fn check_status(self, options: &ReceiveOptions<'_>) -> crate::Result<Self> {
        if !options.skip_status_check
            && !options
                .status
                .iter()
                .any(|status| self.message.header.status == *status as u32)
        {
            return Err(self.into_status_error());
        }
        Ok(self)
    }

    /// Preserve the server's status and error payload, when present.
    pub(crate) fn into_status_error(self) -> crate::Error {
        match self.message.content {
            ResponseContent::Error(response) => {
                crate::Error::ReceivedErrorMessage(self.message.header.status, response)
            }
            _ => crate::Error::UnexpectedMessageStatus(self.message.header.status),
        }
    }

    pub fn new(message: PlainResponse, raw: IoVec, form: MessageForm) -> IncomingMessage {
        IncomingMessage {
            message,
            raw,
            form,
            source_channel_id: None,
        }
    }
}

#[derive(Debug, Default)]
pub struct MessageForm {
    pub compressed: bool,
    pub encrypted: bool,
    pub signed: bool,
}

impl MessageForm {
    pub fn signed_or_encrypted(&self) -> bool {
        self.signed || self.encrypted
    }
}

/// The ids of a pending async request: its `MessageId` and the `AsyncId` the
/// server assigned in its interim response (MS-SMB2 3.2.5.1.5). An SMB2 CANCEL
/// for that request carries both (MS-SMB2 3.2.4.24).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AsyncIds {
    pub msg_id: u64,
    pub async_id: u64,
}

impl AsyncIds {
    /// The value before an interim response has arrived.
    pub(crate) const NONE: AsyncIds = AsyncIds {
        msg_id: u64::MAX,
        async_id: u64::MAX,
    };
}

/// The [`AsyncIds`] of a pending async request, shared between the receive path,
/// which stores them when the interim response arrives, and a canceller.
///
/// The pair is stored and read as one value, so a reader never sees the
/// `msg_id` of one request with the `async_id` of another.
#[derive(Debug)]
pub struct AsyncMessageIds {
    ids: std::sync::Mutex<AsyncIds>,
}

impl AsyncMessageIds {
    pub fn reset(&self) {
        self.set(AsyncIds::NONE);
    }
    pub fn set(&self, ids: AsyncIds) {
        // The lock only guards a `Copy` value, so a poisoned lock holds a whole value too.
        *self.ids.lock().unwrap_or_else(PoisonError::into_inner) = ids;
    }
    /// Returns the current ids.
    pub fn get(&self) -> AsyncIds {
        *self.ids.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Default for AsyncMessageIds {
    fn default() -> Self {
        Self {
            ids: std::sync::Mutex::new(AsyncIds::NONE),
        }
    }
}

/// Options for receiving a message.
///
/// Use a builder pattern to set the options:
/// ```
/// use smb_msg::*;
/// use smb::msg_handler::ReceiveOptions;
///
/// let options = ReceiveOptions::default()
///    .with_status(&[Status::Success])
///    .with_cmd(Some(Command::Negotiate));
/// ```
#[derive(Debug, Clone, getset::Getters, getset::Setters, getset::WithSetters)]
#[getset(get = "pub", set = "pub", set_with = "pub")]
pub struct ReceiveOptions<'a> {
    /// The expected status(es) of the received message.
    /// If the received message has a different status, an error will be returned.
    pub(crate) status: &'a [Status],

    /// Skip matching the response status against [`Self::status`]. Defaults to false.
    /// Channel handlers use this to defer the connection's status check until after
    /// session protection has been verified. This does not skip authentication.
    pub(crate) skip_status_check: bool,

    /// Whether the request was signed whatever the session's signing policy, so that its
    /// response must be signed or encrypted: the server signs its response to a signed
    /// request (MS-SMB2 3.3.4.1.1). The channel checks it. Defaults to false.
    pub(crate) signed_request: bool,

    /// If set, this command will be checked against the received command.
    /// If not set, no check will be performed.
    pub(crate) cmd: Option<Command>,

    /// When receiving a message, only messages with this msg_id will be returned.
    /// This is mostly used for async message handling, where the client is waiting for a specific message.
    pub(crate) msg_id: u64,

    /// The channel ID to receive messages from, if any.
    pub(crate) channel_id: Option<u32>,

    /// Whether to allow (and wait for) async responses.
    /// If set to false, an async response from the server will trigger an error.
    /// If set to true, the handler will allow async messages to be received,
    /// and will make the caller wait until the final async response is received --
    /// the async response with status other than [`Status::Pending`].
    ///
    /// When using crate feature `async`, see [`async_cancel`][Self::async_cancel].
    pub(crate) allow_async: bool,

    #[cfg(feature = "async")]
    /// An optional cancellation token to cancel the receive operation,
    /// if it's an async operation.
    pub(crate) async_cancel: Option<CancellationToken>,

    #[cfg(not(feature = "async"))]
    /// An atomic boolean flag to cancel the receive operation,
    /// if it's an async operation.
    pub(crate) async_cancel: Option<Arc<AtomicBool>>,

    /// An optional atomic u64 to update with a message ID + async ID that is being
    /// waited for. This is useful for tracking the async message ID
    /// across multiple threads.
    pub(crate) async_msg_ids: Option<Arc<AsyncMessageIds>>,

    /// A timeout for the receive operation.
    /// If not set, the default timeout of the connection is used.
    pub(crate) timeout: Option<std::time::Duration>,
}

impl<'a> Default for ReceiveOptions<'a> {
    fn default() -> Self {
        ReceiveOptions {
            status: &[Status::Success],
            skip_status_check: false,
            signed_request: false,
            cmd: None,
            msg_id: 0,
            allow_async: false,
            channel_id: None,
            async_cancel: None,
            async_msg_ids: None,
            timeout: None,
        }
    }
}

/// Chain-of-responsibility pattern trait for handling SMB messages
/// outgoing from the client or incoming from the server.
#[maybe_async(AFIT)]
#[allow(async_fn_in_trait)] // We need `async`-ed trait functions for the #[maybe_async] macro.
pub trait MessageHandler {
    /// Send a message to the server, returning the result.
    /// This must be implemented. Each handler in the chain must call the next handler,
    /// after possibly modifying the message.
    async fn sendo(&self, msg: OutgoingMessage) -> crate::Result<SendMessageResult>;

    /// Receive a message from the server, returning the result.
    /// This must be implemented, and must call the next handler in the chain,
    /// if there is one, using the provided `ReceiveOptions`.
    async fn recvo(&self, options: ReceiveOptions) -> crate::Result<IncomingMessage>;

    /// Called when a server-to-client message is received.
    ///
    /// # Arguments
    /// * `msg` - The message received from the server.
    ///
    /// # Returns
    /// A result indicating whether the message was handled successfully.
    ///
    /// # Notes
    /// * This method should generally be implemented by handlers, if there's a chance they are related
    ///   to any supported notification messages.
    /// * Unless the handler finishes handling the message fully, it should call the next handler in the chain.
    /// * Default implementation does nothing.
    async fn notify(&self, msg: IncomingMessage) -> crate::Result<()> {
        log::debug!("Received notification message: {msg:?}");
        Ok(())
    }

    // -- Utility functions, accessible from references via Deref.
    #[maybe_async]
    #[inline]
    async fn send(&self, msg: RequestContent) -> crate::Result<SendMessageResult> {
        self.sendo(OutgoingMessage::new(msg)).await
    }

    #[maybe_async]
    #[inline]
    async fn recv(&self, cmd: Command) -> crate::Result<IncomingMessage> {
        self.recvo(ReceiveOptions::default().with_cmd(Some(cmd)))
            .await
    }

    #[maybe_async]
    #[inline]
    async fn sendor_recvo(
        &self,
        msg: OutgoingMessage,
        mut options: ReceiveOptions<'_>,
    ) -> crate::Result<(SendMessageResult, IncomingMessage)> {
        let channel_id = msg.channel_id;
        // Send the message and wait for the matching response.
        let send_result = self.sendo(msg).await?;

        options.msg_id = send_result.msg_id;
        options.channel_id = channel_id;

        let in_result = self.recvo(options).await?;
        Ok((send_result, in_result))
    }

    #[maybe_async]
    #[inline]
    async fn sendo_recvo(
        &self,
        msg: OutgoingMessage,
        options: ReceiveOptions<'_>,
    ) -> crate::Result<IncomingMessage> {
        self.sendor_recvo(msg, options).await.map(|(_, r)| r)
    }

    #[maybe_async]
    #[inline]
    async fn send_recvo(
        &self,
        msg: RequestContent,
        options: ReceiveOptions<'_>,
    ) -> crate::Result<IncomingMessage> {
        self.sendo_recvo(OutgoingMessage::new(msg), options).await
    }

    #[maybe_async]
    #[inline]
    async fn sendo_recv(&self, msg: OutgoingMessage) -> crate::Result<IncomingMessage> {
        let cmd = msg.message.content.associated_cmd();
        let options = ReceiveOptions::default().with_cmd(Some(cmd));
        self.sendo_recvo(msg, options).await
    }

    #[maybe_async]
    #[inline]
    async fn send_recv(&self, msg: RequestContent) -> crate::Result<IncomingMessage> {
        self.sendo_recv(OutgoingMessage::new(msg)).await
    }

    #[maybe_async]
    #[inline]
    async fn sendor_recv(
        &self,
        msg: OutgoingMessage,
    ) -> crate::Result<(SendMessageResult, IncomingMessage)> {
        self.sendor_recvo(msg, ReceiveOptions::default()).await
    }
}

/// Sends FSCTLs. Only for the handlers that FSCTLs are sent through: a tree's and a
/// resource's.
#[maybe_async(AFIT)]
pub(crate) trait FsctlHandler: MessageHandler {
    /// Sends an FSCTL request on `file_id` and parses its response. Use [`FileId::FULL`]
    /// for an FSCTL that isn't for an open file.
    ///
    /// A `signed` request is signed whatever the session's signing policy, and its final
    /// response must then be signed or encrypted (`ReceiveOptions::signed_request`).
    ///
    /// The server may answer any request asynchronously (MS-SMB2 3.3.4.2), so this waits
    /// for the final response.
    async fn fsctl<R: FsctlRequest>(
        &self,
        file_id: FileId,
        request: R,
        max_output_response: u32,
        signed: bool,
    ) -> crate::Result<R::Response> {
        const NO_INPUT_IN_RESPONSE: u32 = 0;
        let mut message = OutgoingMessage::new(RequestContent::Ioctl(IoctlRequest {
            ctl_code: R::FSCTL_CODE as u32,
            file_id,
            max_input_response: NO_INPUT_IN_RESPONSE,
            max_output_response,
            flags: IoctlRequestFlags::new().with_is_fsctl(true),
            buffer: request.into(),
        }));
        message.message.header.flags.set_signed(signed);
        let options = ReceiveOptions::default()
            .with_cmd(Some(Command::Ioctl))
            .with_allow_async(true)
            .with_signed_request(signed);
        let response = self
            .sendo_recvo(message, options)
            .await?
            .message
            .content
            .to_ioctl()?
            .parse_fsctl::<R::Response>()?;
        Ok(response)
    }
}

/// A templated shared reference to an SMB message handler.
///
/// Provides a more ergonomic way to interact with the handler.
/// Provided methods are:
/// - `send*`: Send a message content to the server.
/// - `receive*`: Receive a message from the server.
/// - `send*_receive*`: Send a message and receive a response.
/// - `*o`: Send a message and receive a response with custom options:
///     - `sendo`: Send a message with custom, low-level handler options.
///     - `recvo`: Receive a message with custom, low-level handler options.
pub(crate) struct HandlerReference<T: MessageHandler + ?Sized> {
    pub handler: Arc<T>,
}

impl<T: MessageHandler> HandlerReference<T> {
    pub(crate) fn new(handler: T) -> HandlerReference<T> {
        HandlerReference {
            handler: Arc::new(handler),
        }
    }

    /// Returns a weak reference to the handler.
    pub(crate) fn weak(&self) -> std::sync::Weak<T> {
        Arc::downgrade(&self.handler)
    }
}

// Implement deref that returns the content of Arc<T> above (T)
impl<T: MessageHandler> std::ops::Deref for HandlerReference<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.handler
    }
}

// Clone:
impl<T: MessageHandler> Clone for HandlerReference<T> {
    fn clone(&self) -> Self {
        HandlerReference {
            handler: self.handler.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    // Not `super::*`: its `maybe_async::*` would make `#[test]` ambiguous in sync builds.
    use super::{
        FsctlHandler, HandlerReference, IncomingMessage, MessageForm, MessageHandler,
        OutgoingMessage, ReceiveOptions, SendMessageResult,
    };
    use crate::connection::worker::tests::response;
    use smb_msg::{
        Command, FileId, FsctlCodes, IoctlReqData, IoctlResponse, PipeTransceiveRequest,
        RequestContent,
    };
    use smb_transport::IoVec;
    use std::sync::Mutex;

    const MESSAGE_ID: u64 = 7;
    const OUTPUT: &[u8] = b"output";

    /// Keeps the request it is sent and the options it is received with, and answers it
    /// with [`OUTPUT`].
    #[derive(Default)]
    struct FsctlServer {
        sent: Mutex<Option<OutgoingMessage>>,
        signed_request: Mutex<Option<bool>>,
    }

    impl MessageHandler for FsctlServer {
        #[maybe_async::maybe_async]
        async fn sendo(&self, msg: OutgoingMessage) -> crate::Result<SendMessageResult> {
            *self.sent.lock().unwrap() = Some(msg);
            Ok(SendMessageResult::new(MESSAGE_ID, None))
        }

        #[maybe_async::maybe_async]
        async fn recvo(&self, options: ReceiveOptions<'_>) -> crate::Result<IncomingMessage> {
            assert_eq!(options.msg_id, MESSAGE_ID);
            assert_eq!(options.cmd, Some(Command::Ioctl));
            assert!(options.allow_async, "the server may answer asynchronously");
            *self.signed_request.lock().unwrap() = Some(options.signed_request);
            let content = IoctlResponse {
                ctl_code: FsctlCodes::PipeTransceive as u32,
                file_id: FileId::FULL,
                in_buffer: vec![],
                out_buffer: OUTPUT.to_vec(),
            };
            Ok(IncomingMessage::new(
                response(Command::Ioctl, MESSAGE_ID, 0, content),
                IoVec::default(),
                MessageForm::default(),
            ))
        }
    }

    impl FsctlHandler for FsctlServer {}

    /// The FSCTL goes out with the caller's file ID, input and output limit, and its
    /// output is parsed from the response. A signed FSCTL is sent signed and requires a
    /// signed response; another leaves signing to the session.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn fsctl_sends_request_and_parses_response() {
        for signed in [false, true] {
            let file_id = FileId::from([3; 16]);
            let handler = HandlerReference::new(FsctlServer::default());

            let input = PipeTransceiveRequest::from(smb_msg::IoctlBuffer::from(b"input".to_vec()));
            let output = handler.fsctl(file_id, input, 1234, signed).await.unwrap();
            assert_eq!(output.to_vec(), OUTPUT, "signed: {signed}");

            let sent = handler.sent.lock().unwrap().take().unwrap();
            assert_eq!(sent.message.header.flags.signed(), signed);
            assert_eq!(*handler.signed_request.lock().unwrap(), Some(signed));
            let RequestContent::Ioctl(request) = sent.message.content else {
                panic!("not an IOCTL request: {:?}", sent.message.content);
            };
            assert_eq!(request.ctl_code, FsctlCodes::PipeTransceive as u32);
            assert_eq!(request.file_id, file_id);
            assert_eq!(request.max_input_response, 0);
            assert_eq!(request.max_output_response, 1234);
            assert!(request.flags.is_fsctl());
            let IoctlReqData::FsctlPipeTransceive(data) = request.buffer else {
                panic!("not a pipe transceive: {:?}", request.buffer);
            };
            assert_eq!(data.to_vec(), b"input");
        }
    }
}
