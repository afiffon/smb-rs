use std::{
    ops::{Deref, DerefMut},
    sync::Arc,
};

use super::ResourceHandle;
use crate::msg_handler::{MessageHandler, OutgoingMessage, ReceiveOptions};
use maybe_async::*;
use smb_msg::{FileId, IoctlBuffer, PipeTransceiveRequest, ReadRequest, Status, WriteRequest};
use smb_rpc::{SmbRpcError, interface::*, ndr64::NDR64_SYNTAX_ID, pdu::*};
pub struct Pipe {
    handle: ResourceHandle,
}

#[maybe_async(AFIT)]
impl Pipe {
    pub fn new(handle: ResourceHandle) -> Self {
        Pipe { handle }
    }

    pub async fn bind<I>(self) -> crate::Result<I>
    where
        I: RpcInterface<PipeRpcConnection>,
    {
        PipeRpcConnection::bind::<I>(self).await
    }

    /// Write raw bytes to the pipe in a single SMB2 WRITE, returning the number
    /// of bytes the server accepted. Empty input returns zero without a request.
    /// Lengths exceeding the negotiated write or single-credit limit are rejected.
    ///
    /// This, together with [`Pipe::read`], lets a caller drive a DCE/RPC dialog
    /// that spans several fragments: the response to a request larger than the
    /// negotiated fragment size arrives as several PDUs, and only the first is
    /// returned by an `FSCTL_PIPE_TRANSCEIVE`. The rest are pulled with
    /// [`Pipe::read`]. The built-in RPC client ([`PipeRpcConnection`]) does not
    /// reassemble, so a caller that needs to must go through these two methods.
    pub async fn write(&self, data: &[u8]) -> crate::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        let length = Self::checked_io_length(
            data.len(),
            self.handle.conn_info.negotiation.max_write_size,
            self.handle.conn_info.negotiation.caps.large_mtu(),
        )?;
        const PIPE_OFFSET: u64 = 0;
        let file_id = self.handle.file_id()?;
        let write_result = self
            .handle
            .sendo_recvo(
                OutgoingMessage::new(
                    WriteRequest::new(PIPE_OFFSET, file_id, Default::default(), length).into(),
                )
                .with_additional_data(Arc::from(data)),
                ReceiveOptions::new().with_allow_async(true),
            )
            .await?;
        let count = write_result.message.content.to_write()?.count as usize;
        Self::check_response_length(count, length)?;
        Ok(count)
    }

    /// Read up to `buf.len()` raw bytes from the pipe in a single SMB2 READ,
    /// returning the number of bytes read. See [`Pipe::write`] for why an
    /// external RPC layer needs this. Empty buffers return zero without a request;
    /// lengths exceeding the negotiated read or single-credit limit are rejected.
    /// Partial message reads return their data even when the server reports
    /// `STATUS_BUFFER_OVERFLOW`; subsequent reads retrieve the remaining bytes.
    pub async fn read(&self, buf: &mut [u8]) -> crate::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let length = Self::checked_io_length(
            buf.len(),
            self.handle.conn_info.negotiation.max_read_size,
            self.handle.conn_info.negotiation.caps.large_mtu(),
        )?;
        Self::read_from(&*self.handle.handler, self.handle.file_id()?, buf, length).await
    }

    /// Perform one pipe READ through the message handler and validate its payload.
    async fn read_from(
        handler: &impl MessageHandler,
        file_id: FileId,
        buf: &mut [u8],
        length: u32,
    ) -> crate::Result<usize> {
        const PIPE_OFFSET: u64 = 0;
        let read_result = handler
            .send_recvo(
                ReadRequest {
                    flags: Default::default(),
                    length,
                    offset: PIPE_OFFSET,
                    file_id,
                    minimum_count: 1,
                }
                .into(),
                ReceiveOptions::new()
                    .with_status(&[Status::Success, Status::BufferOverflow])
                    .with_allow_async(true),
            )
            .await?;
        let content = read_result.message.content.to_read()?;
        let n = content.buffer.len();
        Self::check_response_length(n, length)?;
        buf[..n].copy_from_slice(&content.buffer[..n]);
        Ok(n)
    }

    /// Validate the request against the server and connection transfer limits.
    fn checked_io_length(
        length: usize,
        negotiated_max: u32,
        large_mtu: bool,
    ) -> crate::Result<u32> {
        let length = u32::try_from(length)?;
        let limit = if large_mtu {
            negotiated_max
        } else {
            negotiated_max.min(65536)
        };
        if length > limit {
            return Err(crate::Error::InvalidArgument(format!(
                "pipe I/O length {length} exceeds the connection limit {limit}"
            )));
        }
        Ok(length)
    }

    /// Reject a peer that claims to transfer more data than the request allows.
    fn check_response_length(actual: usize, requested: u32) -> crate::Result<()> {
        if actual > requested as usize {
            return Err(crate::Error::InvalidMessage(format!(
                "pipe I/O response length {actual} exceeds requested length {requested}"
            )));
        }
        Ok(())
    }
}

pub struct PipeRpcConnection {
    pipe: Pipe,
    next_call_id: u32,
    /// Selected, accepted, context ID from binding.
    context_id: u16,

    server_max_xmit_frag: u16,
    _server_max_recv_frag: u16,
}

#[maybe_async(AFIT)]
impl PipeRpcConnection {
    pub async fn bind<I>(mut pipe: Pipe) -> crate::Result<I>
    where
        I: RpcInterface<PipeRpcConnection>,
    {
        let tranfer_syntaxes: [DceRpcSyntaxId; 2] = [NDR64_SYNTAX_ID, BIND_TIME_NEGOTIATION];
        let context_elements = Self::make_bind_contexts(I::SYNTAX_ID, &tranfer_syntaxes);

        const START_CALL_ID: u32 = 2;
        const DEFAULT_FRAG_LIMIT: u16 = 4280;
        const NO_ASSOC_GROUP_ID: u32 = 0;
        let bind_ack = Self::rpc_rw(
            &mut pipe,
            START_CALL_ID,
            DcRpcCoPktBind {
                max_xmit_frag: DEFAULT_FRAG_LIMIT,
                max_recv_frag: DEFAULT_FRAG_LIMIT,
                assoc_group_id: NO_ASSOC_GROUP_ID,
                context_elements,
            }
            .into(),
        )
        .await?;

        let bind_ack = match bind_ack.content() {
            DcRpcCoPktResponseContent::BindAck(bind_ack) => {
                log::debug!("Bounded to pipe with port spec {}", bind_ack.port_spec);
                bind_ack
            }
            _ => {
                return Err(crate::Error::InvalidMessage(format!(
                    "Expected BindAck, got: {bind_ack:?}",
                )));
            }
        };

        let context_id = Self::check_bind_results(bind_ack, &tranfer_syntaxes)?;

        Ok(I::new(PipeRpcConnection {
            pipe,
            next_call_id: START_CALL_ID + 1,
            context_id,
            server_max_xmit_frag: bind_ack.max_xmit_frag,
            _server_max_recv_frag: bind_ack.max_recv_frag,
        }))
    }

    fn make_bind_contexts(
        syntax_id: DceRpcSyntaxId,
        transfer_syntaxes: &[DceRpcSyntaxId],
    ) -> Vec<DcRpcCoPktBindContextElement> {
        let mut result = vec![];

        for (i, syntax) in transfer_syntaxes.iter().enumerate() {
            result.push(DcRpcCoPktBindContextElement {
                context_id: i as u16,
                abstract_syntax: syntax_id.clone(),
                transfer_syntaxes: vec![syntax.clone()],
            });
        }

        result
    }

    fn check_bind_results(
        bind_ack: &DcRpcCoPktBindAck,
        transfer_syntaxes: &[DceRpcSyntaxId],
    ) -> crate::Result<u16> {
        if bind_ack.results.len() != transfer_syntaxes.len() {
            return Err(crate::Error::InvalidMessage(format!(
                "BindAck results length {} does not match transfer syntaxes length {}",
                bind_ack.results.len(),
                transfer_syntaxes.len()
            )));
        }
        let mut context_id_selected = None;
        for (indx, (ack_context, syntax)) in
            bind_ack.results.iter().zip(transfer_syntaxes).enumerate()
        {
            if syntax
                .uuid
                .to_string()
                .starts_with(BIND_TIME_NEGOTIATION_PREFIX)
            {
                // Bind time feature negotiation element. Currently ignored.
                log::debug!(
                    "Bind time feature negotiation flags: {:?}",
                    ack_context.result as u16
                );
                continue;
            }
            if ack_context.result != DceRpcCoPktBindAckDefResult::Acceptance {
                return Err(crate::Error::InvalidMessage(format!(
                    "BindAck result for syntax {syntax} was not acceptance: {ack_context:?}"
                )));
            }
            if &ack_context.syntax != syntax {
                return Err(crate::Error::InvalidMessage(format!(
                    "BindAck abstract syntax {} does not match expected {}",
                    ack_context.syntax, syntax
                )));
            }
            context_id_selected = Some(indx as u16);
        }

        if let Some(context_id) = context_id_selected {
            log::debug!("Selected context ID: {context_id}");
            Ok(context_id)
        } else {
            Err(crate::Error::InvalidMessage(
                "No accepted context ID found in BindAck".to_string(),
            ))
        }
    }

    pub const PACKED_DREP: u32 = 0x10;
    /// Performs a read+write operation on the pipe, sending a request and receiving it's response.
    #[maybe_async]
    async fn rpc_rw(
        pipe: &mut Pipe,
        call_id: u32,
        to_send: DcRpcCoPktRequestContent,
    ) -> crate::Result<DceRpcCoResponsePkt> {
        const READ_WRITE_PIPE_OFFSET: u64 = 0;
        let file_id = pipe.handle.file_id()?;
        let dcerpc_request_buffer: Vec<u8> = DceRpcCoRequestPkt::new(
            to_send,
            call_id,
            DceRpcCoPktFlags::new()
                .with_first_frag(true)
                .with_last_frag(true),
            Self::PACKED_DREP,
        )
        .try_into()?;
        let exp_write_size = dcerpc_request_buffer.len() as u32;
        let write_result = pipe
            .sendo_recvo(
                OutgoingMessage::new(
                    WriteRequest::new(
                        READ_WRITE_PIPE_OFFSET,
                        file_id,
                        Default::default(),
                        dcerpc_request_buffer.len() as u32,
                    )
                    .into(),
                )
                .with_additional_data(Arc::from(dcerpc_request_buffer)),
                ReceiveOptions::new().with_allow_async(true),
            )
            .await?;
        if write_result.message.content.to_write()?.count != exp_write_size {
            return Err(crate::Error::InvalidMessage(
                "Failed to write the full request to the pipe".to_string(),
            ));
        }

        let read_result = pipe
            .send_recvo(
                ReadRequest {
                    flags: Default::default(),
                    length: 1024,
                    offset: READ_WRITE_PIPE_OFFSET,
                    file_id,
                    minimum_count: DceRpcCoRequestPkt::COMMON_SIZE_BYTES as u32,
                }
                .into(),
                ReceiveOptions::new().with_allow_async(true),
            )
            .await?;
        let content = read_result.message.content.to_read()?;
        let response = DceRpcCoResponsePkt::try_from(content.buffer.as_ref())?;

        if response.packed_drep() != Self::PACKED_DREP {
            return Err(crate::Error::InvalidMessage(format!(
                "Currently Unsupported packed DREP: {}",
                response.packed_drep()
            )));
        }

        if !response.pfc_flags().first_frag() || !response.pfc_flags().last_frag() {
            return Err(crate::Error::InvalidMessage(
                "Expected first and last fragment flags to be set".to_string(),
            ));
        }

        Ok(response)
    }

    pub fn pipe(&self) -> &Pipe {
        &self.pipe
    }
}

impl BoundRpcConnection for PipeRpcConnection {
    #[maybe_async]
    async fn send_receive_raw(
        &mut self,
        opnum: u16,
        stub_input: &[u8],
    ) -> Result<Vec<u8>, SmbRpcError> {
        let req = DcRpcCoPktRequest {
            alloc_hint: DcRpcCoPktRequest::ALLOC_HINT_NONE,
            context_id: self.context_id,
            opnum,
            stub_data: stub_input.to_vec(),
        }
        .into();
        let req = DceRpcCoRequestPkt::new(
            req,
            self.next_call_id,
            DceRpcCoPktFlags::new()
                .with_first_frag(true)
                .with_last_frag(true),
            Self::PACKED_DREP, // Packed DREP
        );
        self.next_call_id += 1;

        let req_data: Vec<u8> = req.try_into().map_err(|e| {
            SmbRpcError::SendReceiveError(format!("Failed to serialize RPC request: {e}"))
        })?;

        let res = self
            .pipe
            .handle
            .fsctl_with_options(
                PipeTransceiveRequest::from(IoctlBuffer::from(req_data)),
                self.server_max_xmit_frag as u32,
            )
            .await
            .map_err(|e| {
                SmbRpcError::SendReceiveError(format!("Failed to send RPC request via FSCTL: {e}"))
            })?;

        let rpc_reply = DceRpcCoResponsePkt::try_from(res.as_ref())
            .map_err(SmbRpcError::FailedToParseRpcResponse)?;

        if rpc_reply.packed_drep() != Self::PACKED_DREP {
            return Err(SmbRpcError::SendReceiveError(format!(
                "Currently Unsupported packed DREP: {}",
                rpc_reply.packed_drep()
            )));
        }

        if !rpc_reply.pfc_flags().first_frag() || !rpc_reply.pfc_flags().last_frag() {
            return Err(SmbRpcError::SendReceiveError(
                "Expected first and last fragment flags to be set".to_string(),
            ));
        }

        let response = match rpc_reply.into_content() {
            DcRpcCoPktResponseContent::Response(dc_rpc_co_pkt_response) => dc_rpc_co_pkt_response,
            content => {
                return Err(SmbRpcError::SendReceiveError(format!(
                    "Expected DceRpcCoPktResponseContent::Response, got: {content:?}",
                )));
            }
        };

        if response.context_id != self.context_id {
            return Err(SmbRpcError::SendReceiveError(format!(
                "Response context ID {} does not match expected {}",
                response.context_id, self.context_id
            )));
        }

        Ok(response.stub_data)
    }
}

impl Deref for Pipe {
    type Target = ResourceHandle;

    fn deref(&self) -> &Self::Target {
        &self.handle
    }
}

impl DerefMut for Pipe {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.handle
    }
}

#[cfg(test)]
mod raw_io_tests {
    use super::Pipe;

    #[test]
    fn raw_io_length_cannot_wrap_the_smb2_length_field() {
        assert_eq!(Pipe::checked_io_length(0, u32::MAX, true).unwrap(), 0);
        assert_eq!(
            Pipe::checked_io_length(u32::MAX as usize, u32::MAX, true).unwrap(),
            u32::MAX
        );
        if let Some(oversized) = (u32::MAX as usize).checked_add(1) {
            assert!(Pipe::checked_io_length(oversized, u32::MAX, true).is_err());
        }
    }

    #[test]
    fn raw_io_respects_negotiated_and_single_credit_limits() {
        assert_eq!(Pipe::checked_io_length(32768, 32768, true).unwrap(), 32768);
        assert!(Pipe::checked_io_length(32769, 32768, true).is_err());
        assert_eq!(
            Pipe::checked_io_length(65536, 1048576, false).unwrap(),
            65536
        );
        assert!(Pipe::checked_io_length(65537, 1048576, false).is_err());
        assert!(Pipe::checked_io_length(32769, 32768, false).is_err());
        assert_eq!(
            Pipe::checked_io_length(65537, 1048576, true).unwrap(),
            65537
        );
    }

    #[test]
    fn a_peer_cannot_report_more_bytes_than_requested() {
        assert!(Pipe::check_response_length(0, 1).is_ok());
        assert!(Pipe::check_response_length(1, 1).is_ok());
        assert!(matches!(
            Pipe::check_response_length(2, 1),
            Err(crate::Error::InvalidMessage(_))
        ));
    }
}

#[cfg(test)]
mod partial_read_tests {
    use super::{FileId, MessageHandler, OutgoingMessage, Pipe, ReceiveOptions, Status};
    use crate::msg_handler::{IncomingMessage, MessageForm, SendMessageResult};
    use binrw::BinRead;
    use maybe_async::maybe_async;
    use smb_msg::{PlainResponse, ReadResponse};
    use std::{collections::VecDeque, io::Cursor, sync::Mutex};

    struct PipeResponses(Mutex<VecDeque<(Status, &'static [u8])>>);

    impl MessageHandler for PipeResponses {
        #[maybe_async]
        async fn sendo(&self, msg: OutgoingMessage) -> crate::Result<SendMessageResult> {
            let read = msg.message.content.to_read()?;
            assert_eq!(read.offset, 0);
            assert_eq!(read.minimum_count, 1);
            Ok(SendMessageResult::new(1, None))
        }

        #[maybe_async]
        async fn recvo(&self, options: ReceiveOptions<'_>) -> crate::Result<IncomingMessage> {
            let (status, payload) = self.0.lock().unwrap().pop_front().unwrap();
            // Match the connection handler: a disallowed status consumes the
            // response but returns an error, losing the partial pipe payload.
            if !options.status.contains(&status) {
                return Err(crate::Error::UnexpectedMessageStatus(status as u32));
            }
            assert!(options.allow_async);
            // Parse a real READ response body, including its absolute data offset.
            let mut bytes = vec![0; 64];
            bytes.extend_from_slice(&[17, 0, 80, 0]);
            bytes.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            bytes.extend_from_slice(&[0; 8]);
            bytes.extend_from_slice(payload);
            let mut cursor = Cursor::new(bytes.clone());
            cursor.set_position(64);
            let content = ReadResponse::read_le(&mut cursor)?;
            let mut response = PlainResponse::new(content.into());
            response.header.status = status as u32;
            Ok(IncomingMessage::new(
                response,
                bytes.into(),
                MessageForm::default(),
            ))
        }
    }

    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn partial_message_reads_retain_every_byte() {
        let handler = PipeResponses(Mutex::new(VecDeque::from([
            (Status::BufferOverflow, b"abc".as_slice()),
            (Status::Success, b"def".as_slice()),
        ])));
        let mut response = [0; 6];
        let first = Pipe::read_from(&handler, FileId::EMPTY, &mut response[..3], 3)
            .await
            .unwrap();
        assert_eq!(first, 3);
        let rest = Pipe::read_from(&handler, FileId::EMPTY, &mut response[3..], 3)
            .await
            .unwrap();
        assert_eq!(rest, 3);
        assert_eq!(&response, b"abcdef");
    }

    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn oversized_peer_read_payload_is_rejected_before_copying() {
        let handler = PipeResponses(Mutex::new(VecDeque::from([(
            Status::Success,
            b"ab".as_slice(),
        )])));
        let mut destination = [0];
        let result = Pipe::read_from(&handler, FileId::EMPTY, &mut destination, 1).await;
        assert!(matches!(result, Err(crate::Error::InvalidMessage(_))));
        assert_eq!(destination, [0]);
    }
}
