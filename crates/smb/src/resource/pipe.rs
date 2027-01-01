use std::{
    ops::{Deref, DerefMut},
    sync::Arc,
};

use super::ResourceHandle;
use crate::msg_handler::{OutgoingMessage, ReceiveOptions};
use maybe_async::*;
use smb_msg::{IoctlBuffer, PipeTransceiveRequest, ReadRequest, WriteRequest};
use smb_rpc::{
    BindError, InvalidPdu, SmbRpcError, SyntaxResult,
    interface::*,
    ndr::{NdrSyntax, NdrSyntaxes},
    pdu::*,
};
pub struct Pipe {
    handle: ResourceHandle,
}

#[maybe_async(AFIT)]
impl Pipe {
    pub fn new(handle: ResourceHandle) -> Self {
        Pipe { handle }
    }

    /// Binds the interface `I` on this pipe, offering the NDR transfer
    /// syntaxes in `syntaxes`. See [`PipeRpcConnection::bind`].
    pub async fn bind<I>(self, syntaxes: NdrSyntaxes) -> crate::Result<I>
    where
        I: RpcInterface<PipeRpcConnection>,
    {
        PipeRpcConnection::bind::<I>(self, syntaxes).await
    }
}

/// A transfer syntax offered in a bind, in its own presentation context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OfferedSyntax {
    /// An NDR transfer syntax, which the server may select.
    Ndr(NdrSyntax),
    /// Bind time feature negotiation ([MS-RPCE] 3.3.1.5.3): not a syntax
    /// to select, but a request for the server's feature bitmask.
    ///
    /// [MS-RPCE]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/ca4d3552-4647-4f40-830b-fd2090adec8f
    BindTimeNegotiation,
}

impl OfferedSyntax {
    /// The transfer syntax ID of the presentation context.
    fn syntax_id(self) -> DceRpcSyntaxId {
        match self {
            OfferedSyntax::Ndr(syntax) => syntax.syntax_id(),
            OfferedSyntax::BindTimeNegotiation => BIND_TIME_NEGOTIATION,
        }
    }
}

pub struct PipeRpcConnection {
    pipe: Pipe,
    next_call_id: u32,
    /// Selected, accepted, context ID from binding.
    context_id: u16,
    /// Transfer syntax of the selected context.
    syntax: NdrSyntax,

    server_max_xmit_frag: u16,
    _server_max_recv_frag: u16,
}

#[maybe_async(AFIT)]
impl PipeRpcConnection {
    /// Binds the interface `I` on `pipe`.
    ///
    /// The bind offers one presentation context per syntax in `syntaxes`, in
    /// preference order (NDR64 first), then bind time feature negotiation,
    /// and uses the most preferred syntax the server accepts.
    pub async fn bind<I>(mut pipe: Pipe, syntaxes: NdrSyntaxes) -> crate::Result<I>
    where
        I: RpcInterface<PipeRpcConnection>,
    {
        let offered = Self::offered_syntaxes(syntaxes);
        let context_elements = Self::make_bind_contexts(I::SYNTAX_ID, &offered);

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

        let bind_ack = match bind_ack.into_content() {
            DcRpcCoPktResponseContent::BindAck(bind_ack) => {
                log::debug!("Bounded to pipe with port spec {}", bind_ack.port_spec);
                bind_ack
            }
            DcRpcCoPktResponseContent::BindNak(bind_nak) => {
                return Err(SmbRpcError::from(BindError::Nak {
                    reason: bind_nak.reason,
                    protocols: bind_nak.protocols,
                })
                .into());
            }
            content => {
                return Err(SmbRpcError::from(InvalidPdu::UnexpectedType {
                    expected: DceRpcCoPktResponseType::BindAck,
                    actual: content.get_type(),
                })
                .into());
            }
        };

        let (context_id, syntax) =
            Self::check_bind_results(&bind_ack, &offered).map_err(SmbRpcError::from)?;

        Ok(I::new(PipeRpcConnection {
            pipe,
            next_call_id: START_CALL_ID + 1,
            context_id,
            syntax,
            server_max_xmit_frag: bind_ack.max_xmit_frag,
            _server_max_recv_frag: bind_ack.max_recv_frag,
        }))
    }

    fn make_bind_contexts(
        syntax_id: DceRpcSyntaxId,
        transfer_syntaxes: &[OfferedSyntax],
    ) -> Vec<DcRpcCoPktBindContextElement> {
        let mut result = vec![];

        for (i, syntax) in transfer_syntaxes.iter().enumerate() {
            result.push(DcRpcCoPktBindContextElement {
                context_id: i as u16,
                abstract_syntax: syntax_id.clone(),
                transfer_syntaxes: vec![syntax.syntax_id()],
            });
        }

        result
    }

    /// Transfer syntaxes offered in the bind, one presentation context each,
    /// as Windows clients do: the NDR syntaxes in preference order (NDR64,
    /// then NDR20), then bind time feature negotiation ([MS-RPCE]
    /// 3.3.1.5.3). The server accepts at most one of the NDR syntaxes
    /// ([MS-RPCE] 3.3.1.5.6).
    ///
    /// [MS-RPCE]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/ca4d3552-4647-4f40-830b-fd2090adec8f
    fn offered_syntaxes(syntaxes: NdrSyntaxes) -> Vec<OfferedSyntax> {
        syntaxes
            .iter()
            .map(OfferedSyntax::Ndr)
            .chain([OfferedSyntax::BindTimeNegotiation])
            .collect()
    }

    /// Picks the presentation context to use from the bind_ack results.
    ///
    /// The results are in the order of the offered contexts ([C706] 12.6.3.1,
    /// [MS-RPCE] 3.3.1.5.6), and the NDR syntaxes are offered in preference
    /// order, so the first accepted one is selected. If no NDR syntax was
    /// accepted, the bind fails ([MS-RPCE] 3.3.1.5.6).
    ///
    /// [C706]: https://pubs.opengroup.org/onlinepubs/9629399/chap12.htm
    /// [MS-RPCE]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/ca4d3552-4647-4f40-830b-fd2090adec8f
    fn check_bind_results(
        bind_ack: &DcRpcCoPktBindAck,
        transfer_syntaxes: &[OfferedSyntax],
    ) -> Result<(u16, NdrSyntax), BindError> {
        if bind_ack.results.len() != transfer_syntaxes.len() {
            return Err(BindError::ResultCountMismatch {
                offered: transfer_syntaxes.len(),
                results: bind_ack.results.len(),
            });
        }
        let mut accepted = vec![];
        let mut results = vec![];
        for (indx, (ack_context, syntax)) in
            bind_ack.results.iter().zip(transfer_syntaxes).enumerate()
        {
            let OfferedSyntax::Ndr(ndr_syntax) = *syntax else {
                // Bind time feature negotiation: the accepted features are in
                // `reason`, as a BindTimeFeatureNegotiationResponseBitmask
                // ([MS-RPCE] 3.3.1.5.3). Currently ignored.
                log::debug!(
                    "Bind time feature negotiation: result {:?}, response bitmask {:#x}",
                    ack_context.result,
                    ack_context.reason as u16
                );
                continue;
            };
            results.push(SyntaxResult {
                syntax: ndr_syntax,
                result: ack_context.result,
                reason: ack_context.reason,
                echoed: ack_context.syntax.clone(),
            });
            if ack_context.result != DceRpcCoPktBindAckDefResult::Acceptance {
                continue;
            }
            if ack_context.syntax != ndr_syntax.syntax_id() {
                log::debug!(
                    "BindAck accepted syntax {} for context {indx}, but {ndr_syntax:?} was offered; ignoring it",
                    ack_context.syntax
                );
                continue;
            }
            accepted.push((indx as u16, ndr_syntax));
        }

        match accepted.first() {
            Some(&(context_id, syntax)) => {
                log::debug!("Selected context ID {context_id} with {syntax:?}");
                Ok((context_id, syntax))
            }
            None => Err(BindError::NoSyntaxAccepted { results }),
        }
    }

    pub const PACKED_DREP: u32 = 0x10;

    /// Parses a received PDU and checks what every reply needs: the packed
    /// DREP this crate encodes ([C706] 14.1), a single fragment
    /// ([C706] 12.6.3.1), and the `call_id` of the request it answers
    /// ([C706] 12.6.3.1).
    ///
    /// [C706]: https://pubs.opengroup.org/onlinepubs/9629399/chap12.htm
    fn _parse_reply(data: &[u8], call_id: u32) -> Result<DceRpcCoResponsePkt, SmbRpcError> {
        let reply = DceRpcCoResponsePkt::try_from(data).map_err(SmbRpcError::ParsePdu)?;

        if reply.call_id() != call_id {
            return Err(InvalidPdu::CallIdMismatch {
                expected: call_id,
                actual: reply.call_id(),
            }
            .into());
        }

        if reply.packed_drep() != Self::PACKED_DREP {
            return Err(InvalidPdu::UnsupportedPackedDrep {
                drep: reply.packed_drep(),
            }
            .into());
        }

        let flags = reply.pfc_flags();
        if !flags.first_frag() || !flags.last_frag() {
            return Err(InvalidPdu::FragmentedResponse {
                first_frag: flags.first_frag(),
                last_frag: flags.last_frag(),
            }
            .into());
        }

        Ok(reply)
    }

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
        .try_into()
        .map_err(SmbRpcError::EncodePdu)?;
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
                ReceiveOptions::default().with_allow_async(true),
            )
            .await?;
        let written = write_result.message.content.to_write()?.count;
        if written != exp_write_size {
            return Err(SmbRpcError::IncompleteWrite {
                written,
                expected: exp_write_size,
            }
            .into());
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
                ReceiveOptions::default().with_allow_async(true),
            )
            .await?;
        let content = read_result.message.content.to_read()?;
        Ok(Self::_parse_reply(content.buffer.as_ref(), call_id)?)
    }

    pub fn pipe(&self) -> &Pipe {
        &self.pipe
    }
}

impl BoundRpcConnection for PipeRpcConnection {
    fn syntax(&self) -> NdrSyntax {
        self.syntax
    }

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
        let call_id = self.next_call_id;
        let req = DceRpcCoRequestPkt::new(
            req,
            call_id,
            DceRpcCoPktFlags::new()
                .with_first_frag(true)
                .with_last_frag(true),
            Self::PACKED_DREP, // Packed DREP
        );
        self.next_call_id += 1;

        let req_data: Vec<u8> = req.try_into().map_err(SmbRpcError::EncodePdu)?;

        let res = self
            .pipe
            .handle
            .fsctl_with_options(
                PipeTransceiveRequest::from(IoctlBuffer::from(req_data)),
                self.server_max_xmit_frag as u32,
            )
            .await
            .map_err(|e| SmbRpcError::Transport(Box::new(e)))?;

        let response = match Self::_parse_reply(res.as_ref(), call_id)?.into_content() {
            DcRpcCoPktResponseContent::Response(dc_rpc_co_pkt_response) => dc_rpc_co_pkt_response,
            content => {
                return Err(InvalidPdu::UnexpectedType {
                    expected: DceRpcCoPktResponseType::Response,
                    actual: content.get_type(),
                }
                .into());
            }
        };

        if response.context_id != self.context_id {
            return Err(InvalidPdu::ContextIdMismatch {
                expected: self.context_id,
                actual: response.context_id,
            }
            .into());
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
mod tests {
    use super::{
        BindError, DcRpcCoPktBindAck, DcRpcCoPktBindAckReason, DcRpcCoPktBindAckResult,
        DcRpcCoPktResponse, DceRpcCoPktBindAckDefResult, DceRpcCoPktFlags, DceRpcCoResponsePkt,
        DceRpcSyntaxId, InvalidPdu, NdrSyntax, NdrSyntaxes, OfferedSyntax, PipeRpcConnection,
        SmbRpcError, SyntaxResult,
    };
    use DcRpcCoPktBindAckReason::*;
    use DceRpcCoPktBindAckDefResult::*;

    const NDR64: NdrSyntax = NdrSyntax::Ndr64;
    const NDR20: NdrSyntax = NdrSyntax::Ndr20;

    fn rejected() -> DcRpcCoPktBindAckResult {
        DcRpcCoPktBindAckResult {
            result: ProviderRejection,
            reason: ProposedTransferSyntaxesNotSupported,
            syntax: DceRpcSyntaxId::ZERO,
        }
    }

    fn accepted(syntax: NdrSyntax) -> DcRpcCoPktBindAckResult {
        DcRpcCoPktBindAckResult {
            result: Acceptance,
            reason: NotSpecified,
            syntax: syntax.syntax_id(),
        }
    }

    /// The bind time feature negotiation result: `reason` holds the
    /// response bitmask, here 0x3.
    fn btfn_ack() -> DcRpcCoPktBindAckResult {
        DcRpcCoPktBindAckResult {
            result: NegotiateAck,
            reason: LocalLimitExceeded,
            syntax: DceRpcSyntaxId::ZERO,
        }
    }

    /// The error entry of an NDR context that `rejected()` answered.
    fn rejected_result(syntax: NdrSyntax) -> SyntaxResult {
        SyntaxResult {
            syntax,
            result: ProviderRejection,
            reason: ProposedTransferSyntaxesNotSupported,
            echoed: DceRpcSyntaxId::ZERO,
        }
    }

    fn check(
        offered: NdrSyntaxes,
        results: Vec<DcRpcCoPktBindAckResult>,
    ) -> Result<(u16, NdrSyntax), BindError> {
        let bind_ack = DcRpcCoPktBindAck {
            max_xmit_frag: 4280,
            max_recv_frag: 4280,
            assoc_group_id: 0x1234,
            port_spec: "\\PIPE\\srvsvc\0".into(),
            results,
        };
        let offered = PipeRpcConnection::offered_syntaxes(offered);
        PipeRpcConnection::check_bind_results(&bind_ack, &offered)
    }

    /// A reply answers the request with the same `call_id`.
    #[test]
    fn test_parse_reply_checks_call_id() {
        let reply: Vec<u8> = DceRpcCoResponsePkt::new(
            DcRpcCoPktResponse {
                context_id: 0,
                cancel_count: 0,
                stub_data: vec![1, 2, 3],
            }
            .into(),
            7,
            DceRpcCoPktFlags::new()
                .with_first_frag(true)
                .with_last_frag(true),
            PipeRpcConnection::PACKED_DREP,
        )
        .try_into()
        .unwrap();

        assert!(PipeRpcConnection::_parse_reply(&reply, 7).is_ok());
        let result = PipeRpcConnection::_parse_reply(&reply, 8);
        assert!(
            matches!(
                result,
                Err(SmbRpcError::InvalidPdu(InvalidPdu::CallIdMismatch {
                    expected: 8,
                    actual: 7
                }))
            ),
            "expected CallIdMismatch, got {result:?}"
        );
    }

    #[test]
    fn test_offered_syntaxes() {
        use OfferedSyntax::*;
        let cases = [
            (
                NdrSyntaxes::all(),
                vec![Ndr(NDR64), Ndr(NDR20), BindTimeNegotiation],
            ),
            (NdrSyntaxes::NDR20, vec![Ndr(NDR20), BindTimeNegotiation]),
            (NdrSyntaxes::NDR64, vec![Ndr(NDR64), BindTimeNegotiation]),
        ];
        for (syntaxes, expected) in cases {
            assert_eq!(
                PipeRpcConnection::offered_syntaxes(syntaxes),
                expected,
                "{syntaxes:?}"
            );
        }
    }

    #[test]
    fn test_check_bind_results_selects_context() {
        let all = NdrSyntaxes::all();
        let cases = [
            (
                "only NDR64 accepted",
                all,
                vec![accepted(NDR64), rejected(), btfn_ack()],
                (0, NDR64),
            ),
            (
                "only NDR20 accepted (Samba)",
                all,
                vec![rejected(), accepted(NDR20), btfn_ack()],
                (1, NDR20),
            ),
            (
                "both accepted",
                all,
                vec![accepted(NDR64), accepted(NDR20), btfn_ack()],
                (0, NDR64),
            ),
            (
                "NDR64 accepted with a different echoed syntax",
                all,
                vec![accepted(NDR20), accepted(NDR20), btfn_ack()],
                (1, NDR20),
            ),
            (
                "only NDR20 offered",
                NdrSyntaxes::NDR20,
                vec![accepted(NDR20), btfn_ack()],
                (0, NDR20),
            ),
        ];
        for (name, offered, results, expected) in cases {
            assert_eq!(check(offered, results), Ok(expected), "{name}");
        }
    }

    #[test]
    fn test_check_bind_results_fails() {
        let all = NdrSyntaxes::all();
        let cases = [
            (
                "neither accepted",
                all,
                vec![rejected(), rejected(), btfn_ack()],
                BindError::NoSyntaxAccepted {
                    results: vec![rejected_result(NDR64), rejected_result(NDR20)],
                },
            ),
            (
                "result count mismatch",
                all,
                vec![accepted(NDR64), btfn_ack()],
                BindError::ResultCountMismatch {
                    offered: 3,
                    results: 2,
                },
            ),
            (
                "only accepted entry echoes another syntax",
                all,
                vec![
                    DcRpcCoPktBindAckResult {
                        syntax: DceRpcSyntaxId::ZERO,
                        ..accepted(NDR64)
                    },
                    rejected(),
                    btfn_ack(),
                ],
                BindError::NoSyntaxAccepted {
                    results: vec![
                        SyntaxResult {
                            syntax: NDR64,
                            result: Acceptance,
                            reason: NotSpecified,
                            echoed: DceRpcSyntaxId::ZERO,
                        },
                        rejected_result(NDR20),
                    ],
                },
            ),
            (
                "only NDR20 offered, and rejected",
                NdrSyntaxes::NDR20,
                vec![rejected(), btfn_ack()],
                BindError::NoSyntaxAccepted {
                    results: vec![rejected_result(NDR20)],
                },
            ),
            (
                "only NDR20 offered, server answers for three contexts",
                NdrSyntaxes::NDR20,
                vec![accepted(NDR64), accepted(NDR20), btfn_ack()],
                BindError::ResultCountMismatch {
                    offered: 2,
                    results: 3,
                },
            ),
        ];
        for (name, offered, results, expected) in cases {
            assert_eq!(check(offered, results), Err(expected), "{name}");
        }
    }
}
