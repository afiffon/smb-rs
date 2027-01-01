//! Errors of the RPC layer.
//!
//! [`SmbRpcError`] is the error of every RPC operation: binding, sending a
//! call, and checking what an interface returned. The checks on a received
//! PDU, on a bind, and on the stub data an interface decoded each have their
//! own sub-enum: [`InvalidPdu`], [`BindError`] and [`InvalidResponseData`].
//!
//! Spec references: [C706] is the DCE 1.1 RPC specification, [MS-RPCE] is
//! Microsoft's extension of it, and [MS-SRVS] defines the `srvsvc`
//! interface.
//!
//! [C706]: https://pubs.opengroup.org/onlinepubs/9629399/chap12.htm
//! [MS-RPCE]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/290c38b1-92fe-4229-91e6-4fc376610c15
//! [MS-SRVS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-srvs/accf23b0-0f57-441c-9185-43041f1b0ee9

use std::fmt;

use crate::{
    interface::ShareInfoLevel,
    ndr::NdrSyntax,
    pdu::{
        DcRpcCoPktBindAckReason, DceRpcCoPktBindAckDefResult, DceRpcCoPktBindRejectReason,
        DceRpcCoPktResponseType, DceRpcSyntaxId, DceRpcVersion,
    },
};

/// An error of an RPC operation.
#[derive(thiserror::Error, Debug)]
pub enum SmbRpcError {
    /// The transport under the RPC connection failed to send a PDU or to
    /// receive the reply, for example because the SMB connection is gone.
    /// The source is the transport's own error.
    #[error("RPC transport failed: {0}")]
    Transport(#[source] Box<dyn std::error::Error + Send + Sync>),

    /// The transport accepted fewer bytes of a PDU than it was given, so the
    /// server did not get the whole PDU.
    #[error("Wrote {written} of {expected} bytes of the RPC PDU")]
    IncompleteWrite {
        /// The number of bytes the transport reported as written.
        written: u32,
        /// The size of the PDU.
        expected: u32,
    },

    /// A PDU to send could not be encoded.
    #[error("Failed to encode the RPC PDU: {0}")]
    EncodePdu(#[source] binrw::Error),

    /// A received PDU could not be decoded: it is truncated, malformed, or of
    /// a type this crate does not read, such as a Fault PDU (C706 12.6.4.7).
    #[error("Failed to parse the RPC PDU: {0}")]
    ParsePdu(#[source] binrw::Error),

    /// The stub data of a call could not be encoded in the bound transfer
    /// syntax, for example a count that does not fit in 32 bits in NDR20.
    #[error("Failed to encode the RPC request stub: {0}")]
    EncodeStub(#[source] binrw::Error),

    /// The stub data of a response could not be decoded in the bound
    /// transfer syntax.
    #[error("Failed to parse the RPC response stub: {0}")]
    ParseStub(#[source] binrw::Error),

    /// A received PDU decoded, but is not what the call expects.
    #[error("Invalid RPC PDU: {0}")]
    InvalidPdu(#[from] InvalidPdu),

    /// The server did not bind any of the offered presentation contexts.
    #[error("RPC bind failed: {0}")]
    Bind(#[from] BindError),

    /// The response stub decoded, but its values are inconsistent.
    #[error("Invalid RPC response data: {0}")]
    InvalidResponseData(#[from] InvalidResponseData),
}

/// A received connection-oriented PDU that decoded, but that the call cannot
/// use.
#[derive(thiserror::Error, Debug, PartialEq, Eq)]
pub enum InvalidPdu {
    /// The PDU type is not the one the call waits for: a bind expects a
    /// BindAck or a BindNak (C706 12.6.4.3, 12.6.4.4), and a request expects
    /// a Response (C706 12.6.4.10).
    #[error("Expected a {expected:?} PDU, got a {actual:?} PDU")]
    UnexpectedType {
        /// The PDU type the call waits for.
        expected: DceRpcCoPktResponseType,
        /// The PDU type received.
        actual: DceRpcCoPktResponseType,
    },

    /// The data representation of the PDU is not the only one supported,
    /// `0x10`: little-endian integers and floating point, ASCII characters,
    /// IEEE floating point (C706 14.1). MS-RPCE 2.2.5 requires `0x10` for
    /// NDR64.
    #[error("Unsupported packed DREP {drep:#x}, expected 0x10")]
    UnsupportedPackedDrep {
        /// The packed DREP of the PDU.
        drep: u32,
    },

    /// The PDU is one fragment of a larger one: its first-frag or last-frag
    /// flag is clear (C706 12.6.3.1). Reassembly is not supported.
    #[error(
        "Fragmented RPC responses are not supported (first_frag {first_frag}, last_frag {last_frag})"
    )]
    FragmentedResponse {
        /// The PFC_FIRST_FRAG flag of the PDU.
        first_frag: bool,
        /// The PFC_LAST_FRAG flag of the PDU.
        last_frag: bool,
    },

    /// The Response carries a presentation context ID other than the one the
    /// request was sent on (C706 12.6.4.10).
    #[error("Response context ID {actual} does not match the bound context ID {expected}")]
    ContextIdMismatch {
        /// The context ID that was bound and used in the request.
        expected: u16,
        /// The context ID in the Response.
        actual: u16,
    },

    /// The reply carries a `call_id` other than the request's: a reply
    /// belongs to the call with the same `call_id` (C706 12.6.3.1).
    #[error("Reply call ID {actual} does not match the request call ID {expected}")]
    CallIdMismatch {
        /// The call ID of the request.
        expected: u32,
        /// The call ID in the reply.
        actual: u32,
    },
}

/// A bind that the server refused, or whose BindAck selects no usable
/// presentation context.
#[derive(thiserror::Error, Debug, PartialEq, Eq)]
pub enum BindError {
    /// The server rejected the association with a BindNak (C706 12.6.4.4).
    #[error("The server rejected the bind with {reason:?} (supported versions: {protocols:?})")]
    Nak {
        /// `provider_reject_reason`: why the server rejected the bind.
        reason: DceRpcCoPktBindRejectReason,
        /// The protocol versions the server supports.
        protocols: Vec<DceRpcVersion>,
    },

    /// The BindAck has a different number of results than the bind offered
    /// presentation contexts. C706 12.6.3.1 and MS-RPCE 3.3.1.5.6 require
    /// one result per offered context, in order.
    #[error("The BindAck has {results} results for {offered} offered contexts")]
    ResultCountMismatch {
        /// The number of presentation contexts in the bind.
        offered: usize,
        /// The number of results in the BindAck.
        results: usize,
    },

    /// The BindAck accepted none of the offered NDR transfer syntaxes
    /// (MS-RPCE 3.3.1.5.6). A result counts as accepted only if it is
    /// `Acceptance` and echoes the offered syntax.
    #[error(
        "The server accepted none of the offered NDR transfer syntaxes: {}",
        SyntaxResults(results)
    )]
    NoSyntaxAccepted {
        /// The server's answer for each offered NDR syntax, in offer order.
        results: Vec<SyntaxResult>,
    },
}

/// The server's answer to one offered NDR transfer syntax, from a BindAck
/// result (C706 12.6.3.1, `p_result_t`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntaxResult {
    /// The offered transfer syntax.
    pub syntax: NdrSyntax,
    /// Whether the server accepted the context.
    pub result: DceRpcCoPktBindAckDefResult,
    /// Why the server rejected the context.
    pub reason: DcRpcCoPktBindAckReason,
    /// The transfer syntax the server echoed in the result.
    pub echoed: DceRpcSyntaxId,
}

impl fmt::Display for SyntaxResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {:?}/{:?}", self.syntax, self.result, self.reason)?;
        if self.result == DceRpcCoPktBindAckDefResult::Acceptance
            && self.echoed != self.syntax.syntax_id()
        {
            write!(f, " (echoed another syntax)")?;
        }
        Ok(())
    }
}

/// Displays a list of [`SyntaxResult`]s, separated by commas.
struct SyntaxResults<'a>(&'a [SyntaxResult]);

impl fmt::Display for SyntaxResults<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, result) in self.0.iter().enumerate() {
            if i > 0 {
                write!(f, ", ")?;
            }
            write!(f, "{result}")?;
        }
        Ok(())
    }
}

/// Stub data that an interface decoded, but whose values contradict each
/// other or the request.
#[derive(thiserror::Error, Debug, PartialEq, Eq)]
pub enum InvalidResponseData {
    /// The `Level` of a NetrShareEnum `SHARE_ENUM_STRUCT` differs from the
    /// arm of its `SHARE_ENUM_UNION`, which `[switch_is(Level)]` selects
    /// (MS-SRVS 2.2.4.38).
    #[error("SHARE_ENUM_STRUCT level {level:?} does not match its union arm {union_level:?}")]
    ShareInfoLevelMismatch {
        /// The `Level` field.
        level: ShareInfoLevel,
        /// The level of the union arm.
        union_level: ShareInfoLevel,
    },

    /// NetrShareEnum returned another info level than the one requested
    /// (MS-SRVS NetrShareEnum, opnum 15).
    #[error("NetrShareEnum returned info level {returned:?}, but {requested:?} was requested")]
    UnexpectedShareInfoLevel {
        /// The level of the request.
        requested: ShareInfoLevel,
        /// The level of the response.
        returned: ShareInfoLevel,
    },

    /// The `SHARE_ENUM_UNION` arm of a NetrShareEnum response is a null
    /// container pointer (MS-SRVS 2.2.4.38).
    #[error("NetrShareEnum returned a null info level {level:?} container")]
    NullShareInfoContainer {
        /// The level of the container.
        level: ShareInfoLevel,
    },

    /// The `EntriesRead` of a NetrShareEnum share info container differs
    /// from the number of entries in its `Buffer`, which `[size_is]` ties to
    /// it (MS-SRVS 2.2.4.33). A null `Buffer` has no entries.
    #[error("EntriesRead is {entries_read}, but the buffer holds {decoded} entries")]
    EntriesReadMismatch {
        /// The `EntriesRead` field.
        entries_read: u32,
        /// The number of entries decoded from `Buffer`.
        decoded: usize,
    },

    /// NetrShareEnum returned a non-zero WERROR (MS-SRVS NetrShareEnum,
    /// opnum 15; MS-ERREF 2.2). ERROR_MORE_DATA (234) is an error too: the
    /// reply holds only part of the list, and resuming is not supported.
    #[error("NetrShareEnum failed with WERROR {status:#x}")]
    ShareEnumFailed {
        /// The WERROR the server returned.
        status: u32,
    },
}
