//! MS-RPCE (DCE/RPC) types for RPC over SMB.
//!
//! In an optimal world, this file would have been generated
//! from IDLs.

pub mod interface;
pub mod ndr;
pub mod ndr64;
pub mod pdu;

#[derive(thiserror::Error, Debug)]
pub enum SmbRpcError {
    #[error("Send/Receive provider error: {0}")]
    SendReceiveError(String),

    #[error("Invalid response data: {0}")]
    InvalidResponseData(&'static str),

    #[error("RPC procedure returned status {0:#010x}")]
    RemoteProcedureStatus(u32),

    #[error("RPC response call ID {actual} does not match request call ID {expected}")]
    UnexpectedCallId { expected: u32, actual: u32 },

    #[error("Failed to parse response data: {0}")]
    FailedToParseRpcResponse(binrw::Error),
}

type Result<T> = std::result::Result<T, SmbRpcError>;
