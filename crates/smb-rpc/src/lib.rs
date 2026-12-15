//! MS-RPCE (DCE/RPC) types for RPC over SMB.
//!
//! In an optimal world, this file would have been generated
//! from IDLs.

// Lets `#[derive(Ndr)]` refer to `::smb_rpc` from inside this crate too.
extern crate self as smb_rpc;

mod error;
pub mod interface;
pub mod ndr;
pub mod pdu;

pub use error::*;

type Result<T> = std::result::Result<T, SmbRpcError>;
