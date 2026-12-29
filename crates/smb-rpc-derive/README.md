# smb-rpc-derive

Part of the [`smb-rs`](https://github.com/afiffon/smb-rs) project, and used by its [`smb`](https://crates.io/crates/smb) crate.

Derive macros for the `smb-rpc` crate. Use them through [`smb-rpc`](https://crates.io/crates/smb-rpc), which re-exports
them.

- `#[derive(Ndr)]`: encodes and decodes a structure or a union.
- `#[derive(NdrParams)]`: encodes and decodes the parameters of a call.
