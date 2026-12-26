# smb-dtyp-derive

Part of the [`smb-rs`](https://github.com/afiffon/smb-rs) project, and used by its [`smb`](https://crates.io/crates/smb) crate.

Procedural macros for the `smb-dtyp` crate, shared by the other `smb-rs` crates. Use them through
[`smb-dtyp`](https://crates.io/crates/smb-dtyp), which re-exports them.

- `#[mbitfield]`: defines a bitfield struct that can be read and written with `binrw`.
