# smb-dtyp

Part of the [`smb-rs`](https://github.com/afiffon/smb-rs) project, and used by its [`smb`](https://crates.io/crates/smb) crate.

Common Windows data types from
[MS-DTYP](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/cca27429-5689-4a16-b2b4-9325d93e4ba2),
shared by protocols such as SMB and RPC: GUIDs, SIDs, access masks, ACLs, and security descriptors.

It also has the `binrw` helpers that the other `smb-rs` crates use. Types that belong to one protocol are in that
protocol's crate, such as `smb-msg` or `smb-rpc`.
