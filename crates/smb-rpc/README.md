# smb-rpc

Part of the [`smb-rs`](https://github.com/afiffon/smb-rs) project, and used by its [`smb`](https://crates.io/crates/smb) crate.

An implementation of DCE/RPC
([MS-RPCE](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/290c38b1-92fe-4229-91e6-4fc376610c15)),
which SMB carries over named pipes:

- RPC messages, such as bind, request, and response.
- The NDR20 and NDR64 encodings, with derive macros for your own types.
- The Server Service (`srvsvc`) call that lists the shares on a server, `NetrShareEnum`.

Interfaces are written by hand, not generated from IDL files.
