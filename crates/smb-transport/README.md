# smb-transport

Part of the [`smb-rs`](https://github.com/afiffon/smb-rs) project, and used by its [`smb`](https://crates.io/crates/smb) crate.

The network transports that carry SMB messages:

| Transport | Port | Feature | Notes |
| --- | --- | --- | --- |
| TCP | 445 | - | Always available |
| NetBIOS over TCP | 139 | `netbios-transport` (default) | For older servers |
| QUIC | 443 | `quic` | Async only |
| RDMA | 445 | `rdma` | Async only; [does not build at the moment](https://github.com/afiffon/smb-rs/blob/main/crates/smb-transport/README.rdma.md) |

The crate is async by default. For blocking I/O, turn off the default features and enable `is_sync`.
To add your own transport, implement the `SmbTransport` trait.
