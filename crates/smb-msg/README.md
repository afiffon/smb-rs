# smb-msg

Part of the [`smb-rs`](https://github.com/afiffon/smb-rs) project, and used by its [`smb`](https://crates.io/crates/smb) crate.

The SMB2 and SMB3 messages from
[MS-SMB2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/5606ad47-5ee0-437a-817e-70c366052962):
headers, requests, and responses, as structs that can be read and written with `binrw`. It also covers a few related
structures, such as DFS referrals.

To connect to a server, use the `smb` crate. Use this one to build your own SMB tools.

## Features

Choose the side of the protocol you implement:

- `client`: write requests and read responses.
- `server`: read requests and write responses.
- `both` (default): read and write everything.

## Documentation

Structs and fields are named after their counterparts in MS-SMB2, so you can read the two side by side.
Most of the documentation is AI-assisted and based on that specification. If they disagree, trust the specification.

Types shared with other protocols are in [`smb-dtyp`](https://crates.io/crates/smb-dtyp), and file system structures are
in [`smb-fscc`](https://crates.io/crates/smb-fscc).
