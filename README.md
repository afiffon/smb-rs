# smb-rs: an SMB2 & SMB3 client in Rust

[![Build](https://github.com/afiffon/smb-rs/actions/workflows/build.yml/badge.svg)](https://github.com/afiffon/smb-rs/actions/workflows/build.yml)
[![Crates.io](https://img.shields.io/crates/v/smb)](https://crates.io/crates/smb)
[![docs.rs](https://img.shields.io/docsrs/smb/latest?link=https%3A%2F%2Fdocs.rs%2Fsmb%2Flatest%2Fsmb%2Findex.html)](https://docs.rs/smb/latest/smb/index.html)

[`smb-rs`](https://github.com/afiffon/smb-rs) is a pure-Rust client for
[SMB2 and SMB3](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/5606ad47-5ee0-437a-817e-70c366052962),
the protocol behind Windows file sharing. It implements the protocol itself instead of binding to a C library such as
libsmb2 or Samba, and has no _direct_ dependencies on C libraries.

Use it as a library, through the [`smb`](https://crates.io/crates/smb) crate, or from the command line, with
[`smb-cli`](https://github.com/afiffon/smb-rs/tree/main/smb-cli).

## Features

- All SMB 2.x and 3.x dialects.
- Async (`tokio`), multi-threaded, or single-threaded.
- Signing, encryption, and compression.
- NTLM and Kerberos authentication, using Windows' own SSPI, or [`sspi`](https://crates.io/crates/sspi) anywhere.
- On Windows, logging on as the current user or computer account, without a password.
- Transport over TCP (port 445), NetBIOS (139), and QUIC (443).
- Message parsing in safe Rust, using [`binrw`](https://crates.io/crates/binrw).
- Runs on Windows, Linux, and macOS.

Some of these are behind [feature flags](https://docs.rs/smb/latest/smb/index.html#feature-flags).
For what's next, see the [roadmap](https://github.com/users/afiffon/projects/2).

## Using the crate

```sh
cargo add smb
cargo add tokio --features macros,rt-multi-thread
```

Connect to a share, then open and read a file:

```rust,no_run
use smb::{Client, ClientConfig, FileAccessMask, FileCreateArgs, ReadAt, UncPath};
use std::str::FromStr;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = Client::new(ClientConfig::default());

    // Connect to a share.
    let share = UncPath::from_str(r"\\server\share")?;
    client.share_connect(&share, "username", "password".to_string()).await?;

    // Open an existing file for reading.
    let args = FileCreateArgs::make_open_existing(FileAccessMask::new().with_generic_read(true));
    let file = client.create_file(&share.with_path("file.txt"), &args).await?.unwrap_file();

    // Read up to 1024 bytes from the start of the file.
    let mut data = [0u8; 1024];
    let bytes_read = file.read_at(&mut data, 0).await?;
    println!("Read {bytes_read} bytes");

    file.close().await?;
    Ok(())
}
```

See [docs.rs](https://docs.rs/smb/latest/smb/index.html) for the full guide and API reference.

## Using the CLI

From a clone of this repository:

```sh
cargo run -- --help
```

See the [`smb-cli` README](https://github.com/afiffon/smb-rs/tree/main/smb-cli) for examples.

## Crates

Most users only need `smb`, which re-exports the types they need from the others.

| Crate | Contents |
| --- | --- |
| [`smb`](https://github.com/afiffon/smb-rs/tree/main/crates/smb) | The SMB client |
| [`smb-transport`](https://github.com/afiffon/smb-rs/tree/main/crates/smb-transport) | Transports: TCP, NetBIOS, QUIC |
| [`smb-msg`](https://github.com/afiffon/smb-rs/tree/main/crates/smb-msg) | SMB2 and SMB3 messages (MS-SMB2) |
| [`smb-fscc`](https://github.com/afiffon/smb-rs/tree/main/crates/smb-fscc) | File system structures (MS-FSCC) |
| [`smb-dtyp`](https://github.com/afiffon/smb-rs/tree/main/crates/smb-dtyp) | Common Windows data types (MS-DTYP) |
| [`smb-rpc`](https://github.com/afiffon/smb-rs/tree/main/crates/smb-rpc) | RPC over SMB named pipes (MS-RPCE) |

`smb-msg-derive`, `smb-dtyp-derive`, `smb-rpc-derive`, and `smb-tests` support these crates internally.

## Development

- Rust 1.93 or later is required; nightly is recommended, since CI lints with it.
- Install the pre-commit hooks, which format and lint your changes: `pip install pre-commit && pre-commit install`.
- Run the tests before you open a pull request. The integration tests need a Samba server; see
  [their README](https://github.com/afiffon/smb-rs/blob/main/crates/smb/tests/README.md).
- To learn how the code is organized, start with the
  [project overview](https://github.com/afiffon/smb-rs/blob/main/docs/architecture/overview.md) and the
  [coding conventions](https://github.com/afiffon/smb-rs/blob/main/docs/conventions.md).
