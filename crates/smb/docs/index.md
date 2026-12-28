# smb

`smb` is a pure-Rust client for the SMB2 and SMB3 protocols, and the main crate of the
[`smb-rs`](https://github.com/afiffon/smb-rs) project.

## Basic usage

[`Client`] is the main entry point: it connects to servers, authenticates, and opens files.

```rust,no_run
use smb::{Client, ClientConfig, UncPath, FileCreateArgs, FileAccessMask};
use std::str::FromStr;
# #[cfg(not(feature = "async"))] fn main() {}

# #[cfg(feature = "async")]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Create the client
    let client = Client::new(ClientConfig::default());

    // Connect to a share
    let target_path = UncPath::from_str(r"\\server\share").unwrap();
    client.share_connect(&target_path, "username", "password".to_string()).await?;

    // Open a file on the server
    let file_to_open = target_path.with_path("file.txt");
    let file_open_args = FileCreateArgs::make_open_existing(FileAccessMask::new().with_generic_read(true));
    let file = client.create_file(&file_to_open, &file_open_args).await?;
    // Now use `file`, and close it when you are done.
    Ok(())
}
```

### Configuration

Start from [`ClientConfig::default()`](ClientConfig::default) and change settings with the `with_*` and `set_*`
methods. Read them back with getters of the same name:

```rust
use smb::ClientConfig;

let mut config = ClientConfig::default().with_dfs(false);
config.connection_mut().set_compression(true);
assert!(config.connection().compression());
```

### Resources

A path can lead to a file, a directory, or a named pipe, so [`Client::create_file`] returns a [`Resource`]: an enum of
the three. Match on it to find out what you opened. (Printers are not supported.)

```rust,no_run
# use smb::*;
# #[cfg(not(feature = "async"))] fn main() {}
# #[tokio::main]
# #[cfg(feature = "async")]
# async fn main() -> Result<()> {
# let client = Client::default();
# let mut file = client.create_file(&UncPath::new("")?, &FileCreateArgs::default()).await?;
match &file {
    Resource::File(file) => {
        // We have a file
    }
    Resource::Directory(dir) => {
        // We have a directory
    }
    Resource::Pipe(pipe) => {
        // We have a pipe
    }
}
// If you know what to expect, use a method such as `.unwrap_file()`,
// which panics if the resource is of another type.
# Ok(())}
```

### Reading and writing

Read or write a block of data at any offset. Both methods return the number of bytes processed, which may be less
than you asked for:

```rust,no_run
# use smb::*;
# #[cfg(not(feature = "async"))] fn main() {}
# #[cfg(feature = "async")]
# #[tokio::main]
# async fn main() -> Result<()> {
# let client = Client::default();
# let mut file = client.create_file(&UncPath::new("")?, &FileCreateArgs::default()).await?;
let file: File = file.unwrap_file();

let mut data: [u8; 1024] = [0; 1024];
file.read_at(&mut data, 0).await?;
file.write_at(&data, 0).await?;
# Ok(())}
```

Close the file when you are done:

```rust,no_run
# use smb::*;
# #[cfg(not(feature = "async"))] fn main() {}
# #[cfg(feature = "async")]
# #[tokio::main]
# async fn main() -> Result<()> {
# let client = Client::default();
# let mut file = client.create_file(&UncPath::new("")?, &FileCreateArgs::default()).await?;
# let file: File = file.unwrap_file();
file.close().await?;
# Ok(())}
```

## Feature flags

Enable exactly one threading model: `async` (default), `multi_threaded`, or `single_threaded`.
See [Threading models](docs::threading_models).

The other features work with every threading model, unless noted otherwise:

| Feature | Default | What it adds |
| --- | --- | --- |
| **`sign`** | Yes | All the signing algorithms below |
| `sign_hmac` | Yes | HMAC-SHA256 |
| `sign_cmac` | Yes | AES-128-CMAC |
| `sign_gmac` | Yes | AES-128-GMAC |
| **`encrypt`** | Yes | All the encryption algorithms below |
| `encrypt_aes128ccm` | Yes | AES-128-CCM |
| `encrypt_aes128gcm` | Yes | AES-128-GCM |
| `encrypt_aes256ccm` | Yes | AES-256-CCM |
| `encrypt_aes256gcm` | Yes | AES-256-GCM |
| **`compress`** | Yes | All the compression algorithms below |
| `compress_lz4` | Yes | LZ4 |
| `compress_pattern_v1` | Yes | Pattern_V1, for decompression only |
| `netbios-transport` | Yes | SMB over NetBIOS (port 139) |
| `quic` | No | SMB over QUIC (port 443); `async` only |
| `kerberos` | No | Kerberos authentication with `sspi-rs`. Windows' own SSPI doesn't need it |
| `sspi-rs` | No | On Windows, `sspi-rs` instead of Windows' own SSPI for user names and passwords; see [Authentication](#authentication) |
| `posix` | No | SMB3 POSIX extensions |
| `std-fs-impls` | Yes | Copying to and from local files (`std::fs::File` or `tokio::fs::File`) |
| `minimal-security-checks` | No | Dropping the connection only when MS-SMB2 requires it; see [Security violations](#security-violations) |

The LZNT1, LZ77, and LZ77+Huffman compression algorithms are not supported. The `rdma` feature is experimental, and
[does not build at the moment](https://github.com/afiffon/smb-rs/blob/main/crates/smb-transport/README.rdma.md).

### Authentication

<!-- markdownlint-disable reference-links-images -->
[`Client::share_connect`][crate::Client::share_connect] takes a user name and a password, and
[`Client::share_connect_with`][crate::Client::share_connect_with] any [`Credentials`][crate::Credentials].

On Windows, a user name and a password log on through Windows' own SSPI, with NTLM or Kerberos. Other systems use the
[`sspi`](https://crates.io/crates/sspi) crate (`sspi-rs`), and so does Windows:

* For a guest (`/GUEST`), and for an NT hash instead of a password, which Windows' SSPI doesn't support.
* With the `sspi-rs` feature, for all user names and passwords. Any crate in your build that enables it does so for all of
  them. Unlike Windows' SSPI, `sspi-rs` uses
  [`ConnectionConfig::client_name`][crate::ConnectionConfig::client_name] and `SSPI_KDC_URL`, and needs the `kerberos`
  feature for Kerberos.

`Credentials::windows`, which exists only on Windows, logs on without a password, always through Windows' own SSPI:

| `WindowsIdentity` | Logs on as |
| --- | --- |
| `CurrentUser` | The user who runs the process, or the client that the calling thread impersonates |
| `LocalMachine` | The computer account. Only for LocalSystem, or another process with `SeTcbPrivilege` |
| `LogonSession(luid)` | The user of another logon session. Needs `SeTcbPrivilege` too |

```rust,no_run
# #[cfg(not(all(windows, feature = "async")))] fn main() {}
# #[cfg(all(windows, feature = "async"))]
# #[tokio::main]
# async fn main() -> smb::Result<()> {
# let client = smb::Client::default();
# let share = smb::UncPath::new("server")?.with_share("share")?;
let me = smb::Credentials::windows(smb::WindowsIdentity::CurrentUser)?;
client.share_connect_with(&share, me).await?;
# Ok(())}
```

Use one client per identity: a client reuses its connections and shares, whatever the credentials are.
<!-- markdownlint-enable reference-links-images -->

### Security violations

<!-- markdownlint-disable reference-links-images -->
By default, the client drops the connection whenever the server breaks a signing or
encryption rule, such as an unsigned message on a session that requires signing.
The request that saw it, every pending request, and every later call on the connection
fail with [`Error::SecurityViolation`][crate::Error::SecurityViolation].

The non-default `minimal-security-checks` feature enforces only what MS-SMB2 requires:
it drops the connection on the encrypted-message failures of MS-SMB2 3.2.5.1.1.1, and
otherwise discards the offending message and fails only the request it answers
(MS-SMB2 3.2.5.1.3). See [`SecurityViolation`][crate::SecurityViolation].
<!-- markdownlint-enable reference-links-images -->

## Learn more
<!-- markdownlint-disable reference-links-images -->
* [Threading models][docs::threading_models]: choose between async, multi-threaded, and single-threaded.
* [Parallel operations][docs::parallelize]: get the most out of your network.
<!-- markdownlint-enable reference-links-images -->
