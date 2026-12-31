# Integration tests

## Running the tests

The tests run against a Samba server in a container, which accepts NTLM,
Kerberos and guests. From the repository root:

```bash
docker compose up -d --build --wait tests
cargo test -p smb
```

> [!IMPORTANT]
> The server uses ports 445 and 139 by default, so make sure they are available on
> your machine. On many Windows machines, the system already uses them.
> To use others, set `SMB_TESTS_PORT` and `SMB_TESTS_NETBIOS_PORT` for
> `docker compose`, and `SMB_RUST_TESTS_SERVER=localhost:PORT` for the tests.
> `test_basic_integration_netbios` always uses the port in `SMB_RUST_TESTS_SERVER`,
> if there is one.

| Variable | Default | Meaning |
| --- | --- | --- |
| `SMB_RUST_TESTS_SERVER` | `localhost` | The server, as `HOST` or `HOST:PORT` |
| `SMB_RUST_TESTS_AUTH` | `ntlm` | The authentication method, `ntlm` or `kerberos` |
| `SMB_RUST_TESTS_USER_NAME` | `LocalAdmin`, or `LocalAdmin@SMB.TEST` with Kerberos | |
| `SMB_RUST_TESTS_PASSWORD` | `123456` | |
| `SMB_RUST_TESTS_SERVER_TYPE` | (Samba) | `windows` if the server is Windows |

## The current Windows user

`current_user.rs` logs on as the user who runs the tests. It needs Windows, and a Windows server where that user can access `MyShare`, such as the same computer:

```powershell
cargo test -p smb --test current_user -- --ignored
```

## Kerberos

All the tests can use Kerberos instead of NTLM. The container's KDC is on port 10088
(`SMB_TESTS_KDC_PORT` for `docker compose`):

```bash
export SSPI_KDC_URL=tcp://localhost:10088
SMB_RUST_TESTS_AUTH=kerberos cargo test -p smb --features kerberos --test '*' -- --include-ignored
```

- On Windows, also enable the `sspi-rs` feature: Windows' own SSPI ignores `SSPI_KDC_URL`.
- The tests enable one method, never both, because SSPI may fall back from Kerberos to
  NTLM. `kerberos.rs` tests that fallback; it needs a KDC, so it is ignored by default.
- No DNS or `krb5.conf` setup is needed: SSPI uses `SSPI_KDC_URL` instead.
- The server must be `localhost`, the name it has a service principal for. An IP address
  has none.
- The server's log shows the mechanism of each logon, `[SMB2,krb5]` or
  `[SMB2,NTLMSSP]`: `docker compose logs tests | grep AuthZ`.

In the container, a Samba AD DC is only the KDC. The file server is a separate,
standalone `smbd`, because a domain controller can't have guests, and forces NT ACLs
over POSIX modes. See [`entrypoint.sh`](entrypoint.sh) and [`smb.conf`](smb.conf).

## Other servers in CI

The [workflow](../../../.github/workflows/build.yml) runs the tests above in every
threading mode. It also runs them against:

- **Samba with other settings**, in `async` only: AES-128-CCM and AES-128-CMAC rather than GCM and GMAC,
  through `SMB_TESTS_EXTRA_GLOBAL_CONFIG`, and the `test-multichannel` test.
- **Windows Server**: the runner's own SMB server, with NTLM, in `async` only: once with
  Windows' own SSPI, and once with `sspi-rs`. The sync modes run only the unit tests on
  Windows, because of a bug: a new connection is sometimes reported as not connected.

These don't run on Windows either:

| Not run on Windows | Reason |
| --- | --- |
| The `posix` feature (`posix.rs`, and the POSIX listing in `long_dir.rs`) | SMB3 POSIX extensions are Samba's |
| `test_basic_guest` | It needs `PublicShare` and guest access, which Windows disables: see `test_guest_is_refused_by_windows` |
| `test_basic_integration_netbios` | Windows doesn't listen on port 139 of the loopback address |
| `test_shares_enum_ndr64_only_rejected_by_samba` | Windows supports NDR64 |
| Unit tests that shut down a TCP connection while a read waits on it (their names are in `build.yml`; some are skipped only in the sync modes) | A bug: on Windows, the shutdown doesn't wake the read |

## POSIX extensions

The `posix` feature enables the client's POSIX opens and their integration tests.
Connections choose `ConnectionConfig::posix_extension_mode`:
`Disabled` (the default), `Enabled` (negotiate when available), or `Required`
(fail unless the feature, SMB 3.1.1, and server acknowledgement are available).
Individual POSIX opens still fail if support was not negotiated.
The message structures remain available in `smb-msg` and `smb-fscc` regardless of this feature.

POSIX opens use `FileCreateArgs::with_posix_mode(Some(mode))`. For `FILE_OPEN`,
pass `Some(PosixMode::new())`; `None` retains ordinary SMB semantics. A successful
POSIX open exposes its CREATE metadata through `posix_info()`, which also
represents the specification's `Open.Posix` state. Each CREATE acknowledgement
validates the open; the client does not perform the optional share-root probe.

Existing generic APIs select the POSIX information classes:

- `Directory::query::<FilePosixDirectoryInformation>` iterates directory entries;
  `entry.information` contains metadata and `entry.file_name` contains the name.
- `ResourceHandle::query_info::<FilePosixInformation>` queries file metadata.
- `ResourceHandle::query_fs_info::<FileFsPosixInformation>` queries filesystem statistics.

These queries require a POSIX open and the `posix` feature. File queries end at
the group SID; directory records also carry the resume index and filename, as
implemented by Samba. This distinction is not clear in the latest POSIX-FSCC diagram.

Append-only POSIX access uses `file_append_data` without `file_write_data`.
Generic and `MAXIMUM_ALLOWED` access expansion is left to the server.
Call existing write methods with `File::POSIX_WRITE_TO_END_OF_FILE`; another offset
on a POSIX append-only open returns `InvalidInput`. Writes with write-data
access retain explicit offsets. Reads consult the server to observe growth
and EOF for both ordinary and POSIX opens.

The POSIX CREATE and information fixtures cover the formats observed in the
Samba 4.23.8 capture. Windows and Samba 4.23.8 reject the
POSIX EOF sentinel on ordinary opens. The library rejects
`File::POSIX_WRITE_TO_END_OF_FILE` locally unless the handle is a POSIX append-only
open. The ordinary append sanity test supplies explicit EOF offsets and does not
claim atomic append for ordinary SMB opens.

The server needs Samba 4.22+ with `smb3 unix extensions = yes`, which is enabled
in the test Dockerfile.

```bash
docker compose up -d --build --wait tests
cargo test -p smb --features posix --test posix
```

The tests check negotiation, create/reopen/delete with POSIX permissions,
file and filesystem metadata, append writes with and without POSIX, and reads
after growth. The existing long-directory iteration test runs with both ordinary
and POSIX information structures. They also
support the synchronous threading models through `maybe_async`.
