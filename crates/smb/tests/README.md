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

## Kerberos

All the tests can use Kerberos instead of NTLM. The container's KDC is on port 10088
(`SMB_TESTS_KDC_PORT` for `docker compose`):

```bash
export SSPI_KDC_URL=tcp://localhost:10088
SMB_RUST_TESTS_AUTH=kerberos cargo test -p smb --features kerberos --test '*' -- --include-ignored
```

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
threading mode. It also runs them, in async only, against:

- **Samba with other settings**: AES-128-CCM and AES-128-CMAC rather than GCM and GMAC,
  through `SMB_TESTS_EXTRA_GLOBAL_CONFIG`, the `test-multichannel` test included.
- **Windows Server**: the runner's own SMB server, with NTLM. These don't run there:

| Not run on Windows | Reason |
| --- | --- |
| The `posix` feature (`posix.rs`, and the POSIX listing in `long_dir.rs`) | SMB3 POSIX extensions are Samba's |
| `test_basic_guest` | It needs `PublicShare` and guest access, which Windows disables |
| `test_basic_integration_netbios` | Windows doesn't listen on port 139 of the loopback address |
| `test_shares_enum_ndr64_only_rejected_by_samba` | Windows supports NDR64 |
| `test_dfs_*` (`dfs.rs`) | The server has no DFS namespace, which needs a Windows Server role |

## Multichannel

The server has `server multi channel support = yes` ([`smb.conf`](smb.conf)). Two files
test channels bound to a session:

| File | What | Where it runs |
| --- | --- | --- |
| `channel_binding.rs` | Binds channels over new connections to the server's own address, does I/O on them, and block-copies a file over three channels, byte-exact | With the other tests, in every mode, in CI too |
| `multichannel.rs` | Lets the client find the server's other interfaces and bind to them, then does I/O on each channel | Only with the `test-multichannel` feature, from the server's network; in CI, in every mode |

`multichannel.rs` must reach the server at an address the server lists as one of its
interfaces, so it doesn't work through the port that `docker compose` publishes on
`localhost`. On Linux, use the container's address:

```bash
export SMB_RUST_TESTS_SERVER=$(docker compose exec -T tests hostname -i | cut -d ' ' -f 1)
cargo test -p smb --features test-multichannel --test multichannel
```

On macOS and Windows, the container's network isn't reachable from the host; run the
test in the `dev` service of `docker-compose.yml`, which is on both of the server's
networks.

### Copy throughput over channels

`test_perf_block_copy_channels` in `channel_binding.rs` copies a file on the share to
another with `block_copy_channel`, over 1 to N channels, and prints the throughput of
each, so that N channels can be compared with N times one. It is not a pass/fail test,
and it runs only when asked, with `SMB_RUST_TESTS_PERF` set (CI runs the ignored tests
for Kerberos, and skips it that way). It doesn't exist in `single_threaded`, where a
copy has one channel.

```bash
SMB_RUST_TESTS_PERF=1 cargo test --release -p smb --test channel_binding perf -- --include-ignored --nocapture
```

| Variable | Default | Meaning |
| --- | --- | --- |
| `SMB_RUST_TESTS_PERF_MB` | `256` | The size of the file, in MiB |
| `SMB_RUST_TESTS_PERF_CHANNELS` | `4` | N, the most channels, the primary one included |
| `SMB_RUST_TESTS_PERF_JOBS` | `4` | Copy jobs per channel |
| `SMB_RUST_TESTS_PERF_ADDRESSES` | (the server's) | `IP:PORT,...`: the server addresses of the extra channels, in turn |

All channels to one address share one network path, so against the local container the
throughput stops growing early: there, the channels are bound by the CPU, not a link.
To measure what channels add, use a server with several interfaces, on separate links,
and list the others in `SMB_RUST_TESTS_PERF_ADDRESSES`.

## DFS

`DfsShare` is a DFS root ([`smb.conf`](smb.conf)), on the same server as the targets of
its links. Samba keeps a DFS link as a symbolic link, `msdfs:SERVER\SHARE[,SERVER\SHARE...]`;
[`entrypoint.sh`](entrypoint.sh) creates these:

| Link | Targets |
| --- | --- |
| `link` | `MyShare` |
| `failover` | `NoSuchShare`, which doesn't exist, then `MyShare` |
| `broken` | `NoSuchShare` |

`dfs.rs` opens files through them, with the other tests. The targets are on `localhost`,
so the tests must reach the server by that name.

Samba answers with V3 referrals, even to a client that supports V4. Windows answers
with V4, which only a unit test in `smb-msg` covers, from a capture.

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
