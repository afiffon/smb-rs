# Integration tests

## Running the tests

The tests below are intended to test the library's integration with the SMB protocol,
by starting up a samba container and running the tests against it.

To start the container, run the following command:

```bash
docker compose up [-d]
```

Then, you can run the tests as usual, using `cargo test`.

> [!IMPORTANT]
> The tests bind to port 445 by default, so make sure it is available on your machine.
> On many windows machines, this port is already in use by the system;
> Modify docker-compose.yml to use a different port if necessary,
> and use the `SMB_RUST_TESTS_SERVER=HOST:PORT` environment variable
> to specify the new port.
> The same goes for the IP address, if necessary.

## Kerberos

`kerberos.rs` needs a KDC, so it has a server of its own: a Samba AD domain
controller (realm `SMB.TEST`), defined in [`kerberos/`](kerberos). Its tests are
ignored by default. To run them, from the repository root:

```bash
docker compose -f crates/smb/tests/kerberos/docker-compose.yml up -d --build --wait
cargo test -p smb --features kerberos --test kerberos -- --ignored
docker compose -f crates/smb/tests/kerberos/docker-compose.yml down
```

For the other threading modes, add
`--no-default-features --features "<mode>,sign,encrypt,kerberos"`.

It uses ports 10445 (SMB) and 10088 (KDC), so it can run next to the server above.
The tests need no DNS or `/etc/hosts` setup:

- They connect to `localhost`, and the domain has a `cifs/localhost` service
  principal. An IP address wouldn't do: SSPI uses NTLM for those.
- They set `SSPI_KDC_URL`, which SSPI uses instead of `krb5.conf` and DNS SRV
  records.

With both methods enabled, SSPI falls back to NTLM if it can't reach the KDC. To see
which mechanism each logon used, look for `[SMB2,krb5]` or `[SMB2,NTLMSSP]` in the
log:

```bash
docker compose -f crates/smb/tests/kerberos/docker-compose.yml logs | grep SMB2
```

## Windows

CI also runs the tests, with NTLM, against the SMB server of a Windows runner: a local
user and a `MyShare` share, with no domain. The `test-windows` job in
[`build.yml`](../../../.github/workflows/build.yml) has the setup commands. It doesn't
run what only applies to Samba:

| Not run | Reason |
| --- | --- |
| The `posix` feature (`posix.rs`, and the POSIX listing in `long_dir.rs`) | SMB3 POSIX extensions are Samba's |
| `test_basic_guest` | It needs `PublicShare` and guest access, which Windows disables |
| `test_basic_integration_netbios` | Windows doesn't listen on port 139 of the loopback address |
| `test_shares_enum_ndr64_only_rejected_by_samba` | Windows supports NDR64 |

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
docker compose build --pull tests
docker compose up -d tests
cargo test -p smb --features posix --test posix
```

The tests check negotiation, create/reopen/delete with POSIX permissions,
file and filesystem metadata, append writes with and without POSIX, and reads
after growth. The existing long-directory iteration test runs with both ordinary
and POSIX information structures. They also
support the synchronous threading models through `maybe_async`.

CI enables `posix` in the existing Samba-backed test matrix and continues to use
`ghcr.io/afiffon/smb-tests:latest`. The maintainer must rebuild and publish that
image from the updated Dockerfile before CI can run these tests against a recent
Samba server:

```bash
docker build --pull --platform linux/amd64 -t ghcr.io/afiffon/smb-tests:latest crates/smb/tests
docker push ghcr.io/afiffon/smb-tests:latest
```
