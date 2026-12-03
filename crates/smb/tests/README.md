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

## POSIX extensions

The `posix` feature enables the client's POSIX opens and their integration tests.
Connections also opt in with `ConnectionConfig::enable_posix_extension = true`;
the setting defaults to false. POSIX extensions require SMB 3.1.1.
The message structures remain available in `smb-msg` regardless of this feature.
The server needs Samba 4.22+ with `smb3 unix extensions = yes`, which is enabled
in the test Dockerfile.

```bash
docker compose build --pull tests
docker compose up -d tests
cargo test -p smb --features posix --test posix
```

The tests check negotiation, create/reopen/delete with POSIX permissions, and
rejection of POSIX opens when no extension version was negotiated. They also
support the synchronous threading models through `maybe_async`.

CI enables `posix` in the existing Samba-backed test matrix and continues to use
`ghcr.io/afiffon/smb-tests:latest`. The maintainer must rebuild and publish that
image from the updated Dockerfile before CI can run these tests against a recent
Samba server:

```bash
docker build --pull --platform linux/amd64 -t ghcr.io/afiffon/smb-tests:latest crates/smb/tests
docker push ghcr.io/afiffon/smb-tests:latest
```
