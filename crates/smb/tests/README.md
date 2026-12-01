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

The UNIX integration test needs Samba 4.22+ with `smb3 unix extensions = yes`.
Rebuild the test image to use a recent server, then run the opt-in test:

```bash
docker compose up -d --build tests
cargo test -p smb --features test-unix --test posix
```

This checks negotiation, creates a file with POSIX permissions, verifies the
returned metadata, reopens it with POSIX semantics, and deletes it. The test also
supports the synchronous threading models through `maybe_async`.

CI runs this test in the existing Samba-backed test matrix by enabling
`test-unix`. The shared service uses the current upstream Samba image (the same
base as the test Dockerfile), explicitly enables SMB3 UNIX extensions, and mounts
the two share directories as writable tmpfs volumes. These mounts replace the
directories pre-created by the custom test image. No separate CI job is needed.
The local compose service also enables SMB3 UNIX extensions explicitly.
