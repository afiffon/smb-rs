# Coding conventions

How to write code in this repository. These rules come from code review, so
each one has a reason. Add to this file when a review settles a new point.

For how the code is organized, see [architecture/overview.md](architecture/overview.md).
For how to document wire structures, see `.github/copilot-instructions.md`.

## Threading models

The `smb` crate builds in exactly one of three modes: `async`,
`multi_threaded`, or `single_threaded`.

- **Write code once.** Shared code is `async fn` with
  `#[maybe_async::maybe_async]`, using the primitives from
  `crates/smb/src/sync_helpers.rs`. Don't write separate sync and async
  copies of the same logic.
- **Mode-specific behavior belongs behind the existing abstractions, not in
  shared types.** The worker abstractions are `Worker` (`SingleWorker` or
  `ParallelWorker`) and `MultiWorkerBackend` (`AsyncBackend` or
  `ThreadingBackend`). If one mode needs different behavior, put it in that
  mode's implementation. Don't add `#[cfg(...)]`-gated state or workarounds
  to code all modes share, such as a transport. Example: the threaded backend
  once polled its socket with a short read timeout so it could notice a stop
  request. That broke message framing (#207). The fix made it stop the way
  the async backend does, with a cancellation signal
  (`SmbTransportWrite::shutdown()`, the counterpart of the async backend's
  `CancellationToken`). It did not patch the transport.
- **Transport traits mirror the modes, nothing more.** `smb-transport`
  traits split signatures by `#[cfg(feature = "async")]` (a `BoxFuture` or
  a plain return). A sync-only method such as `set_read_timeout` or
  `shutdown` is allowed only when it is the sync counterpart of something the
  async runtime gives for free. Document what it pairs with.
- **Keep mode differences out of observable behavior.** The same failure
  should produce the same error in every mode (see [Errors](#errors)).
- **Don't use a timeout to stop or wake a thread.** Use a signal: a channel
  message, a cancellation token, or a socket shutdown. Timeouts are for
  deadlines that callers can see.

## Errors

- **One condition, one error.** At the `smb` API, a connection that is gone,
  whether stopped by the user or closed by the peer, is
  `Error::ConnectionStopped` in every mode. `TransportError::NotConnected`
  exists because `smb-transport` cannot use `smb::Error`. The workers consume
  it and do not return it to callers.
- **Use explicit variants, not `IoError` inspection.** Don't make callers
  match on `TransportError::IoError(e)` plus `e.kind()`. When a kind of I/O
  error means something specific, map it once, where it is produced, to a
  named variant. Example: a socket read timeout is `WouldBlock` on Unix and
  `TimedOut` on Windows, and `map_tcp_error` maps both to
  `TransportError::ReadTimeout`. Keep `IoError` for errors nobody handles
  specially.
- **Adding a variant to a public error enum is a breaking change.** Note it
  in the PR description.

## Panics and shutdown

- **No `unwrap()` or `expect()` on paths that run during stop or `Drop`.**
  `stop()` runs from `Drop`, and a panic during unwinding aborts the process
  (#208). Expect the other side to be gone already: a closed channel, a
  finished thread, a dead socket.
- **Log every ignored error.** If an error is deliberately ignored, log it at
  `debug` level at least, with a short reason. Don't write a bare
  `let _ = ...`.
- **A dead connection fails fast.** Once a worker knows the connection is
  gone, later calls return at once. They must not wait out a timeout.

## Tests

- **Test every mode.** A fix to shared or mode-specific behavior gets a test
  that runs in all three modes:

  ```rust
  #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
  ```

  Run it once per mode (see [overview.md](architecture/overview.md#build-and-test)).
  When a bug only exists in one mode, also test the matching state in the
  others.
- **Prefer a real loopback socket to a mock.** Bind a
  `std::net::TcpListener` on `127.0.0.1:0`, connect a `TcpTransport`, and
  start the real worker. `crates/smb/src/connection/worker.rs` has helpers
  that serve chunks with pauses and build a plain SMB2 ECHO response.
- **Prove the regression test.** Check that a bug-fix test fails without the
  fix, and say so in the PR.
- **Keep test-only code in `tests` modules.** Put test helpers, including
  constructors for private types, in the module's `#[cfg(test)] mod tests`.
  Make the module `pub(crate)` if another module's tests need them. Example:
  `parallel/base.rs`'s `tests::worker_for_test`.
- **Watch for `maybe_async` pitfalls in tests:**
  - It does not remove `.await` inside macro arguments. Bind the result
    first: `let r = f().await; assert!(r.is_ok());`.
  - In a module that has `use maybe_async::*`, a test module's
    `use super::*` makes `#[test]` ambiguous. Import names explicitly.

## Before pushing

- `cargo fmt --check`.
- Clippy as CI runs it, per mode, on the nightly toolchain CI uses:
  `cargo +nightly clippy --no-default-features --features "<mode>,sign,encrypt,compress,kerberos" -- -Dclippy::all`.
  New nightly lints can break CI on code you didn't touch. Fix them in a
  separate commit.
- Unit tests in all three modes, and `smb-transport` in sync and async mode.
- Markdown passes markdownlint (pre-commit). Table separator rows need spaces:
  `| --- | --- |`.
