# Coding conventions

How to write code in this repository. These rules come from code review, so
each one has a reason. Add to this file when a review settles a new point.
A `(#N)` reference points to the PR where the point was raised.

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
  the async backend does, with a signal. It did not patch the transport.
- **Transport traits mirror the modes, nothing more.** Each `smb-transport`
  I/O trait method is written once as `async fn`, with
  `#[maybe_async::maybe_async]` on the trait and on every impl. The
  exceptions are `SmbTransport::shutdown_handle` and
  `SmbTransportShutdown::shutdown`: plain synchronous methods in both modes,
  which must not block or await, so a stop can call them from anywhere. In async
  builds that adds `#[async_trait]`, which keeps `Box<dyn SmbTransport>`
  working. Prefer a method that exists in both modes. A sync-only method such
  as `set_read_timeout` is allowed only when it is the sync counterpart of
  something the async runtime gives for free. Document what it pairs with,
  and place it after the shared methods (#212).
- **Don't write async/sync pairs by hand.** No
  `#[cfg(feature = "async")] fn x<'a>(..) -> BoxFuture<'a, ..>` next to a
  `#[cfg(not(feature = "async"))] fn x(..)`, and no private inherent method
  that only exists to be wrapped by both. Write one `async fn` and let
  `maybe_async` produce both modes. Keep `#[cfg]` splits for code whose
  logic really differs per mode, such as `TcpTransport::connect_timeout`
  (#212).
- **`SmbTransportWrite::shutdown()` closes the connection in both modes.**
  Both backends call it when the send loop ends. In `multi_threaded`, a
  send loop that ends on its own wakes the blocked receive thread with it.
  `stop()` instead closes the connection from outside the loops through
  `SmbTransport::shutdown_handle`, a plain method in both modes: TCP keeps a
  duplicate of the socket, QUIC a clone of the endpoint (#212).
- **A backend doesn't own its worker.** The worker owns the backend, so the
  backend holds at most a `Weak` to it, and the loops hold the strong
  references they need. Otherwise a worker dropped without `stop()` is never
  freed, and neither is the socket its backend holds (#212).
- **The notification job doesn't own the connection either.** It holds a
  `Weak` to the connection's handler and ends when the worker closes its
  channel on stop. It has one implementation per mode behind the
  `NotificationJob` trait, like the worker (#218).
- **Keep mode differences out of observable behavior.** The same failure
  should produce the same error in every mode (see [Errors](#errors)).
- **Don't use a timeout to stop or wake a thread.** Use a signal: a channel
  message, a cancellation token, or a socket shutdown. Timeouts are for
  deadlines that callers can see.

## Errors

- **Map native errors once, in the transport.** Each transport converts its
  native errors in one place: `TcpTransport::map_read_error` and `map_io_error` for TCP, and
  `From<QuicError> for TransportError` for QUIC. Callers never inspect
  `TransportError::IoError(e)` or `e.kind()`. Keep `IoError` for errors
  nobody handles specially.
- **A closed connection is `TransportError::NotConnected` in every
  transport.** That covers reset, aborted, broken pipe and EOF, and QUIC's
  connection lost and stream closed.
- **Timeouts are explicit and carry their duration:**
  `TransportError::ConnectTimeout(Duration)` and
  `TransportError::ReadTimeout(Duration)` (sync only). Example: a socket read
  timeout is `WouldBlock` on Unix and `TimedOut` on Windows, and
  `map_read_error` maps both to `ReadTimeout`. Only reads check for a read
  timeout: a write's `TimedOut` on Windows is a dropped connection, even with
  a read timeout set, so writes map it to `NotConnected`.
- **Convert transport errors in one place.** In `smb`,
  `From<TransportError> for Error` is the only conversion: `NotConnected`
  becomes `Error::ConnectionStopped`, `ReadTimeout(d)` becomes
  `Error::OperationTimeout(ReceiveNextMessage, d)`, and the rest are wrapped
  in `Error::TransportError`. Workers and other code use `?` or
  `Error::from` and don't re-map transport errors themselves (#212).
- **One condition, one error.** At the `smb` API, a connection that is gone,
  whether stopped by the user or closed by the peer, is
  `Error::ConnectionStopped` in every mode. The worker loops end on
  `Error::ConnectionStopped` only (#212).
- **Specific variants over free-form strings.** Give each failure its own
  variant (for example a `SecurityPolicyError` kind for a signing or
  encryption policy mismatch) instead of a generic error with a message.
  Be generous in adding them (#206, #212).
- **A `SecurityViolation` is the server's misbehaviour; a refusal by the
  client's own signing or encryption policy is a `SecurityPolicyError`.**
  By default every violation drops the connection, and calls on it then
  fail with that violation, not a bare `ConnectionStopped`. The `minimal-security-checks`
  feature limits disconnects to what MS-SMB2 requires.
  `SecurityViolation::should_disconnect` is the only place that decides,
  and `Worker::security_violation` the only place a violation found above
  the worker drops the connection (#218). See [architecture/signing.md](architecture/signing.md).
- **Fail, don't guess.** Return an error instead of doing a best-effort
  version of what the caller asked. Unknown enum or bitfield values are
  errors, not a default fallback (#197, #205).
- **Say what was wrong.** Include the bad value in the error (a version,
  an offset) and state what was expected (#197).
- **Return errors where they happen.** Build the error at its
  `return Err(...)`. Don't write a small function or closure whose only job
  is to construct an error. If the same error repeats, give it a typed
  variant, so each site is a one-line struct literal (for example
  `Error::InvalidReadCount { read, requested }`) (#251).
- **Adding a variant to a public error enum is a breaking change.** Note it
  in the PR description. `TransportError` and `smb::Error` are
  `#[non_exhaustive]`, so adding a variant to them no longer breaks callers;
  renaming or removing one still does. Don't add a deprecated alias for a renamed variant: a shim can
  construct the old name but cannot match on it (#212).

## Scope of a change

- **Change only what the issue needs.** Leave surrounding code as it was,
  and revert edits that the fix doesn't need, even small ones. Expect to
  explain any change a reviewer can't tie to the issue (#197, #199).
- **Keep simple code simple.** Don't add a helper struct or a layer of
  indirection for code that reads fine inline. A rewrite that makes working
  code more complex will be sent back (#197, #205, #210).
- **Fix the design, not the symptom.** If the existing abstractions don't
  fit the fix, propose a change to them instead of working around them in
  one place (#212).
- **Apply a review point everywhere it fits.** When a comment states a
  general rule, apply it across the codebase, not only on the line it was
  left on (#205).
- **Use what the dependencies already give.** Check for an existing method,
  trait or constant before writing your own (for example `sspi` for
  authentication tokens, RustCrypto's output-size types, `binrw` options).
  If a dependency lacks something, raise it before reimplementing it (#180,
  #195, #197).

## Where code belongs

- **Put logic in the type it is about.** Configuration structs such as
  `ReceiveOptions` hold settings, not behavior. Request-specific checks
  belong with that request (tree-connect checks in tree connect), not in the
  shared send/receive pipeline (#199, #206).
- **Share logic instead of copying it per backend.** If every worker or
  transport needs a check, put it in the common base (`ParallelWorker`, a
  shared helper) rather than in one backend (#206, #178).
- **Factor out repeated code and repeated checks.** Use a small helper for
  duplicated flows and a named method for a repeated condition, such as an
  `is_posix()` check, and use it everywhere the condition appears (#197,
  #199). The helper is a method of the type it serves (see *No floating
  functions*), and it does not exist only to build an error (see *Return
  errors where they happen*).
- **Give each struct its own file,** named after it, unless it only serves the one next to it
  (#269).
- **A directory has at least two modules.** Don't create one for a single file, notably a
  single file of tests: `x/tests.rs` belongs in `x.rs`, unless `x/` also has parts of `x`
  itself (#269).
- **No floating functions.** A helper that serves one type is a private
  method or associated function of that type. If it has a single caller,
  inline it instead. Module-level free functions are only for what must be
  free, such as a binrw `parse_with`/`write_with` function or a
  `sync_helpers` utility (#251).
- **Name a function for when it is used.** If a function only applies in one
  flow, say so in its name and assert that precondition (#199).
- **Prefer one entry point with a richer argument** over several
  near-identical constructors along a call chain (#180).

## Protocol correctness

- **Back protocol behavior with the spec.** A change to protocol behavior
  cites the MS-SMB2 (or extension spec) section that requires it, in the code
  comment or PR. Don't drop support a spec allows, and don't add checks it
  doesn't ask for (#197, #199, #206).
- **Tests of wire bytes use captured packets, never manufactured ones.** Test
  how a wire structure is read or written against packets sniffed from real
  traffic (for example with the Samba test container), not bytes derived from
  the spec, written by hand, or generated by a model. There are no
  exceptions, not even for simple flags and bitfields: bytes we make up only
  prove that the code agrees with our own reading of the spec. Without a
  capture, don't add the test, and list the structure in the PR as needing one
  (#197, #218).
- **List what needs live verification.** When something can only be checked
  against a live server or a capture, say so explicitly in the PR so the
  maintainer can do it (#197).
- **Use the spec's names and values.** Define constants from the spec's
  definitions, not magic numbers (#197).
- **Bitfields are little-endian on every host.** Don't rely on the host byte
  order (#205).

## Visibility and accessors

- **`pub(crate)` unless it is public API.** Ask whether every new `pub` item
  really needs to be public (#197, #206).
- **Public config structs use `getset`, not `pub` fields.** This covers
  `ClientConfig`, `ConnectionConfig` and `AuthMethodsConfig`. Reason:
  callers can't build them with struct literals, so adding a field doesn't
  break them (see [API stability](#api-stability)) (#199, #206, #217).
  - Fields are `pub(crate)`. The struct derives `Getters`/`CopyGetters`,
    `Setters` and `WithSetters`, plus `MutGetters` for nested configs such as
    `connection_mut()`.
  - Getters on `Copy` fields use `get_copy`, so they return `bool` or
    `Option<u32>` rather than `&bool`. Other fields use `get`.
  - Users start from `Default`, build with `with_*`, and change a value with
    `set_*` or `*_mut()`.
  - When a field has an effective-value accessor, such as
    `ConnectionConfig::timeout()` or `default_transaction_size()`, skip the
    generated getter for it. Don't change what that method returns.
  - Code inside the crate reads the fields directly.
- **Internal option structs such as `ReceiveOptions` use getset's
  struct-level defaults,** `#[getset(get = "pub", set = "pub",
  set_with = "pub")]`, with `pub(crate)` fields and no per-field tuning.
  They carry no compatibility promise and no `config_api.rs` coverage. Keep
  changes to them minimal (#217).
- **Name a bool config field for the feature,** such as `compression` or
  `notifications`, with no `_enabled` suffix or `disable_` prefix, so the
  accessors read `with_compression(true)` (#217).
- **Prefix private helpers with `_`** as the surrounding code does, for
  example `_recv_upstream` (#199).

## API stability

- **These rules cover the public config structs** (`ClientConfig`,
  `ConnectionConfig`, `AuthMethodsConfig`), not internal option structs.
- **Adding a config field must not break callers.** That is why config
  fields are private and reached through accessors (#217).
- **Renaming or removing a public accessor, or changing a default, is a
  breaking change.** List it under breaking changes in the PR description
  (#217).
- **Keep a renamed accessor as a deprecated method.** Use
  `#[deprecated(since = "...", note = "...")]`, map it to the new accessor,
  and name the replacement in the note. If the meaning is inverted
  (`disable_notifications` became `notifications`), say so in the note.
  Reason: a caller who renames the call without flipping the value gets a
  silent bug (#217).
- **Update `crates/smb/tests/config_api.rs` with every new public config
  field or accessor.** It calls each accessor with explicit types and checks
  the defaults, so a removal, a type change or a new default fails it.
  Additions don't (#217).
- **`scripts/semver-checks.sh` runs before publishing.** It checks the
  published crates against their last release, and CI runs it on `v*` tags,
  one job per group of checks. Run it locally before a release; with no
  argument it runs every group. A reported break needs a version bump; to
  publish anyway, dispatch the workflow with `skip_semver` and record why
  (#217).

## Features and configuration

- **Guard feature code with its cargo feature.** Code, tests and config
  options that only make sense with a feature compile only under that
  feature's `#[cfg]`. Use one feature for a capability, not a separate test
  flag (#197).
- **New behavior is off by default.** A new protocol option is a config
  setting that defaults to disabled, checked in addition to the cargo feature.
  Prefer a mode enum (`Disabled`, `Enabled`, `Required`) over a boolean when
  "required" is a meaningful choice (#197). Windows' own SSPI is the default on
  Windows as an exception, by the maintainer's decision (#267).
- **Let SSPI enforce what it can, and check the rest once.** Prefer an option of SSPI, with
  a test that every implementation honours it, to our own check. What SSPI leaves to its
  caller is checked in `Authenticator`, so that it can't hold for one implementation and be
  missing in another (#267, #269).
- **Authentication code belongs in `smb-sspi`.** Every SSPI implementation, present or
  future, is a module there behind `SspiContext`. `smb` doesn't know which one is in use
  (#267).
- **Unsafe code only in a `native` module of `smb-sspi`.** It wraps each kind of handle or
  memory of a system library in a type that is safe to use, and leaves decisions to safe
  code. Each `unsafe` block has a `SAFETY` comment. `smb` and `smb-transport` forbid unsafe
  code (#267, #269).
- **Build without optional features.** Make sure the crate builds and tests
  pass with a relevant feature disabled, not only with defaults (#205). CI
  checks `smb` with only the threading mode enabled.
- **CI enables `COMMON_FEATURES` in every job that takes a feature list.**
  Add a new stable optional feature to that list in
  `.github/workflows/build.yml` and to the default in
  `scripts/semver-checks.sh` (#217). `sspi-rs` is an exception:
  it would turn Windows' own SSPI off in every Windows job (#267).

## Panics and shutdown

- **Library code doesn't panic on input it doesn't control.** A panic
  takes down the caller's thread, or the whole process if it happens during
  unwinding, so a server that can trigger one can take down every client
  that talks to it (#215). This covers `panic!`, `unwrap()`, `expect()`,
  `assert!`, `todo!`, `unimplemented!`, and the implicit panics: slice
  indexing or ranges, `copy_from_slice`, integer overflow, and allocations
  sized by received data.
  - **Bytes from the server** (and from the transport) are untrusted. A bad
    length, offset, count, status, dialect or algorithm is an error that
    names the bad value (see [Errors](#errors)), never a panic. Check that an
    offset or length fits the buffer before slicing, use `checked_*`
    arithmetic on received values, and bound allocations by a negotiated
    maximum.
  - **Public API misuse** (a wrong variant, a call in the wrong state, an
    unsupported option) returns an error. The exception is an accessor
    named and documented as panicking, like `Option::unwrap`, for which a
    non-panicking alternative exists.
  - **A real internal invariant** may panic, but say why at the site:
    `unreachable!("…")` or `.expect("…")` with the reason it can't happen,
    not a bare `unwrap()`. Before writing one, check the invariant holds on
    every path, including a server that answers out of order and a caller
    that calls twice. Writing to an in-memory `Cursor<Vec<u8>>` is a fair
    example; a value set "earlier in setup" usually isn't.
  - **`debug_assert!` is for checks of our own logic**, never of received
    data: a debug build must not be easier to crash than a release one.
  - Tests, `#[cfg(test)]` helpers and proc macros (which panic at compile
    time) may panic freely.
- **Stop must not depend on a loop making progress.** A loop can be blocked
  in a read, or in a write to a peer that stopped reading. `stop()` ends it
  from outside: async races each whole loop step against the cancellation
  token, not only its first `.await`, and `multi_threaded` closes the
  connection through a shutdown handle. Test stop with a send blocked on a
  full socket buffer (#212).
- **No `unwrap()` or `expect()` on paths that run during stop or `Drop`.**
  `stop()` runs from `Drop`, and a panic during unwinding aborts the process
  (#208). Expect the other side to be gone already: a closed channel, a
  finished thread, a dead socket.
- **Spawn from non-async code through `sync_helpers::with_current_runtime`.**
  A `Drop` or a plain `fn` may run where there is no Tokio runtime, and
  `tokio::spawn` panics there. The helper runs its closure with the current
  runtime, or returns `Error::InvalidState`; a `Drop` logs that error. If the
  no-runtime fallback needs a value the spawned future owns, move a clone
  (for example of an `Arc`) into the future and keep the original for the
  fallback, as `ConnectionMessageHandler`'s drop does. Don't match on
  `Handle::try_current()` yourself (#251).
- **Log every ignored error.** If an error is deliberately ignored, log it at
  `debug` level at least, with a short reason. Don't write a bare
  `let _ = ...` (#212).
- **A dead connection fails fast.** Once a worker knows the connection is
  gone, later calls return at once. They must not wait out a timeout.

## Tests

- **Test every mode.** A fix to shared or mode-specific behavior gets a test
  that runs in all three modes (#212):

  ```rust
  #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
  ```

  Run it once per mode (see [overview.md](architecture/overview.md#build-and-test)).
  When a bug only exists in one mode, also test the matching state in the
  others.
- **Only keep tests that earn their place.** Remove tests that check
  nothing the code doesn't already guarantee. Reuse an existing test (for
  example the regular directory iteration) instead of adding a near-copy
  (#197, #199, #206).
- **Test a shared helper where it is defined.** Edge cases of a binrw
  parser or writer (for example `read_bytes_exact`, `PosMarker::write_size`),
  a derive macro or another shared helper get their tests next to the
  helper. Don't add the same edge-case test to every message that adopts
  it. Add a per-message test only for logic specific to that message, such
  as an offset check that only it does (#251).
- **Keep tests readable.** Use helpers and table-style cases so a test reads
  as data, and add cases where they cover real variation, such as other
  configurations or both POSIX and non-POSIX opens (#197, #205, #206).
- **Prefer a real loopback socket to a mock.** Bind a
  `std::net::TcpListener` on `127.0.0.1:0`, connect a `TcpTransport`, and
  start the real worker. `crates/smb/src/connection/worker/tests.rs` has
  helpers that serve a script of writes and pauses and build server messages.
  Stop and close cases for the parallel workers go in the table in
  `parallel/tests.rs`, which runs against both backends.
- **Build test messages with `smb-msg` types, not bytes,** unless the test is
  about serialization. `smb`'s dev-dependency on `smb-msg` enables its `server`
  feature, so tests can write responses. Normal builds don't get it (#218).
- **Prove the regression test.** Check that a bug-fix test fails without the
  fix, and say so in the PR.
- **Keep test-only code in `tests` modules.** Put test helpers, including
  constructors for private types, in the module's `#[cfg(test)] mod tests`.
  Make the module `pub(crate)` if another module's tests need them. Example:
  `parallel/base.rs`'s `tests::worker_for_test` (#212).
- **Put tests next to what they test.** Tests of one type go at the end of its file. Tests of
  several types go in the `tests.rs` of the module that has them all. Tests of the public API
  go in the crate's `tests/` (#269).
- **Inject a test double, don't hook production code.** When a test must
  replace a dependency (for example SSPI, which needs a KDC), put the
  dependency behind a trait, and implement the double in the test module. No
  `#[cfg(test)]` fields or branches in the production type. Example:
  `SspiContext` and `session/setup/exchange_tests.rs` (#263).
- **Watch for `maybe_async` pitfalls in tests:**
  - It does not remove `.await` inside macro arguments. Bind the result
    first: `let r = f().await; assert!(r.is_ok());`.
  - In a module that has `use maybe_async::*`, a test module's
    `use super::*` makes `#[test]` ambiguous. Import names explicitly.

## CI and dependencies

- **Don't change CI images or workflow setup on your own.** If tests need a
  newer Samba, change `crates/smb/tests/Dockerfile`, which CI builds itself. Keep the test containers' configuration shared and consistent
  (#180, #197).
- **Declare dependency versions once, as compatible ranges.**
  - Third-party versions live in the root `Cargo.toml`
    `[workspace.dependencies]`. Crates write `{ workspace = true }` and add
    `features` or `optional` locally. When crates need different default
    features, the workspace entry sets `default-features = false` and each
    crate adds back what it uses (#212).
  - Write versions as `major.minor` (`"0.7"`, `"1.54"`), also when bumping,
    not an exact patch: semver keeps patch releases compatible. Add a patch
    only when a specific release is needed, with a comment saying why
    (#199, #212). Check floors with
    `cargo +nightly update -Z direct-minimal-versions` and a build in each
    mode.
  - `Cargo.lock` holds the resolved versions. CI's `test` job builds with the
    committed lockfile; the `build` job deletes it, so the newest compatible
    versions must build too (#212).

## Before pushing

Only the format check and one simple build are needed before a push. CI covers
the rest; run it locally when there is a good reason (see
[CLAUDE.md: Local verification](../.claude/CLAUDE.md#local-verification)).

- `cargo fmt --check`.
- Clippy as CI runs it, per mode, on the nightly toolchain CI uses:
  `cargo +nightly clippy --no-default-features --features "<mode>,sign,encrypt,compress,kerberos,posix,std-fs-impls,netbios-transport" -- -Dclippy::all`
  (the workflow's `COMMON_FEATURES`).
  New nightly lints can break CI on code you didn't touch. Fix them in a
  separate commit.
- Unit tests in all three modes, and `smb-transport` in sync and async mode.
- Markdown passes markdownlint (pre-commit). Table separator rows need spaces:
  `| --- | --- |`.
