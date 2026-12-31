# smb-rs project overview

`smb-rs` is a pure-Rust SMB2/3 client library (`smb` crate) with a CLI
(`smb-cli`). It is a Cargo workspace (`Cargo.toml`, `resolver = "2"`, edition
2024, `rust-version = 1.93.0`). All crates share one version (currently
`0.14.0`, pinned with `=` in `[workspace.dependencies]`).

For the connection worker and transport internals, see
[connection-worker.md](connection-worker.md).
For authentication and session setup, see [session-setup.md](session-setup.md), and
[native-gssapi.md](native-gssapi.md) for a possible Linux backend.
For the message signing policy (`SigningMode`), see [signing.md](signing.md).

## Crates

| Crate | Path | Responsibility |
| --- | --- | --- |
| `smb` | `crates/smb` | The client: `Client`, `Connection`, `Session`, `Tree`, and resources (`File`, `Directory`, `Pipe`). Also negotiation, session setup, signing and encryption (`crypto/`), compression, credits and message ids, and the connection worker. Re-exports `smb-msg`, `smb-dtyp`, `smb-fscc`, `smb_transport as transport`, and `smb_rpc as rpc`. |
| `smb-transport` | `crates/smb-transport` | Byte transports: TCP (445), NetBIOS over TCP (139), QUIC (443, async only), and RDMA (async only; does not build, since `async-rdma` is commented out). Defines the `SmbTransport`, `SmbTransportRead`, and `SmbTransportWrite` traits, the 4-byte SMB TCP framing header, and `IoVec`. |
| `smb-msg` | `crates/smb-msg` | SMB2 wire messages (header, negotiate, session setup, create, read/write, ioctl, notify, oplock, compressed and encrypted envelopes, and so on) as `binrw` structs. Features `client`, `server`, and `both` (default) select request/response directions. |
| `smb-msg-derive` | `crates/smb-msg-derive` | Proc macros for `smb-msg`. |
| `smb-fscc` | `crates/smb-fscc` | MS-FSCC structures: file, directory, and filesystem information classes, attributes, notify, quota, and POSIX info. |
| `smb-dtyp` | `crates/smb-dtyp` | MS-DTYP common types: `Guid`, security descriptors, ACEs, access masks, `binrw` helpers. |
| `smb-dtyp-derive` | `crates/smb-dtyp-derive` | Proc macros for `smb-dtyp` and other crates (for example `mbitfield`, which wraps `modular-bitfield`). |
| `smb-rpc` | `crates/smb-rpc` | MS-RPC (DCE/RPC PDUs, the NDR20 and NDR64 codec, interfaces) used over named pipes. Has an `is_sync` feature. See [rpc-ndr.md](rpc-ndr.md). |
| `smb-rpc-derive` | `crates/smb-rpc-derive` | Proc macros for `smb-rpc`: `#[derive(Ndr)]` and `#[derive(NdrParams)]`. |
| `smb-sspi` | `crates/smb-sspi` | Client authentication for `smb`: `Credentials`, the `Authenticator`, and the SSPI implementations behind the `SspiContext` trait (`sspi-rs`, and Windows' own). Holds all the unsafe code. See [session-setup.md](session-setup.md#5-smb-sspi). |
| `smb-tests` | `crates/smb-tests` | Test-only helpers: `binrw` round-trip macros (`test_binrw!`, `test_binrw_read!`, and others) and hex helpers. It is a dev-dependency of the other crates. |
| `smb-cli` | `smb-cli` | `clap` CLI (`info`, `copy`, `watch`, `security`, and other subcommands) over `smb`. |

### Dependency direction

```text
smb-cli ──> smb ──> smb-transport ──(rdma only)──> smb-msg, smb-dtyp
             │
             ├──> smb-msg ──> smb-fscc ──> smb-dtyp ──> smb-dtyp-derive
             │       └──────> smb-msg-derive
             ├──> smb-rpc ──> smb-dtyp
             │       └──────> smb-rpc-derive
             ├──> smb-sspi
             ├──> smb-fscc
             └──> smb-dtyp
(smb-tests: dev-dependency only)
```

Lower crates know nothing about higher ones. `smb-transport` deals only in
bytes and `IoVec`. Signing, encryption, compression, and message parsing
happen in `smb` (`crates/smb/src/connection/transformer.rs`).

## Key feature flags (`crates/smb/Cargo.toml`)

- **Threading model: exactly one is required** (enforced by `compile_error!`
  in `crates/smb/src/lib.rs:4-19`):
  - `async` (default): tokio.
  - `multi_threaded`: `std::thread`. Enables `__is_sync`.
  - `single_threaded`: no background threads. Enables `__is_sync`.
  - `__is_sync` turns on `maybe-async/is_sync`, and the `is_sync` feature of
    `smb-rpc`, `smb-sspi` and `smb-transport`.
- Security: `sign` (`sign_gmac`, `sign_cmac`, `sign_hmac`) and `encrypt`
  (AES-CCM/GCM 128/256), both on by default.
- `minimal-security-checks` (off by default): drop the connection only on the
  security violations MS-SMB2 3.2.5.1.1.1 requires a disconnect for, not on
  every one. CI's feature list does not include it. See
  [signing.md](signing.md#6-security-violations-and-disconnect).
- `compress` (`compress_pattern_v1`, `compress_lz4`), on by default.
- Transports: `netbios-transport` (default), `quic`, and `rdma`. `quic` and
  `rdma` need `async`.
- `kerberos` and `sspi-rs` (off by default) decide how to log on with a user name and a
  password. Nothing is chosen at run time, except that `sspi-rs` always takes `/GUEST` and
  NT hashes, which Windows' SSPI doesn't support:

  | Features | On Windows | Elsewhere |
  | --- | --- | --- |
  | Neither | Windows' SSPI: Kerberos and NTLM | `sspi-rs`: NTLM only |
  | `kerberos` | The same | `sspi-rs`: Kerberos and NTLM |
  | `sspi-rs` | `sspi-rs`: NTLM only | No effect |
  | Both | `sspi-rs`: Kerberos and NTLM | As with `kerberos` |

  `kerberos` pulls in `reqwest` for the KDC transport of `sspi-rs`. Identities that Windows
  already has, such as the current user, always use its own SSPI. `sspi-rs` is not in
  `COMMON_FEATURES`: Windows' own SSPI would then go untested. See
  [session-setup.md](session-setup.md#7-windows-own-sspi).
- `std-fs-impls` (default): trait impls for `std::fs::File` / `tokio::fs::File`.
- `posix`: SMB3 POSIX extensions and their integration tests.
- Test gates: `test-multichannel`, `test-quic`, `test-rdma`.
  Debug: `__debug-dump-keys`. Compatibility: `ksmbd-multichannel-compat`.

Because `async` is a default feature, sync builds need
`--no-default-features --features multi_threaded` (or `single_threaded`),
plus any other features you want.

## Sync/async code sharing

The code is written once as `async fn` with `#[maybe_async::maybe_async]` (or
`#[maybe_async(AFIT)]` on traits). In sync builds the macro strips
`async`/`.await`. `crates/smb/src/sync_helpers.rs` re-exports matching
primitives (tokio vs `std::sync`), so `Mutex::lock().await?` and similar calls
compile either way. Where behavior really differs, code is split with
`#[cfg(feature = "async")]`, `#[cfg(feature = "multi_threaded")]`, or
`#[cfg(feature = "single_threaded")]`. Tests use
`#[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]`.
User-facing background is in `crates/smb/docs/threading_models.md` and
`crates/smb/docs/parallelize.md`.

## Tests

- **Unit tests**: `#[cfg(test)] mod tests` inside source files. Message
  crates rely heavily on `smb-tests` `binrw` macros against hex fixtures. No
  network is needed.
- **Integration tests**: `crates/smb/tests/*.rs` (`basic`, `closes`, `current_user`,
  `dialects`, `info_query`, `kerberos`, `long_dir`, `multichannel`, `notify`, `posix`,
  `rpc`, `share_access`; shared helpers in `common.rs`). These run against a
  Samba server. See `crates/smb/tests/README.md`.
  - Server image: `crates/smb/tests/Dockerfile`, built and run through the
    `tests` service in `docker-compose.yml` (ports 445 and 139, KDC on 10088,
    account `LocalAdmin` / `123456`, shares `MyShare` and `PublicShare`). It
    accepts NTLM, Kerberos and guests.
  - `SMB_RUST_TESTS_AUTH` (`ntlm` or `kerberos`) selects the authentication
    method for all of them. The other variables are in the README.
  - Tests are `#[serial]` (`serial_test`) and logged with `test-log`.
- **Transport tests**: `crates/smb-transport/tests/quic_fingerprint.rs`
  (loopback QUIC, feature `quic`).
- **Dev container**: the `dev` service in `docker-compose.yml`
  (`dev.Dockerfile`, Rust nightly plus RDMA libraries) mounts the repo at
  `/smb`.

## Build and test

```sh
# default (async) build / CLI
cargo build
cargo run -- --help

# per threading model, as CI does
cargo build --no-default-features --features "multi_threaded,sign,encrypt,compress,kerberos,posix,std-fs-impls,netbios-transport"

# unit tests only, no server
cargo test -p smb --no-default-features --features multi_threaded --lib

# integration tests
docker compose up -d --build --wait tests
cargo test --no-default-features --features "async,sign,encrypt,compress,kerberos,posix,std-fs-impls,netbios-transport" -- --nocapture

# message crate in both directions (CI)
cargo test -p smb-msg --features server --no-default-features
cargo test -p smb-msg --features both --no-default-features
```

### CI (`.github/workflows/build.yml`)

- `test` job: a matrix of `async`, `multi_threaded` and `single_threaded`, and of two
  servers, with nightly Rust. `samba` runs on Ubuntu, against the server from
  `docker-compose.yml`, which it builds. `windows` runs on a Windows runner, against its own
  SMB server, through Windows' own SSPI; one more async job uses the `sspi-rs` feature. Every
  job runs the same steps with the workflow's `COMMON_FEATURES`
  (`sign,encrypt,compress,kerberos,posix,std-fs-impls,netbios-transport`),
  plus `quic` for async with Samba, and without `posix` on Windows. The tests that don't apply
  to Windows are skipped by name, and the sync modes run only the unit tests there; the reasons
  are in the workflow and in `crates/smb/tests/README.md`. Steps:
  `cargo fmt --check`, then
  `cargo clippy ... -- -Dclippy::all` with `RUSTFLAGS=-D warnings`, then
  build, a minimal-features `cargo check -p smb --no-default-features
  --features <mode>` (builds without optional features, #205), the `smb-msg`
  server/both tests, the full `cargo test` (NTLM), the integration tests again
  with Kerberos (Samba) or `current_user.rs` (Windows, async), and `cargo doc`.
- `test-samba-alternative` job: the integration tests against Samba settings the
  `test` job's server doesn't have (AES-CCM, AES-CMAC), and the multichannel
  test. Async only: a job that varies the server doesn't vary the mode.
- `build` job: Ubuntu and Windows, Rust 1.93 and stable, building all three
  modes with `COMMON_FEATURES` (no `quic`) and `Cargo.lock` removed. Rust
  comes from the runner's preinstalled rustup; CI uses no third-party
  actions (the `publish` job runs in a Rust container).
- `semver` job: runs `scripts/semver-checks.sh` (cargo-semver-checks against
  the last crates.io release, `smb` once per threading mode) with a pinned
  `cargo-semver-checks`. A matrix runs the script's four groups
  (`smb-async`, `smb-multi_threaded`, `smb-single_threaded`, `others`) as
  parallel jobs, each installing the tool. It runs only on `v*` tags and manual
  (`workflow_dispatch`) runs, not on PRs. To skip it, dispatch the workflow
  with `skip_semver`. Run the script locally before a release
  (`cargo install cargo-semver-checks --locked --version 0.52.0`, as CI pins, then
  `./scripts/semver-checks.sh`; with no group argument it runs all groups).
- `publish`: on `v*` tags, after `test`, `build` and `semver` (which may be
  skipped), checks that the tag matches the Cargo version, then runs
  `cargo publish --workspace`.

## Conventions

The rules for writing code are in [../conventions.md](../conventions.md). Project facts:

- `#![forbid(unsafe_code)]` in `smb` and `smb-transport`.
- Wire structures use `binrw`. Bitfields use `modular-bitfield` (through
  `smb-dtyp`'s `mbitfield` macro). Errors use `thiserror`. Logging uses `log`.
- Struct docs reference MS-SMB2 / MS-FSCC / MS-DTYP section numbers, not
  URLs, and reserved fields are not documented
  (`.github/copilot-instructions.md`).
- Pre-commit (`.pre-commit-config.yaml`): `cargo fmt`,
  `cargo clippy -- -Dclippy::all`, and markdownlint. The README recommends
  nightly Rust.
- Message flow is a chain of `MessageHandler` implementations
  (`crates/smb/src/msg_handler.rs`): resource, then tree, then session or
  channel, then connection. Each layer handles `sendo`/`recvo` and passes
  them down.
