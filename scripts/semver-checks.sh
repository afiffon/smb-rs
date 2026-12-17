#!/usr/bin/env bash
# Checks the published crates with cargo-semver-checks against their last
# crates.io release. A reported break needs the version bump semver requires
# (for 0.x, a minor bump) before publishing.
#
# Each threading mode is its own build (maybe_async gives the sync modes a
# different API), so smb is checked once per mode, each with the widest
# feature set that mode builds with. quic builds only with async.
# Left out: rdma (not ready), ksmbd-multichannel-compat (a server bug
# workaround), and the test-*/__* internals.
#
# Run it locally before a release (needs no server; each check downloads the
# baseline and builds rustdoc for both versions, so it takes a while):
#   cargo install cargo-semver-checks --locked --version 0.52.0  # as CI pins
#   ./scripts/semver-checks.sh
# CI runs it before publishing (see the semver job in
# .github/workflows/build.yml).
set -euo pipefail

cd "$(dirname "$0")/.."

# CI passes the workflow's COMMON_FEATURES (.github/workflows/build.yml); the
# default is for local runs and must match that list.
SMB_FEATURES="${COMMON_FEATURES:-sign,encrypt,compress,kerberos,posix,std-fs-impls,netbios-transport}"

check() {
    echo "==> cargo semver-checks $*"
    cargo semver-checks "$@"
}

# smb, once per threading mode.
check -p smb --only-explicit-features --features "async,${SMB_FEATURES},quic"
check -p smb --only-explicit-features --features "multi_threaded,${SMB_FEATURES}"
check -p smb --only-explicit-features --features "single_threaded,${SMB_FEATURES}"

# smb-transport and smb-rpc build the same in both sync modes.
check -p smb-transport --only-explicit-features --features "async,netbios-transport,quic"
check -p smb-transport --only-explicit-features --features "is_sync,netbios-transport"
check -p smb-rpc --default-features
check -p smb-rpc --only-explicit-features --features "is_sync"

# No threading mode; smb-msg's defaults already enable all its features.
for crate in smb-msg smb-dtyp smb-fscc; do
    check -p "${crate}" --all-features
done
