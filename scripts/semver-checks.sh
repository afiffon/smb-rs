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
# Usage: ./scripts/semver-checks.sh [group]
# Groups: smb-async, smb-multi_threaded, smb-single_threaded, others
# (smb-transport, smb-rpc, smb-msg, smb-dtyp, smb-fscc). With no group, all
# groups run one after another. CI runs each group in its own job, in
# parallel.
#
# Run it locally before a release (needs no server; each check downloads the
# baseline and builds rustdoc for both versions, so it takes a while):
#   cargo install cargo-semver-checks --locked --version 0.52.0  # as CI pins
#   ./scripts/semver-checks.sh
# CI runs it before publishing (see the semver job in
# .github/workflows/build.yml).
set -euo pipefail

GROUPS_ALL=(smb-async smb-multi_threaded smb-single_threaded others)

usage() {
    local IFS='|'
    echo "usage: $0 [${GROUPS_ALL[*]}]" >&2
    echo "  With no group, runs all groups." >&2
    exit 2
}

if [[ $# -gt 1 ]]; then
    usage
fi

cd "$(dirname "$0")/.."

# CI passes the workflow's COMMON_FEATURES (.github/workflows/build.yml); the
# default is for local runs and must match that list.
SMB_FEATURES="${COMMON_FEATURES:-sign,encrypt,compress,kerberos,posix,std-fs-impls,netbios-transport}"

check() {
    echo "==> cargo semver-checks $*"
    cargo semver-checks "$@"
}

run_group() {
    case "$1" in
    # smb, once per threading mode.
    smb-async)
        check -p smb --only-explicit-features --features "async,${SMB_FEATURES},quic"
        ;;
    smb-multi_threaded)
        check -p smb --only-explicit-features --features "multi_threaded,${SMB_FEATURES}"
        ;;
    smb-single_threaded)
        check -p smb --only-explicit-features --features "single_threaded,${SMB_FEATURES}"
        ;;
    others)
        # smb-transport and smb-rpc build the same in both sync modes.
        check -p smb-transport --only-explicit-features --features "async,netbios-transport,quic"
        check -p smb-transport --only-explicit-features --features "is_sync,netbios-transport"
        check -p smb-rpc --default-features
        check -p smb-rpc --only-explicit-features --features "is_sync"

        # TODO (#272): once smb-sspi has a release to compare with, add
        #   check -p smb-sspi --only-explicit-features --features "async,kerberos"
        # The checks of smb don't cover the types that it re-exports from there.

        # No threading mode; smb-msg's defaults already enable all its features.
        for crate in smb-msg smb-dtyp smb-fscc; do
            check -p "${crate}" --all-features
        done
        ;;
    *)
        echo "unknown group: $1" >&2
        usage
        ;;
    esac
}

if [[ $# -eq 1 ]]; then
    run_group "$1"
else
    for group in "${GROUPS_ALL[@]}"; do
        run_group "${group}"
    done
fi
