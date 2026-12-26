# smb-ffi

Python and C++ bindings for the `smb` crate, generated with
[UniFFI](https://mozilla.github.io/uniffi-rs/). This is a prototype for
issue #221: the API is not stable and nothing is packaged yet.

## Design

- **Blocking, high-level API** (`Client`, `File`). Paths are UNC paths.
- **Async inside.** `smb` is built in `async` mode, on one tokio runtime owned
  by the library. Only that mode closes a dropped handle, so a file that is
  garbage collected without `close()` does not leak on the server.
- **Not in the workspace's `default-members`**: the crate always enables
  `smb/async`, which clashes with the other threading modes in a
  workspace-wide build. Use `-p smb-ffi`.
- **Pinned generators.** `uniffi` and `uniffi-bindgen-cpp` must target the same
  UniFFI version. Don't go below 0.32: older generators copy buffers one byte
  at a time (Python wrote about 5 MiB/s).

## Build and test

`build.sh` says how to install the C++ generator. The tests need the `tests`
Samba service (see `crates/smb/tests/README.md`).

```sh
bindings/smb-ffi/build.sh
PYTHONPATH=target/ffi/python python3 bindings/smb-ffi/python/test_smb_ffi.py
target/ffi/cpp-build/test

# Throughput: native, C++, Python
cargo run --release -p smb-ffi --example bench
target/ffi/cpp-build/bench
PYTHONPATH=target/ffi/python python3 bindings/smb-ffi/python/bench.py
```

## Known limits

- Don't use the library in a child process after `fork()`: the runtime's threads
  don't exist there. Python's `multiprocessing` needs the `spawn` method.
- In C++, `what()` is empty on errors; read `detail` and `status`.
- A wrong password can surface as `Other` instead of `Authentication`: Samba's
  rejection is unsigned, so `smb` refuses to trust its status.
- `list_dir` returns the whole listing at once.
- Missing: packaging, CI, asyncio, Kerberos, guest access, watching, rename.
