# smb-ffi

Python and C++ bindings for the `smb` crate, generated with
[UniFFI](https://mozilla.github.io/uniffi-rs/). This is a prototype for
issue #221: the API is not stable and nothing is packaged yet.

## Design

- **Blocking, high-level API** (`Client`, `File`). Paths are UNC paths.
- **Async inside.** `smb` is built in `async` mode, on one tokio runtime owned
  by the library. Only that mode closes a dropped handle, so a file that is
  garbage collected without `close()` does not leak on the server.
- **asyncio is a Cargo feature** (`asyncio`), adding `AsyncClient` and
  `AsyncFile`. Only the Python build enables it: `uniffi-bindgen-cpp` refuses a
  library that has any async function.
- **Cancelling an async call stops the wait, not the operation.** Each one runs
  as its own task and finishes in the background, so a cancelled write may still
  happen. Dropping a running `smb` future instead leaks the server handle of a
  cancelled open, and stalls the connection after cancelled reads and writes.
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
PYTHONPATH=target/ffi/python python3 bindings/smb-ffi/python/test_smb_ffi_async.py
target/ffi/cpp-build/test

# Throughput: native, C++, Python
cargo run --release -p smb-ffi --example bench
target/ffi/cpp-build/bench
PYTHONPATH=target/ffi/python python3 bindings/smb-ffi/python/bench.py
# Python only: blocking against asyncio
PYTHONPATH=target/ffi/python python3 bindings/smb-ffi/python/bench_async.py
```

## Known limits

- Don't use the library in a child process after `fork()`: the runtime's threads
  don't exist there. Python's `multiprocessing` needs the `spawn` method.
- In C++, `what()` is empty on errors; read `detail` and `status`.
- A wrong password can surface as `Other` instead of `Authentication`: Samba's
  rejection is unsigned, so `smb` refuses to trust its status.
- Async writes copy the buffer, since UniFFI can't borrow it in an async
  function: 1 MiB writes run at about half the blocking speed.
- `list_dir` returns the whole listing at once.
- Missing: packaging, CI, async C++, Kerberos, guest access, watching, rename.
