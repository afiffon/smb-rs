use std::{future::Future, sync::LazyLock};
use tokio::runtime::Runtime;

/// One runtime for the whole library, never shut down: closes spawned by a
/// dropped handle must still run after the last object is gone.
///
/// Its threads do not survive `fork()`, so a forked child must not use the library.
static RUNTIME: LazyLock<Runtime> = LazyLock::new(|| {
    tokio::runtime::Builder::new_multi_thread()
        .thread_name("smb-ffi")
        .enable_all()
        .build()
        .expect("the OS can start the smb-ffi runtime threads")
});

/// Runs a future to completion on the calling (foreign) thread.
pub(crate) fn block_on<F: Future>(future: F) -> F::Output {
    RUNTIME.block_on(future)
}

/// Drops a value inside the runtime.
///
/// `smb` closes dropped handles by spawning a task, which needs a current
/// runtime, but foreign finalizers run on plain threads.
pub(crate) fn drop_in_runtime<T>(value: T) {
    let _guard = RUNTIME.enter();
    drop(value);
}
