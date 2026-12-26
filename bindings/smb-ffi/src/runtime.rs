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

/// Runs an operation as its own task, for async foreign callers.
///
/// Cancelling the caller drops only the wait: the operation still finishes, so
/// a request is never abandoned half-way, and a result nobody takes (such as an
/// opened file) is dropped inside the runtime, which closes it.
#[cfg(feature = "asyncio")]
pub(crate) async fn run<T: Send + 'static>(
    operation: impl Future<Output = crate::error::Result<T>> + Send + 'static,
) -> crate::error::Result<T> {
    match RUNTIME.spawn(operation).await {
        Ok(result) => result,
        // The runtime is never shut down and tasks are never aborted, so the
        // only failure is a panic; let UniFFI report it.
        Err(error) => std::panic::resume_unwind(error.into_panic()),
    }
}
