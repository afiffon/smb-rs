//! This is a helper module that allows easy access and usage of
//! Async/Multi-threaded features in the library, according to the
//! features enabled.
#[cfg(not(feature = "async"))]
pub use std::sync::{Mutex, MutexGuard, OnceLock as OnceCell, RwLock};

#[cfg(not(feature = "async"))]
use std::sync::PoisonError;
#[cfg(feature = "multi_threaded")]
pub use std::{sync::mpsc, thread::JoinHandle};
#[cfg(not(feature = "async"))]
use thiserror::Error;
#[cfg(feature = "async")]
pub use tokio::{
    select,
    sync::{AcquireError, MutexGuard, OnceCell, Semaphore, mpsc},
    task::JoinHandle,
};
#[cfg(feature = "async")]
pub use tokio_util::sync::CancellationToken;

#[cfg(feature = "async")]
use std::sync::LockResult;

// for convenience
pub use maybe_async::maybe_async;
pub use std::sync::{Arc, Weak};

/// A wrapper for [tokio::sync::RwLock] that mocks the behavior of [std::sync::RwLock].
#[cfg(feature = "async")]
#[derive(Debug, Default)]
pub struct RwLock<T: ?Sized> {
    inner: tokio::sync::RwLock<T>,
}

#[cfg(feature = "async")]
impl<T> RwLock<T> {
    #[inline]
    pub fn new(value: T) -> Self {
        Self {
            inner: tokio::sync::RwLock::new(value),
        }
    }

    #[inline]
    pub async fn read(&self) -> LockResult<tokio::sync::RwLockReadGuard<'_, T>> {
        Ok(self.inner.read().await)
    }

    #[inline]
    pub async fn write(&self) -> LockResult<tokio::sync::RwLockWriteGuard<'_, T>> {
        Ok(self.inner.write().await)
    }
}

/// A wrapper for [tokio::sync::Mutex] that mocks the behavior of [std::sync::Mutex].
#[cfg(feature = "async")]
#[derive(Debug, Default)]
pub struct Mutex<T: ?Sized> {
    inner: tokio::sync::Mutex<T>,
}

#[cfg(feature = "async")]
impl<T> Mutex<T> {
    #[inline]
    pub fn new(value: T) -> Self {
        Self {
            inner: tokio::sync::Mutex::new(value),
        }
    }

    #[inline]
    pub async fn lock(&self) -> LockResult<tokio::sync::MutexGuard<'_, T>> {
        Ok(self.inner.lock().await)
    }

    /// Locks the mutex if it is free, without waiting. Works outside a runtime.
    #[inline]
    pub fn try_lock(&self) -> Result<tokio::sync::MutexGuard<'_, T>, tokio::sync::TryLockError> {
        self.inner.try_lock()
    }
}

#[cfg(not(feature = "async"))]
#[derive(Debug)]
pub struct Semaphore {
    inner: std::sync::Mutex<SemaphoreState>,
    condvar: std::sync::Condvar,
}

#[cfg(not(feature = "async"))]
#[derive(Debug)]
struct SemaphoreState {
    permits: u32,
    /// Set once, by [`Semaphore::close`].
    closed: bool,
}

#[cfg(not(feature = "async"))]
#[derive(Debug, Error)]
pub struct AcquireError;

#[cfg(not(feature = "async"))]
impl std::fmt::Display for AcquireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Failed to acquire semaphore.")
    }
}

/// An implementation of a limited tokio::sync::Semaphore using std::sync primitives -
/// for multi-threaded environments, where tokio::sync::Semaphore is not available.
///
/// No code panics while holding `inner`, so it is never poisoned by this type. Should a
/// panic poison it anyway, the guarded count and flag are plain values that are always valid,
/// so the methods take the lock from the [`PoisonError`] and go on, instead of panicking
/// (which would also abort the process when it happens in [`SemaphorePermit::drop`]
/// during unwinding).
#[cfg(not(feature = "async"))]
impl Semaphore {
    pub fn new(value: u32) -> Self {
        Self {
            inner: std::sync::Mutex::new(SemaphoreState {
                permits: value,
                closed: false,
            }),
            condvar: std::sync::Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, SemaphoreState> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn acquire(&self) -> Result<SemaphorePermit<'_>, AcquireError> {
        self.acquire_many(1)
    }

    /// Waits for `count` permits. Fails once the semaphore is [closed](Self::close), even if
    /// it has enough permits.
    pub fn acquire_many(&self, count: u32) -> Result<SemaphorePermit<'_>, AcquireError> {
        let mut guard = self
            .condvar
            .wait_while(self.lock(), |s| !s.closed && s.permits < count)
            .unwrap_or_else(PoisonError::into_inner);
        if guard.closed {
            return Err(AcquireError);
        }
        guard.permits -= count;
        Ok(SemaphorePermit { sem: self, count })
    }

    /// Adds `count` permits. The count saturates at [`u32::MAX`].
    pub fn add_permits(&self, count: usize) {
        let count = u32::try_from(count).unwrap_or(u32::MAX);
        let mut guard = self.lock();
        guard.permits = guard.permits.saturating_add(count);
        self.condvar.notify_all();
    }

    /// Fails every waiting and later acquire.
    pub fn close(&self) {
        self.lock().closed = true;
        self.condvar.notify_all();
    }

    pub fn available_permits(&self) -> usize {
        self.lock().permits as usize
    }
}

#[cfg(not(feature = "async"))]
pub struct SemaphorePermit<'a> {
    sem: &'a Semaphore,
    count: u32,
}

#[cfg(not(feature = "async"))]
impl SemaphorePermit<'_> {
    pub fn forget(&mut self) {
        self.count = 0;
    }
}

#[cfg(not(feature = "async"))]
impl<'a> Drop for SemaphorePermit<'a> {
    fn drop(&mut self) {
        self.sem.add_permits(self.count as usize);
    }
}

/// A label naming which group of threads failed to join, in
/// [`Error::JoinError`](crate::Error::JoinError).
///
/// It is for display only: it names the group in the error's message and carries no data.
/// Don't branch on it; new groups may be added.
#[cfg(not(feature = "async"))]
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadGroupTag {
    /// The threads of a parallel file copy.
    CopyThreads,
    /// A connection worker's receive and send threads.
    WorkerThreads,
}

#[cfg(not(feature = "async"))]
impl std::fmt::Display for ThreadGroupTag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ThreadGroupTag::CopyThreads => "copy",
            ThreadGroupTag::WorkerThreads => "connection worker",
        })
    }
}

/// Joins every thread in `handles` and returns their results, in order.
///
/// It joins all of them even after one has panicked, so no thread outlives the call. If any
/// panicked, returns [`Error::JoinError`](crate::Error::JoinError) with how many of them
/// did, out of the total.
#[cfg(feature = "multi_threaded")]
pub(crate) fn join_all<T>(
    threads: ThreadGroupTag,
    handles: impl IntoIterator<Item = JoinHandle<T>>,
) -> crate::Result<Vec<T>> {
    let mut results = Vec::new();
    let mut total = 0;
    for handle in handles {
        total += 1;
        if let Ok(result) = handle.join() {
            results.push(result);
        }
    }
    let failed = total - results.len();
    if failed > 0 {
        return Err(crate::Error::JoinError {
            threads,
            failed,
            total,
        });
    }
    Ok(results)
}

/// Runs `f` with the current Tokio runtime, or returns [`Error::InvalidState`](crate::Error::InvalidState)
/// naming `what` if there is none.
///
/// Use it before spawning from code that is not itself async, such as a `Drop`
/// or a plain `fn`: `tokio::spawn` panics outside a runtime, for example on a
/// plain thread or after the runtime that ran the connection has shut down.
#[cfg(feature = "async")]
pub(crate) fn with_current_runtime<R>(
    what: &str,
    f: impl FnOnce(&tokio::runtime::Handle) -> R,
) -> crate::Result<R> {
    let runtime = tokio::runtime::Handle::try_current().map_err(|e| {
        crate::Error::InvalidState(format!("{what} must run within a Tokio runtime: {e}"))
    })?;
    Ok(f(&runtime))
}

#[cfg(all(test, feature = "async"))]
mod runtime_tests {
    use super::with_current_runtime;

    #[test]
    fn test_with_current_runtime_outside_runtime() {
        let mut called = false;
        let result = with_current_runtime("test", |_| called = true);
        assert!(matches!(result, Err(crate::Error::InvalidState(_))));
        assert!(!called, "the closure must not run without a runtime");
    }

    #[tokio::test]
    async fn test_with_current_runtime_inside_runtime() {
        let joined = with_current_runtime("test", |runtime| runtime.spawn(async { 7 }))
            .expect("a runtime is running");
        assert_eq!(joined.await.expect("the task completes"), 7);
    }
}

#[cfg(all(test, not(feature = "async")))]
mod tests {
    use super::Semaphore;

    /// `join_all` waits for every thread, also after one panicked, and counts the panics.
    #[cfg(feature = "multi_threaded")]
    #[test]
    fn join_all_joins_every_thread() {
        use super::ThreadGroupTag;
        use super::join_all;
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };

        let finished = Arc::new(AtomicBool::new(false));
        let handles = vec![
            std::thread::spawn(|| panic!("the first thread panics")),
            std::thread::spawn({
                let finished = finished.clone();
                move || {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    finished.store(true, Ordering::SeqCst);
                }
            }),
            std::thread::spawn(|| {}),
        ];
        let result = join_all(ThreadGroupTag::CopyThreads, handles);
        assert!(
            matches!(
                result,
                Err(crate::Error::JoinError {
                    threads: ThreadGroupTag::CopyThreads,
                    failed: 1,
                    total: 3,
                })
            ),
            "{result:?}"
        );
        assert!(
            finished.load(Ordering::SeqCst),
            "join_all returned before the slow thread finished"
        );

        let results = join_all(
            ThreadGroupTag::WorkerThreads,
            [std::thread::spawn(|| 1), std::thread::spawn(|| 2)],
        );
        assert_eq!(results.unwrap(), vec![1, 2]);
    }

    #[test]
    fn add_permits_saturates() {
        let sem = Semaphore::new(0);
        sem.add_permits(u32::MAX as usize - 1);
        sem.add_permits(u32::MAX as usize - 1);
        assert_eq!(sem.available_permits(), u32::MAX as usize);
        // The semaphore still works after saturating.
        sem.acquire_many(2).unwrap().forget();
        assert_eq!(sem.available_permits(), u32::MAX as usize - 2);
    }

    /// Closing wakes a waiting acquire, and fails later ones even with enough permits.
    #[test]
    fn close_fails_waiting_and_later_acquires() {
        let sem = Semaphore::new(1);
        std::thread::scope(|s| {
            let waiting = s.spawn(|| sem.acquire_many(2).is_err());
            std::thread::sleep(std::time::Duration::from_millis(50));
            sem.close();
            assert!(waiting.join().unwrap());
        });
        assert_eq!(sem.available_permits(), 1);
        assert!(sem.acquire().is_err());
    }

    #[test]
    fn poisoned_semaphore_does_not_panic() {
        let sem = Semaphore::new(1);
        std::thread::scope(|s| {
            s.spawn(|| {
                let _guard = sem.inner.lock().unwrap();
                panic!("poison the semaphore mutex");
            })
            .join()
            .unwrap_err();
        });
        assert!(sem.inner.is_poisoned());

        let permit = sem.acquire().unwrap();
        assert_eq!(sem.available_permits(), 0);
        drop(permit);
        sem.add_permits(1);
        assert_eq!(sem.available_permits(), 2);
    }
}
