pub mod worker_trait;
pub use worker_trait::*;

#[cfg(not(feature = "async"))]
fn is_read_timeout(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    )
}

#[cfg(feature = "single_threaded")]
pub mod single_worker;
#[cfg(feature = "single_threaded")]
pub use single_worker::SingleWorker as WorkerImpl;

#[cfg(not(feature = "single_threaded"))]
mod parallel;
#[cfg(not(feature = "single_threaded"))]
pub use parallel::ParallelWorker as WorkerImpl;
