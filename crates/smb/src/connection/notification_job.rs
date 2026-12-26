//! The connection's notification job.
//!
//! The worker passes the server's unsolicited messages (OPLOCK_BREAK notifications,
//! MS-SMB2 2.2.23, and SERVER_TO_CLIENT_NOTIFICATION, MS-SMB2 2.2.44) to a channel. The job receives them and
//! hands each to the connection's handler, which routes it to its session.
//!
//! The job holds only a [`Weak`] to the handler, so it doesn't keep a connection the user
//! dropped alive. It ends when the worker closes the channel, which it does when the
//! connection stops (a stop, a close by the server, or a dropped handler, which stops the
//! worker), or when it finds the handler gone.
//!
//! There is one implementation per threading model, picked at compile time as the worker is:
//! - `async`: a tokio task ([`AsyncNotificationJob`](async_job::AsyncNotificationJob)).
//! - `multi_threaded`: a thread ([`ThreadingNotificationJob`](threading_job::ThreadingNotificationJob)).
//! - `single_threaded`: none ([`NoNotificationJob`](no_job::NoNotificationJob)). Nothing would run
//!   it, so the client doesn't ask the server for notifications.

use super::ConnectionMessageHandler;
use super::worker::WorkerImpl;
use crate::sync_helpers::*;

#[cfg(feature = "async")]
mod async_job;
#[cfg(feature = "async")]
pub(crate) use async_job::AsyncNotificationJob as NotificationJobImpl;

#[cfg(feature = "multi_threaded")]
mod threading_job;
#[cfg(feature = "multi_threaded")]
pub(crate) use threading_job::ThreadingNotificationJob as NotificationJobImpl;

#[cfg(feature = "single_threaded")]
mod no_job;
#[cfg(feature = "single_threaded")]
pub(crate) use no_job::NoNotificationJob as NotificationJobImpl;

/// A job that receives the worker's notifications and hands them to the connection's
/// handler.
#[maybe_async(AFIT)]
pub(crate) trait NotificationJob {
    /// Whether this threading model runs the job, so the client may ask the server for
    /// notifications.
    const SUPPORTED: bool;

    /// Connects a job to `worker`'s notification channel and starts it. It runs until the
    /// worker's connection stops or `handler` is gone. `label` names the connection in log
    /// lines.
    fn start(
        handler: Weak<ConnectionMessageHandler>,
        worker: &Arc<WorkerImpl>,
        label: String,
    ) -> crate::Result<()>;

    /// Hands one notification to `handler`, logging a failure with the connection's `label`
    /// and the notification's session.
    #[cfg(not(feature = "single_threaded"))]
    async fn handle_notification(
        handler: &ConnectionMessageHandler,
        label: &str,
        msg: crate::msg_handler::IncomingMessage,
    ) {
        use crate::msg_handler::MessageHandler;
        let session_id = msg.message.header.session_id;
        if let Err(e) = handler.notify(msg).await {
            log::error!("[{label}] Error handling notification for session {session_id:#x}: {e:?}");
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::connection::{
        SigningMode,
        tests::handler_for_test,
        transformer::tests::conn_info,
        worker::tests::{LIMIT, Step, serve, start_worker},
    };
    use crate::sync_helpers::*;
    use std::time::{Duration, Instant};

    #[cfg(not(feature = "async"))]
    use std::thread::sleep;
    #[cfg(feature = "async")]
    use tokio::time::sleep;

    /// Waits up to [`LIMIT`] for `done`, failing with `what` if it doesn't happen.
    #[maybe_async]
    async fn wait_for(what: &str, done: impl Fn() -> bool) {
        let start = Instant::now();
        while !done() {
            assert!(start.elapsed() < LIMIT, "{what}");
            sleep(Duration::from_millis(10)).await;
        }
    }

    /// The notification job ends as soon as the connection stops, whether by a stop or by
    /// the server closing it, and lets go of the handler. The `multi_threaded` job used to
    /// poll a flag that only the handler's `Drop` set, and the `async` job waited for a
    /// cancellation that only that `Drop` sent, so after a stop both ran on.
    #[cfg(not(feature = "single_threaded"))]
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn job_ends_when_the_connection_stops() {
        use crate::connection::worker::Worker;

        // case, server script
        let cases = [
            ("stop", vec![Step::Pause(Duration::from_secs(10))]),
            (
                "server close",
                vec![Step::Pause(Duration::from_millis(500))],
            ),
        ];
        for (case, script) in cases {
            let worker = start_worker(serve(script)).await;
            let handler = handler_for_test(worker.clone());
            let started = handler
                .handler
                .start_notify(&conn_info(SigningMode::Enabled));
            assert!(started.is_ok(), "{case}: {started:?}");
            if case == "stop" {
                let stop = worker.stop().await;
                assert!(stop.is_ok(), "{case}: {stop:?}");
            }
            wait_for(&format!("{case}: the job still runs"), || {
                Arc::strong_count(&handler.handler) == 1 && Arc::weak_count(&handler.handler) == 0
            })
            .await;
        }
    }

    /// Starting the job where there is no Tokio runtime is an error, not a panic, and leaves
    /// the worker's notification channel unset, so the job can still be started later.
    #[cfg(feature = "async")]
    #[tokio::test]
    async fn start_without_a_runtime_is_an_error() {
        let worker = start_worker(serve(vec![Step::Pause(Duration::from_secs(10))])).await;
        let handler = handler_for_test(worker.clone());
        let info = conn_info(SigningMode::Enabled);

        let outside =
            std::thread::scope(|s| s.spawn(|| handler.handler.start_notify(&info)).join())
                .expect("starting the job panicked");
        assert!(
            matches!(outside, Err(crate::Error::InvalidState(_))),
            "{outside:?}"
        );

        let inside = handler.handler.start_notify(&info);
        assert!(inside.is_ok(), "{inside:?}");
    }

    /// A connection handler with a notification job is freed once the user drops it: the job
    /// holds no strong reference to it. It used to hold an `Arc`, and only the handler's
    /// `Drop` stopped it, so neither was ever freed. `single_threaded` has no job.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn handler_with_a_job_is_freed_when_dropped() {
        use super::{NotificationJob, NotificationJobImpl};

        let worker = start_worker(serve(vec![Step::Pause(Duration::from_secs(10))])).await;
        let handler = handler_for_test(worker.clone());
        if NotificationJobImpl::SUPPORTED {
            let started = handler
                .handler
                .start_notify(&conn_info(SigningMode::Enabled));
            assert!(started.is_ok(), "{started:?}");
        }
        let weak = handler.weak();
        drop(handler);
        wait_for("the handler is still alive", || weak.upgrade().is_none()).await;
    }
}
