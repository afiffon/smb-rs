//! The connection's notification job.
//!
//! The worker passes the server's unsolicited messages (SMB2 OPLOCK_BREAK and
//! SERVER_TO_CLIENT_NOTIFICATION, MS-SMB2 3.2.5.19) to a channel. The job receives them and
//! hands each to the connection's handler, which routes it to its session.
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
pub(crate) trait NotificationJob: Sized {
    /// Whether this threading model runs the job, so the client may ask the server for
    /// notifications.
    const SUPPORTED: bool;

    /// Connects the job to `worker`'s notification channel and starts it. `label` names the
    /// connection in log lines.
    fn start(
        handler: &Arc<ConnectionMessageHandler>,
        worker: &Arc<WorkerImpl>,
        label: String,
    ) -> crate::Result<Self>;

    /// Asks the job to stop, without waiting for it.
    fn stop(&self);
}

/// Hands one notification to `handler`, logging a failure with the connection's `label` and
/// the notification's session.
#[cfg(not(feature = "single_threaded"))]
#[maybe_async]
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
