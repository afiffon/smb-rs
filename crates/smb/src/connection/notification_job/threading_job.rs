use super::{NotificationJob, handle_notification};
use crate::connection::{ConnectionMessageHandler, worker::WorkerImpl};
use crate::sync_helpers::*;

/// The notification job of the `multi_threaded` model: a thread.
pub(crate) struct ThreadingNotificationJob;

impl NotificationJob for ThreadingNotificationJob {
    const SUPPORTED: bool = true;

    fn start(
        handler: Weak<ConnectionMessageHandler>,
        worker: &Arc<WorkerImpl>,
        label: String,
    ) -> crate::Result<()> {
        let (tx, rx) = mpsc::channel();
        worker.start_notify_channel(tx)?;
        std::thread::spawn(move || {
            while let Ok(msg) = rx.recv() {
                let Some(handler) = handler.upgrade() else {
                    log::debug!("[{label}] Connection is gone.");
                    break;
                };
                handle_notification(&handler, &label, msg);
            }
            log::info!("[{label}] Notification job stopped.");
        });
        Ok(())
    }
}
