use super::{NotificationJob, handle_notification};
use crate::connection::{ConnectionMessageHandler, worker::WorkerImpl};
use crate::sync_helpers::*;

/// The notification job of the `async` model: a tokio task.
pub(crate) struct AsyncNotificationJob;

impl NotificationJob for AsyncNotificationJob {
    const SUPPORTED: bool = true;

    fn start(
        handler: Weak<ConnectionMessageHandler>,
        worker: &Arc<WorkerImpl>,
        label: String,
    ) -> crate::Result<()> {
        const CHANNEL_BUFFER_SIZE: usize = 10;
        let (tx, mut rx) = mpsc::channel(CHANNEL_BUFFER_SIZE);
        worker.start_notify_channel(tx)?;
        tokio::spawn(async move {
            while let Some(msg) = rx.recv().await {
                let Some(handler) = handler.upgrade() else {
                    log::debug!("[{label}] Connection is gone.");
                    break;
                };
                handle_notification(&handler, &label, msg).await;
            }
            log::info!("[{label}] Notification job stopped.");
        });
        Ok(())
    }
}
