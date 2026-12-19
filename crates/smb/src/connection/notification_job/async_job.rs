use super::{NotificationJob, handle_notification};
use crate::connection::{ConnectionMessageHandler, worker::WorkerImpl};
use crate::sync_helpers::*;

/// The notification job of the `async` model: a tokio task.
pub(crate) struct AsyncNotificationJob {
    stop: CancellationToken,
    label: String,
}

impl NotificationJob for AsyncNotificationJob {
    const SUPPORTED: bool = true;

    fn start(
        handler: &Arc<ConnectionMessageHandler>,
        worker: &Arc<WorkerImpl>,
        label: String,
    ) -> crate::Result<Self> {
        const CHANNEL_BUFFER_SIZE: usize = 10;
        let (tx, mut rx) = mpsc::channel(CHANNEL_BUFFER_SIZE);
        worker.start_notify_channel(tx)?;
        let stop = CancellationToken::new();
        let stop_notification = stop.clone();
        let handler = handler.clone();
        let task_label = label.clone();
        tokio::spawn(async move {
            let label = task_label;
            loop {
                // `else` in `select!` only runs once every branch is disabled, so each
                // message is received in a branch of its own.
                select! {
                    _ = stop_notification.cancelled() => {
                        log::info!("[{label}] Notification handler cancelled.");
                        break;
                    }
                    msg = rx.recv() => {
                        let Some(msg) = msg else {
                            log::debug!("[{label}] Notification channel closed.");
                            break;
                        };
                        handle_notification(&handler, &label, msg).await;
                    }
                }
            }
            log::info!("[{label}] Notification handler thread stopped.");
        });
        Ok(Self { stop, label })
    }

    fn stop(&self) {
        self.stop.cancel();
        log::info!("[{}] Notification handler stopped.", self.label);
    }
}
