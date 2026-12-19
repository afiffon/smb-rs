use super::{NotificationJob, handle_notification};
use crate::connection::{ConnectionMessageHandler, worker::WorkerImpl};
use crate::sync_helpers::*;
use std::sync::atomic::{AtomicBool, Ordering};

/// The notification job of the `multi_threaded` model: a thread.
pub(crate) struct ThreadingNotificationJob {
    stopped: Arc<AtomicBool>,
    label: String,
}

impl NotificationJob for ThreadingNotificationJob {
    const SUPPORTED: bool = true;

    fn start(
        handler: &Arc<ConnectionMessageHandler>,
        worker: &Arc<WorkerImpl>,
        label: String,
    ) -> crate::Result<Self> {
        let (tx, rx) = mpsc::channel();
        worker.start_notify_channel(tx)?;

        const POLLING_INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);
        let stopped = Arc::new(AtomicBool::new(false));
        let stopped_ref = stopped.clone();
        let handler = handler.clone();
        let thread_label = label.clone();
        std::thread::spawn(move || {
            let label = thread_label;
            while !stopped_ref.load(Ordering::SeqCst) {
                match rx.recv_timeout(POLLING_INTERVAL) {
                    Ok(notification) => handle_notification(&handler, &label, notification),
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        log::debug!("[{label}] Notification channel closed.");
                        break;
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                }
            }
            log::info!("[{label}] Notification handler thread stopped.");
        });
        Ok(Self { stopped, label })
    }

    fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        log::info!("[{}] Notification handler stopped.", self.label);
    }
}
