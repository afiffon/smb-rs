use super::NotificationJob;
use crate::Error;
use crate::connection::{ConnectionMessageHandler, worker::WorkerImpl};
use crate::sync_helpers::*;

/// The `single_threaded` model has no notification job: nothing would run it.
pub(crate) struct NoNotificationJob;

impl NotificationJob for NoNotificationJob {
    const SUPPORTED: bool = false;

    fn start(
        _handler: Weak<ConnectionMessageHandler>,
        _worker: &Arc<WorkerImpl>,
        _label: String,
    ) -> crate::Result<()> {
        Err(Error::InvalidState(
            "Notifications are not supported in single_threaded builds.".to_string(),
        ))
    }
}
