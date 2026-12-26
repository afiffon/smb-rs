use crate::{
    connection::transformer::Transformer,
    error::*,
    msg_handler::{IncomingMessage, OutgoingMessage, ReceiveOptions, SendMessageResult},
};
use smb_transport::SmbTransport;
use std::sync::OnceLock;
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use super::Worker;

/// Single-threaded worker.
pub struct SingleWorker {
    // for trait compatibility, we need to use RefCell here,
    // since we can't have mutable references to the same object in multiple threads,
    // which is useful in the async worker.
    transport: Mutex<OnceLock<Box<dyn SmbTransport>>>,
    transformer: Transformer,
    // None records shutdown if it wins the race with credit registration.
    credits: OnceLock<Option<Arc<crate::sync_helpers::Semaphore>>>,
    /// The connection's read timeout. A receive with its own timeout restores it afterwards.
    timeout: Duration,
}

impl Worker for SingleWorker {
    fn start(transport: Box<dyn SmbTransport>, timeout: Duration) -> crate::Result<Arc<Self>> {
        transport.set_read_timeout(Self::socket_read_timeout(timeout))?;
        Ok(Arc::new(Self {
            transport: Mutex::new(OnceLock::from(transport)),
            transformer: Transformer::default(),
            credits: Default::default(),
            timeout,
        }))
    }

    fn stop(&self) -> crate::Result<()> {
        self.close_credits();
        self.transport
            .lock()?
            .take()
            .ok_or(crate::Error::ConnectionStopped)?;
        Ok(())
    }

    fn send(&self, msg: OutgoingMessage) -> crate::Result<SendMessageResult> {
        let msg_id = msg.message.header.message_id;
        let return_raw_data = msg.return_raw_data;

        let msg_to_send = self.transformer.transform_outgoing(msg)?;

        let mut t = self.transport.lock()?;
        let transport = t.get_mut().ok_or(crate::Error::ConnectionStopped)?;
        let result = transport.send(&msg_to_send).map_err(Error::from);
        self.drop_if_closed(&mut t, result)?;

        let raw_msg = if return_raw_data {
            Some(msg_to_send)
        } else {
            None
        };

        Ok(SendMessageResult::new(msg_id, raw_msg))
    }

    fn receive_next(&self, options: &ReceiveOptions<'_>) -> crate::Result<IncomingMessage> {
        // Receive next message
        let mut self_mut = self.transport.lock()?;
        let transport = self_mut.get_mut().ok_or(crate::Error::ConnectionStopped)?;

        let msg = match options.timeout {
            Some(timeout) => Self::receive_with_timeout(transport.as_mut(), timeout, self.timeout),
            None => transport.receive().map_err(Error::from),
        };
        let msg = self.drop_if_closed(&mut self_mut, msg)?;
        // Transform the message
        let im = self.transformer.transform_incoming(msg)?;
        // Make sure this is our message.
        // In async clients, this is no issue, but here, we can't deal with unordered/unexpected message IDs.
        if im.message.header.message_id != options.msg_id {
            return Err(crate::Error::UnexpectedMessageId(
                im.message.header.message_id,
                options.msg_id,
            ));
        }
        Ok(im)
    }

    fn transformer(&self) -> &Transformer {
        &self.transformer
    }
}

impl SingleWorker {
    pub(crate) fn watch_credits(&self, credits: Arc<crate::sync_helpers::Semaphore>) {
        if self.credits.get_or_init(|| Some(credits.clone())).is_none() {
            credits.close();
        }
    }

    fn close_credits(&self) {
        if let Some(credits) = self.credits.get_or_init(|| None) {
            credits.close();
        }
    }

    /// Receives the next message with the read timeout set to `timeout`, then sets it back to
    /// the connection's `restore_timeout`, whether the receive succeeded or not.
    ///
    /// The receive's error comes first: a timeout that can't be restored on a failed
    /// receive is only logged. After a successful receive it is returned, since later
    /// receives would otherwise wait with the wrong timeout.
    fn receive_with_timeout(
        transport: &mut dyn SmbTransport,
        timeout: Duration,
        restore_timeout: Duration,
    ) -> crate::Result<Vec<u8>> {
        transport.set_read_timeout(Self::socket_read_timeout(timeout))?;
        let msg = transport.receive().map_err(Error::from);
        let restored = transport.set_read_timeout(Self::socket_read_timeout(restore_timeout));
        match msg {
            Ok(msg) => restored.map(|()| msg).map_err(Error::from),
            Err(e) => {
                if let Err(restore_error) = restored {
                    log::debug!(
                        "Ignoring failure to restore the read timeout after {e}: {restore_error}"
                    );
                }
                Err(e)
            }
        }
    }

    /// The socket read timeout for a connection or receive timeout. Zero is no timeout, as in
    /// [`ConnectionConfig::timeout`](crate::ConnectionConfig), and so is [`Duration::MAX`],
    /// which [`Directory::watch`](crate::Directory::watch) uses to wait without a deadline.
    fn socket_read_timeout(timeout: Duration) -> Option<Duration> {
        (!timeout.is_zero() && timeout != Duration::MAX).then_some(timeout)
    }

    /// Drops the transport once the connection is gone, so later calls fail at once.
    fn drop_if_closed<T>(
        &self,
        transport: &mut OnceLock<Box<dyn SmbTransport>>,
        result: crate::Result<T>,
    ) -> crate::Result<T> {
        if let Err(Error::ConnectionStopped) = result {
            log::error!("Connection closed.");
            self.close_credits();
            transport.take();
        }
        result
    }
}

impl std::fmt::Debug for SingleWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleWorker").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use crate::connection::worker::tests::{serve, start_worker};
    use crate::sync_helpers::Semaphore;
    use std::sync::Arc;

    #[test]
    fn late_credit_registration_during_shutdown_closes_semaphore() {
        let worker = start_worker(serve(vec![]));
        let credits = Arc::new(Semaphore::new(1));

        // Pause stop() after closing credits, before removing the transport.
        worker.close_credits();
        worker.watch_credits(credits.clone());

        assert!(credits.is_closed());
    }
}
