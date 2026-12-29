use crate::{
    connection::{credits::Credits, transformer::Transformer},
    error::*,
    msg_handler::{IncomingMessage, OutgoingMessage, ReceiveOptions, SendMessageResult},
};
use smb_transport::{SmbTransport, SmbTransportShutdown};
use std::sync::OnceLock;
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use super::{StopReason, StopState, Worker};

/// Single-threaded worker.
pub struct SingleWorker {
    // for trait compatibility, we need to use RefCell here,
    // since we can't have mutable references to the same object in multiple threads,
    // which is useful in the async worker.
    transport: Mutex<OnceLock<Box<dyn SmbTransport>>>,
    /// Closes the connection without the transport lock, which a call blocked in a read
    /// holds. `stop` and `disconnect_on` close through it first, so they don't wait for
    /// that read to time out.
    connection: Box<dyn SmbTransportShutdown>,
    transformer: Transformer,
    credits: Credits,
    /// Whether the connection stopped, and why. The transport is dropped when it does.
    stop_state: StopState,
    /// The connection's read timeout. A receive with its own timeout restores it afterwards.
    timeout: Duration,
}

impl Worker for SingleWorker {
    fn start(transport: Box<dyn SmbTransport>, timeout: Duration) -> crate::Result<Arc<Self>> {
        transport.set_read_timeout(Self::socket_read_timeout(timeout))?;
        let connection = transport.shutdown_handle()?;
        let credits = Credits::default();
        Ok(Arc::new(Self {
            transport: Mutex::new(OnceLock::from(transport)),
            connection,
            transformer: Transformer::default(),
            stop_state: StopState::new(&credits),
            credits,
            timeout,
        }))
    }

    fn stop(&self) -> crate::Result<()> {
        let stopped_here = self._close(StopReason::Requested);
        self._drop_transport();
        if stopped_here {
            Ok(())
        } else {
            Err(self.stop_state.error())
        }
    }

    fn disconnect_on(&self, violation: SecurityViolation) {
        self._close(StopReason::SecurityViolation(violation));
        self._drop_transport();
    }

    fn send(&self, msg: OutgoingMessage) -> crate::Result<SendMessageResult> {
        let msg_id = msg.message.header.message_id;
        let return_raw_data = msg.return_raw_data;

        let msg_to_send = self.transformer.transform_outgoing(msg)?;

        let mut t = self.transport.lock()?;
        let transport = t.get_mut().ok_or_else(|| self.stop_state.error())?;
        if let Err(e) = transport.send(&msg_to_send) {
            return Err(self._on_error(&mut t, e.into()));
        }

        let raw_msg = if return_raw_data {
            Some(msg_to_send)
        } else {
            None
        };

        Ok(SendMessageResult::new(msg_id, raw_msg))
    }

    fn receive_next<'a>(&self, options: &'a ReceiveOptions<'a>) -> crate::Result<IncomingMessage> {
        // Receive next message
        let mut t = self.transport.lock()?;
        let transport = t.get_mut().ok_or_else(|| self.stop_state.error())?;

        let msg = match options.timeout {
            Some(timeout) => Self::receive_with_timeout(transport.as_mut(), timeout, self.timeout),
            None => transport.receive().map_err(Error::from),
        };
        let im = msg
            .and_then(|msg| self.transformer.transform_incoming(msg))
            .map_err(|e| self._on_error(&mut t, e))?;
        self.credits.response_received(&im.message.header);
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

    fn credits(&self) -> &Credits {
        &self.credits
    }
}

impl SingleWorker {
    /// Whether the connection stopped, and why.
    pub(crate) fn stop_state(&self) -> &StopState {
        &self.stop_state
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

    /// Ends the connection for `reason`: records it, and closes the connection, which
    /// wakes a call blocked reading it. Returns whether this call stopped the connection.
    ///
    /// `stop`, `disconnect_on` and `_on_error` all end the connection here, then drop the
    /// transport, so later calls fail at once with the stopped connection's error.
    fn _close(&self, reason: StopReason) -> bool {
        let stopped_here = self.stop_state.stop(reason);
        if let Err(e) = self.connection.shutdown() {
            log::debug!("Failed to shut down the connection: {e}");
        }
        stopped_here
    }

    /// Drops the transport, once a call blocked reading it has returned.
    fn _drop_transport(&self) {
        match self.transport.lock() {
            Ok(mut transport) => drop(transport.take()),
            Err(e) => log::debug!("Transport lock poisoned while dropping it: {e}"),
        }
    }

    /// Drops the transport if `error` ends the connection, and returns the error for the
    /// caller: then the stopped connection's error, so a call that `stop` or
    /// `disconnect_on` woke reports why.
    ///
    /// The connection ends when it was closed, or on a [`SecurityViolation`] that should
    /// end it (see [`SecurityViolation::should_disconnect`]).
    fn _on_error(&self, transport: &mut OnceLock<Box<dyn SmbTransport>>, error: Error) -> Error {
        let reason = match error {
            Error::ConnectionStopped => {
                if !self.stop_state.is_stopped() {
                    log::error!("Connection was closed by the server.");
                }
                StopReason::ConnectionClosed
            }
            Error::SecurityViolation(violation) if violation.should_disconnect() => {
                StopReason::SecurityViolation(violation)
            }
            error => return error,
        };
        self._close(reason);
        transport.take();
        self.stop_state.error()
    }
}

impl std::fmt::Debug for SingleWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleWorker")
            .field("stop_state", &self.stop_state)
            .finish_non_exhaustive()
    }
}
