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

use super::{DisconnectReason, Worker};

/// Single-threaded worker.
pub struct SingleWorker {
    // for trait compatibility, we need to use RefCell here,
    // since we can't have mutable references to the same object in multiple threads,
    // which is useful in the async worker.
    transport: Mutex<OnceLock<Box<dyn SmbTransport>>>,
    transformer: Transformer,
    disconnect: DisconnectReason,
}

impl Worker for SingleWorker {
    fn start(transport: Box<dyn SmbTransport>, timeout: Duration) -> crate::Result<Arc<Self>> {
        transport.set_read_timeout(timeout)?;
        Ok(Arc::new(Self {
            transport: Mutex::new(OnceLock::from(transport)),
            transformer: Transformer::default(),
            disconnect: DisconnectReason::default(),
        }))
    }

    fn stop(&self) -> crate::Result<()> {
        self.transport
            .lock()?
            .take()
            .ok_or_else(|| self.disconnect.error())?;
        Ok(())
    }

    fn disconnect_on(&self, violation: SecurityViolation) {
        self.disconnect.set(violation);
        match self.transport.lock() {
            Ok(mut transport) => drop(transport.take()),
            Err(e) => log::debug!("Transport lock poisoned while disconnecting: {e}"),
        }
    }

    fn send(&self, msg: OutgoingMessage) -> crate::Result<SendMessageResult> {
        let msg_id = msg.message.header.message_id;
        let return_raw_data = msg.return_raw_data;

        let msg_to_send = self.transformer.transform_outgoing(msg)?;

        let mut t = self.transport.lock()?;
        let transport = t.get_mut().ok_or_else(|| self.disconnect.error())?;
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
        let transport = t.get_mut().ok_or_else(|| self.disconnect.error())?;

        if options.timeout.is_some() {
            // TODO: implement receive with timeout in options.
            unimplemented!("Receive with timeout is not supported in SingleWorker");
        }

        let im = match transport.receive() {
            Ok(msg) => self.transformer.transform_incoming(msg),
            Err(e) => Err(e.into()),
        };
        let im = im.map_err(|e| self._on_error(&mut t, e))?;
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
    /// Drops the transport if `error` ends the connection, so later calls fail at once,
    /// and returns the error for the caller.
    ///
    /// The connection ends when the server closed it, or on a [`SecurityViolation`] that
    /// requires a disconnect; later calls then report that violation.
    fn _on_error(&self, transport: &mut OnceLock<Box<dyn SmbTransport>>, error: Error) -> Error {
        match error {
            Error::ConnectionStopped => {
                log::error!("Connection closed.");
                transport.take();
            }
            Error::SecurityViolation(violation) if violation.requires_disconnect() => {
                self.disconnect.set(violation);
                transport.take();
            }
            _ => {}
        }
        error
    }
}

impl std::fmt::Debug for SingleWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleWorker").finish_non_exhaustive()
    }
}
