use crate::{error::*, sync_helpers::*};
use smb_transport::{
    IoVec, SmbTransport, SmbTransportRead, SmbTransportShutdown, SmbTransportWrite,
};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Weak};
use std::time::Duration;

use crate::{Error, msg_handler::IncomingMessage};

use super::{backend_trait::MultiWorkerBackend, base::ParallelWorker};
use crate::connection::worker::StopReason;

/// A message to the send thread.
#[derive(Debug)]
pub enum SendLoopMessage {
    /// Sends this message to the server.
    Send(IoVec),
    /// Ends the send loop. Sent on stop and when the server closes the connection.
    Stop,
}

#[derive(Debug)]
pub struct ThreadingBackend {
    /// Weak, because the worker owns the backend. The loops hold the strong references
    /// they need, so a worker dropped without `stop()` is freed once its loops end.
    worker: Weak<ParallelWorker<Self>>,

    /// The loops' handles for the worker.
    loop_handles: Mutex<Option<(JoinHandle<()>, JoinHandle<()>)>>,
    stopped: AtomicBool,

    /// Closes the connection from outside the loop threads, which may be blocked in a read
    /// or a write. `stop` uses it.
    connection: Box<dyn SmbTransportShutdown>,
}

impl ThreadingBackend {
    /// Whether both loops have ended. Taken handles were joined by `stop()`.
    #[cfg(test)]
    pub(crate) fn loops_finished(&self) -> bool {
        match self.loop_handles.lock().unwrap().as_ref() {
            Some((recv, send)) => recv.is_finished() && send.is_finished(),
            None => true,
        }
    }

    fn is_cancelled(&self) -> bool {
        self.stopped.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Called by a loop that ended on [`Error::ConnectionStopped`]. Returns whether the
    /// server closed the connection (rather than [`stop`][MultiWorkerBackend::stop]).
    fn on_connection_stopped(&self) -> bool {
        let closed_by_server = !self.stopped.swap(true, std::sync::atomic::Ordering::SeqCst);
        if closed_by_server {
            log::error!("Connection was closed by the server.");
        }
        closed_by_server
    }
}

impl ThreadingBackend {
    /// Receives messages until the connection closes or the backend is stopped.
    ///
    /// `receive()` blocks with no read timeout, like the async backend's receive task.
    /// Closing the connection wakes it: `stop` does that through the shutdown handle, and
    /// the send loop does it when it ends (see [`Self::loop_send`]).
    fn loop_receive(
        &self,
        mut rtransport: Box<dyn SmbTransportRead>,
        worker: Arc<ParallelWorker<Self>>,
    ) {
        let mut closed_by_server = false;
        while !self.is_cancelled() {
            let next = rtransport.receive();
            match worker.incoming_data_callback(next) {
                Ok(_) => {}
                Err(Error::ConnectionStopped) => {
                    closed_by_server = self.on_connection_stopped();
                    break;
                }
                Err(e) => {
                    log::error!("Error in worker recv loop: {e}");
                }
            }
        }
        log::debug!("Receive loop finished. Cleaning up.");
        worker.stop_and_fail_waiters(StopReason::ConnectionClosed);
        if closed_by_server {
            // The worker is stopped now, so waking the send thread ends its loop. If it is
            // blocked in a write instead, closing the connection ends it: the loop may have
            // ended on a security violation, with the server still connected but not
            // reading. The async backend's token does the same.
            if worker.sender.send(SendLoopMessage::Stop).is_err() {
                log::debug!("Send loop already exited; nothing to wake.");
            }
            self.disconnect();
        }
    }

    fn loop_send(
        &self,
        mut wtransport: Box<dyn SmbTransportWrite>,
        send_channel: mpsc::Receiver<SendLoopMessage>,
        worker: Arc<ParallelWorker<Self>>,
    ) {
        loop {
            match Self::loop_send_next(&worker, send_channel.recv(), wtransport.as_mut()) {
                Ok(_) => {}
                Err(Error::ConnectionStopped) => {
                    self.on_connection_stopped();
                    break;
                }
                Err(e) => {
                    log::error!("Error in worker send loop: {e}");
                }
            }
        }
        // Close the connection. If the send loop ended on its own (a send failed), this
        // wakes the receive thread, which is blocked reading the same connection.
        if let Err(e) = wtransport.shutdown() {
            log::debug!("Failed to shut down the connection: {e}");
        }
        log::debug!("Send loop finished.");
    }

    #[inline]
    fn loop_send_next(
        worker: &Arc<ParallelWorker<Self>>,
        message: Result<SendLoopMessage, mpsc::RecvError>,
        wtransport: &mut dyn SmbTransportWrite,
    ) -> crate::Result<()> {
        match message? {
            SendLoopMessage::Send(message) => worker.outgoing_data_callback(message, wtransport),
            SendLoopMessage::Stop => Err(Error::ConnectionStopped),
        }
    }
}

impl MultiWorkerBackend for ThreadingBackend {
    type SendMessage = SendLoopMessage;

    type AwaitingNotifier = std::sync::mpsc::Sender<crate::Result<IncomingMessage>>;
    type AwaitingWaiter = std::sync::mpsc::Receiver<crate::Result<IncomingMessage>>;

    fn start(
        transport: Box<dyn SmbTransport>,
        worker: Arc<ParallelWorker<Self>>,
        send_channel_recv: mpsc::Receiver<Self::SendMessage>,
    ) -> crate::Result<Arc<Self>>
    where
        Self: std::fmt::Debug,
        Self::AwaitingNotifier: std::fmt::Debug,
    {
        let connection = transport.shutdown_handle()?;
        let (rtransport, wtransport) = transport.split()?;
        let backend = Arc::new(Self {
            worker: Arc::downgrade(&worker),
            loop_handles: Mutex::new(None),
            stopped: AtomicBool::new(false),
            connection,
        });

        // Start the worker loops - send and receive.
        let backend_receive = backend.clone();
        let backend_send = backend.clone();
        let worker_receive = worker.clone();

        let handle1 =
            std::thread::spawn(move || backend_receive.loop_receive(rtransport, worker_receive));
        let handle2 = std::thread::spawn(move || {
            backend_send.loop_send(wtransport, send_channel_recv, worker)
        });

        backend.loop_handles.lock()?.replace((handle1, handle2));

        Ok(backend)
    }

    fn stop(&self) -> crate::Result<()> {
        log::debug!("Stopping worker.");

        self.stopped
            .store(true, std::sync::atomic::Ordering::SeqCst);

        let handles = self
            .loop_handles
            .lock()?
            .take()
            .ok_or(Error::ConnectionStopped)?;

        // Wake up the sender to stop the loop. If the send loop has already exited
        // (e.g. the connection was closed), the channel is closed and there is nothing to wake.
        // `stop` is called through the worker, so it is still alive here.
        match self.worker.upgrade() {
            Some(worker) if worker.sender.send(SendLoopMessage::Stop).is_ok() => {}
            _ => log::debug!("Send loop already exited; nothing to wake."),
        }
        // The send thread may be blocked in a write (the peer stopped reading) and never see
        // the message, and the receive thread is blocked in a read. Closing the connection
        // from here ends both, without relying on either loop to make progress.
        if let Err(e) = self.connection.shutdown() {
            log::debug!("Failed to shut down the connection: {e}");
        }

        // Join the threads.
        handles
            .0
            .join()
            .map_err(|_| Error::JoinError("Receive thread panicked".to_string()))?;

        handles
            .1
            .join()
            .map_err(|_| Error::JoinError("Send thread panicked".to_string()))?;

        Ok(())
    }

    fn disconnect(&self) {
        // Wakes the receive thread with a closed connection. It then ends as on a server
        // close, and wakes the send thread.
        if let Err(e) = self.connection.shutdown() {
            log::debug!("Failed to shut down the connection: {e}");
        }
    }

    fn wrap_msg_to_send(msg: IoVec) -> Self::SendMessage {
        SendLoopMessage::Send(msg)
    }

    fn make_notifier_awaiter_pair() -> (Self::AwaitingNotifier, Self::AwaitingWaiter) {
        std::sync::mpsc::channel()
    }

    fn wait_on_waiter(
        waiter: Self::AwaitingWaiter,
        timeout: Duration,
    ) -> crate::Result<IncomingMessage> {
        if timeout == Duration::ZERO {
            return waiter.recv().map_err(|_| Error::ConnectionStopped)?;
        }

        waiter.recv_timeout(timeout).map_err(|e| match e {
            std::sync::mpsc::RecvTimeoutError::Timeout => {
                Error::OperationTimeout(TimedOutTask::ReceiveNextMessage, timeout)
            }
            _ => Error::ConnectionStopped,
        })?
    }

    fn send_notify(
        tx: Self::AwaitingNotifier,
        msg: crate::Result<IncomingMessage>,
    ) -> crate::Result<()> {
        tx.send(msg).map_err(|_| {
            Error::MessageProcessingError("Failed to send message to awaiting task.".to_string())
        })
    }

    fn make_send_channel_pair() -> (
        mpsc::Sender<Self::SendMessage>,
        mpsc::Receiver<Self::SendMessage>,
    ) {
        mpsc::channel()
    }
}
