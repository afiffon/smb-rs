use crate::{error::*, sync_helpers::*};
use smb_transport::{IoVec, SmbTransport, SmbTransportRead, SmbTransportWrite};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use crate::{Error, msg_handler::IncomingMessage};

use super::{backend_trait::MultiWorkerBackend, base::ParallelWorker};

#[derive(Debug)]
pub struct ThreadingBackend {
    worker: Arc<ParallelWorker<Self>>,

    /// The loops' handles for the worker.
    loop_handles: Mutex<Option<(JoinHandle<()>, JoinHandle<()>)>>,
    stopped: AtomicBool,
}

impl ThreadingBackend {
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
    /// The send loop wakes it on stop by shutting the connection down (see [`Self::loop_send`]).
    fn loop_receive(&self, mut rtransport: Box<dyn SmbTransportRead>) {
        let mut closed_by_server = false;
        while !self.is_cancelled() {
            let next = rtransport.receive();
            match self.worker.incoming_data_callback(next) {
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
        self.worker.stop_and_fail_waiters();
        // The worker is stopped now, so waking the send thread ends its loop, which then
        // shuts the connection down, as `stop` would.
        if closed_by_server && self.worker.sender.send(None).is_err() {
            log::debug!("Send loop already exited; nothing to wake.");
        }
    }

    fn loop_send(
        &self,
        mut wtransport: Box<dyn SmbTransportWrite>,
        send_channel: mpsc::Receiver<Option<IoVec>>,
    ) {
        loop {
            match self.loop_send_next(send_channel.recv(), wtransport.as_mut()) {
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
        // Wake the receive thread, which is blocked reading the same connection.
        if let Err(e) = wtransport.shutdown() {
            log::debug!("Failed to shut down the connection: {e}");
        }
        log::debug!("Send loop finished.");
    }

    #[inline]
    fn loop_send_next(
        &self,
        message: Result<Option<IoVec>, mpsc::RecvError>,
        wtransport: &mut dyn SmbTransportWrite,
    ) -> crate::Result<()> {
        self.worker.outgoing_data_callback(message?, wtransport)
    }
}

impl MultiWorkerBackend for ThreadingBackend {
    type SendMessage = Option<IoVec>;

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
        let backend = Arc::new(Self {
            worker,
            loop_handles: Mutex::new(None),
            stopped: AtomicBool::new(false),
        });

        // Start the worker loops - send and receive.
        let backend_receive = backend.clone();
        let (rtransport, wtransport) = transport.split()?;
        let backend_send = backend.clone();

        let handle1 = std::thread::spawn(move || backend_receive.loop_receive(rtransport));
        let handle2 =
            std::thread::spawn(move || backend_send.loop_send(wtransport, send_channel_recv));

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
        if self.worker.sender.send(None).is_err() {
            log::debug!("Send loop already exited; nothing to wake.");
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

    fn wrap_msg_to_send(msg: IoVec) -> Self::SendMessage {
        Some(msg)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closed_response_channel_is_a_typed_disconnect() {
        for timeout in [Duration::ZERO, Duration::from_secs(1)] {
            let (tx, rx) = ThreadingBackend::make_notifier_awaiter_pair();
            drop(tx);
            let result = ThreadingBackend::wait_on_waiter(rx, timeout);
            assert!(matches!(result, Err(Error::ConnectionStopped)));
        }
    }

    /// Regression test for #208: once the send loop has exited (the connection died),
    /// stopping the backend must not panic on the closed send channel.
    #[test]
    fn stop_after_send_loop_exited_does_not_panic() {
        let (sender, receiver) = ThreadingBackend::make_send_channel_pair();
        drop(receiver);
        let backend = ThreadingBackend {
            worker: Arc::new(super::super::base::tests::worker_for_test(sender)),
            loop_handles: Mutex::new(Some((std::thread::spawn(|| {}), std::thread::spawn(|| {})))),
            stopped: AtomicBool::new(false),
        };
        assert!(backend.stop().is_ok());
    }

    #[test]
    fn response_timeout_is_distinct_from_disconnect() {
        let (_tx, rx) = ThreadingBackend::make_notifier_awaiter_pair();
        let result = ThreadingBackend::wait_on_waiter(rx, Duration::from_millis(1));
        assert!(matches!(result, Err(Error::OperationTimeout(..))));
    }
}
