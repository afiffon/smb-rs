use crate::msg_handler::IncomingMessage;
use crate::{error::*, sync_helpers::*};
use smb_transport::{
    IoVec, SmbTransport, SmbTransportRead, SmbTransportShutdown, SmbTransportWrite,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::{select, sync::oneshot};

use super::backend_trait::MultiWorkerBackend;
use super::base::ParallelWorker;
use crate::connection::worker::StopReason;

#[derive(Debug)]
pub struct AsyncBackend {
    /// The loop handles for the workers.
    loop_handles: Mutex<Option<(JoinHandle<()>, JoinHandle<()>)>>,

    token: CancellationToken,
    /// Set once, by `stop` or by the first loop to see the connection close.
    stopped: AtomicBool,

    /// Closes the connection from outside the loops. `stop` uses it, so a read or a write
    /// pending in the OS ends at once, as in the threaded backend.
    connection: Box<dyn SmbTransportShutdown>,
}

impl AsyncBackend {
    /// Whether both loops have ended. Taken handles were joined by `stop()`.
    #[cfg(test)]
    pub(crate) async fn loops_finished(&self) -> bool {
        match self.loop_handles.lock().await.unwrap().as_ref() {
            Some((recv, send)) => recv.is_finished() && send.is_finished(),
            None => true,
        }
    }

    /// Internal message loop handler.
    async fn loop_receive(
        self: Arc<Self>,
        mut rtransport: Box<dyn SmbTransportRead>,
        worker: Arc<ParallelWorker<Self>>,
    ) {
        log::debug!("Starting worker loop.");
        let self_ref = self.as_ref();
        loop {
            match self_ref
                .handle_next_recv(rtransport.as_mut(), &worker)
                .await
            {
                Ok(_) => {}
                Err(Error::ConnectionStopped) => {
                    self_ref.on_connection_stopped();
                    break;
                }
                Err(e) => {
                    log::error!("Error in worker loop: {e}");
                }
            }
        }

        // Cleanup
        log::debug!("Cleaning up worker loop.");
        worker
            .stop_and_fail_waiters(StopReason::ConnectionClosed)
            .await;
    }

    async fn loop_send(
        self: Arc<Self>,
        mut wtransport: Box<dyn SmbTransportWrite>,
        mut send_channel: mpsc::Receiver<IoVec>,
        worker: Arc<ParallelWorker<Self>>,
    ) {
        log::debug!("Starting worker loop.");
        let self_ref = self.as_ref();
        loop {
            match self_ref
                .handle_next_send(wtransport.as_mut(), &mut send_channel, &worker)
                .await
            {
                Ok(_) => {}
                Err(Error::ConnectionStopped) => {
                    self_ref.on_connection_stopped();
                    break;
                }
                Err(e) => {
                    log::error!("Error in worker loop: {e}",);
                }
            }
        }

        send_channel.close();
        if let Err(e) = wtransport.shutdown().await {
            log::debug!("Failed to shut down the connection: {e}");
        }
    }

    /// Called by a loop that ended on [`Error::ConnectionStopped`]. If the backend was not
    /// stopped, the server closed the connection: cancel the other loop too. Runs once, even
    /// when both loops end at the same time.
    fn on_connection_stopped(&self) {
        if !self.stopped.swap(true, Ordering::SeqCst) {
            log::error!("Connection was closed by the server.");
            self.token.cancel();
        }
    }

    /// Ends both loops and closes the connection, without waiting for the loops. A plain
    /// method, so it also runs where there is no runtime to await on.
    fn cancel(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.token.cancel();
        // The cancelled loops close the connection too, but only once they run again.
        if let Err(e) = self.connection.shutdown() {
            log::debug!("Failed to shut down the connection: {e}");
        }
    }

    /// Handles the next message in the receive loop:
    /// receives a message, transforms it, and sends it to the correct awaiting task.
    ///
    /// - If the connection is stopped using the `stop` method, this will return `Error::ConnectionStopped`.
    /// - An [`Error::TransportError`] might be returned if the underlying transport fails.
    async fn handle_next_recv(
        &self,
        rtransport: &mut dyn SmbTransportRead,
        worker: &Arc<ParallelWorker<Self>>,
    ) -> crate::Result<()> {
        // Race the whole step, not only the read, so stop never waits for a step that is stuck
        // (e.g. passing a notification to a full channel). Dropping a step halfway is fine:
        // the connection is going away.
        select! {
            result = async {
                let message_from_server = rtransport.receive().await;
                worker.incoming_data_callback(message_from_server).await
            } => result,
            _ = self.token.cancelled() => Err(Error::ConnectionStopped),
        }
    }

    /// Handles the next message in the send loop:
    /// sends a message to the server.
    async fn handle_next_send(
        &self,
        wtransport: &mut dyn SmbTransportWrite,
        send_channel: &mut mpsc::Receiver<IoVec>,
        worker: &Arc<ParallelWorker<Self>>,
    ) -> crate::Result<()> {
        // Race the whole step, not only taking the next message: a write blocks while the
        // server doesn't read, and stop must not wait for it. Dropping a write halfway is
        // fine: the connection is going away.
        select! {
            result = async {
                match send_channel.recv().await {
                    Some(message) => worker.outgoing_data_callback(message, wtransport).await,
                    // The channel closes only once the worker, which holds the sender, is gone.
                    None => Err(Error::ConnectionStopped),
                }
            } => result,
            _ = self.token.cancelled() => Err(Error::ConnectionStopped),
        }
    }
}

impl ParallelWorker<AsyncBackend> {
    /// Stops the worker where there is no Tokio runtime to run [`Worker::stop`] on, such as
    /// a `Drop` on a plain thread: ends the loops and closes the connection, without waiting
    /// for the loops to finish. They finish when their runtime next runs them, or are dropped
    /// with it. The receive loop fails any waiters as it ends.
    ///
    /// [`Worker::stop`]: crate::connection::worker::Worker::stop
    pub(crate) fn stop_without_runtime(&self) {
        let backend = match self.backend_impl.try_lock() {
            Ok(mut backend) => backend.take(),
            Err(e) => {
                log::debug!("Worker is being stopped elsewhere, not stopping it: {e}");
                return;
            }
        };
        match backend {
            Some(backend) => backend.cancel(),
            None => log::debug!("Worker is already stopped."),
        }
    }
}

impl MultiWorkerBackend for AsyncBackend {
    type SendMessage = IoVec;

    type AwaitingNotifier = oneshot::Sender<crate::Result<IncomingMessage>>;
    type AwaitingWaiter = oneshot::Receiver<crate::Result<IncomingMessage>>;

    async fn start(
        transport: Box<dyn SmbTransport>,
        worker: Arc<ParallelWorker<Self>>,
        send_channel_recv: mpsc::Receiver<Self::SendMessage>,
    ) -> crate::Result<Arc<Self>> {
        let connection = transport.shutdown_handle()?;
        let (rtransport, wtransport) = transport.split()?;
        let backend = Arc::new(Self {
            loop_handles: Default::default(),
            token: Default::default(),
            stopped: AtomicBool::new(false),
            connection,
        });
        let backend_clone = backend.clone();

        let recv_task = {
            let backend_clone = backend_clone.clone();
            let worker = worker.clone();
            tokio::spawn(async move { backend_clone.loop_receive(rtransport, worker).await })
        };

        let send_task = tokio::spawn(async move {
            backend_clone
                .loop_send(wtransport, send_channel_recv, worker)
                .await
        });
        backend
            .loop_handles
            .lock()
            .await?
            .replace((recv_task, send_task));

        Ok(backend)
    }

    async fn stop(&self) -> crate::Result<()> {
        log::debug!("Stopping worker.");
        self.cancel();
        let loop_handles = self
            .loop_handles
            .lock()
            .await?
            .take()
            .ok_or(Error::ConnectionStopped)?;
        loop_handles.0.await?;
        loop_handles.1.await?;
        Ok(())
    }

    fn disconnect(&self) {
        // Cancelling ends both loops at their next step; closing the connection also ends
        // a read or a write pending in the OS. `stopped` stays false, so the loops treat
        // this like a server close.
        self.token.cancel();
        if let Err(e) = self.connection.shutdown() {
            log::debug!("Failed to shut down the connection: {e}");
        }
    }

    fn wrap_msg_to_send(msg: IoVec) -> Self::SendMessage {
        msg
    }

    fn make_notifier_awaiter_pair() -> (Self::AwaitingNotifier, Self::AwaitingWaiter) {
        oneshot::channel()
    }

    async fn wait_on_waiter(
        waiter: Self::AwaitingWaiter,
        timeout: Duration,
    ) -> crate::Result<IncomingMessage> {
        if timeout == Duration::ZERO {
            waiter.await.map_err(|_| Error::ConnectionStopped)?
        } else {
            tokio::select! {
                msg = waiter => {
                    msg.map_err(|_| Error::ConnectionStopped)?
                },
                _ = tokio::time::sleep(timeout) => {
                    Err(Error::OperationTimeout(TimedOutTask::ReceiveNextMessage, timeout))
                }
            }
        }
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
        mpsc::channel(100)
    }
}
