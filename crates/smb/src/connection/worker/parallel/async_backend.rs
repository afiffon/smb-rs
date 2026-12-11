use crate::msg_handler::IncomingMessage;
use crate::{error::*, sync_helpers::*};
use smb_transport::{IoVec, SmbTransport, SmbTransportRead, SmbTransportWrite, TransportError};
use std::sync::Arc;
use std::time::Duration;
use tokio::{select, sync::oneshot};

use super::backend_trait::MultiWorkerBackend;
use super::base::ParallelWorker;

#[derive(Debug, Default)]
pub struct AsyncBackend {
    /// The loop handles for the workers.
    loop_handles: Mutex<Option<(JoinHandle<()>, JoinHandle<()>)>>,

    token: CancellationToken,
}

impl AsyncBackend {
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
                Err(Error::TransportError(TransportError::NotConnected)) => {
                    log::error!("Connection was force-closed by the server.");
                    self_ref.token.cancel();
                    break;
                }
                Err(
                    e @ Error::SecurityViolation(
                        crate::SecurityViolation::EncryptedSessionIdMismatch { .. },
                    ),
                ) => {
                    log::error!("Disconnecting: {e}");
                    self_ref.token.cancel();
                    break;
                }
                Err(Error::ConnectionStopped) => {
                    break;
                }
                Err(e) => {
                    log::error!("Error in worker loop: {e}");
                }
            }
        }

        // Cleanup
        log::debug!("Cleaning up worker loop.");
        if let Ok(mut state) = worker.state.lock().await {
            for (_, tx) in state.awaiting.drain() {
                let _notify_result = tx.send(Err(Error::ConnectionStopped));
            }
        }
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
                Err(Error::TransportError(TransportError::NotConnected)) => {
                    log::error!("Connection was force-closed by the server.");
                    self_ref.token.cancel();
                    break;
                }
                Err(Error::ConnectionStopped) => {
                    break;
                }
                Err(e) => {
                    log::error!("Error in worker loop: {e}",);
                }
            }
        }

        send_channel.close();
    }

    /// Handles the next message in the receive loop:
    /// receives a message, transforms it, and sends it to the correct awaiting task.
    ///
    /// - If the connection is stopped using the `stop` method, this will return `Error::ConnectionStopped`.
    /// - A [`TransportError`] might be returned if the underlying transport fails.
    async fn handle_next_recv(
        &self,
        rtransport: &mut dyn SmbTransportRead,
        worker: &Arc<ParallelWorker<Self>>,
    ) -> crate::Result<()> {
        select! {
            // Receive a message from the server.
            message_from_server = rtransport.receive() => {
                worker.incoming_data_callback(message_from_server).await
            }
            // Cancel the loop.
            _ = self.token.cancelled() => {
                Err(Error::ConnectionStopped)
            }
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
        select! {
            biased;
            _ = self.token.cancelled() => Err(Error::ConnectionStopped),
            result = async {
                let message_to_send = send_channel.recv().await;
                worker.outgoing_data_callback(message_to_send, wtransport).await
            } => result,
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
        let backend: Arc<Self> = Default::default();
        let backend_clone = backend.clone();
        let (rtransport, wtransport) = transport.split()?;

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
        self.token.cancel();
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{connection::worker::Worker, msg_handler::OutgoingMessage};
    use futures_core::future::BoxFuture;
    use std::{future, net::SocketAddr};

    struct BlockedTransport(Option<oneshot::Sender<()>>);

    impl SmbTransportRead for BlockedTransport {
        fn receive_exact<'a>(
            &'a mut self,
            _: &'a mut [u8],
        ) -> BoxFuture<'a, std::result::Result<(), TransportError>> {
            Box::pin(future::pending())
        }
    }

    impl SmbTransportWrite for BlockedTransport {
        fn send_raw<'a>(
            &'a mut self,
            _: &'a [u8],
        ) -> BoxFuture<'a, std::result::Result<(), TransportError>> {
            self.0.take().unwrap().send(()).unwrap();
            Box::pin(future::pending())
        }
    }

    impl SmbTransport for BlockedTransport {
        fn connect<'a>(
            &'a mut self,
            _: &'a str,
            _: SocketAddr,
        ) -> BoxFuture<'a, std::result::Result<(), TransportError>> {
            unreachable!("worker receives an already connected transport");
        }

        fn default_port(&self) -> u16 {
            445
        }

        fn split(
            self: Box<Self>,
        ) -> std::result::Result<
            (Box<dyn SmbTransportRead>, Box<dyn SmbTransportWrite>),
            TransportError,
        > {
            Ok((Box::new(Self(None)), self))
        }

        fn remote_address(&self) -> std::result::Result<SocketAddr, TransportError> {
            unreachable!("worker uses the split transport")
        }
    }

    #[tokio::test]
    async fn stop_cancels_an_in_progress_write() {
        let timeout = Duration::from_secs(2);
        let (started, writing) = oneshot::channel();
        let worker = ParallelWorker::<AsyncBackend>::start(
            Box::new(BlockedTransport(Some(started))),
            timeout,
        )
        .await
        .unwrap();
        worker
            .send(OutgoingMessage::new(smb_msg::EchoRequest::default().into()))
            .await
            .unwrap();
        tokio::time::timeout(timeout, writing)
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(timeout, worker.stop())
            .await
            .unwrap()
            .unwrap();
    }

    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn closed_response_channel_is_a_typed_disconnect() {
        for timeout in [Duration::ZERO, Duration::from_secs(1)] {
            let (tx, rx) = AsyncBackend::make_notifier_awaiter_pair();
            drop(tx);
            let result = AsyncBackend::wait_on_waiter(rx, timeout).await;
            assert!(matches!(result, Err(Error::ConnectionStopped)));
        }
    }

    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn response_timeout_is_distinct_from_disconnect() {
        let (_tx, rx) = AsyncBackend::make_notifier_awaiter_pair();
        let result = AsyncBackend::wait_on_waiter(rx, Duration::from_millis(1)).await;
        assert!(matches!(result, Err(Error::OperationTimeout(..))));
    }
}
