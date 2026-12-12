use crate::{error::*, sync_helpers::*};
use smb_transport::{
    IoVec, ShutdownHandle, SmbTransport, SmbTransportRead, SmbTransportWrite, TransportError,
};
use std::sync::Arc;
use std::time::Duration;

use crate::{Error, msg_handler::IncomingMessage};

use super::{backend_trait::MultiWorkerBackend, base::ParallelWorker};

pub struct ThreadingBackend {
    worker: Arc<ParallelWorker<Self>>,

    /// The loops' handles for the worker.
    loop_handles: Mutex<Option<(JoinHandle<()>, JoinHandle<()>)>>,
    shutdown_transport: Option<ShutdownHandle>,
}

impl std::fmt::Debug for ThreadingBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ThreadingBackend").finish_non_exhaustive()
    }
}

impl ThreadingBackend {
    const READ_POLL_TIMEOUT: Duration = Duration::from_millis(100);

    fn loop_receive(&self, mut rtransport: Box<dyn SmbTransportRead>) {
        while !self.worker.stopped() {
            let next = rtransport.receive();
            // Handle polling fail
            if let Err(TransportError::IoError(ref e)) = next
                && matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                )
            {
                continue;
            }
            match self.worker.incoming_data_callback(next) {
                Ok(_) => {}
                Err(
                    Error::TransportError(TransportError::NotConnected) | Error::ConnectionStopped,
                ) => break,
                Err(Error::TransportError(TransportError::IoError(e))) => {
                    log::error!("Transport read failed: {e}");
                    break;
                }
                Err(e) => {
                    log::error!("Error in worker recv loop: {e}");
                }
            }
        }
        self.begin_shutdown();
        log::debug!("Receive loop finished.");
    }

    fn loop_send(
        &self,
        mut wtransport: Box<dyn SmbTransportWrite>,
        send_channel: mpsc::Receiver<Option<IoVec>>,
    ) {
        while let Ok(message) = send_channel.recv() {
            if self.worker.stopped() {
                break;
            }
            match self
                .worker
                .outgoing_data_callback(message, wtransport.as_mut())
            {
                Ok(_) => {}
                Err(
                    Error::TransportError(TransportError::NotConnected) | Error::ConnectionStopped,
                ) => break,
                Err(Error::TransportError(TransportError::IoError(e))) => {
                    // A failed write may have sent part of the frame.
                    log::error!("Transport write failed: {e}");
                    break;
                }
                Err(e) => {
                    log::error!("Error in worker send loop: {e}");
                }
            }
        }
        self.begin_shutdown();
        log::debug!("Send loop finished.");
    }

    fn begin_shutdown(&self) {
        if self.worker.stop_threaded_connection() {
            // Interrupt transport I/O and wake an idle sender.
            if let Some(shutdown) = &self.shutdown_transport
                && let Err(e) = shutdown()
            {
                log::debug!("Transport shutdown failed: {e}");
            }
            let _ = self.worker.sender.send(None);
        }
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
        let (rtransport, wtransport) = transport.split()?;
        rtransport.set_read_timeout(Self::READ_POLL_TIMEOUT)?;
        let backend = Arc::new(Self {
            worker,
            loop_handles: Mutex::new(None),
            shutdown_transport: rtransport.shutdown_handle()?,
        });

        let backend_receive = backend.clone();
        let backend_send = backend.clone();
        let handle1 = std::thread::spawn(move || backend_receive.loop_receive(rtransport));
        let handle2 =
            std::thread::spawn(move || backend_send.loop_send(wtransport, send_channel_recv));

        backend.loop_handles.lock()?.replace((handle1, handle2));

        Ok(backend)
    }

    fn stop(&self) -> crate::Result<()> {
        log::debug!("Stopping worker.");

        self.begin_shutdown();

        let Some((receiver, sender)) = self.loop_handles.lock()?.take() else {
            return Ok(());
        };

        let receive_result = receiver.join();
        let send_result = sender.join();
        receive_result.map_err(|_| Error::JoinError("Error stopping receiver".into()))?;
        send_result.map_err(|_| Error::JoinError("Error stopping sender".into()))?;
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

    use crate::{
        connection::worker::Worker,
        msg_handler::{OutgoingMessage, ReceiveOptions},
    };
    use std::net::SocketAddr;

    // Isolate a write-side disconnect from EOF on the reader. The read side
    // continues to return ordinary polling timeouts until the worker stops it.
    struct DisconnectOnWrite(Option<mpsc::Sender<()>>);

    impl Drop for DisconnectOnWrite {
        fn drop(&mut self) {
            if let Some(writer_dropped) = self.0.take() {
                let _ = writer_dropped.send(());
            }
        }
    }

    impl SmbTransport for DisconnectOnWrite {
        fn connect(&mut self, _: &str, _: SocketAddr) -> smb_transport::error::Result<()> {
            unreachable!("The test transport is already connected");
        }

        fn default_port(&self) -> u16 {
            445
        }

        fn remote_address(&self) -> smb_transport::error::Result<SocketAddr> {
            Ok(SocketAddr::from(([127, 0, 0, 1], 445)))
        }

        fn split(
            self: Box<Self>,
        ) -> smb_transport::error::Result<(Box<dyn SmbTransportRead>, Box<dyn SmbTransportWrite>)>
        {
            Ok((Box::new(Self(None)), self))
        }
    }

    impl SmbTransportWrite for DisconnectOnWrite {
        fn send_raw(&mut self, _: &[u8]) -> smb_transport::error::Result<()> {
            Err(TransportError::NotConnected)
        }
    }

    impl SmbTransportRead for DisconnectOnWrite {
        fn receive_exact(&mut self, _: &mut [u8]) -> smb_transport::error::Result<()> {
            std::thread::sleep(Duration::from_millis(10));
            Err(std::io::Error::from(std::io::ErrorKind::WouldBlock).into())
        }

        fn set_read_timeout(&self, _: Duration) -> smb_transport::error::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn failed_write_stops_the_worker_and_allows_close() {
        let (writer_dropped, dropped) = mpsc::channel();
        let worker = ParallelWorker::<ThreadingBackend>::start(
            Box::new(DisconnectOnWrite(Some(writer_dropped))),
            Duration::from_secs(1),
        )
        .unwrap();

        let mut request = OutgoingMessage::new(smb_msg::EchoRequest::default().into());
        request.message.header.message_id = 1;
        let sent = worker.send(request).unwrap();
        dropped.recv_timeout(Duration::from_secs(5)).unwrap();

        let received = worker.receive(&ReceiveOptions::default().with_msg_id(sent.msg_id));
        worker.stop().unwrap();
        assert!(
            matches!(received, Err(Error::ConnectionStopped)),
            "unexpected receive result: {received:?}"
        );
        worker.stop().unwrap();
    }

    #[test]
    fn closed_response_channel_is_a_typed_disconnect() {
        for timeout in [Duration::ZERO, Duration::from_secs(1)] {
            let (tx, rx) = ThreadingBackend::make_notifier_awaiter_pair();
            drop(tx);
            let result = ThreadingBackend::wait_on_waiter(rx, timeout);
            assert!(matches!(result, Err(Error::ConnectionStopped)));
        }
    }

    #[test]
    fn response_timeout_is_distinct_from_disconnect() {
        let (_tx, rx) = ThreadingBackend::make_notifier_awaiter_pair();
        let result = ThreadingBackend::wait_on_waiter(rx, Duration::from_millis(1));
        assert!(matches!(result, Err(Error::OperationTimeout(..))));
    }
}
