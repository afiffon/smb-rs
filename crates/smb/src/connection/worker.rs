pub mod worker_trait;
pub use worker_trait::*;

#[cfg(feature = "single_threaded")]
pub mod single_worker;
#[cfg(feature = "single_threaded")]
pub use single_worker::SingleWorker as WorkerImpl;

#[cfg(not(feature = "single_threaded"))]
mod parallel;
#[cfg(not(feature = "single_threaded"))]
pub use parallel::ParallelWorker as WorkerImpl;

#[cfg(test)]
pub(crate) mod tests {
    //! Behaviour of each worker (`async`, `multi_threaded`, `single_threaded`) against a
    //! loopback server: slow responses, a server that closes the connection, and stop.
    use super::*;
    use crate::{
        Error,
        error::TimedOutTask,
        msg_handler::{OutgoingMessage, ReceiveOptions},
    };
    use smb_transport::{SmbTransport, TcpTransport};
    use std::{
        io::Write,
        net::{SocketAddr, TcpListener},
        sync::Arc,
        time::{Duration, Instant},
    };

    pub(crate) const TIMEOUT: Duration = Duration::from_secs(30);

    /// A plain, unsigned SMB2 ECHO response with the given message id, framed with its
    /// 4-byte transport header.
    pub(crate) fn echo_response(message_id: u64) -> Vec<u8> {
        let mut smb = Vec::new();
        smb.extend_from_slice(b"\xfeSMB");
        smb.extend_from_slice(&64u16.to_le_bytes()); // StructureSize
        smb.extend_from_slice(&0u16.to_le_bytes()); // CreditCharge
        smb.extend_from_slice(&0u32.to_le_bytes()); // Status: success
        smb.extend_from_slice(&0x000du16.to_le_bytes()); // Command: ECHO
        smb.extend_from_slice(&1u16.to_le_bytes()); // CreditResponse
        smb.extend_from_slice(&1u32.to_le_bytes()); // Flags: SERVER_TO_REDIR
        smb.extend_from_slice(&0u32.to_le_bytes()); // NextCommand
        smb.extend_from_slice(&message_id.to_le_bytes());
        smb.extend_from_slice(&[0; 4 + 4 + 8 + 16]); // Reserved, TreeId, SessionId, Signature
        smb.extend_from_slice(&4u16.to_le_bytes()); // ECHO StructureSize
        smb.extend_from_slice(&0u16.to_le_bytes()); // Reserved

        let mut framed = (smb.len() as u32).to_be_bytes().to_vec();
        framed.extend_from_slice(&smb);
        framed
    }

    /// One step of a loopback server's script. See [`serve`].
    pub(crate) enum Step {
        /// Writes these bytes.
        Write(Vec<u8>),
        /// Sleeps, keeping the connection open and not reading from it.
        Pause(Duration),
        /// Waits until the client has sent something, without reading it.
        #[cfg(not(feature = "single_threaded"))]
        WaitForData,
    }

    /// Starts a server that accepts one connection, runs `script` on it, then closes it.
    ///
    /// The server never reads. Closing a socket with unread data resets the connection
    /// (RST), so a script that ends after [`Step::WaitForData`] resets it; other scripts
    /// end with a normal close (FIN).
    pub(crate) fn serve(script: Vec<Step>) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            for step in script {
                match step {
                    Step::Write(bytes) => socket.write_all(&bytes).unwrap(),
                    Step::Pause(d) => std::thread::sleep(d),
                    #[cfg(not(feature = "single_threaded"))]
                    Step::WaitForData => {
                        socket.peek(&mut [0]).unwrap();
                    }
                }
            }
        });
        addr
    }

    #[maybe_async::maybe_async]
    pub(crate) async fn start_worker(addr: SocketAddr) -> Arc<WorkerImpl> {
        let mut transport = TcpTransport::new(TIMEOUT);
        transport.connect("localhost", addr).await.unwrap();
        WorkerImpl::start(Box::new(transport), TIMEOUT)
            .await
            .unwrap()
    }

    pub(crate) fn receive_options(msg_id: u64) -> ReceiveOptions<'static> {
        ReceiveOptions {
            msg_id,
            ..Default::default()
        }
    }

    /// Regression test for #207: responses whose bytes arrive with pauses (here 300 ms,
    /// in the middle of a body and of a transport header) keep their framing.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn slow_responses_keep_framing() {
        let (msg1, msg2) = (echo_response(1), echo_response(2));
        let pause = || Step::Pause(Duration::from_millis(300));
        let addr = serve(vec![
            pause(),
            Step::Write(msg1[..30].to_vec()),
            pause(),
            Step::Write(msg1[30..].to_vec()),
            pause(),
            Step::Write(msg2[..2].to_vec()),
            pause(),
            Step::Write(msg2[2..].to_vec()),
            Step::Pause(Duration::from_secs(5)),
        ]);
        let worker = start_worker(addr).await;

        for msg_id in [1, 2] {
            let response = worker.receive_next(&receive_options(msg_id)).await;
            let response = response.unwrap();
            assert_eq!(response.message.header.message_id, msg_id);
        }
        worker.stop().await.unwrap();
    }

    /// A receive with its own timeout waits for that long, not the connection's timeout, and
    /// later receives use the connection's timeout again. A timeout that fires before the
    /// response starts leaves the framing intact. `Directory::watch` relies on this.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn receive_with_timeout_overrides_the_connection_timeout() {
        let connection_timeout = Duration::from_millis(300);
        let addr = serve(vec![
            Step::Pause(Duration::from_millis(800)),
            Step::Write(echo_response(1)),
            Step::Pause(Duration::from_millis(800)),
            Step::Write(echo_response(2)),
            Step::Pause(Duration::from_millis(800)),
            Step::Write(echo_response(3)),
            Step::Pause(Duration::from_secs(10)),
        ]);
        let mut transport = TcpTransport::new(TIMEOUT);
        transport.connect("localhost", addr).await.unwrap();
        let worker = WorkerImpl::start(Box::new(transport), connection_timeout)
            .await
            .unwrap();
        let with_timeout = |msg_id, timeout| ReceiveOptions {
            timeout: Some(timeout),
            ..receive_options(msg_id)
        };

        // Shorter than the connection's timeout: times out with the duration asked for.
        let short = Duration::from_millis(100);
        let result = worker.receive_next(&with_timeout(1, short)).await;
        assert!(
            matches!(result, Err(Error::OperationTimeout(TimedOutTask::ReceiveNextMessage, d)) if d == short),
            "{result:?}"
        );

        // Longer than the connection's timeout: waits for the response.
        let response = worker
            .receive_next(&with_timeout(1, Duration::from_secs(5)))
            .await
            .unwrap();
        assert_eq!(response.message.header.message_id, 1);

        // Zero is no timeout, in every mode.
        let response = worker
            .receive_next(&with_timeout(2, Duration::ZERO))
            .await
            .unwrap();
        assert_eq!(response.message.header.message_id, 2);

        // So is `Duration::MAX`, which `Directory::watch` uses.
        let response = worker
            .receive_next(&with_timeout(3, Duration::MAX))
            .await
            .unwrap();
        assert_eq!(response.message.header.message_id, 3);

        // Without one, the connection's timeout applies again.
        let result = worker.receive_next(&receive_options(4)).await;
        assert!(
            matches!(result, Err(Error::OperationTimeout(TimedOutTask::ReceiveNextMessage, d)) if d == connection_timeout),
            "{result:?}"
        );
        worker.stop().await.unwrap();
    }

    /// Stopping a worker whose connection is open and idle returns promptly.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn stop_on_an_idle_connection_returns_promptly() {
        let addr = serve(vec![Step::Pause(Duration::from_secs(10))]);
        let worker = start_worker(addr).await;
        std::thread::sleep(Duration::from_millis(100));

        let start = Instant::now();
        worker.stop().await.unwrap();
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    /// Regression test for #208: on a connection the server has closed, requests fail at once
    /// with `ConnectionStopped` instead of waiting out the connection timeout, the same error
    /// in every mode, and closing the worker afterwards does not panic.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn closed_connection_fails_fast_and_stops_cleanly() {
        let addr = serve(vec![]);
        let worker = start_worker(addr).await;

        let start = Instant::now();
        let result = worker.receive_next(&receive_options(1)).await;
        assert!(start.elapsed() < Duration::from_secs(5));
        assert!(
            matches!(result, Err(Error::ConnectionStopped)),
            "{result:?}"
        );

        // The worker knows the connection is gone: later requests fail at once.
        let result = worker
            .send(OutgoingMessage::new(smb_msg::EchoRequest::default().into()))
            .await;
        assert!(
            matches!(result, Err(Error::ConnectionStopped)),
            "{result:?}"
        );

        // Stopping does not panic. `SingleWorker` already released the dead connection,
        // so its first stop may report `ConnectionStopped`.
        let first_stop = worker.stop().await;
        assert!(
            matches!(first_stop, Ok(()) | Err(Error::ConnectionStopped)),
            "{first_stop:?}"
        );
        // A second stop reports an error instead of panicking.
        let second_stop = worker.stop().await;
        assert!(second_stop.is_err(), "{second_stop:?}");
    }
}
