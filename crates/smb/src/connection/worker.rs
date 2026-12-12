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
mod tests {
    //! Behaviour of each worker (`async`, `multi_threaded`, `single_threaded`)
    //! once the server has closed the connection.
    use super::*;
    use crate::{Error, msg_handler::ReceiveOptions};
    use smb_transport::{SmbTransport, TcpTransport};
    use std::{
        net::TcpListener,
        sync::Arc,
        time::{Duration, Instant},
    };

    const TIMEOUT: Duration = Duration::from_secs(30);

    /// Starts a worker over a connection that the server closes right away.
    #[maybe_async::maybe_async]
    async fn worker_on_closed_connection() -> Arc<WorkerImpl> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut transport = TcpTransport::new(TIMEOUT);
        transport
            .connect("localhost", listener.local_addr().unwrap())
            .await
            .unwrap();
        drop(listener.accept().unwrap());
        WorkerImpl::start(Box::new(transport), TIMEOUT)
            .await
            .unwrap()
    }

    /// Regression test for #208: a request on a connection the server has closed fails
    /// at once instead of waiting out the connection timeout, and closing the worker
    /// afterwards does not panic.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn closed_connection_fails_fast_and_stops_cleanly() {
        let worker = worker_on_closed_connection().await;

        let start = Instant::now();
        let result = worker
            .receive_next(&ReceiveOptions {
                msg_id: 1,
                ..Default::default()
            })
            .await;
        assert!(start.elapsed() < Duration::from_secs(5));
        #[cfg(not(feature = "single_threaded"))]
        assert!(
            matches!(result, Err(Error::ConnectionStopped)),
            "{result:?}"
        );
        #[cfg(feature = "single_threaded")]
        assert!(
            matches!(
                result,
                Err(Error::TransportError(
                    smb_transport::TransportError::NotConnected
                ))
            ),
            "{result:?}"
        );

        // The parallel workers know the connection is gone: later requests fail at once.
        #[cfg(not(feature = "single_threaded"))]
        {
            let result = worker
                .send(crate::msg_handler::OutgoingMessage::new(
                    smb_msg::EchoRequest::default().into(),
                ))
                .await;
            assert!(
                matches!(result, Err(Error::ConnectionStopped)),
                "{result:?}"
            );
        }

        worker.stop().await.unwrap();
        // A second stop reports an error instead of panicking.
        let second_stop = worker.stop().await;
        assert!(second_stop.is_err(), "{second_stop:?}");
    }
}
