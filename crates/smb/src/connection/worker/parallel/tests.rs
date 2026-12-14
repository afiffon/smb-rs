//! Stop and close behaviour of [`ParallelWorker`], written once for both backends: it runs
//! against [`AsyncBackend`](super::async_backend::AsyncBackend) under `async` and
//! [`ThreadingBackend`](super::threading_backend::ThreadingBackend) under `multi_threaded`.
//!
//! Each case runs the real worker against a loopback server and checks three things: the
//! error a waiting request gets, that `stop()` and the waiting request return within
//! [`LIMIT`], and that both loops end. Cases that also apply to `single_threaded` live in `worker.rs`.

use super::{Backend, ParallelWorker, backend_trait::MultiWorkerBackend, base};
use crate::{
    Error,
    connection::worker::{
        Worker,
        tests::{Step, echo_response, receive_options, serve, start_worker},
    },
    msg_handler::OutgoingMessage,
};
use smb_transport::IoVec;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

/// How long a stop, or a request on a connection that is gone, may take.
const LIMIT: Duration = Duration::from_secs(2);
/// How long a server keeps an idle connection open: longer than any test.
const HOLD: Duration = Duration::from_secs(20);

/// A call running in the background: a task under `async`, a thread otherwise.
#[cfg(feature = "async")]
type Pending<T> = tokio::task::JoinHandle<T>;
#[cfg(not(feature = "async"))]
type Pending<T> = std::sync::mpsc::Receiver<T>;

/// Runs `$call` on a clone of the `$worker` Arc in the background and returns a
/// [`Pending`] for [`finish`]. Write `$call` without `.await`: the macro adds it.
macro_rules! spawn {
    ($worker:ident => $call:expr) => {{
        let $worker = Arc::clone(&$worker);
        #[cfg(feature = "async")]
        let pending = tokio::spawn(async move { $call.await });
        #[cfg(not(feature = "async"))]
        let pending = {
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || tx.send($call).ok());
            rx
        };
        pending
    }};
}

/// Waits for a [`spawn`]ed call. Fails the test if it takes longer than [`LIMIT`], so a
/// hang is a failure rather than a stuck test run.
#[cfg(feature = "async")]
async fn finish<T>(pending: Pending<T>, what: &str) -> T {
    tokio::time::timeout(LIMIT, pending)
        .await
        .unwrap_or_else(|_| panic!("{what} did not return within {LIMIT:?}"))
        .unwrap()
}
#[cfg(not(feature = "async"))]
fn finish<T>(pending: Pending<T>, what: &str) -> T {
    pending
        .recv_timeout(LIMIT)
        .unwrap_or_else(|_| panic!("{what} did not return within {LIMIT:?}"))
}

#[cfg(not(feature = "async"))]
use std::thread::sleep;
#[cfg(feature = "async")]
use tokio::time::sleep;

/// Whether both loops have ended. After `stop()` the worker has no backend: `stop()`
/// joined the loops.
#[maybe_async::maybe_async]
async fn loops_finished(worker: &ParallelWorker) -> bool {
    match base::tests::backend(worker).await {
        Some(backend) => backend.loops_finished().await,
        None => true,
    }
}

/// Waits until both loops have ended. Fails the test if that takes longer than [`LIMIT`].
#[maybe_async::maybe_async]
async fn assert_loops_end(worker: &ParallelWorker) {
    let start = Instant::now();
    while !loops_finished(worker).await {
        assert!(
            start.elapsed() < LIMIT,
            "loops still running after {LIMIT:?}"
        );
        sleep(Duration::from_millis(10)).await;
    }
}

/// Queues a message large enough to fill the socket buffers of a peer that doesn't read,
/// so the send loop blocks in the middle of writing it.
#[maybe_async::maybe_async]
async fn queue_blocking_send(worker: &ParallelWorker) {
    let message = IoVec::from(vec![0u8; 64 << 20]);
    let queued = worker.sender.send(Backend::wrap_msg_to_send(message)).await;
    assert!(queued.is_ok());
}

/// How a case ends the connection.
#[derive(Debug, Clone, Copy)]
enum End {
    /// The user calls `stop()`.
    UserStop,
    /// The server closes (or resets) the connection; `stop()` comes after the loops ended.
    ServerCloses,
}

/// What the client does besides waiting for a response.
#[derive(Debug, Clone, Copy)]
enum Client {
    /// Nothing else.
    Waits,
    /// Sends a request, so the server can reset the connection.
    SendsRequest,
    /// Queues a send that blocks because the server doesn't read.
    SendBlocks,
}

struct Case {
    name: &'static str,
    /// What the server does on the connection.
    server: Vec<Step>,
    client: Client,
    end: End,
}

fn cases() -> Vec<Case> {
    let response = echo_response(1);
    let header_half = response[..2].to_vec();
    let body_half = response[..30].to_vec();
    let case = |name, server, end| Case {
        name,
        server,
        client: Client::Waits,
        end,
    };
    vec![
        case("idle", vec![Step::Pause(HOLD)], End::UserStop),
        case(
            "mid-header",
            vec![Step::Write(header_half.clone()), Step::Pause(HOLD)],
            End::UserStop,
        ),
        case(
            "mid-body",
            vec![Step::Write(body_half.clone()), Step::Pause(HOLD)],
            End::UserStop,
        ),
        case(
            "FIN mid-header",
            vec![Step::Write(header_half)],
            End::ServerCloses,
        ),
        case(
            "FIN mid-body",
            vec![Step::Write(body_half)],
            End::ServerCloses,
        ),
        case(
            "FIN later",
            vec![Step::Pause(Duration::from_millis(300))],
            End::ServerCloses,
        ),
        Case {
            client: Client::SendsRequest,
            ..case("RST", vec![Step::WaitForData], End::ServerCloses)
        },
        Case {
            client: Client::SendBlocks,
            ..case("send blocked", vec![Step::Pause(HOLD)], End::UserStop)
        },
    ]
}

/// A request waiting for a response gets [`Error::ConnectionStopped`] promptly however the
/// connection ends, both loops end, and `stop()` returns `Ok` promptly.
#[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
async fn stop_and_close_release_waiters_and_end_both_loops() {
    for case in cases() {
        let name = case.name;
        log::info!("Case: {name}");
        let worker = start_worker(serve(case.server)).await;
        let waiter = spawn!(worker => worker.receive_next(&receive_options(1)));
        match case.client {
            Client::Waits => {}
            Client::SendsRequest => {
                let sent = worker
                    .send(OutgoingMessage::new(smb_msg::EchoRequest::default().into()))
                    .await;
                assert!(sent.is_ok(), "{name}: {sent:?}");
            }
            Client::SendBlocks => queue_blocking_send(&worker).await,
        }
        // Let the waiter register and the server act.
        sleep(Duration::from_millis(200)).await;

        if let End::ServerCloses = case.end {
            assert_loops_end(&worker).await;
        }
        let stop = spawn!(worker => worker.stop());
        let stop = finish(stop, &format!("{name}: stop")).await;
        assert!(stop.is_ok(), "{name}: {stop:?}");
        assert_loops_end(&worker).await;

        let waited = finish(waiter, &format!("{name}: waiter")).await;
        assert!(
            matches!(waited, Err(Error::ConnectionStopped)),
            "{name}: {waited:?}"
        );
    }
}

/// Two `stop()` calls at once, on an open connection and racing a server close: both
/// return promptly, exactly one succeeds, and the other reports there is nothing to stop.
#[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
async fn concurrent_stops() {
    for server in [vec![Step::Pause(HOLD)], vec![]] {
        let worker = start_worker(serve(server)).await;
        let first = spawn!(worker => worker.stop());
        let second = spawn!(worker => worker.stop());
        let results = [
            finish(first, "first stop").await,
            finish(second, "second stop").await,
        ];
        assert_eq!(
            results.iter().filter(|r| r.is_ok()).count(),
            1,
            "{results:?}"
        );
        assert!(
            results
                .iter()
                .any(|r| matches!(r, Err(Error::InvalidState(_)))),
            "{results:?}"
        );
        assert_loops_end(&worker).await;
    }
}

/// Dropping the worker without `stop()` neither blocks nor panics, and once the server
/// closes the connection the loops end and free the worker and its backend, with the
/// connection they hold: nothing keeps them alive in a reference cycle.
#[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
async fn drop_without_stop() {
    let worker = start_worker(serve(vec![Step::Pause(Duration::from_millis(300))])).await;
    let weak_worker = Arc::downgrade(&worker);
    let weak_backend = Arc::downgrade(&base::tests::backend(&worker).await.unwrap());
    drop(worker);

    let start = Instant::now();
    while weak_worker.strong_count() > 0 || weak_backend.strong_count() > 0 {
        assert!(
            start.elapsed() < LIMIT,
            "worker or backend still alive after {LIMIT:?}"
        );
        sleep(Duration::from_millis(10)).await;
    }
}

#[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
async fn closed_response_channel_is_a_typed_disconnect() {
    for timeout in [Duration::ZERO, Duration::from_secs(1)] {
        let (tx, rx) = Backend::make_notifier_awaiter_pair();
        drop(tx);
        let result = Backend::wait_on_waiter(rx, timeout).await;
        assert!(matches!(result, Err(Error::ConnectionStopped)));
    }
}

#[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
async fn response_timeout_is_distinct_from_disconnect() {
    let (_tx, rx) = Backend::make_notifier_awaiter_pair();
    let result = Backend::wait_on_waiter(rx, Duration::from_millis(1)).await;
    assert!(matches!(result, Err(Error::OperationTimeout(..))));
}
