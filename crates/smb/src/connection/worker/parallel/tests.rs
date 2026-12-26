//! Stop and close behaviour of [`ParallelWorker`], written once for both backends: it runs
//! against [`AsyncBackend`](super::async_backend::AsyncBackend) under `async` and
//! [`ThreadingBackend`](super::threading_backend::ThreadingBackend) under `multi_threaded`.
//!
//! Each case runs the real worker against a loopback server and checks three things: the
//! error a waiting request gets, that `stop()` and the waiting request return within
//! [`LIMIT`], and that both loops end. Cases that also apply to `single_threaded` live in
//! `worker/tests.rs`.

use super::{Backend, ParallelWorker, backend_trait::MultiWorkerBackend, base};
use crate::{
    Error, SecurityViolation,
    connection::{
        tests::handler_for_test,
        worker::{
            Worker,
            tests::{
                LIMIT, Step, echo_response, finish, frame, is_violation, message, receive_options,
                response, serve, spawn, start_worker, transform_message,
            },
        },
    },
    msg_handler::{MessageHandler, OutgoingMessage, ReceiveOptions},
};
use smb_msg::{Command, EchoResponse, Status};
use smb_transport::IoVec;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

/// How long a server keeps an idle connection open: longer than any test.
const HOLD: Duration = Duration::from_secs(20);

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
async fn assert_loops_end(worker: &ParallelWorker, what: &str) {
    let start = Instant::now();
    while !loops_finished(worker).await {
        assert!(
            start.elapsed() < LIMIT,
            "{what}: loops still running after {LIMIT:?}"
        );
        sleep(Duration::from_millis(10)).await;
    }
}

/// Queues messages that together fill the socket buffers of a peer that doesn't read, so
/// the send loop blocks in the middle of writing one. Each is below the transport's 16 MiB
/// limit: a larger one is refused without writing anything.
#[maybe_async::maybe_async]
async fn queue_blocking_send(worker: &ParallelWorker) {
    for _ in 0..8 {
        let message = IoVec::from(vec![0u8; 8 << 20]);
        let queued = worker.sender.send(Backend::wrap_msg_to_send(message)).await;
        assert!(queued.is_ok());
    }
}

/// How a case ends the connection.
#[derive(Debug, Clone, Copy)]
enum End {
    /// The user calls `stop()`.
    UserStop,
    /// The server closes (or resets) the connection; `stop()` comes after the loops ended.
    ServerCloses,
    /// A session reports a [`SecurityViolation`] ([`Worker::security_violation`]); the
    /// client drops the connection. `stop()` comes after the loops ended.
    ViolationReported,
    /// The server sends an encrypted message for an unknown session, which the worker
    /// drops the connection for (MS-SMB2 3.2.5.1.1.1). `stop()` comes after the loops ended.
    ViolationReceived,
}

/// The violation of [`End::ViolationReported`] and [`End::ViolationReceived`]. One that
/// drops the connection with and without `minimal-security-checks`.
const VIOLATION: SecurityViolation =
    SecurityViolation::UnknownEncryptedSession { session_id: 0x1234 };

impl End {
    /// Whether the connection ends without `stop()`, which then only joins the loops.
    fn ends_by_itself(self) -> bool {
        !matches!(self, End::UserStop)
    }

    /// Whether `result` is the error a request on the ended connection gets.
    fn is_expected_error<T>(self, result: &crate::Result<T>) -> bool {
        match self {
            End::UserStop | End::ServerCloses => matches!(result, Err(Error::ConnectionStopped)),
            End::ViolationReported | End::ViolationReceived => is_violation(result, VIOLATION),
        }
    }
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

/// A server that sends [`VIOLATION`] once the client is busy, then keeps the connection
/// open: only the client can end it.
fn violation_received() -> Vec<Step> {
    vec![
        Step::Pause(Duration::from_millis(100)),
        Step::Write(transform_message(0x1234)),
        Step::Pause(HOLD),
    ]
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
        case(
            "violation reported",
            vec![Step::Pause(HOLD)],
            End::ViolationReported,
        ),
        Case {
            client: Client::SendBlocks,
            ..case(
                "violation reported, send blocked",
                vec![Step::Pause(HOLD)],
                End::ViolationReported,
            )
        },
        case(
            "violation received",
            violation_received(),
            End::ViolationReceived,
        ),
        Case {
            client: Client::SendBlocks,
            ..case(
                "violation received, send blocked",
                violation_received(),
                End::ViolationReceived,
            )
        },
    ]
}

/// A request waiting for a response fails promptly however the connection ends, with
/// [`Error::ConnectionStopped`] or the violation it was dropped for; both loops end, also
/// with a send blocked on a server that doesn't read; and `stop()` returns `Ok` promptly.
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

        if let End::ViolationReported = case.end {
            let reported = spawn!(worker => worker.security_violation(VIOLATION));
            let reported = finish(reported, &format!("{name}: security_violation")).await;
            assert!(matches!(reported, Error::SecurityViolation(v) if v == VIOLATION));
        }
        if case.end.ends_by_itself() {
            assert_loops_end(&worker, name).await;
            // A dead connection fails fast, with the same error.
            let later = spawn!(worker => worker.receive_next(&receive_options(2)));
            let later = finish(later, &format!("{name}: later request")).await;
            assert!(case.end.is_expected_error(&later), "{name}: {later:?}");
        }
        let stop = spawn!(worker => worker.stop());
        let stop = finish(stop, &format!("{name}: stop")).await;
        assert!(stop.is_ok(), "{name}: {stop:?}");
        assert_loops_end(&worker, name).await;

        let waited = finish(waiter, &format!("{name}: waiter")).await;
        assert!(case.end.is_expected_error(&waited), "{name}: {waited:?}");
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
        assert_loops_end(&worker, "concurrent stops").await;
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

/// A request that is given up before its response arrives (here: it times out) still gets its
/// credit back when the response does arrive, and the worker keeps nothing of it.
#[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
async fn late_response_returns_its_credit() {
    let addr = serve(vec![
        Step::Pause(Duration::from_millis(300)),
        Step::Write(echo_response(0)),
        Step::Pause(HOLD),
    ]);
    let handler = handler_for_test(start_worker(addr).await);
    let worker = handler.worker().unwrap();

    let options = ReceiveOptions::default().with_timeout(Some(Duration::from_millis(50)));
    let result = handler
        .send_recvo(smb_msg::EchoRequest::default().into(), options)
        .await;
    assert!(
        matches!(result, Err(Error::OperationTimeout(..))),
        "{result:?}"
    );
    assert_eq!(worker.credits().available(), 0);

    let start = Instant::now();
    while worker.credits().available() == 0 {
        assert!(start.elapsed() < LIMIT, "the credit never came back");
        sleep(Duration::from_millis(10)).await;
    }
    // The response is routed right after its credits are added.
    sleep(Duration::from_millis(50)).await;
    let state = worker.state.lock().unwrap();
    assert!(state.in_flight.is_empty(), "{state:?}");
    assert!(state.awaiting.is_empty(), "{state:?}");
    assert!(state.pending.is_empty(), "{state:?}");
}

/// The credits of an interim response can be used at once: a request that waits for them is
/// sent while the first one is still pending (#198).
#[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
async fn interim_response_lets_a_waiting_request_through() {
    let mut interim = response(Command::Echo, 0, 0, EchoResponse::default());
    interim.header.to_async(8);
    interim.header.status = Status::Pending as u32;
    let addr = serve(vec![
        Step::Pause(Duration::from_millis(200)),
        Step::Write(frame(message(&interim))),
        Step::Pause(HOLD),
    ]);
    let handler = Arc::new(handler_for_test(start_worker(addr).await));

    let pending = spawn!(handler => handler.send_recvo(
        smb_msg::EchoRequest::default().into(),
        ReceiveOptions::default().with_allow_async(true),
    ));
    sleep(Duration::from_millis(100)).await;
    assert_eq!(handler.worker().unwrap().credits().available(), 0);

    let next = spawn!(handler => handler.send(smb_msg::EchoRequest::default().into()));
    let next = finish(next, "the request that waits for a credit").await;
    assert_eq!(next.unwrap().msg_id, 1);

    // The first request is still pending until the connection stops.
    handler.worker().unwrap().stop().await.unwrap();
    let pending = finish(pending, "the pending request").await;
    assert!(
        matches!(pending, Err(Error::ConnectionStopped)),
        "{pending:?}"
    );
}

/// A request dropped after it got its message ID, but before it was queued, is still sent:
/// the server closes the connection over a missing ID.
#[cfg(feature = "async")]
#[tokio::test]
async fn dropped_send_does_not_skip_a_message_id() {
    let (sender, mut queue) = Backend::make_send_channel_pair();
    let worker = base::tests::worker_for_test::<Backend>(sender.clone());
    let handler = handler_for_test(Arc::new(worker));

    // Fill the queue, so the request waits for room after it got its ID.
    let mut queued = 0;
    while sender.try_send(IoVec::from(Vec::<u8>::new())).is_ok() {
        queued += 1;
    }
    let request = handler.send(smb_msg::EchoRequest::default().into());
    let result = tokio::time::timeout(Duration::from_millis(50), request).await;
    assert!(result.is_err(), "the queue should be full");
    assert_eq!(
        handler
            .curr_msg_id
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );

    for _ in 0..queued {
        queue.recv().await.unwrap();
    }
    let sent = tokio::time::timeout(LIMIT, queue.recv()).await;
    let sent = sent.expect("the dropped request was not sent").unwrap();
    assert!(sent.total_size() > 0);
}
