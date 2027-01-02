//! Behaviour of each worker (`async`, `multi_threaded`, `single_threaded`) against a
//! loopback server: slow responses, a server that closes the connection, and stop.
use super::*;
use crate::{
    Error, SecurityViolation,
    error::TimedOutTask,
    msg_handler::{OutgoingMessage, ReceiveOptions, UNSOLICITED_MESSAGE_ID},
};
use binrw::BinWrite;
use smb_msg::{
    Command, EchoResponse, EncryptedHeader, EncryptedMessage, Notification, NotifySessionClosed,
    PlainResponse, ResponseContent, ServerToClientNotification,
};
use smb_transport::{SmbTcpMessageHeader, SmbTransport, TcpTransport};
use std::{
    io::{Cursor, Write},
    net::{SocketAddr, TcpListener},
    sync::Arc,
    time::{Duration, Instant},
};

pub(crate) const TIMEOUT: Duration = Duration::from_secs(30);

/// How long a stop, or a request on a connection that is gone, may take.
pub(crate) const LIMIT: Duration = Duration::from_secs(2);

/// A call running in the background: a task under `async`, a thread otherwise.
#[cfg(feature = "async")]
pub(crate) type Pending<T> = tokio::task::JoinHandle<T>;
#[cfg(not(feature = "async"))]
pub(crate) type Pending<T> = std::sync::mpsc::Receiver<T>;

/// Runs `$call` on a clone of the `$worker` Arc in the background and returns a
/// [`Pending`] for [`finish`]. Write `$call` without `.await`: the macro adds it.
macro_rules! spawn {
    ($worker:ident => $call:expr) => {{
        let $worker = std::sync::Arc::clone(&$worker);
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
#[cfg_attr(feature = "single_threaded", allow(unused_imports))]
pub(crate) use spawn;

/// Waits for a [`spawn`]ed call. Fails the test if it takes longer than [`LIMIT`], so a
/// hang is a failure rather than a stuck test run.
#[cfg(feature = "async")]
pub(crate) async fn finish<T>(pending: Pending<T>, what: &str) -> T {
    tokio::time::timeout(LIMIT, pending)
        .await
        .unwrap_or_else(|_| panic!("{what} did not return within {LIMIT:?}"))
        .unwrap()
}
#[cfg(not(feature = "async"))]
pub(crate) fn finish<T>(pending: Pending<T>, what: &str) -> T {
    pending
        .recv_timeout(LIMIT)
        .unwrap_or_else(|_| panic!("{what} did not return within {LIMIT:?}"))
}

/// A plain, unsigned, successful SMB2 response (SERVER_TO_REDIR, MS-SMB2 2.2.1.2) with the
/// given header fields and content.
pub(crate) fn response(
    command: Command,
    message_id: u64,
    session_id: u64,
    content: impl Into<ResponseContent>,
) -> PlainResponse {
    let mut response = PlainResponse::new_with_command(content.into(), command);
    response.header.credit_request = 1;
    response.header.flags.set_server_to_redir(true);
    response.header.message_id = message_id;
    response.header.session_id = session_id;
    response
}

/// A [`response`] to an SMB2 ECHO request.
pub(crate) fn echo(message_id: u64, session_id: u64) -> PlainResponse {
    response(
        Command::Echo,
        message_id,
        session_id,
        EchoResponse::default(),
    )
}

/// The bytes of an SMB2 message, without its transport header.
pub(crate) fn message<T>(message: &T) -> Vec<u8>
where
    T: for<'a> BinWrite<Args<'a> = ()>,
{
    let mut smb = Cursor::new(Vec::new());
    message.write_le(&mut smb).unwrap();
    smb.into_inner()
}

/// The bytes of an SMB2 message, with its transport header.
pub(crate) fn frame(smb: Vec<u8>) -> Vec<u8> {
    let mut framed = Cursor::new(Vec::new());
    SmbTcpMessageHeader {
        stream_protocol_length: smb.len() as u32,
    }
    .write(&mut framed)
    .unwrap();
    let mut framed = framed.into_inner();
    framed.extend_from_slice(&smb);
    framed
}

/// A framed [`echo`] response outside any session.
pub(crate) fn echo_response(message_id: u64) -> Vec<u8> {
    frame(message(&echo(message_id, 0)))
}

/// A plain, unsigned SERVER_TO_CLIENT_NOTIFICATION of type SmbNotifySessionClosed
/// (MS-SMB2 2.2.44) for `session_id`, with [`UNSOLICITED_MESSAGE_ID`], unframed.
pub(crate) fn session_closed_notification(session_id: u64) -> Vec<u8> {
    let notification = ServerToClientNotification {
        notification: Notification::NotifySessionClosed(NotifySessionClosed {}),
    };
    message(&response(
        Command::ServerToClientNotification,
        UNSOLICITED_MESSAGE_ID,
        session_id,
        ResponseContent::ServerToClientNotification(notification),
    ))
}

/// A framed SMB2 TRANSFORM_HEADER message (MS-SMB2 2.2.41) for `session_id`, whose
/// signature and payload are garbage: no keys can decrypt it.
pub(crate) fn transform_message(session_id: u64) -> Vec<u8> {
    let encrypted_message = vec![0xaa; 68];
    frame(message(&EncryptedMessage {
        header: EncryptedHeader {
            signature: u128::from_le_bytes([0x55; 16]),
            nonce: [0x33; 16],
            original_message_size: encrypted_message.len() as u32,
            session_id,
        },
        encrypted_message,
    }))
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

/// Starts a server that accepts one connection and answers each request with
/// `reply(request)`, framed, until the client closes the connection. `request` is the SMB2
/// message without its transport header; a `None` reply writes nothing. Returns the
/// requests, once the client has closed the connection.
#[cfg_attr(not(feature = "sign_cmac"), allow(dead_code))]
pub(crate) fn serve_requests(
    mut reply: impl FnMut(&[u8]) -> Option<Vec<u8>> + Send + 'static,
) -> (SocketAddr, std::thread::JoinHandle<Vec<Vec<u8>>>) {
    use std::io::Read;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut requests = vec![];
        loop {
            // The client may close the connection at any point once it is done.
            let mut len = [0; 4];
            if socket.read_exact(&mut len).is_err() {
                return requests;
            }
            let mut request = vec![0; u32::from_be_bytes(len) as usize];
            if socket.read_exact(&mut request).is_err() {
                return requests;
            }
            let answer = reply(&request);
            requests.push(request);
            if let Some(answer) = answer
                && socket.write_all(&frame(answer)).is_err()
            {
                return requests;
            }
        }
    });
    (addr, server)
}

#[maybe_async::maybe_async]
pub(crate) async fn start_worker(addr: SocketAddr) -> Arc<WorkerImpl> {
    let mut transport = TcpTransport::new(TIMEOUT);
    transport.connect("localhost", addr).await.unwrap();
    WorkerImpl::start(Box::new(transport), TIMEOUT)
        .await
        .unwrap()
}

/// Whether `result` is the error of a call that failed for `violation`.
pub(crate) fn is_violation<T>(result: &crate::Result<T>, violation: SecurityViolation) -> bool {
    matches!(result, Err(Error::SecurityViolation(v)) if *v == violation)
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

/// MS-SMB2 3.2.5.1.1.1: an encrypted message for a session the connection doesn't have
/// makes the client disconnect, whatever the features. The server keeps the connection
/// open, so only the worker can end it: the waiting request fails at once with the
/// violation, and so do the following ones.
#[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
async fn encrypted_message_for_unknown_session_disconnects() {
    let addr = serve(vec![
        Step::Write(transform_message(0x1234)),
        Step::Pause(Duration::from_secs(10)),
    ]);
    let worker = start_worker(addr).await;
    let violation = SecurityViolation::UnknownEncryptedSession { session_id: 0x1234 };

    let start = Instant::now();
    let result = worker.receive_next(&receive_options(1)).await;
    assert!(start.elapsed() < Duration::from_secs(5));
    assert!(is_violation(&result, violation), "{result:?}");

    let start = Instant::now();
    let result = worker.receive_next(&receive_options(2)).await;
    assert!(start.elapsed() < Duration::from_secs(1));
    assert!(is_violation(&result, violation), "{result:?}");
    let result = worker
        .send(OutgoingMessage::new(smb_msg::EchoRequest::default().into()))
        .await;
    assert!(is_violation(&result, violation), "{result:?}");
    // `SingleWorker` already released the connection, and reports why.
    let stop = worker.stop().await;
    assert!(stop.is_ok() || is_violation(&stop, violation), "{stop:?}");
}

/// A response with a bad signature (MS-SMB2 3.2.5.1.3). By default it drops the
/// connection: the request it answers, and every later one, fail with the violation.
/// With `minimal-security-checks`, only that request fails, and the next response is
/// still delivered.
#[cfg(feature = "sign_cmac")]
#[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
async fn bad_signature_drops_the_connection_by_default() {
    use crate::connection::{
        SigningMode,
        transformer::tests::{conn_info, signing_session},
    };
    const SESSION: u64 = 0x10;
    // Marked as signed (MS-SMB2 2.2.1), with a signature no key verifies.
    let mut badly_signed = echo(1, SESSION);
    badly_signed.header.flags.set_signed(true);
    badly_signed.header.signature = u128::from_le_bytes([0x55; 16]);
    let addr = serve(vec![
        // Lets the test register the session before the worker reads.
        Step::Pause(Duration::from_millis(500)),
        Step::Write(frame(message(&badly_signed))),
        Step::Write(frame(message(&echo(2, SESSION)))),
        Step::Pause(Duration::from_secs(10)),
    ]);
    let worker = start_worker(addr).await;
    let info = conn_info(SigningMode::Required);
    worker.negotaite_complete(&info).await.unwrap();
    worker
        .session_started(&signing_session(SESSION, &info))
        .await
        .unwrap();
    let violation = SecurityViolation::InvalidSignature {
        command: Command::Echo,
        message_id: 1,
    };

    let result = worker.receive_next(&receive_options(1)).await;
    assert!(is_violation(&result, violation), "{result:?}");

    let next = worker.receive_next(&receive_options(2)).await;
    let send = worker
        .send(OutgoingMessage::new(smb_msg::EchoRequest::default().into()))
        .await;
    if cfg!(feature = "minimal-security-checks") {
        assert_eq!(next.unwrap().message.header.message_id, 2);
        assert!(send.is_ok(), "{send:?}");
    } else {
        assert!(is_violation(&next, violation));
        assert!(is_violation(&send, violation));
    }
    let stop = worker.stop().await;
    assert!(stop.is_ok() || is_violation(&stop, violation), "{stop:?}");
}

/// A session reports a violation that drops the connection
/// ([`Worker::security_violation`]) while another request waits on a server that sends
/// nothing. The waiting request and later ones fail promptly with the violation, and
/// `stop()` returns promptly: none of them waits for the server or a timeout.
#[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
async fn violation_reported_while_a_request_waits() {
    let violation = SecurityViolation::DecryptionFailed { session_id: 1 };
    let worker = start_worker(serve(vec![Step::Pause(Duration::from_secs(20))])).await;
    let waiter = spawn!(worker => worker.receive_next(&receive_options(1)));
    // Let the waiter start waiting.
    std::thread::sleep(Duration::from_millis(200));

    let reported = spawn!(worker => worker.security_violation(violation));
    let reported = finish(reported, "security_violation").await;
    assert!(matches!(reported, Error::SecurityViolation(v) if v == violation));
    let waited = finish(waiter, "waiting request").await;
    assert!(is_violation(&waited, violation), "{waited:?}");

    let later =
        spawn!(worker => worker.send(OutgoingMessage::new(smb_msg::EchoRequest::default().into())));
    let later = finish(later, "later request").await;
    assert!(is_violation(&later, violation), "{later:?}");
    let stop = spawn!(worker => worker.stop());
    let stop = finish(stop, "stop").await;
    assert!(stop.is_ok() || is_violation(&stop, violation), "{stop:?}");
}

/// `stop()` on a connection whose server sends nothing returns promptly, and releases a
/// waiting request with `ConnectionStopped`. In `single_threaded`, the waiting request
/// holds the transport while it reads, so `stop()` must close the connection without it.
#[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
async fn stop_on_an_idle_connection_returns_promptly() {
    for request_waits in [false, true] {
        let worker = start_worker(serve(vec![Step::Pause(Duration::from_secs(20))])).await;
        let waiter =
            request_waits.then(|| spawn!(worker => worker.receive_next(&receive_options(1))));
        // Let the waiter, if any, start waiting.
        std::thread::sleep(Duration::from_millis(200));

        let stop = spawn!(worker => worker.stop());
        let stop = finish(stop, "stop").await;
        assert!(stop.is_ok(), "request waits: {request_waits}: {stop:?}");
        if let Some(waiter) = waiter {
            let waited = finish(waiter, "waiting request").await;
            assert!(
                matches!(waited, Err(Error::ConnectionStopped)),
                "{waited:?}"
            );
        }
    }
}
