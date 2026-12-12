//! Loopback integration tests for the synchronous multi-threaded client.

#![cfg(feature = "multi_threaded")]

use std::{
    io::{Cursor, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{Arc, mpsc},
    thread,
    time::Duration,
};

use binrw::{BinRead, BinWrite};
use smb::{Connection, ConnectionConfig, Error, Guid};
use smb_msg::{
    Command, Dialect, GlobalCapabilities, NegotiateDialect, NegotiateResponse,
    NegotiateSecurityMode, PlainRequest, PlainResponse,
};
use smb_transport::SmbTcpMessageHeader;

const RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);
const DISCONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const FRAGMENT_DELAY: Duration = Duration::from_millis(250);
const TEST_TIMEOUT: Duration = Duration::from_secs(5);

fn make_connection(address: SocketAddr) -> smb::Result<Connection> {
    let mut config = ConnectionConfig {
        timeout: Some(RESPONSE_TIMEOUT),
        smb2_only_negotiate: true,
        min_dialect: Some(Dialect::Smb0202),
        max_dialect: Some(Dialect::Smb0202),
        ..Default::default()
    };
    config.auth_methods.kerberos = false;
    Connection::build("localhost", address, Guid::generate(), config)
}

fn accept(listener: TcpListener) -> TcpStream {
    let (stream, _) = listener.accept().unwrap();
    stream.set_read_timeout(Some(TEST_TIMEOUT)).unwrap();
    stream.set_write_timeout(Some(TEST_TIMEOUT)).unwrap();
    stream
}

fn read_request(stream: &mut TcpStream, command: Command) -> PlainRequest {
    let mut header = [0; SmbTcpMessageHeader::SIZE];
    stream.read_exact(&mut header).unwrap();
    let header = SmbTcpMessageHeader::read(&mut Cursor::new(header)).unwrap();
    let mut request = vec![0; header.stream_protocol_length as usize];
    stream.read_exact(&mut request).unwrap();
    let request = PlainRequest::read(&mut Cursor::new(request)).unwrap();
    assert_eq!(request.header.command, command);
    request
}

fn negotiate_response(stream: &mut TcpStream) -> Vec<u8> {
    let request = read_request(stream, Command::Negotiate);
    let mut response = PlainResponse::new(
        NegotiateResponse {
            security_mode: NegotiateSecurityMode::new().with_signing_enabled(true),
            dialect_revision: NegotiateDialect::Smb0202,
            server_guid: Guid::generate(),
            capabilities: GlobalCapabilities::new(),
            max_transact_size: 65_536,
            max_read_size: 65_536,
            max_write_size: 65_536,
            system_time: Default::default(),
            server_start_time: Default::default(),
            buffer: vec![],
            negotiate_context_list: None,
        }
        .into(),
    );
    response.header.flags.set_server_to_redir(true);
    response.header.credit_request = 1;
    response.header.message_id = request.header.message_id;

    let mut body = Cursor::new(Vec::new());
    response.write(&mut body).unwrap();
    let mut frame = Cursor::new(Vec::new());
    SmbTcpMessageHeader {
        stream_protocol_length: body.get_ref().len().try_into().unwrap(),
    }
    .write(&mut frame)
    .unwrap();
    frame.write_all(body.get_ref()).unwrap();
    frame.into_inner()
}

#[test]
fn negotiate_response_survives_timeouts_in_header_and_body() -> smb::Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let client = make_connection(listener.local_addr()?)?;
    let (close_peer, keep_peer_open) = mpsc::channel();
    let peer = thread::spawn(move || {
        let mut stream = accept(listener);
        let reply = negotiate_response(&mut stream);
        // Pause longer than the receive poll in both the transport header and its body.
        stream.write_all(&reply[..2]).unwrap();
        thread::sleep(FRAGMENT_DELAY);
        stream.write_all(&reply[2..12]).unwrap();
        thread::sleep(FRAGMENT_DELAY);
        stream.write_all(&reply[12..]).unwrap();
        let _ = keep_peer_open.recv_timeout(TEST_TIMEOUT);
    });

    let negotiated = client.connect();
    let _ = close_peer.send(());
    peer.join().unwrap();
    negotiated?;
    assert_eq!(
        client.conn_info().unwrap().negotiation.dialect_rev,
        Dialect::Smb0202
    );
    client.close()
}

fn start_authentication(client: Arc<Connection>) -> mpsc::Receiver<smb::Result<()>> {
    let (result, outcome) = mpsc::channel();
    thread::spawn(move || {
        let identity = sspi::AuthIdentity {
            username: sspi::Username::parse("loopback").unwrap(),
            password: "password".to_string().into(),
        };
        let _ = result.send(client.authenticate(identity).map(|_| ()));
    });
    outcome
}

#[test]
fn disconnect_releases_pending_requests_and_credits() -> smb::Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let client = Arc::new(make_connection(listener.local_addr()?)?);
    let (request_seen, request_sent) = mpsc::channel();
    let (close_peer, keep_peer_open) = mpsc::channel();
    let peer = thread::spawn(move || {
        let mut stream = accept(listener);
        let reply = negotiate_response(&mut stream);
        stream.write_all(&reply).unwrap();

        // Leave the setup request unanswered so it holds the connection's only credit.
        read_request(&mut stream, Command::SessionSetup);
        request_seen.send(()).unwrap();
        keep_peer_open.recv_timeout(TEST_TIMEOUT).unwrap();
    });

    client.connect()?;
    let in_flight = start_authentication(client.clone());
    request_sent.recv_timeout(TEST_TIMEOUT).unwrap();
    let waiting_for_credit = start_authentication(client.clone());
    assert!(matches!(
        waiting_for_credit.recv_timeout(Duration::from_millis(100)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    close_peer.send(()).unwrap();
    peer.join().unwrap();

    // Wait for disconnect detection before trying another operation on the same connection.
    let in_flight = in_flight.recv_timeout(DISCONNECT_TIMEOUT);
    let later = start_authentication(client.clone());
    let waiting_for_credit = waiting_for_credit.recv_timeout(DISCONNECT_TIMEOUT);
    let later = later.recv_timeout(DISCONNECT_TIMEOUT);
    client.close()?;

    assert!(
        matches!(in_flight, Ok(Err(Error::ConnectionStopped))),
        "in-flight operation: {in_flight:?}"
    );
    assert!(
        matches!(waiting_for_credit, Ok(Err(Error::ConnectionStopped))),
        "operation waiting for credit: {waiting_for_credit:?}"
    );
    assert!(
        matches!(later, Ok(Err(Error::ConnectionStopped))),
        "later operation: {later:?}"
    );
    Ok(())
}
