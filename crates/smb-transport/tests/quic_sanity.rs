//! A QUIC client against a mock SMB server, up to the first request and response.
//!
//! SMB over QUIC carries the same 4-byte transport header as Direct TCP on one
//! bidirectional stream (MS-SMB2 2.1). The server here only checks that framing; it
//! doesn't parse SMB.

#![cfg(feature = "quic")]

mod common;

use std::time::Duration;

use smb_transport::{IoVec, QuicCertValidationOptions, QuicConfig, QuicTransport, SmbTransport};
use tokio::sync::oneshot;

/// Prefixes `body` with its transport header: a zero byte and a 24-bit big-endian length.
fn frame(body: &[u8]) -> Vec<u8> {
    let mut framed = vec![0x00];
    framed.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    framed.extend_from_slice(body);
    framed
}

#[tokio::test]
async fn client_sends_a_framed_request_and_receives_the_response() {
    let request = b"\xfeSMB negotiate request".to_vec();
    let response = b"\xfeSMB negotiate response".to_vec();

    let (endpoint, fingerprint) = common::quic::self_signed_quic_server(2020, 2040, false);
    let address = endpoint.local_addr().unwrap();
    let (received_tx, received_rx) = oneshot::channel();
    let (closed_tx, closed_rx) = oneshot::channel();
    let server_response = frame(&response);
    let expected_len = frame(&request).len();
    let server = tokio::spawn(async move {
        let connection = endpoint.accept().await.unwrap().await.unwrap();
        // The client's stream opens with its first bytes.
        let (mut send, mut recv) = connection.accept_bi().await.unwrap();
        let mut received = vec![0; expected_len];
        recv.read_exact(&mut received).await.unwrap();
        received_tx.send(received).unwrap();
        send.write_all(&server_response).await.unwrap();
        // Ends when the client closes the connection.
        closed_tx.send(connection.closed().await).unwrap();
        endpoint.wait_idle().await;
    });

    let config = QuicConfig {
        local_address: None,
        cert_validation: QuicCertValidationOptions::PinnedFingerprints(vec![fingerprint]),
    };
    let transport = QuicTransport::new(&config, Duration::from_secs(10)).unwrap();
    let mut transport: Box<dyn SmbTransport> = Box::new(transport);
    transport.connect("localhost", address).await.unwrap();
    let (mut reader, mut writer) = transport.split().unwrap();

    writer.send(&IoVec::from(request.clone())).await.unwrap();
    assert_eq!(received_rx.await.unwrap(), frame(&request));
    assert_eq!(reader.receive().await.unwrap(), response);

    writer.shutdown().await.unwrap();
    let closed = tokio::time::timeout(Duration::from_secs(5), closed_rx)
        .await
        .expect("the server should see the connection close")
        .unwrap();
    assert!(
        matches!(closed, quinn::ConnectionError::ApplicationClosed(_)),
        "{closed:?}"
    );
    server.await.unwrap();
}
