//! Pinning checked against a real QUIC handshake.
//!
//! The unit tests cover parsing; what matters here is the part that only shows
//! up on the wire: that a pinned fingerprint lets a self-signed certificate
//! through, and that the wrong one stops it.

#![cfg(feature = "quic")]

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use smb_transport::{
    Fingerprint, QuicCertValidationOptions, QuicConfig, QuicError, TransportError,
};
use smb_transport::{QuicTransport, SmbTransport};

/// A self-signed server on loopback, and the fingerprint of the certificate it
/// presents.
struct TestServer {
    address: SocketAddr,
    fingerprint: Fingerprint,
    endpoint: quinn::Endpoint,
    accepting: tokio::task::JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.endpoint.close(0u32.into(), b"test completed");
        self.accepting.abort();
    }
}

fn start_server() -> TestServer {
    start_server_with_dates(2020, 2040, false)
}

fn start_server_with_dates(not_before: i32, not_after: i32, wrong_key: bool) -> TestServer {
    let (endpoint, fingerprint) =
        common::quic::self_signed_quic_server(not_before, not_after, wrong_key);
    let address = endpoint.local_addr().expect("a local address");

    // Accept in the background; the handshake is all these tests look at.
    let accepting = endpoint.clone();
    let accepting = tokio::spawn(async move {
        while let Some(incoming) = accepting.accept().await {
            tokio::spawn(async move {
                if let Ok(connection) = incoming.await {
                    connection.closed().await;
                }
            });
        }
    });

    TestServer {
        address,
        fingerprint,
        endpoint,
        accepting,
    }
}

async fn connect_with(
    fingerprints: Vec<Fingerprint>,
    server: &TestServer,
) -> Result<(), smb_transport::TransportError> {
    let config = QuicConfig {
        local_address: None,
        cert_validation: QuicCertValidationOptions::PinnedFingerprints(fingerprints),
    };
    let mut transport = QuicTransport::new(&config, Duration::from_secs(10))?;
    transport.connect("localhost", server.address).await
}

#[tokio::test]
async fn a_pinned_fingerprint_accepts_a_self_signed_certificate() {
    let server = start_server();
    connect_with(vec![server.fingerprint], &server)
        .await
        .expect("the pinned certificate should be accepted");
}

/// The whole point: a certificate that is not the pinned one is refused, even
/// though it is otherwise a perfectly well-formed certificate.
#[tokio::test]
async fn a_different_fingerprint_is_refused() {
    let server = start_server();
    let wrong = "00".repeat(32).parse().unwrap();

    let result = connect_with(vec![wrong], &server).await;
    assert!(
        matches!(result, Err(TransportError::QuicError(QuicError::ConnectionError(
        quinn::ConnectionError::TransportError(ref error)
    ))) if error.reason.contains("ApplicationVerificationFailure")),
        "expected fingerprint verification to reject the certificate, got {result:?}"
    );
}

/// Several pins are allowed, so a server can be rotated without a flag day.
#[tokio::test]
async fn any_of_several_pins_may_match() {
    let server = start_server();
    let pins = vec!["11".repeat(32).parse().unwrap(), server.fingerprint];
    connect_with(pins, &server)
        .await
        .expect("a matching pin anywhere in the list should be accepted");
}

#[test]
fn a_malformed_fingerprint_is_reported_before_connecting() {
    assert!(matches!(
        "not-a-fingerprint".parse::<Fingerprint>(),
        Err(QuicError::InvalidFingerprint(_))
    ));
}

#[test]
fn an_empty_pin_list_is_rejected_before_creating_an_endpoint() {
    let config = QuicConfig {
        local_address: None,
        cert_validation: QuicCertValidationOptions::PinnedFingerprints(vec![]),
    };
    assert!(matches!(
        QuicTransport::new(&config, Duration::from_secs(1)),
        Err(TransportError::QuicError(QuicError::InvalidFingerprint(_)))
    ));
}

// Pinning deliberately ignores certificate dates and hostnames, as documented.
#[tokio::test]
async fn a_pinned_expired_certificate_is_accepted() {
    let server = start_server_with_dates(2000, 2001, false);
    connect_with(vec![server.fingerprint], &server)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_pinned_not_yet_valid_certificate_is_accepted() {
    let server = start_server_with_dates(2100, 2101, false);
    connect_with(vec![server.fingerprint], &server)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_pinned_certificate_does_not_require_a_matching_hostname() {
    let server = start_server();
    let config = QuicConfig {
        local_address: None,
        cert_validation: QuicCertValidationOptions::PinnedFingerprints(vec![server.fingerprint]),
    };
    let mut transport = QuicTransport::new(&config, Duration::from_secs(10)).unwrap();
    transport
        .connect("another-host.example", server.address)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_pinned_certificate_still_requires_the_matching_private_key() {
    let server = start_server_with_dates(2020, 2040, true);
    let result = connect_with(vec![server.fingerprint], &server).await;
    assert!(
        matches!(result, Err(TransportError::QuicError(QuicError::ConnectionError(
        quinn::ConnectionError::TransportError(ref error)
    ))) if error.reason.contains("BadSignature")),
        "expected handshake signature verification to fail, got {result:?}"
    );
}
