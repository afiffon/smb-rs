//! A self-signed QUIC server on loopback, shared by the QUIC test binaries.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use smb_transport::Fingerprint;

/// Binds a QUIC server endpoint on loopback with a fresh self-signed certificate for
/// `localhost`, valid from `not_before` to `not_after` (years). It offers the `smb` ALPN.
/// With `wrong_key`, it signs the handshake with a key that doesn't match the
/// certificate. Returns the endpoint and the certificate's fingerprint.
pub fn self_signed_quic_server(
    not_before: i32,
    not_after: i32,
    wrong_key: bool,
) -> (quinn::Endpoint, Fingerprint) {
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params.not_before = rcgen::date_time_ymd(not_before, 1, 1);
    params.not_after = rcgen::date_time_ymd(not_after, 1, 1);
    let signing_key = rcgen::KeyPair::generate().expect("a signing key");
    let certificate = params
        .self_signed(&signing_key)
        .expect("a self-signed certificate")
        .der()
        .clone();
    let fingerprint = Fingerprint::from_certificate(&certificate);
    let signing_key = if wrong_key {
        rcgen::KeyPair::generate().unwrap()
    } else {
        signing_key
    };
    let key = rustls::pki_types::PrivateKeyDer::try_from(signing_key.serialize_der())
        .expect("the generated key");
    // Keep the test server independent of the process-wide crypto provider too.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    // A resolver can serve a mismatched key, so exercise the client's handshake
    // signature verification even when the certificate fingerprint matches.
    let key = provider.key_provider.load_private_key(key).unwrap();
    let certified_key = rustls::sign::CertifiedKey::new(vec![certificate], key);
    let resolver = rustls::sign::SingleCertAndKey::from(certified_key);
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver));
    tls.alpn_protocols = vec![b"smb".to_vec()];

    let server_config = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls).expect("a QUIC server config"),
    ));

    let endpoint = quinn::Endpoint::server(
        server_config,
        SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0),
    )
    .expect("a bound endpoint");
    (endpoint, fingerprint)
}
