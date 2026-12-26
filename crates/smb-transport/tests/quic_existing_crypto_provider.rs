//! A QUIC transport in a process that already has a rustls crypto provider.
//!
//! rustls allows one process-wide provider, and the application or another
//! library may install it before the first QUIC transport is created. This is
//! its own test binary, so nothing else in the process has installed one yet.

#![cfg(feature = "quic")]

use std::time::Duration;

use smb_transport::{QuicCertValidationOptions, QuicConfig, QuicTransport};

#[tokio::test]
async fn a_transport_uses_a_provider_installed_by_the_application() {
    rustls::crypto::ring::default_provider()
        .install_default()
        .expect("the first provider in this process");

    let options = [
        QuicCertValidationOptions::PinnedFingerprints(vec!["00".repeat(32).parse().unwrap()]),
        QuicCertValidationOptions::CustomRootCerts(vec![]),
        QuicCertValidationOptions::PlatformVerifier,
    ];
    for cert_validation in options {
        let config = QuicConfig {
            local_address: None,
            cert_validation,
        };
        QuicTransport::new(&config, Duration::from_secs(1)).unwrap_or_else(|e| {
            panic!(
                "creating a transport with {:?} failed: {e:?}",
                config.cert_validation
            )
        });
    }
}
