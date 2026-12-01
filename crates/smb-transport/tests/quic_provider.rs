//! Verify QUIC configuration coexists with an application's rustls provider.
#![cfg(feature = "quic")]

use smb_transport::{QuicCertValidationOptions, QuicConfig, QuicTransport};
use std::time::Duration;

#[tokio::test]
async fn configurations_work_before_and_after_a_provider_is_installed() {
    // This integration test has its own process, so no other test installs one.
    assert!(rustls::crypto::CryptoProvider::get_default().is_none());
    let modes = [
        QuicCertValidationOptions::PlatformVerifier,
        QuicCertValidationOptions::CustomRootCerts(vec![]),
        QuicCertValidationOptions::PinnedFingerprints(vec!["00".repeat(32).parse().unwrap()]),
    ];
    for mode in &modes {
        let config = QuicConfig {
            local_address: None,
            cert_validation: mode.clone(),
        };
        QuicTransport::new(&config, Duration::from_secs(1)).unwrap();
    }
    assert!(rustls::crypto::CryptoProvider::get_default().is_none());
    rustls::crypto::ring::default_provider()
        .install_default()
        .unwrap();
    for mode in modes {
        let config = QuicConfig {
            local_address: None,
            cert_validation: mode,
        };
        QuicTransport::new(&config, Duration::from_secs(1)).unwrap();
    }
}
