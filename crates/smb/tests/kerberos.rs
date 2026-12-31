//! How Kerberos and NTLM interact. Kerberos itself is covered by running all the
//! integration tests with `SMB_RUST_TESTS_AUTH=kerberos`; see the README.
#![cfg(feature = "kerberos")]

mod common;

use common::{TestConstants, TestEnv, connect_with, smb_tests_server};
use serial_test::serial;
use smb::{
    AuthenticationError, ClientConfig, ConnectionConfig, Error, connection::AuthMethodsConfig,
};

/// Tells SSPI where the KDC is, instead of `krb5.conf` or a DNS lookup.
const KDC_URL: &str = "SSPI_KDC_URL";

#[maybe_async::maybe_async]
async fn connect(auth_methods: AuthMethodsConfig) -> smb::Result<()> {
    let config = ConnectionConfig::default().with_auth_methods(auth_methods);
    let (client, _) = connect_with(
        &smb_tests_server(),
        TestConstants::DEFAULT_SHARE,
        ClientConfig::default().with_connection(config),
    )
    .await?;
    client.close().await
}

#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
#[ignore = "needs a KDC: run with SMB_RUST_TESTS_AUTH=kerberos"]
#[serial]
async fn test_both_methods() -> smb::Result<()> {
    connect(AuthMethodsConfig::default()).await
}

/// Without a KDC, SSPI falls back to NTLM only if it is enabled. This is what makes the
/// tests that disable NTLM a proof that Kerberos was used.
#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
#[ignore = "needs a KDC: run with SMB_RUST_TESTS_AUTH=kerberos"]
#[serial]
async fn test_unreachable_kdc() -> smb::Result<()> {
    // Nothing listens on port 1.
    const UNREACHABLE: &str = "tcp://localhost:1";
    // The server's NTLM users have no realm.
    const USER: &str = TestEnv::DEFAULT_USER;
    let kerberos_only = with_temp_env!(
        [(KDC_URL, Some(UNREACHABLE)), (TestEnv::USER, Some(USER)),],
        connect(AuthMethodsConfig::default().with_ntlm(false))
    );
    assert!(
        matches!(&kerberos_only, Err(Error::Authentication(AuthenticationError::Sspi(e)))
            if e.error_type == sspi::ErrorKind::NoAuthenticatingAuthority),
        "{kerberos_only:?}"
    );
    with_temp_env!(
        [(KDC_URL, Some(UNREACHABLE)), (TestEnv::USER, Some(USER)),],
        connect(AuthMethodsConfig::default())
    )
}
