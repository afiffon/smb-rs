//! Kerberos authentication, against the Samba AD DC in `tests/kerberos`.
//!
//! Ignored by default, since they need that server and not the one the other tests use:
//!
//! ```sh
//! docker compose -f crates/smb/tests/kerberos/docker-compose.yml up -d --build --wait
//! cargo test -p smb --features kerberos --test kerberos -- --ignored
//! ```
//!
//! SSPI may fall back from Kerberos to NTLM, so only a test that disables NTLM proves that
//! Kerberos works.
#![cfg(feature = "kerberos")]

mod common;

use common::TestConstants;
use serial_test::serial;
use smb::{
    Client, ClientConfig, ConnectionConfig, Dialect, Error, FileCreateArgs, ReadAt, UncPath,
    WriteAt,
    connection::{AuthMethodsConfig, EncryptionMode},
};
use smb_fscc::FileDispositionInformation;
use sspi::ErrorKind;

/// The values in `tests/kerberos/docker-compose.yml`.
struct Dc;

impl Dc {
    /// Part of the service principal (`cifs/localhost`), so it can't be an IP address, and
    /// the port is set in the [`ConnectionConfig`] instead of here.
    const SERVER: &'static str = "localhost";
    const PORT: u16 = 10445;
    const KDC_URL: &'static str = "tcp://localhost:10088";
    const USER: &'static str = "krbuser@SMB.TEST";
    const PASSWORD: &'static str = "Throwaway-User-1";

    /// Tells SSPI where the KDC is, instead of a DNS lookup.
    const KDC_URL_ENV: &'static str = "SSPI_KDC_URL";
    /// Port 1: nothing listens there.
    const UNREACHABLE_KDC_URL: &'static str = "tcp://localhost:1";
}

fn auth_methods(kerberos: bool, ntlm: bool) -> ConnectionConfig {
    ConnectionConfig::default()
        .with_port(Some(Dc::PORT))
        .with_auth_methods(
            AuthMethodsConfig::default()
                .with_kerberos(kerberos)
                .with_ntlm(ntlm),
        )
}

/// Logs on, then writes, reads and deletes a file.
#[maybe_async::maybe_async]
async fn file_io(config: ConnectionConfig, password: &str) -> smb::Result<()> {
    const DATA: &[u8] = b"Hello, Kerberos!";

    let client = Client::new(ClientConfig::default().with_connection(config));
    let share = UncPath::new(Dc::SERVER)?.with_share(TestConstants::DEFAULT_SHARE)?;
    client
        .share_connect(&share, Dc::USER, password.to_string())
        .await?;

    let file = client
        .create_file(
            &share.with_path("kerberos.txt"),
            &FileCreateArgs::make_create_new(Default::default(), Default::default()),
        )
        .await?
        .unwrap_file();
    file.set_info(FileDispositionInformation::default()).await?;
    file.write_at(DATA, 0).await?;
    let mut buffer = [0; DATA.len()];
    let length = file.read_at(&mut buffer, 0).await?;
    assert_eq!(&buffer[..length], DATA);
    file.close().await?;
    client.close().await
}

/// Signing and encryption keys derive from the key in the server's AP-REP, differently per
/// dialect, so file I/O also proves that the session key is the right one.
#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
#[ignore = "needs the Kerberos test server"]
#[serial]
async fn test_kerberos_only() -> smb::Result<()> {
    let mut cases = vec![
        (Dialect::Smb021, EncryptionMode::Disabled),
        (Dialect::Smb0302, EncryptionMode::Disabled),
        (Dialect::Smb0311, EncryptionMode::Disabled),
    ];
    if cfg!(feature = "encrypt") {
        cases.push((Dialect::Smb0302, EncryptionMode::Required));
        cases.push((Dialect::Smb0311, EncryptionMode::Required));
    }
    for (dialect, encryption) in cases {
        log::info!("Kerberos only, {dialect:?}, encryption {encryption:?}");
        let config = auth_methods(true, false)
            .with_min_dialect(Some(dialect))
            .with_max_dialect(Some(dialect))
            .with_encryption_mode(encryption);
        with_temp_env!(
            [(Dc::KDC_URL_ENV, Some(Dc::KDC_URL)),],
            file_io(config, Dc::PASSWORD)
        )?;
    }
    Ok(())
}

#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
#[ignore = "needs the Kerberos test server"]
#[serial]
async fn test_kerberos_and_ntlm() -> smb::Result<()> {
    with_temp_env!(
        [(Dc::KDC_URL_ENV, Some(Dc::KDC_URL)),],
        file_io(auth_methods(true, true), Dc::PASSWORD)
    )
}

/// The KDC refuses the logon, before the SMB server sees any token. NTLM is not tried
/// instead, even when it is enabled.
#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
#[ignore = "needs the Kerberos test server"]
#[serial]
async fn test_kerberos_wrong_password() {
    for ntlm in [false, true] {
        let result = with_temp_env!(
            [(Dc::KDC_URL_ENV, Some(Dc::KDC_URL)),],
            file_io(auth_methods(true, ntlm), "not the password")
        );
        assert!(
            matches!(&result, Err(Error::SspiError(e)) if e.error_type == ErrorKind::KdcInvalidRequest),
            "{result:?}"
        );
    }
}

/// Without a KDC, SSPI falls back to NTLM only if it is enabled. This is what makes
/// [`test_kerberos_only`] a proof that Kerberos was used.
#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
#[ignore = "needs the Kerberos test server"]
#[serial]
async fn test_unreachable_kdc() -> smb::Result<()> {
    let kerberos_only = with_temp_env!(
        [(Dc::KDC_URL_ENV, Some(Dc::UNREACHABLE_KDC_URL)),],
        file_io(auth_methods(true, false), Dc::PASSWORD)
    );
    assert!(
        matches!(&kerberos_only, Err(Error::SspiError(e)) if e.error_type == ErrorKind::NoAuthenticatingAuthority),
        "{kerberos_only:?}"
    );
    with_temp_env!(
        [(Dc::KDC_URL_ENV, Some(Dc::UNREACHABLE_KDC_URL)),],
        file_io(auth_methods(true, true), Dc::PASSWORD)
    )
}
