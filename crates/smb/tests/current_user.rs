//! Logs on as the Windows user who runs the tests, without a password. The user must have
//! access to the share, so this needs a Windows server that knows them, such as this computer.
#![cfg(all(windows, feature = "native-auth"))]

mod common;

use common::{TestConstants, TestEnv, default_connection_config, smb_tests_server};
use serial_test::serial;
use smb::{
    Client, ClientConfig, FileCreateArgs, ReadAt, UncPath, WindowsCredentials, WriteAt,
    connection::AuthMethodsConfig,
};
use smb_fscc::FileDispositionInformation;

/// Writes, reads and deletes a file.
#[maybe_async::maybe_async]
async fn use_share(server: &str, auth_methods: AuthMethodsConfig) -> smb::Result<()> {
    let credentials = WindowsCredentials::current()?;
    let config = default_connection_config().with_auth_methods(auth_methods);
    let client = Client::new(ClientConfig::default().with_connection(config));
    let share = UncPath::new(server)?.with_share(TestConstants::DEFAULT_SHARE)?;
    client.share_connect_with(&share, credentials).await?;

    let file = client
        .create_file(
            &share.with_path("current_user.txt"),
            &FileCreateArgs::make_create_new(Default::default(), Default::default()),
        )
        .await?
        .unwrap_file();
    file.set_info(FileDispositionInformation::default()).await?;
    const DATA: &[u8] = b"Hello, me!";
    file.write_at(DATA, 0).await?;
    let mut buf = [0u8; DATA.len()];
    let read = file.read_at(&mut buf, 0).await?;
    assert_eq!(&buf[..read], DATA);
    file.close().await?;
    client.close().await
}

#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
#[serial]
async fn test_current_user() -> smb::Result<()> {
    if !TestEnv::is_windows_server() {
        log::warn!(
            "Skipped: the server isn't Windows ({}).",
            TestEnv::SERVER_TYPE
        );
        return Ok(());
    }
    let server = smb_tests_server();
    use_share(&server, AuthMethodsConfig::default()).await?;
    use_share(&server, AuthMethodsConfig::default().with_kerberos(false)).await
}

/// Windows has no Kerberos for an IP address, so without NTLM the logon fails.
#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
#[serial]
async fn test_current_user_without_ntlm_by_address() {
    let result = use_share("127.0.0.1", AuthMethodsConfig::default().with_ntlm(false)).await;
    assert!(
        matches!(result, Err(smb::Error::NativeSspiError(_))),
        "{result:?}"
    );
}
