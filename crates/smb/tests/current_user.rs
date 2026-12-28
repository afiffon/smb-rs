//! Logs on as the Windows user who runs the tests, without a password.
#![cfg(all(windows, feature = "native-auth"))]

mod common;

use common::{TestConstants, connect_as, default_connection_config, smb_tests_server, use_file};
use serial_test::serial;
use smb::{ClientConfig, Credentials, WindowsIdentity, connection::AuthMethodsConfig};

#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
#[ignore = "needs a Windows server where the current user can access MyShare"]
#[serial]
async fn test_current_user() -> smb::Result<()> {
    for kerberos in [true, false] {
        let auth_methods = AuthMethodsConfig::default().with_kerberos(kerberos);
        let config = default_connection_config().with_auth_methods(auth_methods);
        let (client, share) = connect_as(
            &smb_tests_server(),
            TestConstants::DEFAULT_SHARE,
            Credentials::windows(WindowsIdentity::CurrentUser)?,
            ClientConfig::default().with_connection(config),
        )
        .await?;
        use_file(&client, &share.with_path("current_user.txt")).await?;
        client.close().await?;
    }
    Ok(())
}
