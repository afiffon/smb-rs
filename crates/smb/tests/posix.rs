//! Requires Samba 4.22+ with SMB3 UNIX extensions enabled.
#![cfg(feature = "posix")]

mod common;

use common::{TestConstants, make_server_connection};
use smb::{
    Dialect, FileAccessMask, FileCreateArgs, PosixMode, PosixVersion, connection::EncryptionMode,
};

#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
async fn test_posix_create_and_reopen() -> smb::Result<()> {
    let config = smb::ConnectionConfig {
        min_dialect: Some(Dialect::Smb0311),
        encryption_mode: EncryptionMode::Disabled,
        enable_posix_extension: true,
        ..common::default_connection_config()
    };
    let (client, share) =
        make_server_connection(TestConstants::DEFAULT_SHARE, Some(config)).await?;
    let connection = client.get_connection(share.server()).await?;
    assert_eq!(
        connection.conn_info().unwrap().negotiation.posix_version,
        PosixVersion::Version1
    );

    let path = share.with_path(&format!("posix-{}.txt", smb::Guid::generate()));
    let args = FileCreateArgs::make_create_new(Default::default(), Default::default())
        .with_posix_mode(Some(PosixMode::from_mode(0o640)));
    let file = client.create_file(&path, &args).await?.unwrap_file();
    let info = file
        .posix_info()
        .expect("server must acknowledge POSIX CREATE");
    assert_eq!(info.posix_perms.mode() & 0o777, 0o640);
    assert_eq!(info.number_of_links, 1);
    log::info!("POSIX CREATE metadata: {info:?}");
    file.close().await?;

    let args = FileCreateArgs::make_open_existing(
        FileAccessMask::new()
            .with_generic_read(true)
            .with_generic_write(true)
            .with_delete(true),
    )
    .with_posix_mode(Some(PosixMode::new()));
    let invalid_args = args
        .clone()
        .with_posix_mode(Some(PosixMode::from_mode(0o640)));
    let invalid = client.create_file(&path, &invalid_args).await;
    assert!(matches!(invalid, Err(smb::Error::InvalidArgument(_))));
    let file = client.create_file(&path, &args).await?.unwrap_file();
    assert_eq!(file.posix_info().unwrap().posix_perms.mode() & 0o777, 0o640);
    file.mark_for_deletion().await?;
    file.close().await?;
    let reopened = client.create_file(&path, &args).await.map(|_| ());
    assert!(
        matches!(reopened, Err(smb::Error::ReceivedErrorMessage(status, _))
        if status == smb::Status::ObjectNameNotFound as u32)
    );
    client.close().await
}

#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
async fn test_posix_requires_negotiation() -> smb::Result<()> {
    let config = smb::ConnectionConfig {
        max_dialect: Some(Dialect::Smb0302),
        encryption_mode: EncryptionMode::Disabled,
        enable_posix_extension: true,
        ..common::default_connection_config()
    };
    let (client, share) =
        make_server_connection(TestConstants::DEFAULT_SHARE, Some(config)).await?;
    let connection = client.get_connection(share.server()).await?;
    assert_eq!(
        connection.conn_info().unwrap().negotiation.posix_version,
        PosixVersion::Unsupported
    );
    let args = FileCreateArgs::make_create_new(Default::default(), Default::default())
        .with_posix_mode(Some(PosixMode::from_mode(0o640)));
    let result = client
        .create_file(&share.with_path("unsupported-posix.txt"), &args)
        .await;
    assert!(matches!(result, Err(smb::Error::UnsupportedOperation(_))));
    client.close().await
}

#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
async fn test_posix_disabled_by_default() -> smb::Result<()> {
    let config = smb::ConnectionConfig {
        min_dialect: Some(Dialect::Smb0311),
        ..common::default_connection_config()
    };
    assert!(!config.enable_posix_extension);
    let (client, share) =
        make_server_connection(TestConstants::DEFAULT_SHARE, Some(config)).await?;
    let connection = client.get_connection(share.server()).await?;
    assert_eq!(
        connection.conn_info().unwrap().negotiation.posix_version,
        PosixVersion::Unsupported
    );
    let args = FileCreateArgs::make_create_new(Default::default(), Default::default())
        .with_posix_mode(Some(PosixMode::from_mode(0o640)));
    let result = client
        .create_file(&share.with_path("disabled-posix.txt"), &args)
        .await;
    assert!(matches!(result, Err(smb::Error::UnsupportedOperation(_))));
    client.close().await
}
