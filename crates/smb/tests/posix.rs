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
    let stat = file.query_info::<smb::FilePosixInformation>().await?;
    assert_eq!(stat.posix_perms, info.posix_perms);
    assert_eq!(stat.owner_sid, info.owner_sid);
    assert_eq!(stat.group_sid, info.group_sid);
    assert_eq!(stat.number_of_links, info.number_of_links);
    let fs = file.query_fs_info::<smb::FileFsPosixInformation>().await?;
    assert!(fs.block_size > 0);
    assert!(fs.user_blocks_available <= fs.blocks_available);
    assert!(fs.blocks_available <= fs.total_blocks);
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

#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
async fn test_posix_directory_iteration() -> smb::Result<()> {
    #[cfg(feature = "async")]
    use futures_util::StreamExt;
    use smb::{Directory, FilePosixDirectoryInformation};
    use std::sync::Arc;

    let config = smb::ConnectionConfig {
        min_dialect: Some(Dialect::Smb0311),
        encryption_mode: EncryptionMode::Disabled,
        enable_posix_extension: true,
        ..common::default_connection_config()
    };
    let (client, share) =
        make_server_connection(TestConstants::DEFAULT_SHARE, Some(config)).await?;
    let prefix = format!("posix-dir-{}-", smb::Guid::generate());
    let args = FileCreateArgs::make_create_new(Default::default(), Default::default())
        .with_posix_mode(Some(PosixMode::from_mode(0o640)));
    for i in 0..4 {
        let file = client
            .create_file(&share.clone().with_path(&format!("{prefix}{i}")), &args)
            .await?
            .unwrap_file();
        file.close().await?;
    }
    let args = FileCreateArgs::make_open_existing(
        smb::DirAccessMask::new()
            .with_list_directory(true)
            .with_read_attributes(true)
            .into(),
    );
    let directory = Arc::new(client.create_file(&share, &args).await?.unwrap_dir());
    let stat = directory.query_info::<smb::FilePosixInformation>().await;
    assert!(matches!(stat, Err(smb::Error::UnsupportedOperation(_))));
    let fs = directory
        .query_fs_info::<smb::FileFsPosixInformation>()
        .await;
    assert!(matches!(fs, Err(smb::Error::UnsupportedOperation(_))));
    // Negotiating POSIX does not upgrade ordinary opens.
    let mut entries = Directory::query::<FilePosixDirectoryInformation>(&directory, "*").await?;
    let ordinary = entries.next().await.unwrap();
    assert!(matches!(ordinary, Err(smb::Error::UnsupportedOperation(_))));
    drop(entries);
    directory.close().await?;

    let args = args.with_posix_mode(Some(PosixMode::new()));
    let directory = Arc::new(client.create_file(&share, &args).await?.unwrap_dir());
    // Two entries cannot fit in this buffer, exercising continuation and chained parsing.
    let mut entries = Directory::query_with_options::<FilePosixDirectoryInformation>(
        &directory,
        &format!("{prefix}*"),
        256,
    )
    .await?;
    let mut names = Vec::new();
    while let Some(entry) = entries.next().await {
        let entry = entry?;
        assert_eq!(entry.information.posix_perms.mode() & 0o777, 0o640);
        assert_eq!(entry.information.number_of_links, 1);
        assert_ne!(entry.information.inode, 0);
        let name = entry.file_name.to_string();
        let file = client
            .create_file(
                &share.clone().with_path(&name),
                &FileCreateArgs::make_open_existing(FileAccessMask::new().with_delete(true)),
            )
            .await?
            .unwrap_file();
        file.mark_for_deletion().await?;
        file.close().await?;
        names.push(name);
    }
    drop(entries);
    names.sort();
    assert_eq!(
        names,
        (0..4).map(|i| format!("{prefix}{i}")).collect::<Vec<_>>()
    );
    directory.close().await?;
    client.close().await
}

#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
async fn test_posix_append_uses_server_eof() -> Result<(), Box<dyn std::error::Error>> {
    let config = smb::ConnectionConfig {
        min_dialect: Some(Dialect::Smb0311),
        encryption_mode: EncryptionMode::Disabled,
        enable_posix_extension: true,
        ..common::default_connection_config()
    };
    let (client, share) =
        make_server_connection(TestConstants::DEFAULT_SHARE, Some(config)).await?;
    let path = share.with_path(&format!("posix-append-{}", smb::Guid::generate()));
    let args = FileCreateArgs::make_create_new(Default::default(), Default::default())
        .with_posix_mode(Some(PosixMode::from_mode(0o600)));
    let file = client.create_file(&path, &args).await?.unwrap_file();
    let count = file.write_block(b"start", 0, None).await?;
    assert_eq!(count, 5);
    file.close().await?;

    let reader_args =
        FileCreateArgs::make_open_existing(FileAccessMask::new().with_generic_read(true))
            .with_posix_mode(Some(PosixMode::new()));
    let reader = client.create_file(&path, &reader_args).await?.unwrap_file();
    let mut tail = [0; 2];
    let count = reader.read_block(&mut tail, 5, None, false).await?;
    assert_eq!(count, 0);

    let args = FileCreateArgs::make_open_existing(
        FileAccessMask::new()
            .with_file_append_data(true)
            .with_file_read_attributes(true),
    )
    .with_posix_mode(Some(PosixMode::new()));
    let file = client.create_file(&path, &args).await?.unwrap_file();
    let count = file.write_block(b"A", 0, None).await?;
    assert_eq!(count, 1);
    let count = file.write_block(b"B", 123, None).await?;
    assert_eq!(count, 1);
    file.close().await?;
    // The reader's CREATE size was 5, but the server now has two more bytes.
    let count = reader.read_block(&mut tail, 5, None, false).await?;
    assert_eq!(count, 2);
    assert_eq!(&tail, b"AB");
    reader.close().await?;

    let args = FileCreateArgs::make_open_existing(
        FileAccessMask::new()
            .with_file_append_data(true)
            .with_file_write_data(true),
    )
    .with_posix_mode(Some(PosixMode::new()));
    let file = client.create_file(&path, &args).await?.unwrap_file();
    let count = file.write_block(b"S", 0, None).await?;
    assert_eq!(count, 1);
    file.close().await?;

    let args = FileCreateArgs::make_open_existing(
        FileAccessMask::new()
            .with_generic_read(true)
            .with_delete(true),
    )
    .with_posix_mode(Some(PosixMode::new()));
    let file = client.create_file(&path, &args).await?.unwrap_file();
    let mut data = [0; 7];
    let count = file.read_block(&mut data, 0, None, false).await?;
    assert_eq!(count, data.len());
    assert_eq!(&data, b"StartAB");
    file.mark_for_deletion().await?;
    file.close().await?;
    client.close().await?;
    Ok(())
}
