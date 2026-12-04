//! Requires Samba 4.22+ with SMB3 UNIX extensions enabled.
#![cfg(feature = "posix")]

mod common;

use common::{TestConstants, make_server_connection};
use smb::{
    ConnectionConfig, Dialect, Error, File, FileAccessMask, FileCreateArgs, FileFsPosixInformation,
    FilePosixInformation, Guid, PosixMode, PosixVersion, Status,
    connection::{EncryptionMode, PosixExtensionMode},
};

fn posix_config(mode: PosixExtensionMode) -> ConnectionConfig {
    ConnectionConfig {
        encryption_mode: EncryptionMode::Disabled,
        posix_extension_mode: mode,
        ..common::default_connection_config()
    }
}

#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
async fn test_posix_create_and_reopen() -> smb::Result<()> {
    let config = posix_config(PosixExtensionMode::Required);
    let (client, share) =
        make_server_connection(TestConstants::DEFAULT_SHARE, Some(config)).await?;
    let connection = client.get_connection(share.server()).await?;
    assert_eq!(
        connection.conn_info().unwrap().negotiation.posix_version,
        PosixVersion::Version1
    );

    let path = share.with_path(&format!("posix-{}.txt", Guid::generate()));
    let args = FileCreateArgs::make_create_new(Default::default(), Default::default())
        .with_posix_mode(Some(PosixMode::from_mode(0o640)));
    let file = client.create_file(&path, &args).await?.unwrap_file();
    let info = file
        .posix_info()
        .expect("server must acknowledge POSIX CREATE");
    assert_eq!(info.posix_perms.mode() & 0o777, 0o640);
    assert_eq!(info.number_of_links, 1);
    let stat = file.query_info::<FilePosixInformation>().await?;
    assert_eq!(stat.posix_perms, info.posix_perms);
    assert_eq!(stat.owner_sid, info.owner_sid);
    assert_eq!(stat.group_sid, info.group_sid);
    assert_eq!(stat.number_of_links, info.number_of_links);
    let fs = file.query_fs_info::<FileFsPosixInformation>().await?;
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
    assert!(matches!(invalid, Err(Error::InvalidArgument(_))));
    let file = client.create_file(&path, &args).await?.unwrap_file();
    assert_eq!(file.posix_info().unwrap().posix_perms.mode() & 0o777, 0o640);
    file.mark_for_deletion().await?;
    file.close().await?;
    let reopened = client.create_file(&path, &args).await.map(|_| ());
    assert!(
        matches!(reopened, Err(Error::ReceivedErrorMessage(status, _))
        if status == Status::ObjectNameNotFound as u32)
    );
    client.close().await
}

#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
async fn test_posix_requires_negotiation() -> smb::Result<()> {
    let config = ConnectionConfig {
        max_dialect: Some(Dialect::Smb0302),
        ..posix_config(PosixExtensionMode::Enabled)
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
    assert!(matches!(result, Err(Error::UnsupportedOperation(_))));
    client.close().await
}

#[maybe_async::maybe_async]
async fn check_append(posix: bool) -> smb::Result<()> {
    let mode = if posix {
        PosixExtensionMode::Required
    } else {
        PosixExtensionMode::Disabled
    };
    let config = posix_config(mode);
    let (client, share) =
        make_server_connection(TestConstants::DEFAULT_SHARE, Some(config)).await?;
    let path = share.with_path(&format!("posix-append-{}", Guid::generate()));
    let open_mode = posix.then_some(PosixMode::new());
    let args = FileCreateArgs::make_create_new(Default::default(), Default::default())
        .with_posix_mode(posix.then_some(PosixMode::from_mode(0o600)));
    let file = client.create_file(&path, &args).await?.unwrap_file();
    let invalid = file
        .write_block(b"x", File::POSIX_WRITE_TO_END_OF_FILE, None)
        .await
        .unwrap_err();
    assert_eq!(invalid.kind(), std::io::ErrorKind::InvalidInput);
    let count = file.write_block(b"start", 0, None).await?;
    assert_eq!(count, 5);
    file.close().await?;

    let reader_args =
        FileCreateArgs::make_open_existing(FileAccessMask::new().with_generic_read(true))
            .with_posix_mode(open_mode);
    let reader = client.create_file(&path, &reader_args).await?.unwrap_file();
    let mut tail = [0; 2];
    let count = reader.read_block(&mut tail, 5, None, false).await?;
    assert_eq!(count, 0);

    let args = FileCreateArgs::make_open_existing(
        FileAccessMask::new()
            .with_file_append_data(true)
            .with_file_read_attributes(true),
    )
    .with_posix_mode(open_mode);
    let file = client.create_file(&path, &args).await?.unwrap_file();
    let invalid_offset = if posix {
        0
    } else {
        File::POSIX_WRITE_TO_END_OF_FILE
    };
    let invalid = file
        .write_block(b"x", invalid_offset, None)
        .await
        .unwrap_err();
    assert_eq!(invalid.kind(), std::io::ErrorKind::InvalidInput);
    // Ordinary SMB writes supply the known EOF. Only POSIX append uses the sentinel.
    for (data, eof) in [(b"A", 5), (b"B", 6)] {
        let offset = if posix {
            File::POSIX_WRITE_TO_END_OF_FILE
        } else {
            eof
        };
        let count = file.write_block(data, offset, None).await?;
        assert_eq!(count, data.len());
    }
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
    .with_posix_mode(open_mode);
    let file = client.create_file(&path, &args).await?.unwrap_file();
    let count = file.write_block(b"S", 0, None).await?;
    assert_eq!(count, 1);
    file.close().await?;

    let args = FileCreateArgs::make_open_existing(
        FileAccessMask::new()
            .with_generic_read(true)
            .with_delete(true),
    )
    .with_posix_mode(open_mode);
    let file = client.create_file(&path, &args).await?.unwrap_file();
    let mut data = [0; 7];
    let count = file.read_block(&mut data, 0, None, false).await?;
    assert_eq!(count, data.len());
    assert_eq!(&data, b"StartAB");
    file.mark_for_deletion().await?;
    file.close().await?;
    client.close().await
}

#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
async fn test_append_with_and_without_posix() -> smb::Result<()> {
    check_append(false).await?;
    check_append(true).await
}
