use common::{TestConstants, TestEnv, make_server_connection};
#[cfg(feature = "async")]
use futures_util::StreamExt;
use serial_test::serial;
use smb::{
    ConnectionConfig, Directory, FileCreateArgs, ReadAt, WriteAt, connection::EncryptionMode,
};
use smb_fscc::*;
#[cfg(feature = "__encrypt_core")]
use smb_msg::EncryptionCipher;
use smb_msg::{AdditionalInfo, CreateOptions, Dialect};
use std::sync::Arc;
mod common;

macro_rules! basic_test {
    ([$dialect:ident], [$($encrypt_mode:ident),*]) => {
        $(
            pastey::paste! {
                #[test_log::test(maybe_async::test(
                    not(feature = "async"),
                    async(feature = "async", tokio::test(flavor = "multi_thread"))
                ))]
                #[serial]
                pub async fn [<test_smbint_ $dialect:lower _e $encrypt_mode:lower>]() -> Result<(), Box<dyn std::error::Error>> {
                    test_smb_integration_dialect_encrpytion_mode(Dialect::$dialect, EncryptionMode::$encrypt_mode).await
                }
            }
        )*
    };

    ([$($dialect:ident),*], $encrypt_modes:tt) => {
        $(
            basic_test!([$dialect],  $encrypt_modes);
        )*
    };

}

// Encryption tests, adapt to current features
#[cfg(feature = "__encrypt_core")]
basic_test!([Smb030, Smb0302, Smb0311], [Disabled, Required]);
#[cfg(not(feature = "__encrypt_core"))]
basic_test!([Smb030, Smb0302, Smb0311], [Disabled]);

basic_test!([Smb0202, Smb021], [Disabled]);

/// Encrypts with each cipher in turn. The client offers only that one and requires encryption,
/// so the connection fails unless the server uses it.
macro_rules! cipher_test {
    ($($cipher:ident: $feature:literal),*) => {
        $(
            pastey::paste! {
                #[cfg(feature = $feature)]
                #[test_log::test(maybe_async::test(
                    not(feature = "async"),
                    async(feature = "async", tokio::test(flavor = "multi_thread"))
                ))]
                #[serial]
                pub async fn [<test_smbint_cipher_ $cipher:lower>]() -> Result<(), Box<dyn std::error::Error>> {
                    test_smb_integration(
                        ConnectionConfig::default()
                            .with_min_dialect(Some(Dialect::Smb0311))
                            .with_encryption_mode(EncryptionMode::Required)
                            .with_encryption_ciphers(Some(vec![EncryptionCipher::$cipher])),
                    )
                    .await
                }
            }
        )*
    };
}

cipher_test!(
    Aes128Ccm: "encrypt_aes128ccm",
    Aes128Gcm: "encrypt_aes128gcm",
    Aes256Ccm: "encrypt_aes256ccm",
    Aes256Gcm: "encrypt_aes256gcm"
);

#[maybe_async::maybe_async]
async fn test_smb_integration_dialect_encrpytion_mode(
    force_dialect: Dialect,
    encryption_mode: EncryptionMode,
) -> Result<(), Box<dyn std::error::Error>> {
    log::info!("Testing with dialect: {force_dialect:?}, enc? {encryption_mode:?}",);

    test_smb_integration(
        ConnectionConfig::default()
            .with_min_dialect(Some(force_dialect))
            .with_max_dialect(Some(force_dialect))
            .with_encryption_mode(encryption_mode),
    )
    .await
}

#[maybe_async::maybe_async]
async fn test_smb_integration(
    connection_config: ConnectionConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    let (client, share_path) =
        make_server_connection(TestConstants::DEFAULT_SHARE, Some(connection_config)).await?;

    const TEST_FILE: &str = "test.txt";
    const TEST_DATA: &[u8] = b"Hello, World!";

    let test_file_path = share_path.clone().with_path(TEST_FILE);

    // Hello, World! > test.txt
    let security = {
        let file = client
            .create_file(
                &test_file_path,
                &FileCreateArgs::make_create_new(
                    FileAttributes::new().with_archive(true),
                    CreateOptions::new(),
                ),
            )
            .await?
            .unwrap_file();

        file.write_at(TEST_DATA, 0).await?;

        // Query security info (owner only)
        let r = file
            .query_security_info(AdditionalInfo::new().with_owner_security_information(true))
            .await?;

        file.close().await?;

        r
    };

    if security.owner_sid.is_none() {
        return Err("No owner SID found".into());
    }

    // Query directory and make sure our file exists there:
    {
        let directory = client
            .create_file(
                &share_path,
                &FileCreateArgs::make_open_existing(
                    DirAccessMask::new().with_list_directory(true).into(),
                ),
            )
            .await?
            .unwrap_dir();
        let directory = Arc::new(directory);
        let ds = Directory::query::<FileDirectoryInformation>(&directory, TEST_FILE).await?;
        let mut found = false;

        ds.for_each(|entry| {
            if entry.unwrap().file_name.to_string() == TEST_FILE {
                found = true;
            }
            async {}
        })
        .await;

        if !found {
            return Err("File not found in directory".into());
        }

        directory.close().await?;
    }

    // An attributes-only handle can report the length but cannot READ file data.
    // Both positioned reads and the I/O adapter must retain the server's status.
    {
        #[allow(unused_mut)] // std::io::Read requires &mut File in synchronous builds.
        let mut file = client
            .create_file(
                &test_file_path,
                &FileCreateArgs::make_open_existing(
                    FileAccessMask::new().with_file_read_attributes(true),
                ),
            )
            .await?
            .unwrap_file();
        let mut buf = [0; 1];
        let error = file.read_at(&mut buf, 0).await.unwrap_err();
        assert!(
            matches!(error, smb::Error::ReceivedErrorMessage(status, _) if status == smb_msg::Status::AccessDenied as u32)
        );

        let error = file.read_block(&mut buf, 0, None, false).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(
            matches!(error.get_ref().and_then(|cause| cause.downcast_ref::<smb::Error>()),
            Some(smb::Error::ReceivedErrorMessage(status, _)) if *status == smb_msg::Status::AccessDenied as u32)
        );

        #[cfg(not(feature = "async"))]
        {
            let error = std::io::Read::read(&mut file, &mut buf).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
            assert!(error.get_ref().unwrap().is::<smb::Error>());
        }
        file.close().await?;
    }

    let file = client
        .create_file(
            &test_file_path,
            &FileCreateArgs::make_open_existing(
                FileAccessMask::new()
                    .with_delete(true)
                    .with_file_read_data(true)
                    .with_file_read_attributes(true),
            ),
        )
        .await?
        .unwrap_file();

    // So anyway it will be deleted at the end.
    file.set_info(FileDispositionInformation {
        delete_pending: true.into(),
    })
    .await?;

    let mut buf = [0u8; TEST_DATA.len() + 2];
    let read_length = file.read_at(&mut buf, 0).await?;
    assert_eq!(read_length, TEST_DATA.len());
    assert_eq!(&buf[..read_length], TEST_DATA);

    // Query file info.
    let all_info = file.query_info::<FileAllInformation>().await?;
    // Windows Server 2025 leaves the name empty.
    let expected_name = if TestEnv::is_windows_server() {
        String::new()
    } else {
        "\\".to_string() + TEST_FILE
    };
    assert_eq!(all_info.name.file_name.to_string(), expected_name);

    // Query filesystem info.
    file.query_fs_info::<FileFsSizeInformation>().await?;

    assert_eq!(all_info.standard.end_of_file, TEST_DATA.len() as u64);

    file.close().await?;

    Ok(())
}

#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
#[serial]
async fn adaptive_io_advances_by_confirmed_bytes() -> Result<(), Box<dyn std::error::Error>> {
    let (client, share) = make_server_connection(TestConstants::DEFAULT_SHARE, None).await?;
    let file = client
        .create_file(
            &share.with_path("adaptive.bin"),
            &FileCreateArgs::make_create_new(FileAttributes::new(), CreateOptions::new()),
        )
        .await?
        .unwrap_file();
    file.set_info(FileDispositionInformation::default()).await?;

    let data: Vec<u8> = (0..=250).cycle().take((1 << 20) + 1).collect();
    let mut offset = 0;
    while offset < data.len() {
        let n = file
            .write_block_adaptive(&data[offset..], offset as u64, None)
            .await?;
        assert!(n > 0);
        offset += n;
    }
    let mut buf = vec![0; data.len()];
    offset = 0;
    while offset < buf.len() {
        let n = file
            .read_block_adaptive(&mut buf[offset..], offset as u64, None, false)
            .await?;
        assert!(n > 0);
        offset += n;
    }
    assert!(buf == data);
    file.close().await?;
    Ok(())
}
