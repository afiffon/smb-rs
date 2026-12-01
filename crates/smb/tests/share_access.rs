//! Share access compatibility with other opens on the server.

mod common;

use common::{TestConstants, make_server_connection};
use smb::{
    CreateDisposition, CreateOptions, Error, FileAccessMask, FileAttributes, FileCreateArgs,
    FileDispositionInformation, ShareAccessFlags, Status,
};

#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
async fn test_share_access() -> smb::Result<()> {
    let (client, share_path) = make_server_connection(TestConstants::DEFAULT_SHARE, None).await?;
    let tree = client.get_tree(&share_path).await?;
    let name = format!("share-access-{}.txt", rand::random::<u64>());
    // Keep the original four-field struct literal as a downstream compatibility check.
    let create_args = FileCreateArgs {
        disposition: CreateDisposition::Create,
        attributes: FileAttributes::new(),
        options: CreateOptions::new(),
        desired_access: FileAccessMask::new().with_generic_all(true),
    };
    let read_args =
        FileCreateArgs::make_open_existing(FileAccessMask::new().with_generic_read(true));
    let write_args =
        FileCreateArgs::make_open_existing(FileAccessMask::new().with_generic_write(true));

    // Legacy create permits concurrent reads and writes.
    let file = tree.create(&name, &create_args).await?.unwrap_file();
    tree.create(&name, &read_args)
        .await?
        .unwrap_file()
        .close()
        .await?;
    tree.create(&name, &write_args)
        .await?
        .unwrap_file()
        .close()
        .await?;
    file.close().await?;

    // An explicit read-only sharing mode permits readers and rejects writers.
    let file = tree
        .create_with_share_access(&name, &read_args, ShareAccessFlags::new().with_read(true))
        .await?
        .unwrap_file();
    tree.create(&name, &read_args)
        .await?
        .unwrap_file()
        .close()
        .await?;
    let result = tree.create(&name, &write_args).await.map(|_| ());
    assert!(
        matches!(
            result,
            Err(Error::ReceivedErrorMessage(status, _)) if status == Status::SharingViolation as u32
        ),
        "expected sharing violation, got {result:?}"
    );
    file.close().await?;

    // Empty sharing flags reject even a concurrent reader.
    let file = tree
        .create_with_share_access(&name, &read_args, ShareAccessFlags::new())
        .await?
        .unwrap_file();
    let result = tree.create(&name, &read_args).await.map(|_| ());
    assert!(
        matches!(
            result,
            Err(Error::ReceivedErrorMessage(status, _)) if status == Status::SharingViolation as u32
        ),
        "expected sharing violation, got {result:?}"
    );
    file.close().await?;

    let file = tree
        .create(
            &name,
            &FileCreateArgs::make_open_existing(create_args.desired_access),
        )
        .await?
        .unwrap_file();
    file.set_info(FileDispositionInformation {
        delete_pending: true.into(),
    })
    .await?;
    file.close().await?;
    Ok(())
}
