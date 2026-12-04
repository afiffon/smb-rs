//! Share access compatibility with other opens on the server.

mod common;

use common::{TestConstants, make_server_connection};
use smb::{Error, FileAccessMask, FileCreateArgs, ShareAccessFlags, Status};

#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
async fn test_share_access() -> smb::Result<()> {
    let (client, share_path) = make_server_connection(TestConstants::DEFAULT_SHARE, None).await?;
    let tree = client.get_tree(&share_path).await?;
    let name = format!("share-access-{}.txt", rand::random::<u64>());
    let create_args = FileCreateArgs::make_create_new(Default::default(), Default::default());
    let read_args =
        FileCreateArgs::make_open_existing(FileAccessMask::new().with_generic_read(true));
    let write_args =
        FileCreateArgs::make_open_existing(FileAccessMask::new().with_generic_write(true));

    // Create permits concurrent readers and excludes other writers.
    let file = tree.create(&name, &create_args).await?.unwrap_file();
    tree.create(&name, &read_args)
        .await?
        .unwrap_file()
        .close()
        .await?;
    let result = tree.create(&name, &write_args).await.map(|_| ());
    assert!(matches!(result, Err(Error::ReceivedErrorMessage(status, _))
        if status == Status::SharingViolation as u32));
    file.close().await?;

    // A default reader shares access with a writer.
    let reader = tree.create(&name, &read_args).await?.unwrap_file();
    tree.create(&name, &write_args)
        .await?
        .unwrap_file()
        .close()
        .await?;
    reader.close().await?;

    // An explicit read-only sharing mode permits readers and rejects writers.
    let read_only_sharing = read_args
        .clone()
        .with_share_access(ShareAccessFlags::new().with_read(true));
    let file = tree.create(&name, &read_only_sharing).await?.unwrap_file();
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
    let mut exclusive_args = read_args.clone();
    exclusive_args.set_share_access(ShareAccessFlags::new());
    let file = tree.create(&name, &exclusive_args).await?.unwrap_file();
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
            &FileCreateArgs::make_open_existing(create_args.desired_access()),
        )
        .await?
        .unwrap_file();
    file.mark_for_deletion().await?;
    file.close().await?;
    Ok(())
}
