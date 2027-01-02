//! DFS: resolving the links of a namespace to their targets.
//!
//! The server's `DfsShare` is a DFS root. `entrypoint.sh` creates its links,
//! which all lead to shares of the same server:
//!
//! | Link | Targets |
//! | --- | --- |
//! | `link` | `MyShare` |
//! | `failover` | `NoSuchShare`, then `MyShare` |
//! | `broken` | `NoSuchShare` |

mod common;

use common::*;
use smb::{
    Client, ClientConfig, CreateOptions, Error, FileAccessMask, FileAttributes, FileCreateArgs,
    ReadAt, Status, UncPath, WriteAt,
};
use smb_msg::dfsc::{EntryV3Value, ReferralEntryValue};

const DFS_SHARE: &str = "DfsShare";

#[maybe_async::maybe_async]
async fn connect_dfs(dfs: bool) -> smb::Result<(Client, UncPath)> {
    let config = ClientConfig::default()
        .with_connection(default_connection_config())
        .with_dfs(dfs);
    make_server_connection_ex(DFS_SHARE, config).await
}

fn random_name() -> String {
    format!("dfs-{}.txt", rand::random::<u64>())
}

fn create_args() -> FileCreateArgs {
    FileCreateArgs::make_create_new(FileAttributes::new(), CreateOptions::new())
}

fn read_args() -> FileCreateArgs {
    FileCreateArgs::make_open_existing(FileAccessMask::new().with_generic_read(true))
}

fn delete_args() -> FileCreateArgs {
    FileCreateArgs::make_open_existing(
        FileAccessMask::new()
            .with_generic_read(true)
            .with_delete(true),
    )
}

/// Creates a file through `link`, checks that it is in `MyShare` by reading it
/// over a separate connection that doesn't use DFS, then reads it through the
/// link and deletes it.
#[maybe_async::maybe_async]
async fn check_io_through_link(link: &str) -> smb::Result<()> {
    let (client, root) = connect_dfs(true).await?;
    let name = random_name();
    let through_link = root.with_path(&format!("{link}\\{name}"));
    let data = through_link.to_string().into_bytes();

    let file = client
        .create_file(&through_link, &create_args())
        .await?
        .unwrap_file();
    let written = file.write_at(&data, 0).await?;
    assert_eq!(written, data.len());
    file.close().await?;

    let (direct_client, share) = make_server_connection(TestConstants::DEFAULT_SHARE, None).await?;
    for (client, path) in [
        (&direct_client, share.with_path(&name)),
        (&client, through_link.clone()),
    ] {
        let file = client.create_file(&path, &read_args()).await?.unwrap_file();
        let mut read = vec![0; data.len() + 1];
        let count = file.read_at(&mut read, 0).await?;
        assert_eq!(&read[..count], data, "the content of {path}");
        file.close().await?;
    }

    let file = client
        .create_file(&through_link, &delete_args())
        .await?
        .unwrap_file();
    file.mark_for_deletion().await?;
    file.close().await?;
    Ok(())
}

#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
async fn test_dfs_link_io() -> smb::Result<()> {
    check_io_through_link("link").await
}

/// The client skips a target it can't connect to.
#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
async fn test_dfs_link_next_target() -> smb::Result<()> {
    check_io_through_link("failover").await
}

/// Files of the namespace itself, which need no referral.
#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
async fn test_dfs_root_io() -> smb::Result<()> {
    let (client, root) = connect_dfs(true).await?;
    let tree = client.get_tree(&root).await?;
    assert!(tree.is_dfs_root()?);

    // The share's own directory: an empty name.
    client
        .create_file(&root, &FileCreateArgs::make_list_dir())
        .await?
        .unwrap_dir()
        .close()
        .await?;

    let path = root.with_path(&random_name());
    let file = client
        .create_file(&path, &create_args())
        .await?
        .unwrap_file();
    let written = file.write_at(b"root", 0).await?;
    assert_eq!(written, 4);
    file.close().await?;

    let file = client
        .create_file(&path, &delete_args())
        .await?
        .unwrap_file();
    let mut read = [0; 8];
    let count = file.read_at(&mut read, 0).await?;
    assert_eq!(&read[..count], b"root");
    file.mark_for_deletion().await?;
    file.close().await?;
    Ok(())
}

#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
async fn test_dfs_referral_entries() -> smb::Result<()> {
    let (client, root) = connect_dfs(true).await?;
    let server = root.server().to_string();
    let tree = client.get_tree(&root).await?;
    let link = format!("\\{server}\\{DFS_SHARE}\\failover");
    let path = format!("{link}\\dir\\file.txt");
    let referral = tree.as_dfs_tree()?.dfs_get_referrals(&path).await?;

    assert!(referral.referral_header_flags.storage_servers());
    // The link itself: the rest of the path is for the target.
    let consumed = link.encode_utf16().count() * size_of::<u16>();
    assert_eq!(referral.path_consumed as usize, consumed);
    let targets: Vec<String> = referral
        .referral_entries
        .iter()
        .map(|entry| match &entry.value {
            ReferralEntryValue::V4(v4) => v4.refs.network_address.to_string(),
            ReferralEntryValue::V3(v3) => match &v3.value {
                EntryV3Value::DfsPath(paths) => paths.network_address.to_string(),
                other => panic!("expected a link's target, got {other:?}"),
            },
            other => panic!("expected a V3 or V4 referral, got {other:?}"),
        })
        .collect();
    assert_eq!(
        targets,
        [
            format!("\\{server}\\NoSuchShare"),
            format!("\\{server}\\MyShare")
        ]
    );
    Ok(())
}

/// The errors of opens through a link, which must not look like success or
/// hide the target's own status.
#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
async fn test_dfs_link_errors() -> smb::Result<()> {
    let (client, root) = connect_dfs(true).await?;

    let missing = root.clone().with_path(&format!("link\\{}", random_name()));
    let result = client.create_file(&missing, &read_args()).await.map(|_| ());
    assert!(
        matches!(result, Err(Error::ReceivedErrorMessage(status, _))
            if status == Status::ObjectNameNotFound as u32),
        "a file that the target doesn't have: {result:?}"
    );

    let broken = root.with_path("broken\\file.txt");
    let result = client.create_file(&broken, &read_args()).await.map(|_| ());
    assert!(
        matches!(&result, Err(Error::DfsError(path)) if *path == broken),
        "a link without a working target: {result:?}"
    );
    Ok(())
}

#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
async fn test_dfs_disabled() -> smb::Result<()> {
    let (client, root) = connect_dfs(false).await?;
    let path = root.with_path("link\\file.txt");
    let result = client.create_file(&path, &read_args()).await.map(|_| ());
    assert!(
        matches!(result, Err(Error::UnsupportedOperation(_))),
        "{result:?}"
    );
    Ok(())
}
