//! Dropping an in-flight future must not harm the connection or leak server state.
#![cfg(feature = "async")]

mod common;

use common::{TestConstants, default_connection_config, make_server_connection};
use smb::{FileAccessMask, FileCreateArgs, ReadAt, ShareAccessFlags};
use std::{sync::Arc, time::Duration};
use tokio::time::timeout;

const MB: usize = 1024 * 1024;

/// A CREATE cancelled at any point leaves no open behind: an exclusive open succeeds soon after.
#[test_log::test(tokio::test(flavor = "multi_thread"))]
async fn test_cancelled_create_leaves_no_open() -> smb::Result<()> {
    let (client, share_path) = make_server_connection(TestConstants::DEFAULT_SHARE, None).await?;
    let tree = client.get_tree(&share_path).await?;
    let name = format!("cancel-create-{}.txt", rand::random::<u64>());
    let create = FileCreateArgs::make_create_new(Default::default(), Default::default());
    tree.create(&name, &create)
        .await?
        .unwrap_file()
        .close()
        .await?;
    let exclusive =
        FileCreateArgs::make_open_existing(FileAccessMask::new().with_generic_all(true))
            .with_share_access(ShareAccessFlags::new());

    for i in 0..60u64 {
        let delay = Duration::from_micros(i * 50);
        let cancelled = timeout(delay, tree.create(&name, &exclusive))
            .await
            .is_err();
        let mut reopened = Err("never tried".to_string());
        for _ in 0..40 {
            match timeout(Duration::from_secs(5), tree.create(&name, &exclusive)).await {
                Ok(Ok(file)) => {
                    file.unwrap_file().close().await?;
                    reopened = Ok(());
                    break;
                }
                other => reopened = Err(format!("{:?}", other.map(|r| r.map(|_| ())))),
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        if let Err(e) = reopened {
            panic!("still open after a drop at {delay:?} (cancelled: {cancelled}): {e}");
        }
    }

    let file = tree.create(&name, &exclusive).await?.unwrap_file();
    file.mark_for_deletion().await?;
    file.close().await
}

/// Cancelled reads and writes give their credits back: the connection keeps full throughput.
#[test_log::test(tokio::test(flavor = "multi_thread"))]
async fn test_cancelled_io_keeps_connection_usable() -> smb::Result<()> {
    // Cancelled calls that were already sent still run on the server, so later ones wait for
    // them. Leave room for that in an unoptimized build.
    let config = default_connection_config().with_timeout(Some(Duration::from_secs(30)));
    let (client, share_path) =
        make_server_connection(TestConstants::DEFAULT_SHARE, Some(config)).await?;
    let tree = client.get_tree(&share_path).await?;
    let name = format!("cancel-io-{}.bin", rand::random::<u64>());
    let args = FileCreateArgs::make_create_new(Default::default(), Default::default())
        .with_desired_access(FileAccessMask::new().with_generic_all(true));
    let file = Arc::new(tree.create(&name, &args).await?.unwrap_file());
    let data = vec![7u8; MB];
    file.write_block(&data, 0, None).await?;

    // More than the credits of a new connection cover, at 16 credits per call.
    const CALLS: u64 = 16;
    let mut cancelled = 0;
    for i in 0..CALLS {
        let delay = Duration::from_micros(200 + (i * 37) % 1800);
        let was_cancelled = if i % 2 == 0 {
            let mut buf = vec![0u8; MB];
            timeout(delay, file.read_at(&mut buf, 0)).await.is_err()
        } else {
            timeout(delay, file.write_block(&data, 0, None))
                .await
                .is_err()
        };
        cancelled += was_cancelled as usize;
    }

    let mut reads = tokio::task::JoinSet::new();
    for _ in 0..16 {
        let file = file.clone();
        reads.spawn(async move {
            let mut buf = vec![0u8; MB];
            file.read_at(&mut buf, 0).await
        });
    }
    let all = timeout(Duration::from_secs(60), reads.join_all()).await;
    let all = all.unwrap_or_else(|_| panic!("reads hang after {cancelled} cancelled calls"));
    for read in all {
        assert!(read? > 0);
    }

    file.mark_for_deletion().await?;
    file.close().await
}
