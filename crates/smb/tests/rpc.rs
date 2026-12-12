#![cfg(feature = "test-rpc")]

mod common;
use common::{TestConstants, make_server_connection};
use serial_test::serial;
use smb_rpc::interface::ShareKind;

#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
#[serial]
async fn test_shares_enum() -> smb::Result<()> {
    let (client, path) = make_server_connection("IPC$", None).await?;
    let shares = client.list_shares(path.server()).await?;
    assert!(shares.iter().any(|share| {
        share.share_type.kind() == ShareKind::Disk
            && share
                .netname
                .as_ref()
                .is_some_and(|name| name.to_string() == TestConstants::DEFAULT_SHARE)
    }));
    Ok(())
}
