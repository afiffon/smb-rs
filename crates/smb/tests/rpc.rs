//! RPC over named pipes against the test server.

mod common;

use common::{
    TestConstants, default_connection_config, make_server_connection, make_server_connection_ex,
};
use serial_test::serial;
use smb::{ClientConfig, Error};
use smb_rpc::{
    BindError, SmbRpcError,
    interface::ShareKind,
    ndr::{NdrSyntax, NdrSyntaxes},
};

#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
#[serial]
async fn test_shares_enum() -> smb::Result<()> {
    let (client, path) = make_server_connection("IPC$", None).await?;
    let shares = client.list_shares(path.server()).await?;
    assert_has_default_share(&shares);
    Ok(())
}

fn rpc_config(rpc_syntaxes: NdrSyntaxes) -> ClientConfig {
    ClientConfig {
        connection: default_connection_config(),
        rpc_syntaxes,
        ..Default::default()
    }
}

/// `ClientConfig::rpc_syntaxes` limits the offer to NDR20, which Samba accepts.
#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
#[serial]
async fn test_shares_enum_ndr20_only() -> smb::Result<()> {
    let (client, path) = make_server_connection_ex("IPC$", rpc_config(NdrSyntaxes::NDR20)).await?;
    let shares = client.list_shares(path.server()).await?;
    assert_has_default_share(&shares);
    Ok(())
}

/// `ClientConfig::rpc_syntaxes` limits the offer to NDR64. Samba, the CI
/// server, implements NDR20 only, so the bind must fail with NDR64 alone in
/// the results: this proves the offer follows the configuration.
#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
#[serial]
async fn test_shares_enum_ndr64_only_rejected_by_samba() -> smb::Result<()> {
    let (client, path) = make_server_connection_ex("IPC$", rpc_config(NdrSyntaxes::NDR64)).await?;
    match client.list_shares(path.server()).await {
        Err(Error::RpcError(SmbRpcError::Bind(BindError::NoSyntaxAccepted { results }))) => {
            let offered: Vec<_> = results.iter().map(|r| r.syntax).collect();
            assert_eq!(offered, [NdrSyntax::Ndr64]);
        }
        other => panic!("expected the NDR64-only bind to be rejected, got {other:?}"),
    }
    Ok(())
}

fn assert_has_default_share(shares: &[smb_rpc::interface::ShareInfo1]) {
    assert!(
        shares
            .iter()
            .any(
                |s| s.netname.as_ref().unwrap().to_string() == TestConstants::DEFAULT_SHARE
                    && s.share_type.kind() == ShareKind::Disk
            )
    );
}
