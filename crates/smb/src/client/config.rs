use smb_dtyp::Guid;
use smb_rpc::ndr::NdrSyntaxes;

use crate::ConnectionConfig;

/// Configuration for the SMB client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientConfig {
    /// Whether to enable DFS (Distributed File System) resolution for the client.
    /// This includes resolving DFS referrals and accessing DFS namespaces.
    ///
    /// - If this is set to `false`, the client might return [`Status::PathNotCovered`][smb_msg::Status::PathNotCovered] errors
    ///   when trying to access DFS paths, instead of automatically resolving them.
    pub dfs: bool,

    /// Configuration related to the SMB connections made by the client.
    /// See [`ConnectionConfig`] for more details.
    pub connection: ConnectionConfig,

    pub client_guid: Guid,

    #[cfg(feature = "rdma")]
    pub rdma_type: Option<crate::transport::RdmaType>,

    /// The NDR transfer syntaxes the client offers when it binds an RPC
    /// pipe itself, as in [`Client::list_shares`][crate::Client::list_shares].
    /// The server picks one of them; NDR64 is preferred when it accepts both.
    ///
    /// The default offers NDR20 and NDR64. Samba accepts only NDR20.
    pub rpc_syntaxes: NdrSyntaxes,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            dfs: true,
            connection: ConnectionConfig::default(),
            client_guid: Guid::generate(),
            #[cfg(feature = "rdma")]
            rdma_type: None,
            rpc_syntaxes: NdrSyntaxes::all(),
        }
    }
}
