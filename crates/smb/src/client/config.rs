use smb_dtyp::Guid;
use smb_rpc::ndr::NdrSyntaxes;

use crate::ConnectionConfig;

/// Configuration for the SMB client.
///
/// Start with [`Default`], then customize with setters or `with_*` methods:
/// ```
/// use smb::ClientConfig;
/// let mut config = ClientConfig::default().with_dfs(false);
/// config.connection_mut().set_port(Some(4445));
/// assert!(!config.dfs());
/// assert_eq!(config.connection().port(), Some(4445));
/// ```
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    getset::Getters,
    getset::CopyGetters,
    getset::MutGetters,
    getset::Setters,
    getset::WithSetters,
)]
#[getset(set = "pub", set_with = "pub")]
pub struct ClientConfig {
    /// Whether to enable DFS (Distributed File System) resolution for the client.
    /// This includes resolving DFS referrals and accessing DFS namespaces.
    ///
    /// - If this is set to `false`, the client might return [`Status::PathNotCovered`][smb_msg::Status::PathNotCovered] errors
    ///   when trying to access DFS paths, instead of automatically resolving them.
    /// - When it resolves a referral, the client connects to the target server that the DFS
    ///   server names, and authenticates there with the user name and password that
    ///   connected the DFS root share. Enable this only for DFS servers you trust with
    ///   those credentials. A target share that is already connected with other
    ///   credentials is not used.
    #[getset(get_copy = "pub")]
    pub(crate) dfs: bool,

    /// Configuration related to the SMB connections made by the client.
    /// See [`ConnectionConfig`] for more details.
    #[getset(get = "pub", get_mut = "pub")]
    pub(crate) connection: ConnectionConfig,

    /// The client GUID sent in negotiation (MS-SMB2 2.2.3). Generated randomly by default.
    #[getset(get_copy = "pub")]
    pub(crate) client_guid: Guid,

    #[cfg(feature = "rdma")]
    /// The RDMA device type to use with an RDMA transport.
    #[getset(get_copy = "pub")]
    pub(crate) rdma_type: Option<crate::transport::RdmaType>,

    /// The NDR transfer syntaxes the client offers when it binds an RPC
    /// pipe itself, as in [`Client::list_shares`][crate::Client::list_shares].
    /// The server picks one of them; NDR64 is preferred when it accepts both.
    ///
    /// The default offers NDR20 and NDR64. Samba accepts only NDR20.
    #[getset(get_copy = "pub")]
    pub(crate) rpc_syntaxes: NdrSyntaxes,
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
