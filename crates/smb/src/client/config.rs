use smb_dtyp::Guid;

use crate::ConnectionConfig;

/// Configuration for the SMB client.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    getset::Getters,
    getset::CopyGetters,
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
    #[getset(get_copy = "pub")]
    pub(crate) dfs: bool,

    /// Configuration related to the SMB connections made by the client.
    /// See [`ConnectionConfig`] for more details.
    #[getset(get = "pub")]
    pub(crate) connection: ConnectionConfig,

    #[getset(get_copy = "pub")]
    pub(crate) client_guid: Guid,

    #[cfg(feature = "rdma")]
    #[getset(get_copy = "pub")]
    pub(crate) rdma_type: Option<crate::transport::RdmaType>,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            dfs: true,
            connection: ConnectionConfig::default(),
            client_guid: Guid::generate(),
            #[cfg(feature = "rdma")]
            rdma_type: None,
        }
    }
}
