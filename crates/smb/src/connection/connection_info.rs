use std::sync::Arc;

use crate::{connection::preauth_hash::PreauthHashState, crypto, dialects::DialectImpl};
use binrw::prelude::*;
use smb_dtyp::Guid;
use smb_msg::*;

use super::ConnectionConfig;

/// Contains important information from the negotiation process,
/// to be used during connection operations.
#[derive(Debug)]
pub struct NegotiatedProperties {
    /// From the server's negotiation response.
    pub server_guid: Guid,

    /// From the server's negotiation response.
    pub caps: GlobalCapabilities,

    /// From the server's negotiation response.
    pub max_transact_size: u32,
    /// From the server's negotiation response.
    pub max_read_size: u32,
    /// From the server's negotiation response.
    pub max_write_size: u32,

    /// From the server's negotiation response.
    pub auth_buffer: Vec<u8>,

    /// Signing algorithm used for the connection, and specified by the server
    /// using negotiation context. This is irrelevant for dialects below 3.1.1,
    /// and if not specified, this property is not set, but the connection may still be
    /// signed using the default algorithm, as specified in the spec.
    pub signing_algo: Option<SigningAlgorithmId>,
    /// Whether the server set `SMB2_NEGOTIATE_SIGNING_REQUIRED` in its negotiation response
    /// (`Connection.RequireSigning`, MS-SMB2 3.2.5.2).
    pub server_requires_signing: bool,
    /// The whole `SecurityMode` of the server's negotiation response
    /// (`Connection.ServerSecurityMode`, MS-SMB2 3.2.5.2), which
    /// FSCTL_VALIDATE_NEGOTIATE_INFO compares (3.2.5.14.12).
    pub server_security_mode: NegotiateSecurityMode,
    /// Encryption cipher used for the connection, and specified by the server
    /// using negotiation context. This is irrelevant for dialects below 3.1.1,
    /// and if not specified, this property is not set, but the connection may still be
    /// encrypted using the default cipher, as specified in the spec.
    pub encryption_cipher: Option<EncryptionCipher>,
    /// Compression capabilities used for the connection, and specified by the server
    /// using negotiation context.
    pub compression: Option<CompressionCapabilities>,

    /// The negotiated POSIX extension version, or unsupported if absent.
    #[cfg(feature = "posix")]
    pub posix_version: PosixVersion,

    /// The selected dialect revision for the connection.
    /// Use [ConnectionInfo::dialect] to get the implementation of the selected dialect.
    pub dialect_rev: Dialect,
}

impl NegotiatedProperties {
    /// Returns the buffer size to request in a transaction-sized message (for
    /// example QUERY_DIRECTORY or QUERY_INFO): `requested`, or the server's
    /// [`max_transact_size`](Self::max_transact_size) if that is smaller.
    ///
    /// The server fails a request whose output buffer length exceeds
    /// MaxTransactSize (MS-SMB2 3.3.5.18, 3.3.5.20). Logs a warning when the
    /// size is reduced.
    pub fn clamp_transact_size(&self, requested: u32) -> u32 {
        let max_transact_size = self.max_transact_size;
        if requested > max_transact_size {
            log::warn!(
                "Requested transaction size (0x{requested:x}) exceeds max transaction size, clamping to 0x{max_transact_size:x}",
            );
        }
        requested.min(max_transact_size)
    }
}

/// What the client sent in its NEGOTIATE request. FSCTL_VALIDATE_NEGOTIATE_INFO sends it
/// again, for the server to compare with what it received (MS-SMB2 2.2.31.4, 3.2.5.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientNegotiateRequest {
    /// The request's `Capabilities`.
    pub capabilities: GlobalCapabilities,
    /// The request's `SecurityMode`.
    pub security_mode: NegotiateSecurityMode,
    /// The request's `Dialects`, in the order sent.
    pub dialects: Vec<Dialect>,
}

/// This struct is initalized once a connection is established and negotiated.
/// It contains all the information about the connection.
#[derive(Debug)]
pub struct ConnectionInfo {
    /// The server name used for the connection.
    pub server_name: String,
    /// The server address used for the connection.
    pub server_address: std::net::SocketAddr,

    /// Contains negotiated properties of the connection.
    pub negotiation: NegotiatedProperties,
    /// Contains the implementation of the selected dialect.
    pub dialect: Arc<DialectImpl>,
    /// Contains the configuration of the connection, as specified by the user when the connection was established.
    pub config: ConnectionConfig,
    /// Preauthentication hash state, if applicable.
    pub preauth_hash: PreauthHashState,
    /// The client GUID used for the connection.
    pub client_guid: Guid,
    /// The client's NEGOTIATE request.
    pub client_negotiate: ClientNegotiateRequest,
}

impl ConnectionInfo {
    /// The algorithm this connection signs with: the one negotiated on SMB 3.1.1, otherwise
    /// the dialect's (HMAC-SHA256 on 2.x, AES-CMAC on 3.x; MS-SMB2 3.1.4.1).
    pub(crate) fn signing_algorithm(&self) -> SigningAlgorithmId {
        self.negotiation
            .signing_algo
            .unwrap_or_else(|| self.dialect.default_signing_algo())
    }

    /// Whether this build can sign on this connection: its [`Self::signing_algorithm`] is
    /// compiled in.
    pub(crate) fn can_sign(&self) -> bool {
        crypto::SIGNING_ALGOS.contains(&self.signing_algorithm())
    }

    /// Names the connection in log lines: the server's name and address. The client GUID
    /// is shared by all of a client's connections, and the transport doesn't expose the
    /// local address.
    pub(crate) fn endpoint_label(&self) -> String {
        format!("{} ({})", self.server_name, self.server_address)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A negotiated SMB 3.1.1 connection with `config` and nothing else of note.
    pub(crate) fn conn_info_for_test(config: ConnectionConfig) -> ConnectionInfo {
        ConnectionInfo {
            server_name: "server".to_string(),
            server_address: "127.0.0.1:445".parse().unwrap(),
            negotiation: NegotiatedProperties {
                server_guid: Guid::default(),
                caps: GlobalCapabilities::new(),
                max_transact_size: 0x10000,
                max_read_size: 0x10000,
                max_write_size: 0x10000,
                auth_buffer: vec![],
                signing_algo: None,
                server_requires_signing: false,
                server_security_mode: NegotiateSecurityMode::new(),
                encryption_cipher: None,
                compression: None,
                #[cfg(feature = "posix")]
                posix_version: PosixVersion::Unsupported,
                dialect_rev: Dialect::Smb0311,
            },
            dialect: DialectImpl::new(Dialect::Smb0311),
            config,
            preauth_hash: PreauthHashState::begin(),
            client_guid: Guid::default(),
            client_negotiate: ClientNegotiateRequest {
                capabilities: GlobalCapabilities::new(),
                security_mode: NegotiateSecurityMode::new(),
                dialects: Dialect::ALL.to_vec(),
            },
        }
    }
}
