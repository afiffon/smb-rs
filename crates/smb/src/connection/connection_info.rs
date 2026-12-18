use std::sync::Arc;

use crate::{connection::preauth_hash::PreauthHashState, dialects::DialectImpl};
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
}

#[cfg(test)]
mod tests {
    use super::*;

    fn negotiated_with_max_transact_size(max_transact_size: u32) -> NegotiatedProperties {
        NegotiatedProperties {
            server_guid: Guid::ZERO,
            caps: Default::default(),
            max_transact_size,
            max_read_size: 0x10000,
            max_write_size: 0x10000,
            auth_buffer: vec![],
            signing_algo: None,
            encryption_cipher: None,
            compression: None,
            #[cfg(feature = "posix")]
            posix_version: Default::default(),
            dialect_rev: Dialect::Smb0311,
        }
    }

    /// A server may negotiate a MaxTransactSize below the default query
    /// buffer size. The default size must be clamped to it, in every mode,
    /// instead of reaching `send_query` too large.
    #[test]
    fn test_default_buffer_size_clamped_to_max_transact_size() {
        use crate::resource::Directory;

        let small = negotiated_with_max_transact_size(0x1000);
        assert_eq!(
            small.clamp_transact_size(Directory::QUERY_DIRECTORY_DEFAULT_BUFFER_SIZE),
            0x1000
        );
        assert_eq!(small.clamp_transact_size(0x800), 0x800);
        assert_eq!(
            negotiated_with_max_transact_size(0)
                .clamp_transact_size(Directory::QUERY_DIRECTORY_DEFAULT_BUFFER_SIZE),
            0
        );
    }
}
