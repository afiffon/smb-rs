use std::sync::Arc;

use crate::{connection::preauth_hash::PreauthHashState, crypto, dialects::DialectImpl};
use binrw::prelude::*;
use smb_dtyp::Guid;
use smb_msg::*;

use super::ConnectionConfig;

/// What the server answered in its NEGOTIATE response (MS-SMB2 2.2.4), and what the
/// connection negotiated from it.
#[derive(Debug)]
pub struct NegotiatedProperties {
    /// The dialect the server selected (`Connection.Dialect`).
    /// Use [ConnectionInfo::dialect] to get the implementation of the selected dialect.
    pub selected_dialect: Dialect,

    /// From the server's negotiation response.
    pub server_guid: Guid,

    /// From the server's negotiation response.
    pub caps: GlobalCapabilities,

    /// The response's `SecurityMode` (`Connection.ServerSecurityMode`, MS-SMB2 3.2.5.2).
    /// See [`Self::server_requires_signing`].
    pub security_mode: NegotiateSecurityMode,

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
}

impl NegotiatedProperties {
    /// Whether the server set `SMB2_NEGOTIATE_SIGNING_REQUIRED` in its
    /// [`security_mode`](Self::security_mode) (`Connection.RequireSigning`, MS-SMB2 3.2.5.2).
    pub fn server_requires_signing(&self) -> bool {
        self.security_mode.signing_required()
    }

    /// The FSCTL_VALIDATE_NEGOTIATE_INFO response that this NEGOTIATE response implies: the
    /// values the server must answer with (MS-SMB2 3.2.5.14.12).
    pub(crate) fn expected_validate_negotiate_response(&self) -> ValidateNegotiateInfoResponse {
        ValidateNegotiateInfoResponse {
            capabilities: self.caps,
            guid: self.server_guid,
            security_mode: self.security_mode,
            dialect: self.selected_dialect,
        }
    }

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

/// What the client sent in its NEGOTIATE request (MS-SMB2 2.2.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientNegotiation {
    /// The request's `ClientGuid` (`Connection.ClientGuid`).
    pub guid: Guid,
    /// The request's `Capabilities` (`Connection.ClientCapabilities`).
    pub capabilities: GlobalCapabilities,
    /// The request's `SecurityMode` (`Connection.ClientSecurityMode`).
    pub security_mode: NegotiateSecurityMode,
    /// The request's `Dialects` (`Connection.OfferedDialects`).
    pub supported_dialects: Vec<Dialect>,
}

impl ClientNegotiation {
    /// The FSCTL_VALIDATE_NEGOTIATE_INFO request: what the client sent in NEGOTIATE, for
    /// the server to compare with what it received (MS-SMB2 2.2.31.4, 3.2.5.5).
    pub(crate) fn validate_negotiate_request(&self) -> ValidateNegotiateInfoRequest {
        ValidateNegotiateInfoRequest {
            capabilities: self.capabilities,
            guid: self.guid,
            security_mode: self.security_mode,
            dialects: self.supported_dialects.clone(),
        }
    }
}

impl From<&NegotiateRequest> for ClientNegotiation {
    fn from(request: &NegotiateRequest) -> Self {
        Self {
            guid: request.client_guid,
            capabilities: request.capabilities,
            security_mode: request.security_mode,
            supported_dialects: request.dialects.clone(),
        }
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

    /// What the client sent in NEGOTIATE.
    pub client: ClientNegotiation,
    /// What the server answered in NEGOTIATE, and what was negotiated from it.
    pub negotiation: NegotiatedProperties,
    /// Contains the implementation of the selected dialect.
    pub dialect: Arc<DialectImpl>,
    /// Contains the configuration of the connection, as specified by the user when the connection was established.
    pub config: ConnectionConfig,
    /// Preauthentication hash state, if applicable.
    pub preauth_hash: PreauthHashState,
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
            client: ClientNegotiation {
                guid: Guid::default(),
                capabilities: GlobalCapabilities::new(),
                security_mode: NegotiateSecurityMode::new(),
                supported_dialects: Dialect::ALL.to_vec(),
            },
            negotiation: NegotiatedProperties {
                selected_dialect: Dialect::Smb0311,
                server_guid: Guid::default(),
                caps: GlobalCapabilities::new(),
                security_mode: NegotiateSecurityMode::new(),
                max_transact_size: 0x10000,
                max_read_size: 0x10000,
                max_write_size: 0x10000,
                auth_buffer: vec![],
                signing_algo: None,
                encryption_cipher: None,
                compression: None,
                #[cfg(feature = "posix")]
                posix_version: PosixVersion::Unsupported,
            },
            dialect: DialectImpl::new(Dialect::Smb0311),
            config,
            preauth_hash: PreauthHashState::begin(),
        }
    }
}
