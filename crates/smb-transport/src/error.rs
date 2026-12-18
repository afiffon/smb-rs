use thiserror::Error;

/// Transport-related errors.
///
/// New variants may be added in minor releases, so a `match` outside this crate
/// needs a wildcard arm.
#[derive(Error, Debug)]
#[non_exhaustive]
pub enum TransportError {
    #[error("Already connected")]
    AlreadyConnected,
    #[error("Invalid transport message")]
    InvalidMessage,
    #[error("Failed to parse transport message {0}")]
    ParseError(#[from] binrw::Error),
    /// The connection is closed (by either side), or was never opened.
    #[error("Not connected")]
    NotConnected,
    #[error("Connection already split")]
    AlreadySplit,
    /// Connecting did not finish within the transport's timeout.
    #[error("Connecting timed out after {0:?}")]
    ConnectTimeout(std::time::Duration),
    /// No data arrived within the socket read timeout set with
    /// [`SmbTransportRead::set_read_timeout`][crate::SmbTransportRead] (sync only).
    #[error("Read timed out after {0:?}")]
    ReadTimeout(std::time::Duration),
    /// A message of this many bytes is too large to send: the transport header's 24-bit
    /// length field holds at most [`SmbTcpMessageHeader::MAX_LENGTH`][crate::SmbTcpMessageHeader::MAX_LENGTH]
    /// (MS-SMB2 2.1).
    #[error("Message of {0} bytes is larger than the transport's maximum of 16 MiB - 1")]
    MessageTooLarge(usize),
    #[error("Invalid address: {0}")]
    InvalidAddress(String),
    /// The server answered the NetBIOS session request with a negative session
    /// response (RFC 1002 4.3.4), carrying this error code.
    #[cfg(feature = "netbios-transport")]
    #[error("NetBIOS session request rejected, error code {0:#04x}")]
    NetBiosSessionRejected(u8),
    #[error("IO Error: {0}")]
    IoError(#[from] std::io::Error),

    /// A QUIC error other than a closed connection, which is [`TransportError::NotConnected`].
    #[cfg(feature = "quic")]
    #[error("QUIC error: {0}")]
    QuicError(crate::quic::QuicError),

    #[cfg(feature = "rdma")]
    #[error("RDMA error: {0}")]
    RdmaError(#[from] crate::rdma::RdmaError),
}

/// Whether an I/O error kind can be a socket read timeout: [`std::io::ErrorKind::WouldBlock`]
/// on Unix, [`std::io::ErrorKind::TimedOut`] on Windows. It is one only if a read timeout
/// is set: Windows also reports a connection dropped by the network as `TimedOut`.
#[cfg(not(feature = "async"))]
pub(crate) fn is_read_timeout_kind(kind: std::io::ErrorKind) -> bool {
    kind == std::io::ErrorKind::WouldBlock
        || (cfg!(windows) && kind == std::io::ErrorKind::TimedOut)
}

/// Whether an I/O error kind means the connection is gone. `TimedOut` here is the
/// connection timing out; for a read in sync builds, check for a read timeout first
/// (`is_read_timeout_kind`).
pub(crate) fn is_connection_closed_kind(kind: std::io::ErrorKind) -> bool {
    use std::io::ErrorKind::*;
    matches!(
        kind,
        ConnectionAborted | ConnectionReset | BrokenPipe | NotConnected | UnexpectedEof | TimedOut
    )
}

pub type Result<T> = std::result::Result<T, TransportError>;
