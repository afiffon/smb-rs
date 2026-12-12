use thiserror::Error;

/// Transport-related errors.
#[derive(Error, Debug)]
pub enum TransportError {
    #[error("Already connected")]
    AlreadyConnected,
    #[error("Invalid transport message")]
    InvalidMessage,
    #[error("Failed to parse transport message {0}")]
    ParseError(#[from] binrw::Error),
    #[error("Not connected")]
    NotConnected,
    #[error("Connection already split")]
    AlreadySplit,
    #[error("Timed out after {}s", .0.as_secs())]
    Timeout(std::time::Duration),
    /// No data arrived within the socket read timeout set with
    /// [`SmbTransportRead::set_read_timeout`][crate::SmbTransportRead] (sync only).
    /// A partly received message is kept, so receiving again is safe.
    #[error("Read timed out")]
    ReadTimeout,
    #[error("Invalid address: {0}")]
    InvalidAddress(String),
    #[error("IO Error: {0}")]
    IoError(#[from] std::io::Error),

    #[cfg(feature = "quic")]
    #[error("QUIC error: {0}")]
    QuicError(#[from] crate::quic::QuicError),

    #[cfg(feature = "rdma")]
    #[error("RDMA error: {0}")]
    RdmaError(#[from] crate::rdma::RdmaError),
}

/// Whether an I/O error kind is a socket read timeout: [`std::io::ErrorKind::WouldBlock`]
/// on Unix, [`std::io::ErrorKind::TimedOut`] on Windows.
#[cfg(not(feature = "async"))]
pub(crate) fn is_read_timeout_kind(kind: std::io::ErrorKind) -> bool {
    matches!(
        kind,
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    )
}

pub type Result<T> = std::result::Result<T, TransportError>;
