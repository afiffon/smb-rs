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

impl TransportError {
    /// Whether this error is a socket read timeout, as set with
    /// [`SmbTransportRead::set_read_timeout`][crate::SmbTransportRead].
    ///
    /// The kind depends on the platform: [`std::io::ErrorKind::WouldBlock`] on Unix,
    /// [`std::io::ErrorKind::TimedOut`] on Windows.
    pub fn is_read_timeout(&self) -> bool {
        matches!(self, Self::IoError(e) if is_read_timeout_kind(e.kind()))
    }
}

/// See [`TransportError::is_read_timeout`].
pub(crate) fn is_read_timeout_kind(kind: std::io::ErrorKind) -> bool {
    matches!(
        kind,
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    )
}

pub type Result<T> = std::result::Result<T, TransportError>;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Error, ErrorKind};

    #[test]
    fn read_timeout_kinds() {
        // Unix reports a socket read timeout as WouldBlock, Windows as TimedOut.
        for kind in [ErrorKind::WouldBlock, ErrorKind::TimedOut] {
            assert!(TransportError::from(Error::from(kind)).is_read_timeout());
        }
        assert!(!TransportError::from(Error::from(ErrorKind::ConnectionReset)).is_read_timeout());
        assert!(!TransportError::NotConnected.is_read_timeout());
    }
}
