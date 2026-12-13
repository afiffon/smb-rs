use crate::TransportError;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum QuicError {
    #[error("QUIC not connected")]
    NotConnected,
    #[error("QUIC start connect error: {0}")]
    ConnectError(#[from] quinn::ConnectError),
    #[error("QUIC connection error: {0}")]
    ConnectionError(#[from] quinn::ConnectionError),
    #[error("QUIC write error: {0}")]
    WriteError(#[from] quinn::WriteError),
    #[error("QUIC read error: {0}")]
    ReadError(#[from] quinn::ReadExactError),
    #[error("QUIC IO error: {0}")]
    IoError(#[from] std::io::Error),
    #[error("TLS error: {0}")]
    TlsError(#[from] rustls::Error),
    #[error("invalid certificate fingerprint: {0}")]
    InvalidFingerprint(String),
    #[error("No cipher suites found")]
    NoCipherSuitesFound(#[from] quinn::crypto::rustls::NoInitialCipherSuite),
}

impl QuicError {
    /// Whether the error means the connection or its stream is gone.
    fn is_connection_closed(&self) -> bool {
        use quinn::{ReadError, ReadExactError, WriteError};
        matches!(
            self,
            QuicError::NotConnected
                | QuicError::ReadError(
                    ReadExactError::FinishedEarly(_)
                        | ReadExactError::ReadError(
                            ReadError::ConnectionLost(_)
                                | ReadError::ClosedStream
                                | ReadError::Reset(_)
                        )
                )
                | QuicError::WriteError(
                    WriteError::ConnectionLost(_)
                        | WriteError::ClosedStream
                        | WriteError::Stopped(_)
                )
        )
    }
}

/// A closed connection is [`TransportError::NotConnected`], as in every transport.
impl From<QuicError> for TransportError {
    fn from(e: QuicError) -> Self {
        if e.is_connection_closed() {
            log::debug!("QUIC connection closed: {e}");
            TransportError::NotConnected
        } else {
            TransportError::QuicError(e)
        }
    }
}

pub type Result<T> = std::result::Result<T, QuicError>;
