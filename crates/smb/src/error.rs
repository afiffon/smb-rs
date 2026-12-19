use std::{num::TryFromIntError, sync::PoisonError};

use smb_transport::TransportError;
use thiserror::Error;

use crate::{UncPath, connection::TransformError, sync_helpers::AcquireError};
use smb_dtyp::Guid;
use smb_msg::{Command, Dialect, ErrorResponse, Status};

#[derive(Debug)]
pub enum TimedOutTask {
    ReceiveNextMessage,
}

/// The group of threads whose join failed, in [`Error::JoinError`].
#[cfg(not(feature = "async"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinedThreads {
    /// The threads of a parallel file copy.
    CopyThreads,
    /// A connection worker's receive and send threads.
    WorkerThreads,
}

#[cfg(not(feature = "async"))]
impl std::fmt::Display for JoinedThreads {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            JoinedThreads::CopyThreads => "copy",
            JoinedThreads::WorkerThreads => "connection worker",
        })
    }
}

/// Why a session can't be bound to a new connection, in [`Error::SessionBindRejected`].
///
/// Each is a condition on which the server fails a binding SESSION_SETUP
/// (MS-SMB2 3.3.5.5), so the client checks it before sending one.
#[derive(Error, Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindRejection {
    /// The new connection didn't negotiate an SMB 3.x dialect. Binding exists only in
    /// SMB 3.x (MS-SMB2 3.2.4.2.3, 3.3.5.5).
    #[error("the connection negotiated {0:?}, but binding needs an SMB 3.x dialect")]
    DialectNotSmb3(Dialect),
    /// The server didn't grant `SMB2_GLOBAL_CAP_MULTI_CHANNEL` on the new connection
    /// (MS-SMB2 2.2.4, 3.2.5.2).
    #[error("the server does not support multichannel on this connection")]
    MultiChannelNotSupported,
    /// The new connection's dialect differs from that of the session's connection
    /// (MS-SMB2 3.3.5.5: STATUS_INVALID_PARAMETER).
    #[error(
        "the connection negotiated {connection:?}, but the session's connection uses {session:?}"
    )]
    DialectMismatch {
        session: Dialect,
        connection: Dialect,
    },
    /// The new connection's ClientGuid differs from that of the session's connection
    /// (MS-SMB2 3.3.5.5: the server may fail with STATUS_USER_SESSION_DELETED).
    #[error("the connection's client GUID {connection} differs from the session's {session}")]
    ClientGuidMismatch { session: Guid, connection: Guid },
    /// The session is a guest or anonymous session (MS-SMB2 3.3.5.5: STATUS_NOT_SUPPORTED).
    /// A binding request must be signed, and such a session has no signing key.
    #[error("the session is a guest or anonymous session")]
    GuestOrAnonymousSession,
}

#[derive(Error, Debug)]
pub enum Error {
    #[error("Unexpected Message, {0}")]
    InvalidMessage(String),
    #[error("IO Error: {0}")]
    IoError(#[from] std::io::Error),
    #[error("Binrw Error: {0}")]
    BinRWError(#[from] binrw::Error),
    #[error("Int parsing Error: {0}")]
    ParsingError(#[from] TryFromIntError),

    /// The connection is gone: stopped by the user, or closed by the server.
    ///
    /// Every threading model reports a dead connection this way: the transport's
    /// [`TransportError::NotConnected`] converts to this (see [`From<TransportError>`]).
    ///
    /// [`From<TransportError>`]: #impl-From%3CTransportError%3E-for-Error
    #[error("Client connection is stopped")]
    ConnectionStopped,

    #[error("Operation cancelled: {0}")]
    Cancelled(&'static str),

    #[error("Invalid state: {0}")]
    InvalidState(String),
    #[error("Unable to transform message: {0}")]
    TranformFailed(TransformError),
    #[error("Crypto error: {0}")]
    CryptoError(#[from] crate::crypto::CryptoError),

    /// Indicates that the negotiation phase of the SMB protocol failed.
    ///
    /// This might be due to incompatible protocol versions, unsupported features,
    /// or configuration issues between the client and server.
    #[error("Negotiation error: {0}")]
    NegotiationError(String),

    #[error("Signature verification failed!")]
    SignatureVerificationFailed,
    #[error("Unexpected message status: {}.", Status::try_display_as_status(*.0))]
    UnexpectedMessageStatus(u32),
    // TODO: This vs UnexpectedMessageStatus?!
    #[error("Server returned an error message with status: {}.", Status::try_display_as_status(*.0))]
    ReceivedErrorMessage(u32, ErrorResponse),
    #[error("Unexpected command: {0}")]
    UnexpectedMessageCommand(Command),
    #[error("Missing permissions to perform {0}")]
    MissingPermissions(String),

    /// Indicates an error sourced from the underlying authentication SSPI
    /// (Security Support Provider Interface) library.
    ///
    /// SSPI is used for handling authentication mechanisms like NTLM and Kerberos.
    ///
    /// For more references, see the [`sspi` crate documentation][sspi]
    #[error("Sspi error: {0}")]
    SspiError(#[from] sspi::Error),

    #[error("Provided buffer size too small to contain {data_type}")]
    BufferTooSmall {
        data_type: &'static str,
        required: Option<usize>,
        provided: usize,
    },

    /// A WRITE response reports more bytes written than the request sent
    /// (MS-SMB2 2.2.22: `Count` can't exceed the request's `Length`).
    ///
    /// A smaller count is a partial write, not an error. File writes return
    /// this inside a [`std::io::Error`] of kind
    /// [`InvalidData`](std::io::ErrorKind::InvalidData).
    #[error("WRITE response reports {written} bytes written, more than the {requested} bytes sent")]
    InvalidWriteCount { written: u32, requested: usize },

    /// The session can't be bound to the connection: [`Connection::bind_session`]
    /// checks the conditions on which the server would fail the binding.
    ///
    /// [`Connection::bind_session`]: crate::Connection::bind_session
    #[error("Cannot bind the session to this connection: {0}")]
    SessionBindRejected(BindRejection),

    #[error("Url parse error: {0}")]
    UrlParseError(#[from] url::ParseError),
    #[error("Unsupported authentication mechanism: {0}")]
    UnsupportedAuthenticationMechanism(String),
    #[error("Compression error: {0}")]
    CompressionError(#[from] crate::compression::CompressionError),
    #[error("Message processing failed. {0}")]
    MessageProcessingError(String),
    #[error("Operation timed out: {0:?}, took >{1:?}")]
    OperationTimeout(TimedOutTask, std::time::Duration),
    #[error("Lock error.")]
    LockError,
    #[cfg(feature = "async")]
    #[error("Task join error.")]
    JoinError(#[from] tokio::task::JoinError),
    #[error("Acquire Error: {0}")]
    AcquireError(#[from] AcquireError),
    /// Some of a group of threads panicked. The group was joined in full: no thread is
    /// still running.
    #[cfg(not(feature = "async"))]
    #[error("{failed} of {total} {threads} threads panicked")]
    JoinError {
        threads: JoinedThreads,
        failed: usize,
        total: usize,
    },
    #[cfg(not(feature = "async"))]
    #[error("Channel recv error.")]
    ChannelRecvError(#[from] std::sync::mpsc::RecvError),
    #[error("Unexpected message with ID {0} (exp {1}).")]
    UnexpectedMessageId(u64, u64),
    #[error("Invalid configuration: {0}")]
    InvalidConfiguration(String),
    #[error("Invalid argument: {0}")]
    InvalidArgument(String),
    #[error("Unsupported operation: {0}")]
    UnsupportedOperation(String),
    #[error("Unable to perform DFS resolution: {0}")]
    DfsError(UncPath),
    #[error("Not found: {0}")]
    NotFound(String),

    #[error("Channel {1} for session {0} not found.")]
    ChannelNotFound(u64, u32),

    /// An RPC operation failed. An SMB failure under an RPC call is not
    /// wrapped here: it is returned as itself (see `From<SmbRpcError>`).
    #[error("RPC error: {0}")]
    RpcError(smb_rpc::SmbRpcError),
    #[error("SMB message error: {0}")]
    SmbMessageError(#[from] smb_msg::SmbMsgError),
    #[error("SMB FSCC error: {0}")]
    FsccError(#[from] smb_fscc::SmbFsccError),

    /// A transport error other than a closed connection or a read timeout, which convert
    /// to [`Error::ConnectionStopped`] and [`Error::OperationTimeout`].
    #[error("Transport error: {0}")]
    TransportError(TransportError),

    #[error("Other error: {0}")]
    Other(&'static str),
}

/// The one place transport errors become [`enum@Error`]s, so callers match on the same
/// variants whatever the transport or threading model.
impl From<TransportError> for Error {
    fn from(error: TransportError) -> Self {
        match error {
            TransportError::NotConnected => Error::ConnectionStopped,
            TransportError::ReadTimeout(timeout) => {
                Error::OperationTimeout(TimedOutTask::ReceiveNextMessage, timeout)
            }
            error => Error::TransportError(error),
        }
    }
}

/// Unwraps an SMB error that an RPC call carried as
/// [`SmbRpcError::Transport`](smb_rpc::SmbRpcError::Transport), so the same
/// failure gives the same error whether it happened during a bind or a call.
impl From<smb_rpc::SmbRpcError> for Error {
    fn from(error: smb_rpc::SmbRpcError) -> Self {
        match error {
            smb_rpc::SmbRpcError::Transport(source) => match source.downcast::<Error>() {
                Ok(error) => *error,
                Err(source) => Error::RpcError(smb_rpc::SmbRpcError::Transport(source)),
            },
            error => Error::RpcError(error),
        }
    }
}

impl<T> From<PoisonError<T>> for Error {
    fn from(_: PoisonError<T>) -> Self {
        Error::LockError
    }
}

/// Convert at the I/O boundary without erasing the typed SMB cause.
impl From<Error> for std::io::Error {
    fn from(error: Error) -> Self {
        use std::io::ErrorKind;
        let kind = match &error {
            Error::IoError(e) => e.kind(),
            Error::TransportError(TransportError::IoError(e)) => e.kind(),
            Error::ConnectionStopped => ErrorKind::NotConnected,
            Error::OperationTimeout(..)
            | Error::TransportError(TransportError::ConnectTimeout(_)) => ErrorKind::TimedOut,
            Error::TranformFailed(transform) if !transform.outgoing => ErrorKind::InvalidData,
            Error::MissingPermissions(_) => ErrorKind::PermissionDenied,
            Error::ReceivedErrorMessage(status, _) | Error::UnexpectedMessageStatus(status)
                if *status == Status::AccessDenied as u32 =>
            {
                ErrorKind::PermissionDenied
            }
            Error::ReceivedErrorMessage(status, _) | Error::UnexpectedMessageStatus(status)
                if *status == Status::IoTimeout as u32 =>
            {
                ErrorKind::TimedOut
            }
            Error::InvalidMessage(_)
            | Error::BinRWError(_)
            | Error::SmbMessageError(_)
            | Error::UnexpectedMessageCommand(_)
            | Error::SignatureVerificationFailed
            | Error::TransportError(
                TransportError::InvalidMessage | TransportError::ParseError(_),
            ) => ErrorKind::InvalidData,
            _ => ErrorKind::Other,
        };
        Self::new(kind, error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::ErrorKind, time::Duration};

    #[test]
    fn io_adapters_preserve_categories_and_typed_causes() {
        let cases = [
            (Error::ConnectionStopped, ErrorKind::NotConnected),
            (
                Error::TransportError(TransportError::IoError(std::io::Error::from(
                    ErrorKind::ConnectionReset,
                ))),
                ErrorKind::ConnectionReset,
            ),
            (
                Error::OperationTimeout(TimedOutTask::ReceiveNextMessage, Duration::from_secs(1)),
                ErrorKind::TimedOut,
            ),
            (
                Error::TransportError(TransportError::ConnectTimeout(Duration::from_secs(1))),
                ErrorKind::TimedOut,
            ),
            (
                Error::UnexpectedMessageStatus(Status::AccessDenied as u32),
                ErrorKind::PermissionDenied,
            ),
            (
                Error::ReceivedErrorMessage(
                    Status::AccessDenied as u32,
                    ErrorResponse { error_data: vec![] },
                ),
                ErrorKind::PermissionDenied,
            ),
            (
                Error::InvalidMessage("Malformed READ reply".into()),
                ErrorKind::InvalidData,
            ),
            (
                Error::SmbMessageError(smb_msg::SmbMsgError::UnexpectedContent {
                    expected: "Read",
                    actual: "Echo",
                }),
                ErrorKind::InvalidData,
            ),
            (
                Error::MessageProcessingError("Other processing failure".into()),
                ErrorKind::Other,
            ),
        ];
        for (error, kind) in cases {
            let original = format!("{error:?}");
            let io = std::io::Error::from(error);
            assert_eq!(io.kind(), kind);
            let cause = io.get_ref().unwrap().downcast_ref::<Error>().unwrap();
            assert_eq!(format!("{cause:?}"), original);
        }
    }

    #[test]
    fn transport_errors_convert_to_one_error_per_condition() {
        assert!(matches!(
            Error::from(TransportError::NotConnected),
            Error::ConnectionStopped
        ));
        assert!(matches!(
            Error::from(TransportError::ReadTimeout(Duration::from_secs(3))),
            Error::OperationTimeout(TimedOutTask::ReceiveNextMessage, d) if d == Duration::from_secs(3)
        ));
        assert!(matches!(
            Error::from(TransportError::InvalidMessage),
            Error::TransportError(TransportError::InvalidMessage)
        ));
    }

    #[test]
    fn rpc_transport_errors_unwrap_smb_errors() {
        use smb_rpc::SmbRpcError;
        let from_smb = Error::from(SmbRpcError::Transport(Box::new(Error::ConnectionStopped)));
        assert!(matches!(from_smb, Error::ConnectionStopped), "{from_smb:?}");

        let other = std::io::Error::from(ErrorKind::BrokenPipe);
        let from_other = Error::from(SmbRpcError::Transport(Box::new(other)));
        assert!(
            matches!(from_other, Error::RpcError(SmbRpcError::Transport(_))),
            "{from_other:?}"
        );
    }
}
