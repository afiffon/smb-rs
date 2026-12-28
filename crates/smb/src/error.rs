use std::{num::TryFromIntError, sync::PoisonError};

use smb_transport::TransportError;
use thiserror::Error;

#[cfg(not(feature = "async"))]
use crate::sync_helpers::ThreadGroupTag;
use crate::{UncPath, connection::TransformError, sync_helpers::AcquireError};
use smb_dtyp::Guid;
use smb_msg::{Command, Dialect, ErrorResponse, Status};

#[derive(Debug)]
pub enum TimedOutTask {
    ReceiveNextMessage,
}

/// The server broke an SMB signing or encryption rule: a message that should be
/// protected isn't, or its protection doesn't check out.
///
/// The connection can no longer be trusted, so by default the client drops it on every
/// violation: the request that saw it, every pending request, and every later call on the
/// connection fail with [`Error::SecurityViolation`].
///
/// With the `minimal-security-checks` feature, the client drops the connection only where
/// MS-SMB2 requires it, the encrypted-message checks of 3.2.5.1.1.1. Other violations
/// discard the message and fail only the request it answers (3.2.5.1.3).
///
/// A refusal by the client's own configuration is a [`SecurityPolicyError`] instead.
#[derive(Error, Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SecurityViolation {
    /// A message that must be signed or encrypted was neither (MS-SMB2 3.2.5.1.3).
    #[error("{command} message is neither signed nor encrypted, but must be")]
    UnsignedMessage { command: Command },
    /// A plaintext message arrived on a session that encrypts (`Session.EncryptData`).
    #[error("{command} message is not encrypted, but the session encrypts")]
    UnencryptedMessage { command: Command },
    /// A signed message's signature doesn't match its contents (MS-SMB2 3.2.5.1.3).
    #[error("{command} message {message_id} has an invalid signature")]
    InvalidSignature { command: Command, message_id: u64 },
    /// An encrypted message names a session this connection doesn't have (MS-SMB2 3.2.5.1.1.1).
    #[error("encrypted message for unknown session {session_id:#x}")]
    UnknownEncryptedSession { session_id: u64 },
    /// An encrypted message failed to decrypt or authenticate (MS-SMB2 3.2.5.1.1.1).
    #[error("encrypted message for session {session_id:#x} failed to decrypt")]
    DecryptionFailed { session_id: u64 },
    /// A decrypted message's session differs from its transform header's (MS-SMB2 3.2.5.1.1.1).
    #[error(
        "decrypted message session {inner:#x} differs from its transform header session {outer:#x}"
    )]
    EncryptedSessionIdMismatch { outer: u64, inner: u64 },
    /// A SESSION_SETUP response arrived on an established session outside a session
    /// binding. The client doesn't reauthenticate, so it sent no request this answers.
    #[error("SESSION_SETUP response on an established session that is not binding a channel")]
    UnexpectedSessionSetupResponse,
}

impl SecurityViolation {
    /// Whether the client should drop the connection on this violation.
    ///
    /// Always, unless the `minimal-security-checks` feature is enabled. Then only for the
    /// violations MS-SMB2 3.2.5.1.1.1 needs a disconnect for; the others fail only the
    /// message or operation they concern.
    pub(crate) fn should_disconnect(&self) -> bool {
        !cfg!(feature = "minimal-security-checks") || self.spec_requires_disconnect()
    }

    /// Whether MS-SMB2 requires the client to disconnect on this violation (3.2.5.1.1.1).
    fn spec_requires_disconnect(&self) -> bool {
        matches!(
            self,
            Self::UnknownEncryptedSession { .. }
                | Self::DecryptionFailed { .. }
                | Self::EncryptedSessionIdMismatch { .. }
        )
    }
}

/// The client refused a connection, session or operation because of its
/// [`SigningMode`][crate::connection::SigningMode] or
/// [`EncryptionMode`][crate::connection::EncryptionMode], or because this build can't sign
/// or encrypt: the server did nothing wrong, but what it offers doesn't meet the configured
/// policy. The client never drops the connection for these.
#[derive(Error, Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SecurityPolicyError {
    /// Signing is needed, but the signing algorithm isn't compiled in: enable the matching
    /// `sign_*` feature. `algorithm` is the one the connection signs with, or `None` when
    /// the configuration needs signing and the build has no signing algorithm at all.
    #[error(
        "signing is needed, but {} is not compiled in",
        match algorithm {
            Some(algorithm) => format!("the {algorithm:?} signing algorithm"),
            None => "any signing algorithm".to_string(),
        }
    )]
    SigningUnavailable {
        algorithm: Option<smb_msg::SigningAlgorithmId>,
    },
    /// The server requires signing, but [`SigningMode::Disabled`][crate::connection::SigningMode::Disabled]
    /// is configured.
    #[error("the server requires signing, but signing is disabled")]
    ServerRequiresSigning,
    /// The server set up a guest or anonymous session, which cannot be signed, but
    /// [`SigningMode::Required`][crate::connection::SigningMode::Required] is configured.
    #[error("guest or anonymous session cannot satisfy the required signing")]
    GuestSessionRejected,
    /// Binding a session to another channel (multichannel) needs a signed request
    /// (MS-SMB2 3.3.5.5), but
    /// [`SigningMode::Disabled`][crate::connection::SigningMode::Disabled] is configured.
    #[error("session binding (multichannel) must be signed, but signing is disabled")]
    BindingRequiresSigning,
    /// [`SigningMode::Disabled`][crate::connection::SigningMode::Disabled] is configured,
    /// but [`ConnectionConfig::max_dialect`][crate::ConnectionConfig::max_dialect] allows
    /// SMB 3.1.1, which can't be used unsigned: an authenticated 3.1.1 session signs its
    /// TREE_CONNECT (MS-SMB2 3.2.4.2.4). Set `max_dialect` to
    /// [`Dialect::Smb0302`] or lower, or use
    /// [`SigningMode::Enabled`][crate::connection::SigningMode::Enabled]. `max_dialect` is
    /// the configured value; the client doesn't change it.
    #[error(
        "signing is disabled, but the maximum dialect ({max_dialect:?}) allows SMB 3.1.1, which can't be used unsigned: set max_dialect to Smb0302 or lower"
    )]
    SigningDisabledNeedsOlderDialect {
        max_dialect: Option<smb_msg::Dialect>,
    },
    /// [`EncryptionMode::Required`][crate::connection::EncryptionMode::Required] is
    /// configured, but the server negotiated no encryption: no cipher in its SMB 3.1.1
    /// NEGOTIATE response, or no `SMB2_GLOBAL_CAP_ENCRYPTION` on SMB 3.0 and 3.0.2
    /// (MS-SMB2 3.2.5.2).
    #[error("encryption is required, but the server negotiated no encryption")]
    ServerCannotEncrypt,
    /// The share requires encryption (`SMB2_SHAREFLAG_ENCRYPT_DATA`), but
    /// [`EncryptionMode::Disabled`][crate::connection::EncryptionMode::Disabled] is
    /// configured.
    #[error("the share requires encryption, but encryption is disabled")]
    ServerRequiresEncryption,
    /// A session must be encrypted, because the server requires it (`ENCRYPT_DATA`) or
    /// the config does
    /// ([`EncryptionMode::Required`][crate::connection::EncryptionMode::Required]), but
    /// the client can't encrypt it: it is a guest or anonymous session, which is never
    /// encrypted (MS-SMB2 3.2.4.1.8), or the client has no cipher for it (none was
    /// negotiated, none is compiled in, or the config disables encryption). The client
    /// fails instead of sending plaintext.
    #[error(
        "session must be encrypted (server requires it: {server_requires}, config requires it: {config_requires}), but it can't be: a guest or anonymous session, or no cipher available"
    )]
    EncryptionUnavailable {
        server_requires: bool,
        config_requires: bool,
    },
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

/// Why the client couldn't authenticate, or refused the result.
#[derive(Error, Debug, Clone)]
#[non_exhaustive]
pub enum AuthenticationError {
    /// SSPI failed. Match on [`sspi::Error::error_type`] for the reason. Windows' SSPI uses the
    /// same codes as `sspi-rs`.
    #[error("{0}")]
    Sspi(#[from] sspi::Error),
    /// Windows failed with a code that isn't one of [`sspi::ErrorKind`], such as
    /// `ERROR_PRIVILEGE_NOT_HELD` (0x80070522).
    #[error("{message} ({code:#010x})")]
    Windows {
        /// The `HRESULT`.
        code: u32,
        message: String,
    },
    /// SSPI chose NTLM, but [`AuthMethodsConfig::ntlm`][crate::connection::AuthMethodsConfig::ntlm]
    /// is off. Its token was not sent.
    #[error("NTLM is disabled, but SSPI chose it")]
    NtlmNotAllowed,
    /// SSPI authenticated with a package that isn't enabled.
    #[error("SSPI authenticated with {package}, which is not allowed")]
    PackageNotAllowed { package: String },
    /// NTLM completed without the SPNEGO MIC that proves that the server knows the password.
    #[error("NTLM completed without the server's SPNEGO MIC, so the server is not verified")]
    MissingServerMic,
    /// Another step was requested after the exchange completed or failed.
    #[error("the authentication has already completed or failed")]
    AlreadyEnded,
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

    /// The server broke a signing or encryption rule. See [`SecurityViolation`] for
    /// when this drops the connection.
    #[error("Security violation: {0}")]
    SecurityViolation(#[from] SecurityViolation),
    /// The client's signing or encryption policy refused a connection, session or
    /// operation. See [`SecurityPolicyError`].
    #[error("Security policy: {0}")]
    SecurityPolicy(#[from] SecurityPolicyError),
    #[error("Unexpected message status: {}.", Status::try_display_as_status(*.0))]
    UnexpectedMessageStatus(u32),
    // TODO: This vs UnexpectedMessageStatus?!
    #[error("Server returned an error message with status: {}.", Status::try_display_as_status(*.0))]
    ReceivedErrorMessage(u32, ErrorResponse),
    #[error("Unexpected command: {0}")]
    UnexpectedMessageCommand(Command),
    #[error("Missing permissions to perform {0}")]
    MissingPermissions(String),

    /// The client couldn't authenticate, or refused the result.
    #[error("Authentication failed: {0}")]
    Authentication(#[from] AuthenticationError),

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

    /// A read reports more bytes than the buffer it was given can hold: a READ response
    /// longer than the request's `Length` (MS-SMB2 2.2.20), or a copy source whose
    /// `read_at_channel` returns more than the length of its buffer.
    #[error("read reports {read} bytes, more than the {requested}-byte buffer")]
    InvalidReadCount { read: usize, requested: usize },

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
        threads: ThreadGroupTag,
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

impl Error {
    /// The ID of the message this error is about, if it is about one: a message that failed
    /// to transform, or a received message with an invalid signature. For a received
    /// message, the worker fails only the request waiting for it. `SingleWorker` has no
    /// waiters to pick from: it returns every error to the one caller.
    #[cfg_attr(feature = "single_threaded", allow(dead_code))]
    pub(crate) fn associated_msg_id(&self) -> Option<u64> {
        match self {
            Error::TranformFailed(e) => e.msg_id,
            Error::SecurityViolation(SecurityViolation::InvalidSignature {
                message_id, ..
            }) => Some(*message_id),
            _ => None,
        }
    }
}

/// The one place transport errors become [`enum@Error`]s, so callers match on the same
/// variants whatever the transport or threading model.
impl From<sspi::Error> for Error {
    fn from(error: sspi::Error) -> Self {
        AuthenticationError::from(error).into()
    }
}

#[cfg(all(windows, feature = "native-auth"))]
impl From<smb_sspi_native::Error> for AuthenticationError {
    fn from(smb_sspi_native::Error { code, message }: smb_sspi_native::Error) -> Self {
        use sspi::ErrorKind::*;
        /// The codes that callers are likely to act on.
        const KINDS: [sspi::ErrorKind; 14] = [
            NoCredentials,
            UnknownCredentials,
            LogonDenied,
            TargetUnknown,
            WrongPrincipalName,
            TimeSkew,
            NoAuthenticatingAuthority,
            MessageAltered,
            OutOfSequence,
            InvalidToken,
            InvalidParameter,
            MutualAuthFailed,
            UnsupportedFunction,
            InternalError,
        ];
        match KINDS.into_iter().find(|&kind| u32::from(kind) == code) {
            Some(kind) => Self::Sspi(sspi::Error::new(kind, message)),
            None => Self::Windows { code, message },
        }
    }
}

#[cfg(all(windows, feature = "native-auth"))]
impl From<smb_sspi_native::Error> for Error {
    fn from(error: smb_sspi_native::Error) -> Self {
        AuthenticationError::from(error).into()
    }
}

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
            | Error::SecurityViolation(_)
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

    #[cfg(all(windows, feature = "native-auth"))]
    #[test]
    fn windows_errors_keep_their_code() {
        let convert = |code| {
            let message = String::from("message");
            AuthenticationError::from(smb_sspi_native::Error { code, message })
        };
        assert!(matches!(
            convert(0x8009_030e),
            AuthenticationError::Sspi(e) if e.error_type == sspi::ErrorKind::NoCredentials
        ));
        assert!(matches!(
            convert(0x8007_0522),
            AuthenticationError::Windows {
                code: 0x8007_0522,
                ..
            }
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
