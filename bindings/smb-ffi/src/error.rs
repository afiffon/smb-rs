use smb::{Error, Status, transport::TransportError};

/// Errors, grouped by what a caller can do about them.
///
/// `status` is the NTSTATUS the server returned, if it returned one.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum SmbError {
    #[error("not found: {detail}")]
    NotFound { status: Option<u32>, detail: String },
    #[error("already exists: {detail}")]
    AlreadyExists { status: Option<u32>, detail: String },
    #[error("access denied: {detail}")]
    AccessDenied { status: Option<u32>, detail: String },
    #[error("authentication failed: {detail}")]
    Authentication { status: Option<u32>, detail: String },
    #[error("disconnected: {detail}")]
    Disconnected { status: Option<u32>, detail: String },
    #[error("timed out: {detail}")]
    Timeout { status: Option<u32>, detail: String },
    #[error("invalid argument: {detail}")]
    InvalidArgument { status: Option<u32>, detail: String },
    #[error("{detail}")]
    Other { status: Option<u32>, detail: String },
}

pub type Result<T> = std::result::Result<T, SmbError>;

impl SmbError {
    pub(crate) fn invalid(detail: impl Into<String>) -> Self {
        Self::InvalidArgument {
            status: None,
            detail: detail.into(),
        }
    }
}

impl From<Error> for SmbError {
    fn from(error: Error) -> Self {
        // `File` I/O wraps the SMB error in an io::Error; look inside it.
        let error = match error {
            Error::IoError(io) => match io.downcast::<Error>() {
                Ok(inner) => return inner.into(),
                Err(io) => Error::IoError(io),
            },
            error => error,
        };

        let detail = error.to_string();
        let status = match &error {
            Error::ReceivedErrorMessage(status, _) | Error::UnexpectedMessageStatus(status) => {
                Some(*status)
            }
            _ => None,
        };
        if let Some(code) = status {
            return from_status(code, detail);
        }
        match error {
            Error::NotFound(_) => Self::NotFound { status, detail },
            Error::MissingPermissions(_) => Self::AccessDenied { status, detail },
            Error::SspiError(_) | Error::UnsupportedAuthenticationMechanism(_) => {
                Self::Authentication { status, detail }
            }
            Error::ConnectionStopped => Self::Disconnected { status, detail },
            Error::OperationTimeout(..)
            | Error::TransportError(TransportError::ConnectTimeout(_)) => {
                Self::Timeout { status, detail }
            }
            Error::TransportError(TransportError::IoError(_)) => {
                Self::Disconnected { status, detail }
            }
            Error::InvalidArgument(_) | Error::UrlParseError(_) => {
                Self::InvalidArgument { status, detail }
            }
            Error::IoError(io) if io.kind() == std::io::ErrorKind::PermissionDenied => {
                Self::AccessDenied { status, detail }
            }
            _ => Self::Other { status, detail },
        }
    }
}

impl From<std::io::Error> for SmbError {
    fn from(error: std::io::Error) -> Self {
        Error::IoError(error).into()
    }
}

fn from_status(code: u32, detail: String) -> SmbError {
    let status = Some(code);
    match code {
        Status::U32_OBJECT_NAME_NOT_FOUND
        | Status::U32_OBJECT_PATH_NOT_FOUND
        | Status::U32_BAD_NETWORK_NAME => SmbError::NotFound { status, detail },
        Status::U32_OBJECT_NAME_COLLISION => SmbError::AlreadyExists { status, detail },
        Status::U32_ACCESS_DENIED => SmbError::AccessDenied { status, detail },
        Status::U32_LOGON_FAILURE => SmbError::Authentication { status, detail },
        Status::U32_NETWORK_NAME_DELETED | Status::U32_USER_SESSION_DELETED => {
            SmbError::Disconnected { status, detail }
        }
        Status::U32_IO_TIMEOUT => SmbError::Timeout { status, detail },
        _ => SmbError::Other { status, detail },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_survives_the_io_error_wrapper() {
        let io = std::io::Error::from(Error::UnexpectedMessageStatus(Status::U32_ACCESS_DENIED));
        assert!(matches!(
            SmbError::from(io),
            SmbError::AccessDenied {
                status: Some(Status::U32_ACCESS_DENIED),
                ..
            }
        ));
    }

    #[test]
    fn unknown_status_is_kept() {
        assert!(matches!(
            SmbError::from(Error::UnexpectedMessageStatus(0xC0001234)),
            SmbError::Other {
                status: Some(0xC0001234),
                ..
            }
        ));
    }
}
