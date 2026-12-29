/// Why the client couldn't authenticate, or refused the result.
#[derive(thiserror::Error, Debug, Clone)]
#[non_exhaustive]
pub enum Error {
    /// SSPI failed. Match on [`sspi::Error::error_type`] for the reason. Windows' SSPI uses the
    /// same codes as `sspi-rs`.
    #[error("{0}")]
    Sspi(#[from] sspi::Error),
    /// Windows failed with a less common code, which isn't converted to an [`sspi::ErrorKind`].
    #[error("{message} ({code:#010x})")]
    Windows {
        /// The `HRESULT`.
        code: u32,
        message: String,
    },
    /// [`AuthMethodsConfig`][crate::AuthMethodsConfig] enables no method that this build supports
    /// for the credentials.
    #[error(
        "no authentication method is enabled (Kerberos with sspi-rs needs the `kerberos` feature)"
    )]
    NoMethodEnabled,
    /// SSPI chose NTLM, but [`AuthMethodsConfig::ntlm`][crate::AuthMethodsConfig::ntlm] is off.
    /// Its token was not sent.
    #[error("NTLM is disabled, but SSPI chose it")]
    NtlmNotAllowed,
    /// SSPI authenticated with a package that isn't enabled.
    #[error("SSPI authenticated with {package}, which is not allowed")]
    PackageNotAllowed { package: String },
    /// NTLM completed without the SPNEGO MIC that proves that the server knows the password.
    #[error("NTLM completed without the server's SPNEGO MIC, so the server is not verified")]
    MissingServerMic,
    /// SSPI has no session key, or the exchange hasn't completed.
    #[error("there is no final session key")]
    NoSessionKey,
    /// Another step was requested after the exchange completed or failed.
    #[error("the authentication has already completed or failed")]
    AlreadyEnded,
}

impl Error {
    pub(crate) fn sspi(kind: sspi::ErrorKind, message: impl Into<String>) -> Self {
        Self::Sspi(sspi::Error::new(kind, message.into()))
    }

    /// The failure of a call to Windows.
    #[cfg(windows)]
    pub(crate) fn windows(function: &str, error: windows::core::Error) -> Self {
        let message = format!("{function} failed: {}", error.message());
        Self::from_code(error.code().0 as u32, message)
    }

    /// `code` is an `HRESULT`, which `sspi-rs` uses too.
    #[cfg(windows)]
    fn from_code(code: u32, message: String) -> Self {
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
            Some(kind) => Self::sspi(kind, message),
            None => Self::Windows { code, message },
        }
    }
}

#[cfg(all(test, windows))]
#[test]
fn windows_errors_keep_their_code() {
    let convert = |code| Error::from_code(code, "message".into());
    assert!(matches!(
        convert(0x8009_030e),
        Error::Sspi(e) if e.error_type == sspi::ErrorKind::NoCredentials
    ));
    assert!(matches!(
        convert(0x8007_0522),
        Error::Windows {
            code: 0x8007_0522,
            ..
        }
    ));
}
