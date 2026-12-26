/// The result of a call to this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Why Windows, or this crate, refused to authenticate.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A Windows function failed: for example `SEC_E_NO_CREDENTIALS` (0x8009030E),
    /// `SEC_E_TARGET_UNKNOWN` (0x80090303), `SEC_E_TIME_SKEW` (0x80090324) or
    /// `SEC_E_LOGON_DENIED` (0x8009030C).
    #[error("{function} failed: {message} ({code:#010x})")]
    Windows {
        function: &'static str,
        /// The `HRESULT`.
        code: u32,
        /// Windows' description of `code`, in the system's language.
        message: String,
    },
    /// The logon session has no identity on the network, such as LocalService's.
    #[error("logon session {luid:#x} is anonymous on the network, so it can't log on to a server")]
    AnonymousLogonSession { luid: u64 },
    /// Windows chose NTLM, but only Kerberos is allowed. Its token was not returned.
    #[error("only Kerberos is allowed, but Windows chose NTLM")]
    NtlmNotAllowed,
    /// Windows authenticated with a package that isn't allowed.
    #[error("Windows authenticated with {actual}, but only {allowed:?} is allowed")]
    PackageNotAllowed {
        allowed: crate::Packages,
        actual: String,
    },
    /// NTLM completed without the SPNEGO MIC of the server's last token, which proves that the
    /// server knows the password (MS-SPNG 3.3.5.1).
    #[error("NTLM completed without the server's SPNEGO MIC, so the server is not verified")]
    MissingServerMic,
    /// The exchange completed, but the server didn't authenticate itself.
    #[error("{package} completed without authenticating the server")]
    NoMutualAuthentication { package: String },
    /// [`SecurityContext::next`][crate::SecurityContext::next] was called after the exchange
    /// completed or failed.
    #[error("the authentication has already completed or failed")]
    AlreadyEnded,
    /// A password logon needs a user name.
    #[error("the user name is empty")]
    EmptyUserName,
    /// `InitializeSecurityContext` succeeded with a status that Negotiate doesn't return.
    #[error("unexpected InitializeSecurityContext status {0:#010x}")]
    UnexpectedStatus(u32),
    /// An input is too long for the Windows API.
    #[error("{what} is too long: {len}")]
    TooLong { what: &'static str, len: usize },
    /// Windows returned success without the data that was asked for.
    #[error("{function} returned no data")]
    NoData { function: &'static str },
}

impl Error {
    pub(crate) fn windows(function: &'static str, error: windows::core::Error) -> Self {
        Self::Windows {
            function,
            code: error.code().0 as u32,
            message: error.message().to_string(),
        }
    }
}
