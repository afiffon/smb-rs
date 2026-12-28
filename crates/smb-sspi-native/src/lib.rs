//! Client authentication through Windows' own SSPI, for
//! [`smb`](https://crates.io/crates/smb).
//!
//! All the unsafe code that calls Windows is here, because `smb` forbids unsafe code. On
//! other systems this crate is empty.
//!
//! [`WindowsCredentials`] is the identity to log on with, and [`SecurityContext`] is one
//! authentication exchange with it. `smb` decides whether to accept its result.
#![cfg(windows)]
#![deny(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks)]

mod context;
mod credentials;

pub use context::{Completed, SecurityContext, Step};
pub use credentials::{Packages, WindowsCredentials, WindowsIdentity};

use windows::core::HRESULT;

#[cfg(test)]
mod tests;

/// The result of a call to this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Windows, or this crate, refused to authenticate.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message} ({code:#010x})")]
pub struct Error {
    /// The `HRESULT`, such as `SEC_E_NO_CREDENTIALS` (0x8009030E).
    pub code: u32,
    /// What failed, with Windows' description of `code`, in the system's language.
    pub message: String,
}

impl Error {
    fn new(code: HRESULT, message: impl Into<String>) -> Self {
        Self {
            code: code.0 as u32,
            message: message.into(),
        }
    }

    fn windows(function: &str, error: windows::core::Error) -> Self {
        let message = format!("{function} failed: {}", error.message());
        Self::new(error.code(), message)
    }
}

/// `smb` uses these in `Send` futures and shares them between threads.
const _: () = {
    const fn send_sync<T: Send + Sync>() {}
    send_sync::<WindowsCredentials>();
    send_sync::<SecurityContext>();
};
