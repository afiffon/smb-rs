//! Client authentication for [`smb`](https://crates.io/crates/smb), with NTLM or Kerberos.
//!
//! - [`Credentials`] is who to log on as.
//! - [`SspiContext`] is the interface of an SSPI implementation, which runs one exchange with a
//!   server: [`SspiRsContext`] on every system, and `WindowsContext`, over Windows' own SSPI.
//!   [`AnyContext`] is the one that the build and the credentials choose.
//! - [`Authenticator`] drives any of them, and adds the checks that SSPI leaves to its caller.
//!
//! To add an implementation: write a module with an [`SspiContext`], add it to [`AnyContext`],
//! and add its identities to [`Credentials`]. Put its calls to a system library, and nothing
//! else, in a `native` module.
//!
//! `smb` re-exports [`Credentials`], `NativeCredentials`, [`AuthMethodsConfig`] and [`Error`],
//! so they follow semantic versioning with it. The rest is internal and may change in any
//! release.

// Only the `native` module of an implementation may allow it.
#![deny(
    unsafe_code,
    unsafe_op_in_unsafe_fn,
    clippy::undocumented_unsafe_blocks
)]

#[cfg(not(any(feature = "async", feature = "is_sync")))]
compile_error!("You must enable exactly one of the following features: async, is_sync");
#[cfg(all(feature = "async", feature = "is_sync"))]
compile_error!("You must enable exactly one of the following features: async, is_sync");

mod any_context;
mod authenticator;
mod context;
mod credentials;
mod error;
mod methods;
mod package;
mod package_list;
mod session_key;
mod spnego;
mod sspi_rs;
#[cfg(test)]
mod tests;
#[cfg(windows)]
mod windows_sspi;

pub use any_context::AnyContext;
pub use authenticator::Authenticator;
pub use context::{ExchangeConfig, SspiContext, Step};
pub use credentials::Credentials;
pub use error::Error;
pub use methods::AuthMethodsConfig;
pub use package::Package;
pub use session_key::SessionKey;
pub use sspi_rs::SspiRsContext;
#[cfg(windows)]
pub use windows_sspi::{NativeCredentials, WindowsContext};

pub type Result<T> = std::result::Result<T, Error>;
