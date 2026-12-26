//! Client authentication through Windows' own SSPI, for
//! [`smb`](https://crates.io/crates/smb).
//!
//! All the unsafe code that calls Windows is here, because `smb` forbids unsafe code. On
//! other systems this crate is empty.
//!
//! [`WindowsCredentials`] is the identity to log on with, and [`SecurityContext`] is one
//! authentication exchange with it.
#![cfg(windows)]
#![deny(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks)]

mod context;
mod credentials;
mod error;
mod spnego;

pub use context::SecurityContext;
pub use credentials::{Packages, WindowsCredentials};
pub use error::{Error, Result};

#[cfg(test)]
mod tests;

/// `smb` uses these in `Send` futures and shares them between threads.
const _: () = {
    const fn send_sync<T: Send + Sync>() {}
    send_sync::<WindowsCredentials>();
    send_sync::<SecurityContext>();
};
