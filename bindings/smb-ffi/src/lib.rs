//! Blocking, high-level bindings for the `smb` crate, generated with UniFFI.
//!
//! Prototype for issue #221. See the README for how to build and what is missing.

#[cfg(feature = "asyncio")]
mod aio;
mod client;
mod error;
mod file;
mod runtime;

#[cfg(feature = "asyncio")]
pub use aio::{AsyncClient, AsyncFile};
pub use client::{Client, ClientOptions, DirEntry, FileStat, OpenMode};
pub use error::SmbError;
pub use file::File;

uniffi::setup_scaffolding!();
