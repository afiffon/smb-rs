//! The [`sspi`] crate, which has its own NTLM and Kerberos.

mod context;
#[cfg(feature = "kerberos")]
mod network_client;

pub use context::SspiRsContext;
