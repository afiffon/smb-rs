//! Windows' own SSPI.

mod context;
mod credentials;
#[allow(unsafe_code)]
mod native;
mod security_context;
#[cfg(test)]
mod tests;

pub use context::WindowsContext;
pub use credentials::NativeCredentials;
