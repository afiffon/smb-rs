//! The calls to Windows, behind types that are safe to use. The only module with unsafe code:
//! it frees what Windows allocates and converts the types, and leaves decisions to its callers.

mod access_token;
mod context_handle;
mod credentials_handle;
mod sspi_buffer;
#[cfg(test)]
pub(super) mod tests;
mod wide_string;

pub(super) use access_token::AccessToken;
pub(super) use context_handle::ContextHandle;
pub(super) use credentials_handle::{CredentialsHandle, PasswordIdentity};
pub(super) use wide_string::WideString;

use sspi_buffer::SspiBuffer;
