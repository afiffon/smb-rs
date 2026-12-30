use crate::{Error, Result};
use secrecy::{ExposeSecret, SecretSlice};

/// The whole session key of a security context, in the length that the package gave it. Erased
/// when dropped.
#[derive(Debug, Clone)]
pub struct SessionKey(SecretSlice<u8>);

impl SessionKey {
    /// Fails if `key` is empty, from which SMB would derive keys that anyone knows.
    pub fn new(key: &[u8]) -> Result<Self> {
        if key.is_empty() {
            return Err(Error::NoSessionKey);
        }
        Ok(Self(key.to_vec().into()))
    }

    pub fn expose(&self) -> &[u8] {
        self.0.expose_secret()
    }
}
