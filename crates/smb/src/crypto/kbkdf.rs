use std::ops::Mul;

use crypto_common::{
    Key, KeySizeUser,
    typenum::{U8, Unsigned},
};
use hmac::Hmac;
use kbkdf::{Counter, Kbkdf, Params};
use secrecy::{ExposeSecret, SecretSlice};
use sha2::Sha256;

use super::CryptoError;
type HmacSha256 = Hmac<Sha256>;

/// The key that an authentication produced, which every other key comes from. It is wiped from
/// memory when dropped.
#[derive(Debug)]
pub struct KeyToDerive(SecretSlice<u8>);

impl KeyToDerive {
    const SESSION_KEY_SIZE: usize = 16;

    /// `None` if the key is too short to have a [`Self::session_key`].
    pub fn new(key: SecretSlice<u8>) -> Option<Self> {
        (key.expose_secret().len() >= Self::SESSION_KEY_SIZE).then_some(Self(key))
    }

    /// `Session.FullSessionKey` (MS-SMB2 3.2.5.3.1): 16 bytes with NTLM, 32 with Kerberos and
    /// AES-256.
    pub fn full_session_key(&self) -> &[u8] {
        self.0.expose_secret()
    }

    /// `Session.SessionKey` (MS-SMB2 3.2.5.3.1): the start of [`Self::full_session_key`].
    pub fn session_key(&self) -> &[u8; Self::SESSION_KEY_SIZE] {
        self.full_session_key()
            .first_chunk()
            .expect("new() rejects shorter keys")
    }
}

/// A helper struct for deriving SMB2 keys from a session key and preauth hash.
///
/// This is relevant for SMB3+ dialects.
pub struct KeyDeriver<'a> {
    key: &'a KeyToDerive,
}

impl<'a> KeyDeriver<'a> {
    #[inline]
    pub fn new(key: &'a KeyToDerive) -> Self {
        Self { key }
    }

    /// Derives a key for the cipher `K` (MS-SMB2 3.1.4.2), whose key size is the KDF's `L`.
    pub fn derive<K>(&self, label: &[u8], context: &[u8]) -> Result<Key<K>, CryptoError>
    where
        K: KeySizeUser<KeySize: Mul<U8, Output: Unsigned>>,
    {
        // MS-SMB2 3.2.5.3.1: 256-bit keys come from the full session key.
        let key: &[u8] = if K::key_size() > KeyToDerive::SESSION_KEY_SIZE {
            self.key.full_session_key()
        } else {
            self.key.session_key()
        };

        let derived = Counter::<HmacSha256, K>::default()
            .derive(
                Params::builder(key)
                    .with_label(label)
                    .with_context(context)
                    .build(),
            )
            // Derivation only fails when the output needs more PRF rounds than the counter
            // can count, and no cipher's key is anywhere near 2^32 HMAC-SHA256 outputs.
            .expect("a cipher key takes a few HMAC-SHA256 rounds, well within the 32-bit counter");

        if cfg!(feature = "__debug-dump-keys") {
            log::debug!("Derived key {derived:02x?} with label {label:02x?}");
        }
        Ok(derived)
    }
}

#[cfg(test)]
mod tests {
    use super::KeyToDerive;

    impl<const N: usize> From<[u8; N]> for KeyToDerive {
        fn from(key: [u8; N]) -> Self {
            Self::new(key.to_vec().into()).expect("test keys have at least 16 bytes")
        }
    }

    #[test]
    fn short_keys_are_rejected() {
        assert!(KeyToDerive::new(vec![0x11; 15].into()).is_none());
        assert!(KeyToDerive::new(vec![0x11; 16].into()).is_some());
    }
}
