use std::ops::Mul;

use crypto_common::{
    Key, KeySizeUser,
    typenum::{U8, Unsigned},
};
use hmac::Hmac;
use kbkdf::{Counter, Kbkdf, Params};
use sha2::Sha256;

use super::CryptoError;
type HmacSha256 = Hmac<Sha256>;

/// The spec's `Session.SessionKey`: the first 16 bytes of the key that the authentication
/// produced (MS-SMB2 3.2.5.3.1).
pub type KeyToDerive = [u8; 16];

/// A cipher whose keys [`kbkdf_hmacsha256`] can derive: any with a key size.
pub trait DerivableKey: KeySizeUser<KeySize: Mul<U8, Output: Unsigned>> {}
impl<K> DerivableKey for K where K: KeySizeUser<KeySize: Mul<U8, Output: Unsigned>> {}

/// Derives a key for the cipher `K` (MS-SMB2 3.1.4.2). The key size of `K` is the KDF's `L`,
/// which is part of its input: a shorter key is not a prefix of a longer one.
pub fn kbkdf_hmacsha256<K: DerivableKey>(
    key: &[u8],
    label: &[u8],
    context: &[u8],
) -> Result<Key<K>, CryptoError> {
    let counter = Counter::<HmacSha256, K>::default();

    let result = counter
        .derive(
            Params::builder(key)
                .with_label(label)
                .with_context(context)
                .build(),
        )
        // Derivation only fails when the output needs more PRF rounds than the counter
        // can count, and no cipher's key is anywhere near 2^32 HMAC-SHA256 outputs.
        .expect("a cipher key takes a few HMAC-SHA256 rounds, well within the 32-bit counter");

    Ok(result)
}
