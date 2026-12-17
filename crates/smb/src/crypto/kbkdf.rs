use aes::Aes128;
use hmac::Hmac;
use kbkdf::{Counter, Kbkdf, Params};
use sha2::Sha256;

use super::CryptoError;
type HmacSha256 = Hmac<Sha256>;

/// The type of derived keys for SMB2, outputting from kbkdf.
pub type DerivedKey = [u8; 16];
pub type KeyToDerive = [u8; 16];

pub fn kbkdf_hmacsha256(
    key: &KeyToDerive,
    label: &[u8],
    context: &[u8],
) -> Result<DerivedKey, CryptoError> {
    let counter = Counter::<HmacSha256, Aes128>::default();

    let result = counter
        .derive(
            Params::builder(key)
                .with_label(label)
                .with_context(context)
                .build(),
        )
        // Derivation only fails when the output needs more PRF rounds than the counter
        // can count. Both sizes are fixed here: one HMAC-SHA256 round gives the 16 bytes.
        .expect("a 16-byte key takes one HMAC-SHA256 round, well within the 32-bit counter");

    Ok(result.into())
}
