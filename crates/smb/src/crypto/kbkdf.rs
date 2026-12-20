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

/// The type of 256-bit derived keys (AES-256-CCM / AES-256-GCM encryption keys).
pub type DerivedKey256 = [u8; 32];

/// SP800-108 counter-mode KDF with HMAC-SHA256 and `L` = 256, as required by
/// [MS-SMB2] 3.1.4.2 / 3.2.5.3.1 for the encryption and decryption keys when
/// `Connection.CipherId` is AES-256-CCM or AES-256-GCM.
///
/// `key` is `Session.FullSessionKey` (the whole session key returned by the
/// security package, which may be longer than 16 bytes, e.g. with Kerberos).
pub fn kbkdf_hmacsha256_l256(
    key: &[u8],
    label: &[u8],
    context: &[u8],
) -> Result<DerivedKey256, CryptoError> {
    // `Aes256` only sets the output size (`L` = 256 bits, one HMAC-SHA256 block).
    let counter = Counter::<HmacSha256, aes::Aes256>::default();

    let result = counter
        .derive(
            Params::builder(key)
                .with_label(label)
                .with_context(context)
                .build(),
        )
        .expect("a 32-byte key takes one HMAC-SHA256 round, well within the 32-bit counter");

    Ok(result.into())
}
