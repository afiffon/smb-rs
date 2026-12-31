use crypto_common::array::{Array, ArraySize};
use smb_msg::*;

use crate::crypto::{CryptoError, EncryptingAlgo, KeyDeriver};

/// Returns the nonce to be used for encryption/decryption (trimmed to the required size).
///
/// The rest of the nonce is reserved (MS-SMB2 2.2.41): the sender sets it to zero,
/// and no rule asks the receiver to check it, so it is ignored here. On decryption
/// the nonce comes from the received transform header, before the tag is verified.
pub(crate) fn trim_nonce<U: ArraySize>(
    algo: &dyn EncryptingAlgo,
    nonce: &EncryptionNonce,
) -> Array<u8, U> {
    Array::try_from(&nonce[..algo.nonce_size()])
        .expect("each algorithm's nonce_size() matches its cipher's nonce type")
}

/// A list of all the supported encryption algorithms,
/// available in the current build.
pub const ENCRYPTING_ALGOS: &[EncryptionCipher] = &[
    #[cfg(feature = "encrypt_aes128ccm")]
    EncryptionCipher::Aes128Ccm,
    #[cfg(feature = "encrypt_aes256ccm")]
    EncryptionCipher::Aes256Ccm,
    #[cfg(feature = "encrypt_aes128gcm")]
    EncryptionCipher::Aes128Gcm,
    #[cfg(feature = "encrypt_aes256gcm")]
    EncryptionCipher::Aes256Gcm,
];

/// A factory method that instantiates a [`EncryptingAlgo`] implementation
/// based on the provided encryption algorithm, with a key of its size from `deriver`.
pub fn make_encrypting_algo(
    encrypting_algorithm: EncryptionCipher,
    deriver: &KeyDeriver,
    label: &[u8],
    context: &[u8],
) -> Result<Box<dyn EncryptingAlgo>, CryptoError> {
    if !ENCRYPTING_ALGOS.contains(&encrypting_algorithm) {
        return Err(CryptoError::UnsupportedEncryptionAlgorithm(
            encrypting_algorithm,
        ));
    }
    match encrypting_algorithm {
        #[cfg(feature = "encrypt_aes128ccm")]
        EncryptionCipher::Aes128Ccm => super::encrypt_ccm::Aes128CcmEncryptor::build(
            &deriver.derive::<aes::Aes128>(label, context)?,
        ),
        #[cfg(feature = "encrypt_aes256ccm")]
        EncryptionCipher::Aes256Ccm => super::encrypt_ccm::Aes256CcmEncryptor::build(
            &deriver.derive::<aes::Aes256>(label, context)?,
        ),
        #[cfg(feature = "encrypt_aes128gcm")]
        EncryptionCipher::Aes128Gcm => super::encrypt_gcm::Aes128GcmEncryptor::build(
            &deriver.derive::<aes::Aes128>(label, context)?,
        ),
        #[cfg(feature = "encrypt_aes256gcm")]
        EncryptionCipher::Aes256Gcm => super::encrypt_gcm::Aes256GcmEncryptor::build(
            &deriver.derive::<aes::Aes256>(label, context)?,
        ),
        #[allow(unreachable_patterns)]
        _ => unreachable!("No algorithms should reach the disabled module instead."),
    }
}

#[cfg(all(test, feature = "encrypt_aes128ccm"))]
mod tests {
    use super::*;

    /// MS-SMB2 2.2.41: the nonce bytes past the cipher's nonce size are reserved.
    /// They come from the received transform header, so non-zero ones are ignored,
    /// not a panic; the bytes the cipher uses are still covered by the tag.
    #[test]
    fn test_ccm_decrypt_ignores_reserved_nonce_bytes() {
        let key = [0x11; 16].into();
        let deriver = KeyDeriver::new(&key);
        let header_data = [0x22; 32];
        let plaintext = b"some SMB2 message".to_vec();
        let mut nonce: EncryptionNonce = [0; 16];
        nonce[..11].copy_from_slice(&[0x33; 11]);

        let mut algo =
            make_encrypting_algo(EncryptionCipher::Aes128Ccm, &deriver, b"", b"").unwrap();
        let mut payload = plaintext.clone();
        let signature = algo
            .encrypt(&mut payload, &header_data, &nonce)
            .unwrap()
            .signature;

        let mut reserved_set = nonce;
        reserved_set[11..].fill(0xff);
        let mut decrypted = payload.clone();
        algo.decrypt(&mut decrypted, &header_data, &reserved_set, signature)
            .unwrap();
        assert_eq!(decrypted, plaintext);

        let mut nonce_changed = reserved_set;
        nonce_changed[0] ^= 1;
        let mut decrypted = payload.clone();
        assert!(matches!(
            algo.decrypt(&mut decrypted, &header_data, &nonce_changed, signature),
            Err(CryptoError::AeadError(_))
        ));
    }
}
