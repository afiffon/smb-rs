use smb_msg::*;

use super::CryptoError;

type SigningKey = [u8; 16];

pub fn make_signing_algo(
    signing_algorithm: SigningAlgorithmId,
    signing_key: &SigningKey,
) -> Result<Box<dyn SigningAlgo>, CryptoError> {
    if !SIGNING_ALGOS.contains(&signing_algorithm) {
        return Err(CryptoError::UnsupportedSigningAlgorithm(signing_algorithm));
    }
    if cfg!(feature = "__debug-dump-keys") {
        log::debug!(
            "Using signing algorithm {:?} with key {:02x?}",
            signing_algorithm,
            signing_key
        );
    }
    match signing_algorithm {
        #[cfg(feature = "sign_hmac")]
        SigningAlgorithmId::HmacSha256 => Ok(hmac_signer::HmacSha256Signer::build(signing_key)),
        #[cfg(feature = "sign_cmac")]
        SigningAlgorithmId::AesCmac => Ok(cmac_signer::Cmac128Signer::build(signing_key)?),
        #[cfg(feature = "sign_gmac")]
        SigningAlgorithmId::AesGmac => Ok(gmac_signer::Gmac128Signer::build(signing_key)),
        #[cfg(not(all(feature = "sign_cmac", feature = "sign_gmac", feature = "sign_hmac")))]
        _ => Err(CryptoError::UnsupportedSigningAlgorithm(signing_algorithm)),
    }
}

pub const SIGNING_ALGOS: &[SigningAlgorithmId] = &[
    #[cfg(feature = "sign_hmac")]
    SigningAlgorithmId::HmacSha256,
    #[cfg(feature = "sign_cmac")]
    SigningAlgorithmId::AesCmac,
    #[cfg(feature = "sign_gmac")]
    SigningAlgorithmId::AesGmac,
];

/// A trait for SMB signing algorithms.
pub trait SigningAlgo: std::fmt::Debug + Send + Sync {
    /// Start a new signing session. This is called before any data is passed to the signer,
    /// and [SigningAlgo::update] must feed the header data to the signer, in addition to this call.
    ///
    /// Any data fed since the previous session is discarded, so the same algo may be used
    /// for many messages, one session after another.
    fn start(&mut self, header: &Header);

    /// Update the signing session with new data.
    fn update(&mut self, data: &[u8]);

    /// Finalize the signing session and return the signature.
    ///
    /// Call [SigningAlgo::start] again before signing the next message.
    /// Fails with [CryptoError::SigningNotStarted] if the algorithm needs the header
    /// and [SigningAlgo::start] was not called for this session.
    fn finalize(&mut self) -> Result<u128, CryptoError>;

    /// Clone the algo into a boxed trait object.
    /// See [EncryptionAlgo::clone_box](super::encryption::EncryptingAlgo::clone_box) for more information.
    fn clone_box(&self) -> Box<dyn SigningAlgo>;
}

#[cfg(feature = "sign_hmac")]
mod hmac_signer {
    use hmac::{HmacReset, KeyInit, Mac};
    use sha2::Sha256;

    use super::*;

    type HmacSha256 = HmacReset<Sha256>;

    #[derive(Debug, Clone)]
    pub struct HmacSha256Signer {
        hmac: HmacSha256,
    }

    impl HmacSha256Signer {
        pub fn build(signing_key: &SigningKey) -> Box<dyn SigningAlgo> {
            Box::new(HmacSha256Signer {
                hmac: HmacSha256::new_from_slice(signing_key)
                    .expect("HMAC accepts keys of any length"),
            })
        }
    }

    impl SigningAlgo for HmacSha256Signer {
        fn start(&mut self, _header: &Header) {
            Mac::reset(&mut self.hmac);
        }

        fn update(&mut self, data: &[u8]) {
            self.hmac.update(data);
        }

        fn finalize(&mut self) -> Result<u128, CryptoError> {
            let result = self.hmac.finalize_reset().into_bytes();
            // MS-SMB2 3.1.4.1: the signature is the first 16 bytes of the HMAC-SHA256 output.
            Ok(u128::from_le_bytes(
                result[0..16]
                    .try_into()
                    .expect("HMAC-SHA256 output is 32 bytes"),
            ))
        }

        fn clone_box(&self) -> Box<dyn SigningAlgo> {
            Box::new(self.clone())
        }
    }
}

#[cfg(feature = "sign_cmac")]
mod cmac_signer {
    use super::*;
    use aes::Aes128;
    use cmac::{Cmac, KeyInit};
    use hmac::Mac;

    #[derive(Debug, Clone)]
    pub struct Cmac128Signer {
        cmac: Cmac<Aes128>,
    }

    impl Cmac128Signer {
        pub fn build(signing_key: &SigningKey) -> Result<Box<dyn SigningAlgo>, CryptoError> {
            Ok(Box::new(Cmac128Signer {
                cmac: Cmac::new_from_slice(signing_key)?,
            }))
        }
    }

    impl SigningAlgo for Cmac128Signer {
        fn start(&mut self, _header: &Header) {
            Mac::reset(&mut self.cmac);
        }

        fn update(&mut self, data: &[u8]) {
            self.cmac.update(data);
        }

        fn finalize(&mut self) -> Result<u128, CryptoError> {
            Ok(u128::from_le_bytes(
                self.cmac.finalize_reset().into_bytes().into(),
            ))
        }

        fn clone_box(&self) -> Box<dyn SigningAlgo> {
            Box::new(self.clone())
        }
    }
}

#[cfg(feature = "sign_gmac")]
mod gmac_signer {
    use aes::Aes128;
    use aes_gcm::{
        Aes128Gcm, Key,
        aead::{AeadInOut, KeyInit},
    };
    use binrw::prelude::*;
    use modular_bitfield::prelude::*;

    use super::*;

    type Gmac128Nonce = [u8; 12];

    #[derive(Clone)]
    pub struct Gmac128Signer {
        gmac: Aes128Gcm,
        /// Set by [SigningAlgo::start], taken by [SigningAlgo::finalize]:
        /// one nonce per message.
        nonce: Option<Gmac128Nonce>,
        // no online mode implemented un RustCrypto,
        // so we'll buffer the input until finalized().
        buffer: Vec<u8>,
    }

    #[allow(dead_code)]
    mod gmac_nonce {
        use super::*;
        #[bitfield]
        pub struct NonceSuffixFlags {
            #[skip(getters)]
            pub msg_id: B64,
            #[skip(getters)]
            pub is_server: bool,
            #[skip(getters)]
            pub is_cancel: bool,
            #[skip]
            __: B30,
        }
    }

    impl Gmac128Signer {
        pub fn build(key: &SigningKey) -> Box<dyn SigningAlgo> {
            let key = Key::<Aes128>::from(*key);
            Box::new(Gmac128Signer {
                gmac: Aes128Gcm::new(&key),
                nonce: None,
                buffer: vec![],
            })
        }

        /// MS-SMB2 3.1.4.1: the nonce is the MessageId, followed by the role and cancel bits.
        ///
        /// The header may be a received one, so any MessageId is accepted here:
        /// a forged one only makes the signature check fail.
        fn make_nonce(header: &Header) -> Gmac128Nonce {
            gmac_nonce::NonceSuffixFlags::new()
                .with_msg_id(header.message_id)
                .with_is_cancel(header.command == Command::Cancel)
                .with_is_server(header.flags.server_to_redir())
                .into_bytes()
        }
    }

    impl super::SigningAlgo for Gmac128Signer {
        fn start(&mut self, header: &Header) {
            // The nonce is derived from the message ID.
            self.nonce = Some(Self::make_nonce(header));
            self.buffer.clear();
        }

        fn update(&mut self, data: &[u8]) {
            // Currently buffered until finalized.
            self.buffer.extend_from_slice(data);
        }

        fn finalize(&mut self) -> Result<u128, CryptoError> {
            let buffer = std::mem::take(&mut self.buffer);
            // Taking the nonce makes sure it is never used for two messages.
            let nonce = self.nonce.take().ok_or(CryptoError::SigningNotStarted)?;

            let mut empty_data: Vec<u8> = vec![];
            let result = self
                .gmac
                .encrypt_inout_detached((&nonce).into(), &buffer, empty_data.as_mut_slice().into())
                .expect("AES-GCM only fails for AAD over 2^36 bytes, far above any SMB message");
            Ok(u128::from_le_bytes(result.into()))
        }

        fn clone_box(&self) -> Box<dyn SigningAlgo> {
            Box::new(self.clone())
        }
    }

    impl std::fmt::Debug for Gmac128Signer {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Gmac128Signer").finish()
        }
    }
}
