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

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(feature = "sign_hmac", feature = "sign_cmac", feature = "sign_gmac"))]
    /// A plain request header: the HMAC and CMAC signers ignore it, and the
    /// GMAC signer takes its nonce from `message_id`, `command` and `flags`.
    fn request_header(command: Command, message_id: u64) -> Header {
        Header {
            credit_charge: 0,
            status: 0,
            command,
            credit_request: 0,
            flags: HeaderFlags::new(),
            next_command: 0,
            message_id,
            tree_id: Some(0),
            async_id: None,
            session_id: 0,
            signature: 0,
        }
    }

    #[cfg(any(feature = "sign_hmac", feature = "sign_cmac", feature = "sign_gmac"))]
    fn sign(algo: &mut dyn SigningAlgo, header: &Header, chunks: &[&[u8]]) -> u128 {
        algo.start(header);
        for chunk in chunks {
            algo.update(chunk);
        }
        algo.finalize().expect("signing was started")
    }

    #[cfg(any(feature = "sign_hmac", feature = "sign_cmac", feature = "sign_gmac"))]
    /// Returns the 16 signature bytes as they go on the wire.
    fn wire(signature: u128) -> [u8; 16] {
        signature.to_le_bytes()
    }

    #[cfg(any(feature = "sign_hmac", feature = "sign_cmac", feature = "sign_gmac"))]
    fn hex16(s: &str) -> [u8; 16] {
        let mut out = [0; 16];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("valid hex");
        }
        out
    }

    /// Every algorithm the build doesn't include is refused with its id; the
    /// included ones build. With the `sign` feature all three build, so the
    /// refusal is exercised in builds with only some `sign_*` features.
    #[test]
    fn test_make_signing_algo_unsupported() {
        for algo in [
            SigningAlgorithmId::HmacSha256,
            SigningAlgorithmId::AesCmac,
            SigningAlgorithmId::AesGmac,
        ] {
            let result = make_signing_algo(algo, &[0; 16]);
            if SIGNING_ALGOS.contains(&algo) {
                assert!(result.is_ok(), "{algo:?}: {result:?}");
            } else {
                assert!(
                    matches!(result, Err(CryptoError::UnsupportedSigningAlgorithm(a)) if a == algo),
                    "{algo:?}: {result:?}"
                );
            }
        }
    }

    #[cfg(feature = "sign_hmac")]
    mod hmac_sha256 {
        use super::*;

        /// RFC 4231 section 4.3 (test case 2): key "Jefe". HMAC pads a key
        /// shorter than the hash block with zeros (RFC 2104 section 2), so the
        /// 16-byte SMB key "Jefe" + 12 zero bytes gives the same MAC.
        const KEY: [u8; 16] = *b"Jefe\0\0\0\0\0\0\0\0\0\0\0\0";
        const DATA: &[u8] = b"what do ya want for nothing?";
        /// The first 16 bytes of RFC 4231's HMAC-SHA-256 result, which is
        /// what SMB uses as the signature (MS-SMB2 3.1.4.1).
        const MAC: &str = "5bdcc146bf60754e6a042426089575c7";

        fn algo() -> Box<dyn SigningAlgo> {
            make_signing_algo(SigningAlgorithmId::HmacSha256, &KEY).unwrap()
        }

        #[test]
        fn test_hmac_sha256_rfc4231() {
            let header = request_header(Command::Logoff, 1);
            assert_eq!(wire(sign(&mut *algo(), &header, &[DATA])), hex16(MAC));
            // Fed in pieces, as the signer gets an IoVec.
            assert_eq!(
                wire(sign(&mut *algo(), &header, &[&DATA[..5], &DATA[5..]])),
                hex16(MAC)
            );
        }

        /// `start` discards whatever was fed before it, including a whole
        /// earlier message.
        #[test]
        fn test_hmac_sha256_start_resets() {
            let header = request_header(Command::Logoff, 1);
            let mut algo = algo();
            algo.update(b"junk fed before start");
            assert_eq!(wire(sign(&mut *algo, &header, &[DATA])), hex16(MAC));
            algo.update(b"junk fed after finalize");
            assert_eq!(wire(sign(&mut *algo, &header, &[DATA])), hex16(MAC));
        }

        /// A second `finalize` without `start` is the MAC of empty input, the
        /// same as a fresh signer gives for no data.
        #[test]
        fn test_hmac_sha256_finalize_twice() {
            let header = request_header(Command::Logoff, 1);
            let mut algo = algo();
            assert_eq!(wire(sign(&mut *algo, &header, &[DATA])), hex16(MAC));
            let second = algo.finalize().unwrap();
            assert_eq!(second, sign(&mut *self::algo(), &header, &[]));
            assert_ne!(wire(second), hex16(MAC));
        }
    }

    #[cfg(feature = "sign_cmac")]
    mod aes_cmac {
        use super::*;

        /// RFC 4493 section 4: the AES-128 key and message, and the MAC of its
        /// first 0, 16, 40 and 64 bytes (Examples 1 to 4).
        const KEY: &str = "2b7e151628aed2a6abf7158809cf4f3c";
        const MESSAGE: [&str; 4] = [
            "6bc1bee22e409f96e93d7e117393172a",
            "ae2d8a571e03ac9c9eb76fac45af8e51",
            "30c81c46a35ce411e5fbc1191a0a52ef",
            "f69f2445df4f9b17ad2b417be66c3710",
        ];
        const EXAMPLES: [(usize, &str); 4] = [
            (0, "bb1d6929e95937287fa37d129b756746"),
            (16, "070a16b46b4d4144f79bdd9dd04a287c"),
            (40, "dfa66747de9ae63030ca32611497c827"),
            (64, "51f0bebf7e3b9d92fc49741779363cfe"),
        ];

        fn message() -> Vec<u8> {
            MESSAGE.iter().flat_map(|block| hex16(block)).collect()
        }

        fn algo() -> Box<dyn SigningAlgo> {
            make_signing_algo(SigningAlgorithmId::AesCmac, &hex16(KEY)).unwrap()
        }

        #[test]
        fn test_aes_cmac_rfc4493() {
            let header = request_header(Command::Logoff, 1);
            let message = message();
            for (len, mac) in EXAMPLES {
                let data = &message[..len];
                assert_eq!(
                    wire(sign(&mut *algo(), &header, &[data])),
                    hex16(mac),
                    "{len} bytes"
                );
                // Fed in pieces that don't line up with the AES blocks.
                let split = len / 3;
                assert_eq!(
                    wire(sign(
                        &mut *algo(),
                        &header,
                        &[&data[..split], &data[split..]]
                    )),
                    hex16(mac),
                    "{len} bytes, split at {split}"
                );
            }
        }

        /// `start` discards whatever was fed before it, including a whole
        /// earlier message, so one signer signs many messages.
        #[test]
        fn test_aes_cmac_start_resets() {
            let header = request_header(Command::Logoff, 1);
            let message = message();
            let mut algo = algo();
            algo.update(b"junk fed before start");
            for (len, mac) in EXAMPLES {
                assert_eq!(
                    wire(sign(&mut *algo, &header, &[&message[..len]])),
                    hex16(mac),
                    "{len} bytes"
                );
                algo.update(b"junk fed after finalize");
            }
        }

        /// A second `finalize` without `start` is the MAC of empty input
        /// (RFC 4493 Example 1).
        #[test]
        fn test_aes_cmac_finalize_twice() {
            let header = request_header(Command::Logoff, 1);
            let (len, mac) = EXAMPLES[3];
            let mut algo = algo();
            assert_eq!(
                wire(sign(&mut *algo, &header, &[&message()[..len]])),
                hex16(mac)
            );
            assert_eq!(wire(algo.finalize().unwrap()), hex16(EXAMPLES[0].1));
        }
    }

    #[cfg(feature = "sign_gmac")]
    mod aes_gmac {
        use super::*;

        const KEY: [u8; 16] = [
            0xAC, 0x36, 0xE9, 0x54, 0x3C, 0xD8, 0x88, 0xF0, 0xA8, 0x41, 0x23, 0xE4, 0x6B, 0xB2,
            0xA0, 0xD7,
        ];
        /// An AES-GMAC signed LOGOFF request (MessageId 9), with its signature
        /// field zeroed as it is signed (MS-SMB2 3.1.4.1), followed by its
        /// 4-byte body. The same message as `session::signer`'s tests (from
        /// 145606a); where it was captured isn't recorded, but its signature
        /// verifies under `KEY`.
        const LOGOFF: [u8; 68] = [
            0xfe, 0x53, 0x4d, 0x42, 0x40, 0x0, 0x1, 0x0, 0x0, 0x0, 0x0, 0x0, 0x2, 0x0, 0x1, 0x0,
            0x18, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x9, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
            0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x53, 0x20, 0xc, 0x21, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
            0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x4, 0x0, 0x0,
            0x0,
        ];
        /// The signature the server sent with it.
        const LOGOFF_MAC: &str = "76234b3c812f51ab8a5cf9fa43d4eb28";
        /// The MAC of the same bytes with the nonce's role bit, cancel bit, or
        /// both set (MS-SMB2 3.1.4.1), from `openssl mac -cipher AES-128-GCM
        /// ... GMAC` with IV 09 00 00 00 00 00 00 00 then 01, 02 or 03 00 00 00.
        const SERVER_MAC: &str = "4eda2dee8ca8691a1bbdac014a978d13";
        const CANCEL_MAC: &str = "0a673ab1ae7de52c7f4ab153906b5f58";
        const SERVER_CANCEL_MAC: &str = "be6fe1627ca977769717df173a0f20fd";

        fn algo() -> Box<dyn SigningAlgo> {
            make_signing_algo(SigningAlgorithmId::AesGmac, &KEY).unwrap()
        }

        fn logoff_header() -> Header {
            request_header(Command::Logoff, 9)
        }

        #[test]
        fn test_aes_gmac_known_answer() {
            assert_eq!(
                wire(sign(&mut *algo(), &logoff_header(), &[&LOGOFF])),
                hex16(LOGOFF_MAC)
            );
            assert_eq!(
                wire(sign(
                    &mut *algo(),
                    &logoff_header(),
                    &[&LOGOFF[..64], &LOGOFF[64..]]
                )),
                hex16(LOGOFF_MAC)
            );
        }

        /// The nonce carries the role bit for a server message and the cancel
        /// bit for SMB2 CANCEL. The signed bytes stay the same here; only the
        /// header given to `start` changes.
        #[test]
        fn test_aes_gmac_nonce_role_and_cancel() {
            let mut response = logoff_header();
            response.flags.set_server_to_redir(true);
            let cancel = request_header(Command::Cancel, 9);
            let mut cancel_response = cancel.clone();
            cancel_response.flags.set_server_to_redir(true);

            for (name, header, mac) in [
                ("response", response, SERVER_MAC),
                ("cancel", cancel, CANCEL_MAC),
                ("cancel response", cancel_response, SERVER_CANCEL_MAC),
            ] {
                assert_eq!(
                    wire(sign(&mut *algo(), &header, &[&LOGOFF])),
                    hex16(mac),
                    "{name}"
                );
            }
        }

        /// Any MessageId makes a nonce, including 0 and u64::MAX, which a
        /// received header may carry (MS-SMB2 2.2.1). Expected values from
        /// `openssl mac` with IV 00..00 00000000 and ff..ff 00000000.
        #[test]
        fn test_aes_gmac_any_message_id() {
            for (message_id, mac) in [
                (0, "88843fd7fdd385563affbd65fca0e91f"),
                (u64::MAX, "63a4a522736eab6831b857865092ab84"),
            ] {
                let header = request_header(Command::Logoff, message_id);
                assert_eq!(
                    wire(sign(&mut *algo(), &header, &[&LOGOFF])),
                    hex16(mac),
                    "MessageId {message_id:#x}"
                );
            }
        }

        /// `start` discards whatever was fed before it, including a whole
        /// earlier message with another nonce.
        #[test]
        fn test_aes_gmac_start_resets() {
            let mut algo = algo();
            algo.update(b"junk fed before start");
            assert_eq!(
                wire(sign(&mut *algo, &logoff_header(), &[&LOGOFF])),
                hex16(LOGOFF_MAC)
            );
            sign(&mut *algo, &request_header(Command::Cancel, 1), &[b"other"]);
            algo.update(b"junk fed after finalize");
            assert_eq!(
                wire(sign(&mut *algo, &logoff_header(), &[&LOGOFF])),
                hex16(LOGOFF_MAC)
            );
        }

        /// GMAC needs the header for its nonce. Finalizing before any `start`,
        /// or a second time after one, fails instead of reusing a nonce.
        #[test]
        fn test_aes_gmac_finalize_without_start() {
            let mut algo = algo();
            algo.update(&LOGOFF);
            assert!(matches!(
                algo.finalize(),
                Err(CryptoError::SigningNotStarted)
            ));

            sign(&mut *algo, &logoff_header(), &[&LOGOFF]);
            assert!(matches!(
                algo.finalize(),
                Err(CryptoError::SigningNotStarted)
            ));

            // The failed finalize left nothing behind for the next message.
            assert_eq!(
                wire(sign(&mut *algo, &logoff_header(), &[&LOGOFF])),
                hex16(LOGOFF_MAC)
            );
        }
    }
}
