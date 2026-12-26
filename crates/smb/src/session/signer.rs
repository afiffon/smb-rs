//! Message signing implementation.

use binrw::prelude::*;
use std::io::Cursor;

use crate::{Error, SecurityViolation, crypto};
use smb_msg::Header;
use smb_transport::IoVec;

/// A struct for writing and verifying SMB message signatures.
///
/// This struct is NOT thread-safe, use clones for concurrent access.
#[derive(Debug)]
pub struct MessageSigner {
    signing_algo: Box<dyn crypto::SigningAlgo>,
}

impl MessageSigner {
    pub fn new(signing_algo: Box<dyn crypto::SigningAlgo>) -> MessageSigner {
        MessageSigner { signing_algo }
    }

    /// Verifies the signature of a message.
    ///
    /// This function assumes that the provided raw_data contains the plain message header at the beginning of the first buffer.
    pub fn verify_signature(&mut self, header: &mut Header, data: &IoVec) -> crate::Result<()> {
        let calculated_signature = self._calculate_signature(header, data)?;
        if calculated_signature != header.signature {
            return Err(SecurityViolation::InvalidSignature {
                command: header.command,
                message_id: header.message_id,
            }
            .into());
        }
        Ok(())
    }

    /// Signs a message.
    ///
    /// This function assumes that the provided iovec contains the plain message header at the beginning of the first buffer.
    pub fn sign_message(&mut self, header: &mut Header, all_data: &mut IoVec) -> crate::Result<()> {
        header.signature = self._calculate_signature(header, all_data)?;

        // Update raw data to include the signature.
        let header_buffer = all_data
            .first_mut()
            .expect("_calculate_signature checked the header buffer");
        let mut header_writer = Cursor::new(&mut header_buffer[0..Header::STRUCT_SIZE]);
        header.write(&mut header_writer)?;
        Ok(())
    }

    /// Checks that the first buffer of `data` holds the entire SMB2 header.
    fn _check_header_buffer(data: &IoVec) -> crate::Result<()> {
        let provided = data.first().map_or(0, |buf| buf.len());
        if provided < Header::STRUCT_SIZE {
            return Err(Error::BufferTooSmall {
                data_type: "SMB2 header in the first buffer",
                required: Some(Header::STRUCT_SIZE),
                provided,
            });
        }
        Ok(())
    }

    fn _calculate_signature(&mut self, header: &mut Header, data: &IoVec) -> crate::Result<u128> {
        Self::_check_header_buffer(data)?;

        // Write header with signature set to 0.
        let signature_backup = header.signature;
        header.signature = 0;
        let mut header_bytes = Cursor::new([0; Header::STRUCT_SIZE]);
        header.write(&mut header_bytes)?;
        header.signature = signature_backup;

        // Start signing session with the header.
        self.signing_algo.start(header);
        self.signing_algo.update(&header_bytes.into_inner());

        // Skip the header part of the first buffer: it was added above, with signature 0.
        let first_buffer = data
            .first()
            .expect("_check_header_buffer checked it exists");
        self.signing_algo
            .update(&first_buffer[Header::STRUCT_SIZE..]);

        // It is assumed here, too, that the first buffer is the header.
        for buf in data.iter().skip(1) {
            self.signing_algo.update(buf);
        }

        Ok(self.signing_algo.finalize()?)
    }
}

impl Clone for MessageSigner {
    fn clone(&self) -> Self {
        MessageSigner {
            signing_algo: self.signing_algo.clone_box(),
        }
    }
}

#[cfg(all(test, feature = "sign_gmac"))]
mod tests {
    use crate::crypto::make_signing_algo;
    use smb_msg::SigningAlgorithmId;
    use smb_transport::IoVecBuf;

    use super::*;

    const TEST_SIGNING_KEY: [u8; 16] = [
        0xAC, 0x36, 0xE9, 0x54, 0x3C, 0xD8, 0x88, 0xF0, 0xA8, 0x41, 0x23, 0xE4, 0x6B, 0xB2, 0xA0,
        0xD7,
    ];

    /// Some random session logoff request for testing, signed with AES-GMAC.
    const LOGOFF_HEADER: [u8; Header::STRUCT_SIZE] = [
        0xfe, 0x53, 0x4d, 0x42, 0x40, 0x0, 0x1, 0x0, 0x0, 0x0, 0x0, 0x0, 0x2, 0x0, 0x1, 0x0, 0x18,
        0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x9, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
        0x0, 0x0, 0x0, 0x0, 0x0, 0x53, 0x20, 0xc, 0x21, 0x0, 0x0, 0x0, 0x0, 0x76, 0x23, 0x4b, 0x3c,
        0x81, 0x2f, 0x51, 0xab, 0x8a, 0x5c, 0xf9, 0xfa, 0x43, 0xd4, 0xeb, 0x28,
    ];
    const LOGOFF_BODY: [u8; 4] = [0x4, 0x0, 0x0, 0x0];
    const LOGOFF_SIGNATURE: u128 = 0x28ebd443faf95c8aab512f813c4b2376;
    /// Offset of MessageId in the SMB2 header (MS-SMB2 2.2.1).
    const MESSAGE_ID_OFFSET: usize = 24;

    /// The logoff request with its MessageId patched, and the header parsed from it.
    fn logoff_request(message_id: Option<u64>) -> (Header, IoVec) {
        let mut header_data = LOGOFF_HEADER;
        if let Some(message_id) = message_id {
            header_data[MESSAGE_ID_OFFSET..MESSAGE_ID_OFFSET + 8]
                .copy_from_slice(&message_id.to_le_bytes());
        }
        let header = Header::read_le(&mut Cursor::new(&header_data)).unwrap();
        let iovec = IoVec::from(vec![
            IoVecBuf::from(header_data.to_vec()),
            IoVecBuf::from(LOGOFF_BODY.to_vec()),
        ]);
        (header, iovec)
    }

    fn signer(algo: SigningAlgorithmId) -> MessageSigner {
        MessageSigner::new(make_signing_algo(algo, &TEST_SIGNING_KEY).unwrap())
    }

    #[test]
    fn test_calc_signature() {
        let (mut header, iovec) = logoff_request(None);
        let signature = signer(SigningAlgorithmId::AesGmac)
            ._calculate_signature(&mut header, &iovec)
            .unwrap();
        assert_eq!(signature, LOGOFF_SIGNATURE);
    }

    /// A received message may carry any MessageId, including 0 and 0xFFFFFFFFFFFFFFFF
    /// (MS-SMB2 2.2.1). Its signature check fails; it must not panic.
    #[test]
    fn test_gmac_verify_any_message_id() {
        for message_id in [0, u64::MAX] {
            let (mut header, iovec) = logoff_request(Some(message_id));
            let result = signer(SigningAlgorithmId::AesGmac).verify_signature(&mut header, &iovec);
            assert!(
                matches!(
                    result,
                    Err(Error::SecurityViolation(SecurityViolation::InvalidSignature {
                        message_id: id,
                        ..
                    })) if id == message_id
                ),
                "MessageId {message_id:#x}: {result:?}"
            );
        }
    }

    /// One signer may verify many messages, one after another.
    #[test]
    #[cfg(all(feature = "sign_cmac", feature = "sign_hmac"))]
    fn test_signer_reuse() {
        for algo in [
            SigningAlgorithmId::AesGmac,
            SigningAlgorithmId::AesCmac,
            SigningAlgorithmId::HmacSha256,
        ] {
            let mut signer = signer(algo);
            let (mut header, iovec) = logoff_request(None);
            let first = signer._calculate_signature(&mut header, &iovec).unwrap();
            let second = signer._calculate_signature(&mut header, &iovec).unwrap();
            assert_eq!(first, second, "{algo:?}");
        }
    }

    /// GMAC needs the header for its nonce: finalizing without starting fails.
    #[test]
    fn test_gmac_finalize_without_start() {
        let mut algo = make_signing_algo(SigningAlgorithmId::AesGmac, &TEST_SIGNING_KEY).unwrap();
        algo.update(&LOGOFF_BODY);
        assert!(matches!(
            algo.finalize(),
            Err(crypto::CryptoError::SigningNotStarted)
        ));
    }

    /// A caller-supplied IoVec without a whole header in its first buffer is an
    /// error, not a panic.
    #[test]
    fn test_short_header_buffer() {
        use smb_msg::SigningAlgorithmId;
        use smb_transport::IoVecBuf;

        let header_data = vec![
            0xfeu8, 0x53, 0x4d, 0x42, 0x40, 0x0, 0x1, 0x0, 0x0, 0x0, 0x0, 0x0, 0x2, 0x0, 0x1, 0x0,
            0x18, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x9, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
            0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x53, 0x20, 0xc, 0x21, 0x0, 0x0, 0x0, 0x0, 0x76,
            0x23, 0x4b, 0x3c, 0x81, 0x2f, 0x51, 0xab, 0x8a, 0x5c, 0xf9, 0xfa, 0x43, 0xd4, 0xeb,
            0x28,
        ];
        let header = Header::read_le(&mut Cursor::new(&header_data)).unwrap();
        let mut signer = MessageSigner::new(
            make_signing_algo(SigningAlgorithmId::AesGmac, &TEST_SIGNING_KEY).unwrap(),
        );

        for (name, first_buffer_len) in [("empty IoVec", None), ("10-byte buffer", Some(10))] {
            let mut iovec = match first_buffer_len {
                None => IoVec::default(),
                Some(len) => IoVec::from(vec![IoVecBuf::from(header_data[..len].to_vec())]),
            };
            let provided = first_buffer_len.unwrap_or(0);
            for result in [
                signer.sign_message(&mut header.clone(), &mut iovec),
                signer.verify_signature(&mut header.clone(), &iovec),
            ] {
                assert!(
                    matches!(
                        result,
                        Err(Error::BufferTooSmall {
                            required: Some(Header::STRUCT_SIZE),
                            provided: p,
                            ..
                        }) if p == provided
                    ),
                    "{name}: {result:?}"
                );
            }
        }

        // The whole captured message still signs, and the signature lands in the header.
        let mut iovec = IoVec::from(vec![
            IoVecBuf::from(header_data.clone()),
            IoVecBuf::from(vec![0x4, 0x0, 0x0, 0x0]),
        ]);
        let mut sign_header = header.clone();
        signer.sign_message(&mut sign_header, &mut iovec).unwrap();
        assert_eq!(sign_header.signature, 0x28ebd443faf95c8aab512f813c4b2376);
        assert_eq!(&iovec.first().unwrap()[..], &header_data[..]);
    }
}
