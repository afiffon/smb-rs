//! Message encryption/decryption implementation.

use binrw::prelude::*;
use rand::RngCore;
use rand::rngs::OsRng;
use std::io::Cursor;

use crate::crypto;
use smb_msg::{Response, encrypted::*};
use smb_transport::IoVec;

#[derive(Debug)]
pub struct MessageEncryptor {
    algo: Box<dyn crypto::EncryptingAlgo>,
}

impl MessageEncryptor {
    pub fn new(algo: Box<dyn crypto::EncryptingAlgo>) -> MessageEncryptor {
        MessageEncryptor { algo }
    }

    /// Encrypts message in-place.
    pub fn encrypt_message(
        &mut self,
        message: &mut IoVec,
        session_id: u64,
    ) -> crate::Result<EncryptedHeader> {
        // The transform header names the session whose key encrypted the message
        // (MS-SMB2 2.2.41, 3.2.4.1.8); 0 is not a session ID.
        if session_id == 0 {
            return Err(crate::Error::InvalidArgument(
                "session_id 0 is not a session: expected a non-zero session ID".into(),
            ));
        }

        // Serialize message:
        let mut header = EncryptedHeader {
            signature: 0,
            nonce: self.gen_nonce(),
            original_message_size: message.total_size() as u32,
            session_id,
        };

        let consolidated = message.consolidate();

        let result = self
            .algo
            .encrypt(consolidated, &header.aead_bytes(), &header.nonce)?;

        header.signature = result.signature;

        log::debug!("Encrypted message with signature: {:?}", header.signature);

        Ok(header)
    }

    fn gen_nonce(&self) -> [u8; 16] {
        let mut nonce = [0; 16];
        // Generate self.algo.nonce_size() random bytes:
        OsRng.fill_bytes(&mut nonce[..self.algo.nonce_size()]);
        nonce
    }
}

impl Clone for MessageEncryptor {
    fn clone(&self) -> Self {
        MessageEncryptor {
            algo: self.algo.clone_box(),
        }
    }
}

#[derive(Debug)]
pub struct MessageDecryptor {
    algo: Box<dyn crypto::EncryptingAlgo>,
}

impl MessageDecryptor {
    pub fn new(algo: Box<dyn crypto::EncryptingAlgo>) -> MessageDecryptor {
        MessageDecryptor { algo }
    }

    pub fn decrypt_message(
        &mut self,
        msg_in: EncryptedMessage,
    ) -> crate::Result<(Response, Vec<u8>)> {
        // decrypt in-place
        let mut buffer = msg_in.encrypted_message;
        let aead_bytes = msg_in.header.aead_bytes();
        let nonce = msg_in.header.nonce;
        let signature = msg_in.header.signature;
        self.algo
            .decrypt(&mut buffer, &aead_bytes, &nonce, signature)?;

        log::trace!("Decrypted message data bytes: {:x?}", buffer);
        // deserialize
        let result = Response::read(&mut Cursor::new(&buffer))?;

        log::debug!("Decrypted with signature {}", msg_in.header.signature);
        Ok((result, buffer))
    }
}

impl Clone for MessageDecryptor {
    fn clone(&self) -> Self {
        MessageDecryptor {
            algo: self.algo.clone_box(),
        }
    }
}

#[cfg(all(test, feature = "encrypt_aes128gcm"))]
mod tests {
    use super::*;
    use smb_msg::EncryptionCipher;
    use smb_transport::IoVecBuf;

    fn encryptor() -> MessageEncryptor {
        let key = [0x42; 16].into();
        let deriver = crypto::KeyDeriver::new(&key);
        MessageEncryptor::new(
            crypto::make_encrypting_algo(EncryptionCipher::Aes128Gcm, &deriver, b"", b"").unwrap(),
        )
    }

    /// Session ID 0 names no session: an error, not a debug-build panic.
    #[test]
    fn test_encrypt_session_id_zero() {
        let mut message = IoVec::from(vec![IoVecBuf::from(vec![0x4, 0x0, 0x0, 0x0])]);
        let result = encryptor().encrypt_message(&mut message, 0);
        assert!(
            matches!(result, Err(crate::Error::InvalidArgument(_))),
            "{result:?}"
        );
    }
}
