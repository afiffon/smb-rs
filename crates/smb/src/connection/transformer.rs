use crate::session::{SessionAndChannel, SessionInfo};
use crate::sync_helpers::*;
use crate::{SecurityViolation, compression::*, msg_handler::*};
use binrw::prelude::*;
use maybe_async::*;
use smb_msg::*;
use smb_transport::IoVec;
use std::{collections::HashMap, io::Cursor, sync::Arc};

use super::connection_info::ConnectionInfo;

/// The [`Transformer`] structure is responsible for transforming messages to and from bytes,
/// send over NetBios TCP connection.
///
/// See [`Transformer::transform_outgoing`] and [`Transformer::transform_incoming`] for transformation functions.
#[derive(Default)]
pub struct Transformer {
    /// Sessions opened from this connection.
    // This structure is performance-critical, so it uses RwLock to allow concurrent reads.
    // Writes are only done when a session is started or ended - which is *very* rare in high-performance scenarios.
    sessions: RwLock<HashMap<u64, Arc<RwLock<SessionAndChannel>>>>,

    config: RwLock<TransformerConfig>,
}

#[derive(Default, Debug)]
struct TransformerConfig {
    /// Compressors for this connection.
    compress: Option<(Compressor, Decompressor)>,

    negotiated: bool,
}

#[maybe_async(AFIT)]
impl Transformer {
    /// Notifies that the connection negotiation has been completed,
    /// with the given [`ConnectionInfo`].
    pub async fn negotiated(&self, neg_info: &ConnectionInfo) -> crate::Result<()> {
        {
            let config = self.config.read().await?;
            if config.negotiated {
                return Err(crate::Error::InvalidState(
                    "Connection is already negotiated!".into(),
                ));
            }
        }

        let mut config = self.config.write().await?;
        if neg_info.dialect.supports_compression() && neg_info.config.compression {
            let compress = neg_info
                .negotiation
                .compression
                .as_ref()
                .map(|c| (Compressor::new(c), Decompressor::new(c)));
            config.compress = compress;
        }

        config.negotiated = true;

        Ok(())
    }

    /// Notifies that a session has started.
    ///
    /// Fails if another ready session has the same ID. The ID comes from the server, and
    /// taking it over would leave that session without its keys.
    pub async fn session_started(
        &self,
        session: &Arc<RwLock<SessionAndChannel>>,
    ) -> crate::Result<()> {
        let rconfig = self.config.read().await?;
        if !rconfig.negotiated {
            return Err(crate::Error::InvalidState(
                "Connection is not negotiated yet!".to_string(),
            ));
        }

        let session_id = { session.read().await?.session_id };
        let mut sessions = self.sessions.write().await?;
        if let Some(existing) = sessions.get(&session_id)
            && !Arc::ptr_eq(existing, session)
            && existing.read().await?.session.read().await?.is_ready()
        {
            return Err(crate::Error::InvalidState(format!(
                "Session {session_id} already exists on this connection!",
            )));
        }
        sessions.insert(session_id, session.clone());
        drop(sessions);

        log::trace!(
            "Session {} started and inserted to worker {:p}.",
            session_id,
            self
        );

        Ok(())
    }

    /// Notifies that a session has ended.
    pub async fn session_ended(
        &self,
        session: &Arc<RwLock<SessionAndChannel>>,
    ) -> crate::Result<()> {
        let session_id = { session.read().await?.session_id };
        let mut sessions = self.sessions.write().await?;
        if !sessions
            .get(&session_id)
            .is_some_and(|existing| Arc::ptr_eq(existing, session))
        {
            return Err(crate::Error::InvalidState(format!(
                "Session {session_id} not found!",
            )));
        }
        sessions.remove(&session_id);
        drop(sessions);

        log::trace!(
            "Session {} ended and removed from worker {:p}.",
            session_id,
            self
        );

        Ok(())
    }

    /// (Internal)
    ///
    /// Locates the current channel per the provded session ID,
    /// and invokes the provided closure with the channel information.
    ///
    /// Note: this function WILL deadlock if any lock attempt is performed within the closure on `self.sessions`.
    #[maybe_async]
    #[inline]
    async fn _with_channel<F, R>(&self, session_id: u64, f: F) -> crate::Result<R>
    where
        F: FnOnce(&SessionAndChannel) -> crate::Result<R>,
    {
        let sessions = self.sessions.read().await?;
        let session = sessions
            .get(&session_id)
            .ok_or(crate::Error::InvalidState(format!(
                "Session {session_id} not found!",
            )))?;
        let session = session.read().await?;
        f(&session)
    }

    /// (Internal)
    ///
    /// Locates the current session per the provided session ID,
    /// and invokes the provided closure with the session information.
    ///
    /// Note: this function WILL deadlock if any lock attempt is performed within the closure on `self.sessions`.
    #[maybe_async]
    #[inline]
    async fn _with_session<F, R>(&self, session_id: u64, f: F) -> crate::Result<R>
    where
        F: FnOnce(&SessionInfo) -> crate::Result<R>,
    {
        let sessions = self.sessions.read().await?;
        let session = sessions
            .get(&session_id)
            .ok_or(crate::Error::InvalidState(format!(
                "Session {session_id} not found!",
            )))?;
        let session = session.read().await?;
        let session_info = session.session.read().await?;
        f(&session_info)
    }

    /// Transforms an outgoing message to a raw SMB message.
    pub async fn transform_outgoing(&self, mut msg: OutgoingMessage) -> crate::Result<IoVec> {
        let should_encrypt = msg.encrypt;
        // Encryption supersedes signing: MS-SMB2 3.2.4.1.1 signs only a message that
        // isn't encrypted, and the encryption protects the whole message (3.2.4.1.8).
        if should_encrypt {
            msg.message.header.flags.set_signed(false);
        }
        let should_sign = msg.message.header.flags.signed();
        let session_id = msg.message.header.session_id;

        let mut outgoing_data = IoVec::default();
        // Plain header + content
        {
            let buffer = outgoing_data.add_owned(Vec::with_capacity(Header::STRUCT_SIZE));
            msg.message.write(&mut Cursor::new(buffer))?;
        }
        // Additional data, if any
        if let Some(additional_data) = msg.additional_data.take()
            && !additional_data.is_empty()
        {
            outgoing_data.add_shared(additional_data);
        }

        // 1. Sign
        if should_sign {
            let mut signer = self
                ._with_channel(session_id, |session| {
                    let channel_info =
                        session
                            .channel
                            .as_ref()
                            .ok_or(crate::Error::TranformFailed(TransformError {
                                outgoing: true,
                                phase: TransformPhase::SignVerify,
                                session_id: Some(session_id),
                                why: "Message is required to be signed, but no channel is set up!",
                                msg_id: Some(msg.message.header.message_id),
                            }))?;

                    Ok(channel_info.signer()?.clone())
                })
                .await?;

            signer.sign_message(&mut msg.message.header, &mut outgoing_data)?;

            log::debug!(
                "Message #{} signed (signature={}).",
                msg.message.header.message_id,
                msg.message.header.signature
            );
        };

        // 2. Compress
        const COMPRESSION_THRESHOLD: usize = 1024;
        outgoing_data = {
            if msg.compress && outgoing_data.total_size() > COMPRESSION_THRESHOLD {
                let rconfig = self.config.read().await?;
                if let Some(compress) = &rconfig.compress {
                    // Build a vector of the entire data. In the future, this may be optimized to avoid copying.
                    // currently, there's not chained compression, and copy will occur anyway.
                    let compressed = compress.0.compress(outgoing_data.consolidate())?;

                    let mut compressed_result = IoVec::default();
                    let write_compressed =
                        compressed_result.add_owned(Vec::with_capacity(compressed.total_size()));
                    compressed.write(&mut Cursor::new(write_compressed))?;
                    compressed_result
                } else {
                    outgoing_data
                }
            } else {
                outgoing_data
            }
        };

        // 3. Encrypt
        if should_encrypt {
            let mut encryptor = self
                ._with_session(session_id, |session| {
                    let encryptor = session.encryptor()?.ok_or(crate::Error::TranformFailed(
                        TransformError {
                            outgoing: true,
                            phase: TransformPhase::EncryptDecrypt,
                            session_id: Some(session_id),
                            why: "Message is required to be encrypted, but no encryptor is set up!",
                            msg_id: Some(msg.message.header.message_id),
                        },
                    ))?;
                    Ok(encryptor.clone())
                })
                .await?;

            let encrypted_header = encryptor.encrypt_message(&mut outgoing_data, session_id)?;

            let write_encryption_header =
                outgoing_data.insert_owned(0, Vec::with_capacity(EncryptedHeader::STRUCTURE_SIZE));

            encrypted_header.write(&mut Cursor::new(write_encryption_header))?;
        }

        Ok(outgoing_data)
    }

    /// Transforms an incoming message buffer to an [`IncomingMessage`].
    pub async fn transform_incoming(&self, data: Vec<u8>) -> crate::Result<IncomingMessage> {
        let message = Response::try_from(data.as_ref())?;

        let mut form = MessageForm::default();

        // 3. Decrypt. MS-SMB2 3.2.5.1.1.1 requires a disconnect when any step fails; the
        // worker drops the connection on the `SecurityViolation`s returned here.
        let mut transform_session_id = None;
        let (message, raw) = if let Response::Encrypted(encrypted_message) = message {
            let session_id = encrypted_message.header.session_id;
            transform_session_id = Some(session_id);
            if !self.sessions.read().await?.contains_key(&session_id) {
                return Err(SecurityViolation::UnknownEncryptedSession { session_id }.into());
            }

            let mut decryptor = self
                ._with_session(session_id, |session| {
                    let decryptor = session.decryptor()?.ok_or(crate::Error::TranformFailed(
                        TransformError {
                            outgoing: false,
                            phase: TransformPhase::EncryptDecrypt,
                            session_id: Some(session_id),
                            why: "Message is required to be encrypted, but no decryptor is set up!",
                            msg_id: None,
                        },
                    ))?;
                    Ok(decryptor.clone())
                })
                .await?;
            form.encrypted = true;
            decryptor.decrypt_message(encrypted_message).map_err(|e| {
                log::error!("Failed to decrypt a message for session {session_id:#x}: {e}");
                SecurityViolation::DecryptionFailed { session_id }
            })?
        } else {
            (message, data)
        };

        // 2. Decompress
        // A decrypted message may be compressed, but not encrypted again (MS-SMB2 3.2.5.1.1).
        // The decompressor only accepts a plain message as its output.
        let (mut message, raw) = match message {
            Response::Plain(message) => (message, raw),
            Response::Compressed(compressed_message) => {
                let rconfig = self.config.read().await?;
                form.compressed = true;
                match &rconfig.compress {
                    Some(compress) => compress.1.decompress(&compressed_message)?,
                    None => {
                        return Err(crate::Error::TranformFailed(TransformError {
                            outgoing: false,
                            phase: TransformPhase::CompressDecompress,
                            session_id: None,
                            why: "Compression is requested, but no decompressor is set up!",
                            msg_id: None,
                        }));
                    }
                }
            }
            // Only reachable after decryption: an encrypted message was decrypted above.
            Response::Encrypted(encrypted_message) => {
                return Err(crate::Error::TranformFailed(TransformError {
                    outgoing: false,
                    phase: TransformPhase::EncryptDecrypt,
                    session_id: Some(encrypted_message.header.session_id),
                    why: "Decrypted message is itself an encrypted message!",
                    msg_id: None,
                }));
            }
        };

        // MS-SMB2 3.2.5.1.1.1: after decrypting (and decompressing), the message must belong
        // to the session whose keys decrypted it. Responses are not parsed as compounds,
        // so this is the single-message rule.
        if let Some(outer) = transform_session_id
            && message.header.session_id != outer
        {
            return Err(SecurityViolation::EncryptedSessionIdMismatch {
                outer,
                inner: message.header.session_id,
            }
            .into());
        }

        let iovec = IoVec::from(raw);
        // A bad signature is a `SecurityViolation` that names the message, for the worker
        // to act on. Other failures return TranformFailed with the message id, which
        // notifies the task that was waiting for this message.
        match self
            .verify_plain_incoming(&mut message, &iovec, &mut form)
            .await
        {
            Ok(_) => {}
            Err(e @ crate::Error::SecurityViolation(_)) => return Err(e),
            Err(e) => {
                log::error!("Failed to verify incoming message: {e:?}",);
                return Err(crate::Error::TranformFailed(TransformError {
                    outgoing: false,
                    phase: TransformPhase::SignVerify,
                    session_id: Some(message.header.session_id),
                    why: "Failed to verify incoming message!",
                    msg_id: Some(message.header.message_id),
                }));
            }
        };

        Ok(IncomingMessage::new(message, iovec, form))
    }

    /// (Internal)
    ///
    /// A helper method to verify the incoming message.
    /// This method is used to verify the signature of the incoming message,
    /// if such verification is required.
    #[maybe_async]
    async fn verify_plain_incoming(
        &self,
        message: &mut PlainResponse,
        raw: &IoVec,
        form: &mut MessageForm,
    ) -> crate::Result<()> {
        // Check if signing check is required.
        if form.encrypted
            || message.header.message_id == UNSOLICITED_MESSAGE_ID
            || message.header.status == Status::Pending as u32
            || !(message.header.flags.signed() || self.is_message_signed_ksmbd(message).await)
        {
            return Ok(());
        }

        // A successful SESSION_SETUP response is signed with keys that may depend on its own
        // token (Kerberos: the AP-REP carries the subkey), so it can't be verified here. It
        // is passed on with `form.signed` unset, and `SessionSetup::complete_setup`, the only
        // code that accepts such a response, verifies it once it has the keys.
        if message.header.command == Command::SessionSetup
            && message.header.status == Status::Success as u32
        {
            return Ok(());
        }

        // Verify signature (if required, according to the spec)
        let session_id = message.header.session_id;
        let mut signer = self
            ._with_channel(session_id, |session| {
                let channel_info = session
                    .channel
                    .as_ref()
                    .ok_or(crate::Error::TranformFailed(TransformError {
                        outgoing: false,
                        phase: TransformPhase::SignVerify,
                        session_id: Some(session_id),
                        why: "Message is required to be signed, but no channel is set up!",
                        msg_id: Some(message.header.message_id),
                    }))?;

                Ok(channel_info.signer()?.clone())
            })
            .await?;

        signer.verify_signature(&mut message.header, raw)?;
        log::debug!(
            "Message #{} verified (signature={}).",
            message.header.message_id,
            message.header.signature
        );
        form.signed = true;
        Ok(())
    }

    /// (Internal)
    ///
    /// ksmbd multichannel setup compatibility check.
    ///
    // ksmbd has a subtle, but irritating bug, where it does not set the "signed" flag
    // for responses during multi channel session setups. To resolve this, we check if the
    // current channel is defined as "binding-only" channel. The feature `ksmbd-multichannel-compat`
    // must also be enabled, or else this code will not be compiled.
    // This behavior is actually against the spec - MS-SMB2 3.2.4.1.1:
    // > "If the client signs the request, it MUST set the SMB2_FLAGS_SIGNED bit in the Flags field of the SMB2 header."
    #[maybe_async]
    async fn is_message_signed_ksmbd(&self, _message: &PlainResponse) -> bool {
        #[cfg(feature = "ksmbd-multichannel-compat")]
        {
            if _message.header.command != Command::SessionSetup || _message.header.signature == 0 {
                return false;
            }

            let session_id = _message.header.session_id;
            let is_binding = self
                ._with_channel(session_id, |session| {
                    let channel_info = session.channel.as_ref().ok_or(crate::Error::Other(
                        "Get channel info for ksmbd sign test failed",
                    ))?;

                    Ok(channel_info.is_binding())
                })
                .await;

            return matches!(is_binding, Ok(true));
        }

        #[cfg(not(feature = "ksmbd-multichannel-compat"))]
        return false;
    }
}

/// An error that can occur during the transformation of messages.
#[derive(Debug)]
pub struct TransformError {
    /// If true, the error occurred while transforming an outgoing message.
    /// If false, it occurred while transforming an incoming message.
    pub outgoing: bool,
    pub phase: TransformPhase,
    pub session_id: Option<u64>,
    pub why: &'static str,
    /// If a message ID is available, it will be set here,
    /// for error-handling purposes.
    pub msg_id: Option<u64>,
}

impl std::fmt::Display for TransformError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.outgoing {
            write!(
                f,
                "Failed to transform outgoing message: {:?} (session_id: {:?}) - {}",
                self.phase, self.session_id, self.why
            )
        } else {
            write!(
                f,
                "Failed to transform incoming message: {:?} (session_id: {:?}) - {}",
                self.phase, self.session_id, self.why
            )
        }
    }
}

/// The phase of the transformation process.
#[derive(Debug)]
pub enum TransformPhase {
    /// Initial to/from bytes.
    EncodeDecode,
    /// Signature calculation and verification.
    SignVerify,
    /// Compression and decompression.
    CompressDecompress,
    /// Encryption and decryption.
    EncryptDecrypt,
}

#[cfg(test)]
pub(crate) mod tests {
    //! Incoming checks of [`Transformer`], and fixtures for tests that need a ready session.
    use super::{Transformer, TransformerConfig};
    use crate::{
        compression::{
            CompressionError, Compressor, Decompressor, tests::captured_chained_read_response,
        },
        connection::{
            ConnectionConfig, SigningMode,
            connection_info::{ConnectionInfo, tests::conn_info_for_test},
            preauth_hash::PreauthHashState,
        },
        crypto::{KeyToDerive, kbkdf_hmacsha256, make_encrypting_algo},
        dialects::DialectImpl,
        session::{ChannelInfo, MessageEncryptor, SessionAndChannel, SessionInfo},
        sync_helpers::RwLock,
    };
    use binrw::prelude::*;
    use smb_msg::*;
    use smb_transport::IoVec;
    use std::{io::Cursor, sync::Arc};

    /// The session key of every session built by [`ready_session`].
    const SESSION_KEY: KeyToDerive = [0x11; 16];

    /// A negotiated SMB 3.0.2 connection, whose server doesn't require signing, with the
    /// given signing mode. SMB 3.0.2 encrypts with AES-128-CCM and needs no preauth hash.
    pub(crate) fn conn_info(signing_mode: SigningMode) -> ConnectionInfo {
        let mut info = conn_info_for_test(ConnectionConfig {
            signing_mode,
            ..Default::default()
        });
        info.negotiation.dialect_rev = Dialect::Smb0302;
        info.dialect = DialectImpl::new(Dialect::Smb0302);
        info.preauth_hash = PreauthHashState::unsupported();
        info
    }

    /// A session that completed setup with `flags`, keyed with [`SESSION_KEY`].
    pub(crate) fn ready_session(
        session_id: u64,
        flags: SessionFlags,
        info: &ConnectionInfo,
    ) -> Arc<RwLock<SessionAndChannel>> {
        let mut session = SessionInfo::new(session_id);
        session
            .setup(&SESSION_KEY, &SESSION_KEY, &None, info)
            .unwrap();
        session.ready(flags, info).unwrap();
        Arc::new(RwLock::new(SessionAndChannel::new(
            session_id,
            Arc::new(RwLock::new(session)),
        )))
    }

    /// A signed [`ready_session`] with its channel, so the transformer can verify the
    /// signatures of its messages.
    #[cfg_attr(not(feature = "sign_cmac"), allow(dead_code))]
    pub(crate) fn signing_session(
        session_id: u64,
        info: &ConnectionInfo,
    ) -> Arc<RwLock<SessionAndChannel>> {
        session_with_channel(session_id, SessionFlags::new(), info)
    }

    /// A [`ready_session`] with `flags` and its channel, so the transformer can sign and
    /// verify its messages.
    #[cfg_attr(not(feature = "sign_cmac"), allow(dead_code))]
    pub(crate) fn session_with_channel(
        session_id: u64,
        flags: SessionFlags,
        info: &ConnectionInfo,
    ) -> Arc<RwLock<SessionAndChannel>> {
        let mut session = SessionInfo::new(session_id);
        session
            .setup(&SESSION_KEY, &SESSION_KEY, &None, info)
            .unwrap();
        session.ready(flags, info).unwrap();
        let mut session = SessionAndChannel::new(session_id, Arc::new(RwLock::new(session)));
        session.set_channel(ChannelInfo::new(1, &SESSION_KEY, &None, info).unwrap());
        Arc::new(RwLock::new(session))
    }

    /// Encrypts the SMB2 message `plain` as the server of a [`ready_session`] would, with a
    /// transform header for `session_id`. Returns the message without its transport header.
    #[cfg_attr(not(feature = "encrypt_aes128ccm"), allow(dead_code))]
    pub(crate) fn server_encrypt(
        info: &ConnectionInfo,
        session_id: u64,
        plain: Vec<u8>,
    ) -> Vec<u8> {
        // MS-SMB2 3.2.5.3.1: Session.DecryptionKey for SMB 3.0.x.
        let key = kbkdf_hmacsha256::<aes::Aes128>(
            &SESSION_KEY,
            info.dialect.s2c_encrypt_key_derive_label(),
            b"ServerOut\x00",
        )
        .unwrap();
        let algo = make_encrypting_algo(EncryptionCipher::Aes128Ccm, &key).unwrap();
        let mut payload = IoVec::from(plain);
        let header = MessageEncryptor::new(algo)
            .encrypt_message(&mut payload, session_id)
            .unwrap();
        let mut message = Vec::new();
        header.write(&mut Cursor::new(&mut message)).unwrap();
        message.extend_from_slice(payload.consolidate());
        message
    }

    /// A transformer of a negotiated connection with these sessions.
    #[cfg_attr(not(feature = "encrypt_aes128ccm"), allow(dead_code))]
    #[maybe_async::maybe_async]
    pub(crate) async fn transformer_with(
        info: &ConnectionInfo,
        sessions: &[&Arc<RwLock<SessionAndChannel>>],
    ) -> Transformer {
        let transformer = Transformer::default();
        transformer.negotiated(info).await.unwrap();
        for session in sessions {
            transformer.session_started(session).await.unwrap();
        }
        transformer
    }

    /// Whether `session_id` is still registered with the transformer.
    #[maybe_async::maybe_async]
    pub(crate) async fn has_session(transformer: &Transformer, session_id: u64) -> bool {
        transformer
            .sessions
            .read()
            .await
            .unwrap()
            .contains_key(&session_id)
    }

    /// MS-SMB2 3.2.4.1.1 signs only a message that isn't encrypted: a message marked both
    /// signed and encrypted is sent encrypted, and its inner header has `SIGNED` clear and
    /// no signature. The transformer used to refuse it.
    #[cfg(feature = "encrypt_aes128ccm")]
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn encryption_supersedes_signing() {
        use crate::msg_handler::OutgoingMessage;
        use smb_msg::EncryptedMessage;
        const SESSION: u64 = 0x11;
        let info = conn_info(SigningMode::Required);
        let session = ready_session(SESSION, SessionFlags::new().with_encrypt_data(true), &info);
        let transformer = transformer_with(&info, &[&session]).await;
        let mut request =
            OutgoingMessage::new(smb_msg::EchoRequest::default().into()).with_encrypt(true);
        request.message.header.session_id = SESSION;
        request.message.header.message_id = 1;
        request.message.header.flags.set_signed(true);

        let mut raw = transformer.transform_outgoing(request).await.unwrap();
        let encrypted = EncryptedMessage::read_le(&mut Cursor::new(raw.consolidate())).unwrap();
        // MS-SMB2 3.2.5.3.1: Session.EncryptionKey for SMB 3.0.x.
        let key = kbkdf_hmacsha256::<aes::Aes128>(
            &SESSION_KEY,
            info.dialect.c2s_encrypt_key_derive_label(),
            b"ServerIn \x00",
        )
        .unwrap();
        let mut plain = encrypted.encrypted_message;
        make_encrypting_algo(EncryptionCipher::Aes128Ccm, &key)
            .unwrap()
            .decrypt(
                &mut plain,
                &encrypted.header.aead_bytes(),
                &encrypted.header.nonce,
                encrypted.header.signature,
            )
            .unwrap();
        assert_eq!(&plain[..4], b"\xfeSMB", "not a plain SMB2 message inside");
        const SIGNED: u32 = 8;
        let flags = u32::from_le_bytes(plain[16..20].try_into().unwrap());
        assert_eq!(flags & SIGNED, 0, "signed: flags {flags:#x}");
        assert_eq!(&plain[48..64], &[0; 16], "has a signature");
    }

    /// MS-SMB2 3.2.5.1.1.1: an encrypted message must name a session of this connection,
    /// decrypt with its keys, and carry the same session ID inside.
    #[cfg(feature = "encrypt_aes128ccm")]
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn encrypted_message_session_checks() {
        use crate::{
            Error, SecurityViolation,
            connection::worker::tests::{echo, message},
        };
        const SESSION: u64 = 0x10;
        const OTHER: u64 = 0x20;
        let info = conn_info(SigningMode::Enabled);
        let session = ready_session(SESSION, SessionFlags::new().with_encrypt_data(true), &info);
        let transformer = transformer_with(&info, &[&session]).await;
        let echo = |session_id| message(&echo(7, session_id));
        let tampered = {
            let mut message = server_encrypt(&info, SESSION, echo(SESSION));
            *message.last_mut().unwrap() ^= 1;
            message
        };

        #[rustfmt::skip]
        let cases: [(&str, Vec<u8>, Result<(), SecurityViolation>); 4] = [
            ("matching session IDs", server_encrypt(&info, SESSION, echo(SESSION)), Ok(())),
            ("unknown session", server_encrypt(&info, OTHER, echo(OTHER)),
                Err(SecurityViolation::UnknownEncryptedSession { session_id: OTHER })),
            ("inner session ID differs", server_encrypt(&info, SESSION, echo(OTHER)),
                Err(SecurityViolation::EncryptedSessionIdMismatch { outer: SESSION, inner: OTHER })),
            ("fails to decrypt", tampered,
                Err(SecurityViolation::DecryptionFailed { session_id: SESSION })),
        ];
        for (name, message, expected) in cases {
            let result = transformer.transform_incoming(message).await;
            match (result, expected) {
                (Ok(incoming), Ok(())) => {
                    assert!(incoming.form.encrypted, "{name}");
                    assert_eq!(incoming.message.header.session_id, SESSION, "{name}");
                }
                (Err(Error::SecurityViolation(actual)), Err(expected)) => {
                    assert_eq!(actual, expected, "{name}");
                    // MS-SMB2 3.2.5.1.1.1 cases disconnect whatever the features.
                    assert!(actual.should_disconnect(), "{name}");
                }
                (result, expected) => panic!("{name}: got {result:?}, expected {expected:?}"),
            }
        }
    }

    /// A compressed message whose decompressed bytes are another compressed message
    /// must be rejected with an error, not a panic.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn test_incoming_nested_compressed_message_is_error() {
        let caps = CompressionCapabilities {
            flags: CompressionCapsFlags::new().with_chained(true),
            compression_algorithms: vec![CompressionAlgorithm::None],
        };
        let transformer = Transformer {
            config: RwLock::new(TransformerConfig {
                compress: Some((Compressor::new(&caps), Decompressor::new(&caps))),
                negotiated: true,
            }),
            ..Default::default()
        };

        let mut inner = Cursor::new(Vec::new());
        captured_chained_read_response().write(&mut inner).unwrap();
        let inner = inner.into_inner();
        assert_eq!(&inner[..4], b"\xfcSMB");

        // The outer message decompresses (algorithm None) to the inner compressed message.
        let outer = CompressedMessage::Chained(CompressedChainedMessage {
            original_size: inner.len() as u32,
            items: vec![CompressedChainedItem {
                compression_algorithm: CompressionAlgorithm::None,
                flags: 0,
                original_size: None,
                payload_data: inner,
            }],
        });
        let mut outer_bytes = Cursor::new(Vec::new());
        outer.write(&mut outer_bytes).unwrap();

        let result = transformer
            .transform_incoming(outer_bytes.into_inner())
            .await;
        assert!(
            matches!(
                result,
                Err(crate::Error::CompressionError(
                    CompressionError::InvalidDecompressedMessage
                ))
            ),
            "{result:?}"
        );
    }
}
