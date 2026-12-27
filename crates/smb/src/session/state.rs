//! Session information and state

use std::sync::Arc;

use aes::{Aes128, Aes256};
use crypto_common::Key;

use crate::dialects::DialectImpl;
use crate::{SecurityPolicyError, connection::SigningMode};

use crate::connection::connection_info::ConnectionInfo;
use crate::connection::preauth_hash::PreauthHashValue;
use crate::crypto::{
    CryptoError, DerivableKey, KeyToDerive, kbkdf_hmacsha256, make_encrypting_algo,
    make_signing_algo,
};
use smb_msg::{Dialect, EncryptionCipher, SessionFlags, SigningAlgorithmId};

use super::{MessageDecryptor, MessageEncryptor, MessageSigner};

#[derive(Debug)]
struct SessionAlgos {
    encryptor: Option<MessageEncryptor>,
    decryptor: Option<MessageDecryptor>,
}

impl SessionAlgos {
    /// Whether the session has both halves of encryption: an encryptor and a decryptor.
    fn can_encrypt(&self) -> bool {
        self.encryptor.is_some() && self.decryptor.is_some()
    }
}

#[derive(Clone)]
struct ChannelAlgos {
    signer: MessageSigner,
}

/// A factory for creating session and channel algorithms.
///
/// See [`SessionAlgos::new_session`] and [`SessionAlgos::new_channel`].
struct SessionAlgosFactory;
impl SessionAlgosFactory {
    const NO_PREAUTH_HASH_DERIVE_SIGN_CTX: &'static [u8] = b"SmbSign\x00";
    const NO_PREAUTH_HASH_DERIVE_ENCRYPT_S2C_CTX: &'static [u8] = b"ServerOut\x00";
    const NO_PREAUTH_HASH_DERIVE_ENCRYPT_C2S_CTX: &'static [u8] = b"ServerIn \x00";

    pub fn new_session(
        session_key: &KeyToDerive,
        full_session_key: &[u8],
        preauth_hash: &Option<PreauthHashValue>,
        info: &ConnectionInfo,
    ) -> crate::Result<SessionAlgos> {
        if (info.negotiation.dialect_rev == Dialect::Smb0311) != preauth_hash.is_some() {
            return Err(crate::Error::InvalidMessage(
                "Preauth hash must be present for SMB3.1.1, and not present for SMB3.0.2 or older revisions."
                    .to_string(),
            ));
        }

        if cfg!(feature = "__debug-dump-keys") {
            log::debug!(
                "Building session algorithms for dialect {:?} with session key {:02x?} and preauth hash {:02x?}",
                info.negotiation.dialect_rev,
                session_key,
                preauth_hash.as_ref().map(|h| h.as_ref())
            );
        }

        if info.negotiation.dialect_rev.is_smb3() {
            Self::smb3xx_make_ciphers(session_key, full_session_key, preauth_hash, info)
        } else {
            Ok(SessionAlgos {
                encryptor: None,
                decryptor: None,
            })
        }
    }

    pub fn new_channel(
        channel_session_key: &KeyToDerive,
        preauth_hash: &Option<PreauthHashValue>,
        info: &ConnectionInfo,
    ) -> crate::Result<ChannelAlgos> {
        let deriver = KeyDeriver::new(channel_session_key);
        let signer = if info.negotiation.dialect_rev.is_smb3() {
            Self::smb3xx_make_signer(
                &deriver,
                info.signing_algorithm(),
                &info.dialect,
                preauth_hash,
            )?
        } else {
            Self::smb2_make_signer(channel_session_key, info)?
        };

        Ok(ChannelAlgos { signer })
    }

    fn smb2_make_signer(
        session_key: &KeyToDerive,
        info: &ConnectionInfo,
    ) -> Result<MessageSigner, CryptoError> {
        debug_assert!(info.negotiation.dialect_rev < Dialect::Smb030);
        Ok(MessageSigner::new(make_signing_algo(
            SigningAlgorithmId::HmacSha256,
            session_key,
        )?))
    }

    fn smb3xx_make_ciphers(
        session_key: &KeyToDerive,
        full_session_key: &[u8],
        preauth_hash: &Option<PreauthHashValue>,
        info: &ConnectionInfo,
    ) -> crate::Result<SessionAlgos> {
        let (enc, dec) = if let Some((e, d)) =
            Self::smb3xx_make_cipher_pair(session_key, full_session_key, info, preauth_hash)?
        {
            (Some(e), Some(d))
        } else {
            // There's no matching algorithm, so no encryption/decryption.
            // if the encryption is required, then we should fail ASAP.
            if info.config.encryption_mode.is_required() {
                return Err(SecurityPolicyError::EncryptionUnavailable {
                    server_requires: false,
                    config_requires: true,
                }
                .into());
            };
            (None, None)
        };

        Ok(SessionAlgos {
            encryptor: enc,
            decryptor: dec,
        })
    }

    fn smb3xx_make_signer(
        deriver: &KeyDeriver,
        signing_algo: SigningAlgorithmId,
        dialect: &Arc<DialectImpl>,
        preauth_hash: &Option<PreauthHashValue>,
    ) -> Result<MessageSigner, CryptoError> {
        // Every signing algorithm takes a 128-bit key.
        let signing_key = deriver.derive::<Aes128>(
            dialect.get_signing_derive_label(),
            Self::preauth_hash_or(preauth_hash, Self::NO_PREAUTH_HASH_DERIVE_SIGN_CTX),
        )?;
        Ok(MessageSigner::new(make_signing_algo(
            signing_algo,
            &signing_key.into(),
        )?))
    }

    fn smb3xx_make_cipher_pair(
        session_key: &KeyToDerive,
        full_session_key: &[u8],
        info: &ConnectionInfo,
        preauth_hash: &Option<PreauthHashValue>,
    ) -> Result<Option<(MessageEncryptor, MessageDecryptor)>, CryptoError> {
        // Not supported
        if !info.dialect.supports_encryption() {
            return Ok(None);
        }
        // Disabled in config
        if info.config.encryption_mode.is_disabled() {
            return Ok(None);
        }

        // If dialect is 3.1.1, then cipher is taken from negotiation.
        let cipher = if info.negotiation.dialect_rev == Dialect::Smb0311 {
            match info.negotiation.encryption_cipher {
                Some(x) => x,
                None => return Ok(None),
            }
        } else {
            // Otherwise, we use AES-128-CCM.
            EncryptionCipher::Aes128Ccm
        };

        // Check if the config and the current build allow the cipher.
        if !info.config.allowed_ciphers().contains(&cipher) {
            return Ok(None);
        }

        // MS-SMB2 3.2.5.3.1: AES-256 keys come from the full session key.
        let pair = match cipher {
            EncryptionCipher::Aes128Ccm | EncryptionCipher::Aes128Gcm => {
                Self::smb3xx_derive_cipher_pair::<Aes128>(
                    &KeyDeriver::new(session_key),
                    cipher,
                    info,
                    preauth_hash,
                )?
            }
            EncryptionCipher::Aes256Ccm | EncryptionCipher::Aes256Gcm => {
                Self::smb3xx_derive_cipher_pair::<Aes256>(
                    &KeyDeriver::new(full_session_key),
                    cipher,
                    info,
                    preauth_hash,
                )?
            }
        };
        Ok(Some(pair))
    }

    /// Derives both keys of `cipher`, whose key size is that of `K`.
    fn smb3xx_derive_cipher_pair<K: DerivableKey>(
        deriver: &KeyDeriver,
        cipher: EncryptionCipher,
        info: &ConnectionInfo,
        preauth_hash: &Option<PreauthHashValue>,
    ) -> Result<(MessageEncryptor, MessageDecryptor), CryptoError> {
        let enc_key = deriver.derive::<K>(
            info.dialect.c2s_encrypt_key_derive_label(),
            Self::preauth_hash_or(preauth_hash, Self::NO_PREAUTH_HASH_DERIVE_ENCRYPT_C2S_CTX),
        )?;
        let dec_key = deriver.derive::<K>(
            info.dialect.s2c_encrypt_key_derive_label(),
            Self::preauth_hash_or(preauth_hash, Self::NO_PREAUTH_HASH_DERIVE_ENCRYPT_S2C_CTX),
        )?;

        Ok((
            MessageEncryptor::new(make_encrypting_algo(cipher, &enc_key)?),
            MessageDecryptor::new(make_encrypting_algo(cipher, &dec_key)?),
        ))
    }

    fn preauth_hash_or<'a>(
        preauth_hash: &'a Option<PreauthHashValue>,
        else_val: &'a [u8],
    ) -> &'a [u8] {
        preauth_hash
            .as_ref()
            .map(|h| h.as_ref())
            .unwrap_or(else_val)
    }
}

#[derive(Debug, Default)]
enum SessionInfoState {
    #[default]
    /// Initial state.
    Initial,
    /// The session is being set up, but not fully ready yet.
    SettingUp {
        algos: SessionAlgos,
        /// Whether to sign the requests sent while setting up.
        sign_requests: bool,
    },
    /// The session is ready for use, with the given algorithms and flags.
    Ready {
        algos: SessionAlgos,
        flags: SessionFlags,
        protection: SessionProtection,
    },
    /// The session is invalid, and should not be used anymore.
    Invalid,
}

/// How a ready session protects its messages. [`SessionInfo::ready`] decides it once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionProtection {
    /// Every message is encrypted (`Session.EncryptData`), which also authenticates it.
    /// Only possible when the session has an encryptor and a decryptor.
    Encrypted,
    /// Every message is signed (`Session.SigningRequired`).
    Signed,
    /// Neither: a guest or anonymous session, or one where neither side requires signing.
    Unprotected,
}

/// Holds the information of a session, to be used for actions requiring data from session,
/// without accessing the entire session object.
/// This struct should be single-per-session, and wrapped in a shared pointer.
pub struct SessionInfo {
    session_id: u64,
    state: Option<SessionInfoState>,
}

#[derive(Clone)]
pub struct ChannelInfo {
    id: u32,
    algos: ChannelAlgos,
    valid: bool,

    #[cfg(feature = "ksmbd-multichannel-compat")]
    /// Indicates whether this channel was created temporarily for multichannel setup.
    /// This is relevant for compatibility with ksmbd. See [`crate::connection::Transformer::verify_plain_incoming`]
    binding: bool,
}

impl ChannelInfo {
    pub fn new(
        internal_id: u32,
        channel_session_key: &KeyToDerive,
        preauth_hash: &Option<PreauthHashValue>,
        info: &ConnectionInfo,
    ) -> crate::Result<Self> {
        let algos = SessionAlgosFactory::new_channel(channel_session_key, preauth_hash, info)?;
        Ok(Self {
            id: internal_id,
            algos,
            valid: true,
            #[cfg(feature = "ksmbd-multichannel-compat")]
            binding: false,
        })
    }

    #[cfg(feature = "ksmbd-multichannel-compat")]
    pub(crate) fn with_binding(mut self, binding: bool) -> Self {
        self.binding = binding;
        self
    }

    #[cfg(feature = "ksmbd-multichannel-compat")]
    pub fn is_binding(&self) -> bool {
        self.binding
    }

    pub fn signer(&self) -> crate::Result<&MessageSigner> {
        if !self.valid {
            return Err(crate::Error::InvalidState(
                "Channel is not valid, cannot get signer.".to_string(),
            ));
        }
        Ok(&self.algos.signer)
    }

    pub fn invalidate(&mut self) {
        self.valid = false;
    }

    pub fn id(&self) -> u32 {
        self.id
    }
}

impl SessionInfo {
    /// Creates a new session info object.
    pub fn new(session_id: u64) -> Self {
        Self {
            session_id,
            state: Some(SessionInfoState::Initial),
        }
    }

    /// # Returns
    /// The session's ID.
    pub fn id(&self) -> u64 {
        self.session_id
    }

    /// Starts the session setup process.
    pub fn setup(
        &mut self,
        session_key: &KeyToDerive,
        full_session_key: &[u8],
        preauth_hash: &Option<PreauthHashValue>,
        info: &ConnectionInfo,
    ) -> crate::Result<()> {
        if !matches!(self.state, Some(SessionInfoState::Initial)) {
            return Err(crate::Error::InvalidState(
                "Session is not in state initialized, cannot set up.".to_string(),
            ));
        }

        let algos =
            SessionAlgosFactory::new_session(session_key, full_session_key, preauth_hash, info)?;
        log::trace!("Session algos set up: {algos:?}");

        // Only a client that rejects guest sessions knows that this session will have keys.
        self.state = Some(SessionInfoState::SettingUp {
            algos,
            sign_requests: info.config.signing_mode == SigningMode::Required,
        });

        Ok(())
    }

    /// Turns the session into a ready state.
    ///
    /// Verifies the session flags against the connection config, and sets them in the session info.
    pub fn ready(&mut self, flags: SessionFlags, conn_info: &ConnectionInfo) -> crate::Result<()> {
        let Some(SessionInfoState::SettingUp { algos, .. }) = &self.state else {
            return Err(crate::Error::InvalidState(
                "Session is not set up, cannot set flags.".to_string(),
            ));
        };
        let protection = Self::_determine_protection(conn_info, flags, algos.can_encrypt())?;

        self.state = match self.state.take() {
            Some(SessionInfoState::SettingUp { algos, .. }) => Some(SessionInfoState::Ready {
                algos,
                flags,
                protection,
            }),
            _ => unreachable!(
                "the state was checked to be SettingUp above, under the same &mut self"
            ),
        };
        log::debug!(
            "Session {} flags set: {:?}, protection: {:?}",
            self.session_id,
            flags,
            protection
        );
        Ok(())
    }

    /// Decides how a session that the server set up with `flags` protects its messages,
    /// or fails if the session breaks the connection's configuration. Only called by
    /// [`Self::ready`]. `can_encrypt` is [`SessionAlgos::can_encrypt`]: a plain bool, so
    /// the spec table test runs in builds without encryption features.
    ///
    /// MS-SMB2 3.2.5.3.1:
    /// - On SMB 3.x, `SMB2_SESSION_FLAG_ENCRYPT_DATA` sets `Session.EncryptData`. The
    ///   client also encrypts when its config requires it ([`EncryptionMode::Required`]).
    ///   Either way it fails if it can't encrypt, rather than sending unprotected. Other
    ///   dialects have no encryption, and the flag means nothing there.
    /// - Guest and anonymous sessions have no keys, so they are neither signed nor
    ///   encrypted (3.2.4.1.8). One that must be encrypted fails.
    /// - Otherwise the session is signed if the server requires it
    ///   (`Connection.RequireSigning`) or the client does (`RequireMessageSigning`).
    ///
    /// [`EncryptionMode::Required`]: crate::connection::EncryptionMode::Required
    fn _determine_protection(
        conn_info: &ConnectionInfo,
        flags: SessionFlags,
        can_encrypt: bool,
    ) -> crate::Result<SessionProtection> {
        let mode = conn_info.config.signing_mode;
        let server_requires_signing = conn_info.negotiation.server_requires_signing;
        let guest = flags.is_guest_or_null_session();
        if guest && mode == SigningMode::Required {
            return Err(SecurityPolicyError::GuestSessionRejected.into());
        }

        let server_encrypts = flags.encrypt_data() && conn_info.dialect.supports_encryption();
        let config_encrypts = conn_info.config.encryption_mode.is_required();
        if config_encrypts || server_encrypts {
            // A guest or anonymous session is never encrypted (3.2.4.1.8): the server
            // derives no encryption keys for it (3.3.5.5.3). Rather than silently send
            // plaintext on a session that must be encrypted, fail.
            if guest || !can_encrypt {
                return Err(SecurityPolicyError::EncryptionUnavailable {
                    server_requires: server_encrypts,
                    config_requires: config_encrypts,
                }
                .into());
            }
            return Ok(SessionProtection::Encrypted);
        }

        if guest {
            return Ok(SessionProtection::Unprotected);
        }
        let signed = match mode {
            SigningMode::Disabled if server_requires_signing => {
                return Err(SecurityPolicyError::ServerRequiresSigning.into());
            }
            SigningMode::Disabled => false,
            _ => server_requires_signing || mode >= SigningMode::RequiredUnlessGuest,
        };
        Ok(if signed {
            SessionProtection::Signed
        } else {
            SessionProtection::Unprotected
        })
    }

    /// Changes the state of the session to be invalid,
    /// so it can no longer be used.
    pub fn invalidate(&mut self) {
        log::debug!("Invalidating session {}", self.session_id);
        self.state = Some(SessionInfoState::Invalid);
    }

    /// Returns whether the session is only initialized (i.e. in the initial state).
    pub fn is_initial(&self) -> bool {
        matches!(self.state, Some(SessionInfoState::Initial))
    }

    /// Returns whether the session is setting up.
    pub fn is_setting_up(&self) -> bool {
        matches!(self.state, Some(SessionInfoState::SettingUp { .. }))
    }

    /// Returns whether the session is ready for use.
    pub fn is_ready(&self) -> bool {
        matches!(self.state, Some(SessionInfoState::Ready { .. }))
    }

    /// Returns whether the session was invalidated (by calling [`SessionInfo::invalidate`]).
    pub fn is_invalid(&self) -> bool {
        matches!(self.state, Some(SessionInfoState::Invalid))
    }

    /// Returns whether every message on this session is encrypted, because the server or
    /// the connection config requires it. If the session is not ready, it will return an error.
    pub fn should_encrypt(&self) -> crate::Result<bool> {
        match &self.state {
            Some(SessionInfoState::Ready { protection, .. }) => {
                Ok(*protection == SessionProtection::Encrypted)
            }
            _ => Err(crate::Error::InvalidState(
                "Session is not ready!".to_string(),
            )),
        }
    }

    /// Returns whether outgoing requests are signed: for a ready session,
    /// `Session.SigningRequired`; while setting up, whether the setup requests are signed.
    /// If the session is not setting up or ready, it will return an error.
    pub fn should_sign(&self) -> crate::Result<bool> {
        match &self.state {
            Some(SessionInfoState::Ready { protection, .. }) => {
                Ok(*protection == SessionProtection::Signed)
            }
            Some(SessionInfoState::SettingUp { sign_requests, .. }) => Ok(*sign_requests),
            _ => Err(crate::Error::InvalidState(
                "Session is not setting up or ready!".to_string(),
            )),
        }
    }

    /// Returns `Session.SigningRequired`: whether every response on the session must be
    /// signed. A session that encrypts doesn't sign; its responses must be encrypted
    /// instead (see [`Self::should_encrypt`]). If the session is not ready, it will return
    /// an error.
    pub fn signing_required(&self) -> crate::Result<bool> {
        match &self.state {
            Some(SessionInfoState::Ready { protection, .. }) => {
                Ok(*protection == SessionProtection::Signed)
            }
            _ => Err(crate::Error::InvalidState(
                "Session is not ready!".to_string(),
            )),
        }
    }

    /// Returns whether the session is a guest or anonymous session.
    /// If the session is not ready, it will return an error.
    pub fn is_guest_or_null(&self) -> crate::Result<bool> {
        match &self.state {
            Some(SessionInfoState::Ready { flags, .. }) => Ok(flags.is_guest_or_null_session()),
            _ => Err(crate::Error::InvalidState(
                "Session is not ready!".to_string(),
            )),
        }
    }

    pub fn decryptor(&self) -> crate::Result<Option<&MessageDecryptor>> {
        match &self.state {
            Some(SessionInfoState::Ready { algos, .. }) => Ok(algos.decryptor.as_ref()),
            _ => Err(crate::Error::InvalidState(
                "Session is not ready, cannot get decryptor.".to_string(),
            )),
        }
    }

    pub fn encryptor(&self) -> crate::Result<Option<&MessageEncryptor>> {
        match &self.state {
            Some(SessionInfoState::Ready { algos, .. }) => Ok(algos.encryptor.as_ref()),
            _ => Err(crate::Error::InvalidState(
                "Session is not ready, cannot get encryptor.".to_string(),
            )),
        }
    }
}

/// A helper struct for deriving SMB2 keys from a session key and preauth hash.
///
/// This is relevant for SMB3+ dialects.
struct KeyDeriver<'a> {
    session_key: &'a [u8],
}

impl<'a> KeyDeriver<'a> {
    #[inline]
    pub fn new(session_key: &'a [u8]) -> Self {
        Self { session_key }
    }

    #[inline]
    pub fn derive<K: DerivableKey>(
        &self,
        label: &[u8],
        context: &[u8],
    ) -> Result<Key<K>, CryptoError> {
        kbkdf_hmacsha256::<K>(self.session_key, label, context)
    }
}

#[cfg(test)]
mod tests {
    use super::{KeyDeriver, SessionInfo, SessionProtection};
    use crate::{
        Error, SecurityPolicyError,
        connection::{EncryptionMode, SigningMode, transformer::tests::conn_info},
        dialects::DialectImpl,
    };
    use aes::{Aes128, Aes256};
    use smb_msg::{Dialect, SessionFlags};

    /// MS-SMB2 3.2.5.3.1, per mode: (session flags, server requires signing, can encrypt)
    /// -> the session's protection.
    #[test]
    fn session_protection_table() {
        use SessionProtection::*;
        use SigningMode::*;
        let named = SessionFlags::new();
        let guest = SessionFlags::new().with_is_guest(true);
        let null = SessionFlags::new().with_is_null_session(true);
        let encrypted = SessionFlags::new().with_encrypt_data(true);
        let guest_encrypted = guest.with_encrypt_data(true);
        let rejected_guest = Err(Some(SecurityPolicyError::GuestSessionRejected));
        let server_requires = Err(Some(SecurityPolicyError::ServerRequiresSigning));
        // Encryption is needed but impossible: not a signing policy refusal.
        let no_cipher = Err(None);
        #[rustfmt::skip]
        let cases = [
            // mode, flags, server requires signing, can encrypt, expected
            (Disabled, named, false, true, Ok(Unprotected)),
            (Disabled, named, true, true, server_requires),
            (Disabled, guest, true, true, Ok(Unprotected)),
            (Disabled, encrypted, true, true, Ok(Encrypted)),
            (Enabled, named, false, true, Ok(Unprotected)),
            (Enabled, named, true, true, Ok(Signed)),
            (Enabled, guest, true, true, Ok(Unprotected)),
            (Enabled, null, false, true, Ok(Unprotected)),
            (Enabled, encrypted, true, true, Ok(Encrypted)),
            (RequiredUnlessGuest, named, false, true, Ok(Signed)),
            (RequiredUnlessGuest, guest, false, true, Ok(Unprotected)),
            (RequiredUnlessGuest, null, true, true, Ok(Unprotected)),
            (RequiredUnlessGuest, encrypted, false, true, Ok(Encrypted)),
            (Required, named, false, true, Ok(Signed)),
            (Required, named, true, true, Ok(Signed)),
            (Required, guest, false, true, rejected_guest),
            (Required, null, false, true, rejected_guest),
            (Required, encrypted, false, true, Ok(Encrypted)),
            // ENCRYPT_DATA without a cipher fails, rather than falling back to plaintext.
            (Disabled, encrypted, false, false, no_cipher),
            (Enabled, encrypted, false, false, no_cipher),
            (Required, encrypted, false, false, no_cipher),
            // Without the flag, a missing cipher doesn't matter.
            (Required, named, false, false, Ok(Signed)),
            // A guest session is never encrypted (3.2.4.1.8), so the flag fails it too.
            (Enabled, guest_encrypted, false, true, no_cipher),
        ];
        for (mode, flags, server_requires_signing, can_encrypt, expected) in cases {
            let mut info = conn_info(mode);
            info.negotiation.server_requires_signing = server_requires_signing;
            let actual = match SessionInfo::_determine_protection(&info, flags, can_encrypt) {
                Ok(protection) => Ok(protection),
                Err(Error::SecurityPolicy(SecurityPolicyError::EncryptionUnavailable {
                    server_requires: true,
                    config_requires: false,
                })) => Err(None),
                Err(Error::SecurityPolicy(refusal)) => Err(Some(refusal)),
                Err(e) => panic!("unexpected error {e} for {mode:?}, {flags:?}"),
            };
            assert_eq!(
                actual, expected,
                "{mode:?}, {flags:?}, server requires signing: {server_requires_signing}, \
                can encrypt: {can_encrypt}"
            );
        }
    }

    /// While a session sets up, only `SigningMode::Required` signs its requests: only a
    /// client that rejects guest sessions knows the session will have keys (a guest
    /// session has none, MS-SMB2 3.2.5.3.1). MS-SMB2 3.2.4.1.1 lets the client sign a
    /// request it doesn't have to, and the final response is checked in every mode.
    #[test]
    fn setup_requests_are_signed_only_when_required() {
        use SigningMode::*;
        for mode in [Disabled, Enabled, RequiredUnlessGuest, Required] {
            for server_requires_signing in [false, true] {
                let mut info = conn_info(mode);
                info.negotiation.server_requires_signing = server_requires_signing;
                let mut session = SessionInfo::new(1);
                assert!(session.should_sign().is_err(), "not set up yet");
                session
                    .setup(&SESSION_KEY, &SESSION_KEY, &None, &info)
                    .unwrap();
                assert!(session.is_setting_up());
                assert_eq!(
                    session.should_sign().unwrap(),
                    mode == Required,
                    "{mode:?}, server requires signing: {server_requires_signing}"
                );
            }
        }
    }

    /// The config's `EncryptionMode::Required` encrypts a session the server doesn't,
    /// and fails without a cipher, or for a guest or anonymous session, which is never
    /// encrypted (MS-SMB2 3.2.4.1.8). On SMB 2.x, `ENCRYPT_DATA` means nothing.
    #[test]
    fn session_protection_by_encryption_config_and_dialect() {
        let named = SessionFlags::new();
        let encrypted = SessionFlags::new().with_encrypt_data(true);
        let mut required = conn_info(SigningMode::Required);
        required.config.encryption_mode = EncryptionMode::Required;
        let mut smb21 = conn_info(SigningMode::Enabled);
        smb21.negotiation.dialect_rev = Dialect::Smb021;
        smb21.dialect = DialectImpl::new(Dialect::Smb021);

        #[rustfmt::skip]
        let cases = [
            // name, connection, flags, can encrypt, expected
            ("config requires, can encrypt", &required, named, true, Some(SessionProtection::Encrypted)),
            ("config requires, no cipher", &required, named, false, None),
            ("SMB 2.1 ignores ENCRYPT_DATA", &smb21, encrypted, false, Some(SessionProtection::Unprotected)),
        ];
        for (name, info, flags, can_encrypt, expected) in cases {
            let actual = SessionInfo::_determine_protection(info, flags, can_encrypt).ok();
            assert_eq!(actual, expected, "{name}");
        }
        // `SigningMode::Required` rejects guest sessions before encryption is considered.
        let mut required_enabled = conn_info(SigningMode::Enabled);
        required_enabled.config.encryption_mode = EncryptionMode::Required;
        let guest = SessionFlags::new().with_is_guest(true);
        let null = SessionFlags::new().with_is_null_session(true);
        #[rustfmt::skip]
        let failing = [
            ("config requires, no cipher", &required, named, false),
            ("config requires, guest", &required_enabled, guest, true),
            ("config requires, anonymous", &required_enabled, null, true),
        ];
        for (name, info, flags, can_encrypt) in failing {
            let actual = SessionInfo::_determine_protection(info, flags, can_encrypt);
            assert!(
                matches!(
                    actual,
                    Err(Error::SecurityPolicy(
                        SecurityPolicyError::EncryptionUnavailable {
                            server_requires: false,
                            config_requires: true
                        }
                    ))
                ),
                "{name}: {actual:?}"
            );
        }
    }

    static SESSION_KEY: [u8; 16] = [
        0xDA, 0x90, 0xB1, 0xDF, 0x80, 0x5C, 0x34, 0x9F, 0x88, 0x86, 0xBA, 0x02, 0x9E, 0xA4, 0x5C,
        0xB6,
    ];

    static PREAUTH_HASH: [u8; 64] = [
        0x47, 0x95, 0x78, 0xb1, 0x87, 0x23, 0x05, 0x6a, 0x4c, 0x3e, 0x6f, 0x73, 0x2f, 0x36, 0xf1,
        0x9c, 0xcc, 0xdd, 0x51, 0x6f, 0x49, 0x56, 0x6b, 0xa0, 0x43, 0xce, 0x59, 0x6a, 0x13, 0x42,
        0x27, 0xd9, 0x64, 0xef, 0x0a, 0xa6, 0xa6, 0x27, 0x1a, 0xfe, 0x4f, 0xe6, 0x4b, 0x4d, 0x8c,
        0xb2, 0xe6, 0xa1, 0x95, 0x11, 0xed, 0xbb, 0xf6, 0xd7, 0x7d, 0xce, 0xf0, 0x33, 0xda, 0xed,
        0x8c, 0x71, 0x81, 0xb2,
    ];

    static SIGNING_KEY: [u8; 16] = [
        0x6D, 0xAC, 0xCE, 0xDE, 0x5B, 0x4E, 0x36, 0x08, 0xAD, 0x6E, 0xA5, 0x47, 0x33, 0xCA, 0x31,
        0x63,
    ];

    #[test]
    pub fn test_key_deriver() {
        let d = KeyDeriver::new(&SESSION_KEY);
        let k = d
            .derive::<Aes128>(b"SMBSigningKey\x00", &PREAUTH_HASH)
            .unwrap();
        assert_eq!(k, SIGNING_KEY);
    }

    /// The keys of sessions between this client and Samba 4.22, as the server logged them
    /// (`debug encryption = yes`).
    #[test]
    fn test_key_deriver_256() {
        type Case = (&'static [u8], [u8; 64], [u8; 32], [u8; 32]);
        // full session key, preauth hash, client to server key, server to client key
        let cases: [Case; 2] = [
            // Kerberos
            (
                &[
                    0xAC, 0xAD, 0x2F, 0xC3, 0x52, 0x96, 0xF0, 0xB4, 0x71, 0xA4, 0x74, 0xC1, 0xD8,
                    0xDD, 0x9E, 0x75, 0x25, 0xE7, 0x69, 0x1D, 0x79, 0x32, 0xD8, 0x77, 0xE2, 0x68,
                    0x08, 0x84, 0x1A, 0xBC, 0xF7, 0xC4,
                ],
                [
                    0x2A, 0x22, 0xF1, 0x0A, 0x0E, 0xBF, 0x42, 0x46, 0x1B, 0xC2, 0x4C, 0x92, 0xB7,
                    0xF3, 0x0A, 0xA0, 0x37, 0x73, 0xE1, 0x60, 0xA8, 0xE9, 0x90, 0x15, 0x90, 0xBA,
                    0x09, 0xCE, 0xC4, 0x43, 0xEF, 0xD0, 0xAB, 0xD2, 0xF6, 0xBB, 0xC5, 0x3A, 0x31,
                    0x23, 0x34, 0xFF, 0xD6, 0x6C, 0x8A, 0x81, 0x9F, 0xFE, 0x42, 0x8C, 0xBF, 0xEA,
                    0x36, 0x42, 0xA9, 0x79, 0x57, 0xE3, 0x99, 0xDC, 0x11, 0xA3, 0x33, 0xAE,
                ],
                [
                    0x04, 0x58, 0x72, 0x3C, 0xA9, 0xC4, 0xB7, 0xB3, 0x5A, 0xBD, 0x87, 0x50, 0x9C,
                    0x2B, 0xB2, 0xF5, 0x44, 0xF1, 0x76, 0xBE, 0x8E, 0x36, 0x1E, 0xF7, 0x33, 0x54,
                    0x6A, 0xB8, 0xA3, 0x5B, 0x60, 0xE1,
                ],
                [
                    0xFE, 0x30, 0x69, 0x15, 0x19, 0xDD, 0xDA, 0xAC, 0x73, 0xEC, 0x96, 0x42, 0x85,
                    0xAC, 0x72, 0xB7, 0xE9, 0x0C, 0xF5, 0xA0, 0x61, 0x94, 0x01, 0xB2, 0x37, 0x00,
                    0x45, 0x6C, 0x43, 0x2E, 0x29, 0x4A,
                ],
            ),
            // NTLM
            (
                &[
                    0x5E, 0x8B, 0xF3, 0x07, 0x1C, 0x1E, 0xB2, 0x78, 0x29, 0x3C, 0x25, 0xFE, 0x09,
                    0x6B, 0x0D, 0x41,
                ],
                [
                    0x14, 0x71, 0x3A, 0xBE, 0xE6, 0x4F, 0xF9, 0x3A, 0x2D, 0x81, 0x1A, 0x8A, 0x39,
                    0xA9, 0xB5, 0x4A, 0x76, 0xD4, 0x1A, 0xA8, 0x94, 0xE6, 0x3F, 0xEA, 0x2A, 0x70,
                    0x51, 0x41, 0x42, 0x86, 0x76, 0x39, 0xE5, 0x3E, 0x25, 0xA4, 0xA2, 0x4B, 0xB6,
                    0x19, 0x87, 0x11, 0x4B, 0xC2, 0x85, 0x53, 0xBE, 0xCB, 0x7B, 0xF6, 0x69, 0x9C,
                    0x2B, 0x85, 0x02, 0xB5, 0x55, 0xE3, 0x34, 0xE6, 0xD0, 0x17, 0x4A, 0xC1,
                ],
                [
                    0x16, 0xFE, 0xB3, 0x82, 0xC7, 0x42, 0x45, 0xEF, 0xE6, 0xAB, 0x73, 0xF8, 0x84,
                    0xCE, 0xA6, 0xDB, 0x5C, 0x26, 0xFB, 0x92, 0x08, 0x72, 0x28, 0xDE, 0x22, 0xCE,
                    0xE3, 0x88, 0x36, 0x68, 0xBF, 0xC3,
                ],
                [
                    0xB7, 0x55, 0x0E, 0x7A, 0x50, 0x8A, 0x36, 0x6B, 0xE8, 0x19, 0x05, 0xBC, 0xC7,
                    0x8D, 0x72, 0xEB, 0xDE, 0x69, 0x3D, 0x7E, 0x82, 0xEB, 0xC1, 0x1D, 0xB4, 0xDD,
                    0x05, 0x1A, 0x56, 0x0A, 0xF9, 0xCE,
                ],
            ),
        ];
        for (full_session_key, preauth_hash, c2s_key, s2c_key) in cases {
            let d = KeyDeriver::new(full_session_key);
            let k = d
                .derive::<Aes256>(b"SMBC2SCipherKey\x00", &preauth_hash)
                .unwrap();
            assert_eq!(k, c2s_key);
            let k = d
                .derive::<Aes256>(b"SMBS2CCipherKey\x00", &preauth_hash)
                .unwrap();
            assert_eq!(k, s2c_key);
        }
    }
}
