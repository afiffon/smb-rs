//! Connection configuration settings.

use std::time::Duration;

use smb_msg::{Dialect, EncryptionCipher, NegotiateSecurityMode, SessionSecurityMode};
use smb_transport::config::*;

use crate::SecurityPolicyError;

/// Specifies the encryption mode for the connection.
/// Use this as part of the [ConnectionConfig] to specify the encryption mode for the connection.
///
/// The modes are ordered from least to most strict, like [`SigningMode`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EncryptionMode {
    /// Encryption is disabled, server might fail the connection if it requires encryption.
    Disabled,
    /// Encryption is allowed but not required, it's up to the server to decide.
    #[default]
    Allowed,
    /// Encryption is required, and connection will fail if the server does not support it.
    Required,
}

/// Specifies the signing policy for sessions on the connection.
/// Use this as part of the [ConnectionConfig].
///
/// The modes are ordered from least to most strict. The mode decides whether ordinary
/// session traffic is signed (`Session.SigningRequired`, MS-SMB2 3.2.5.3.1). Some
/// messages are signed or verified whatever the mode, because MS-SMB2 requires it:
/// - on SMB 3.1.1, a TREE_CONNECT request on a session that is not guest, anonymous or
///   encrypted (3.2.4.2.4). [`SigningMode::Disabled`] never signs, so it can't use
///   SMB 3.1.1;
/// - the server's final SESSION_SETUP response, which the client verifies (3.2.5.3.1
///   requires it on SMB 3.1.1; this client checks it on every dialect, and servers always
///   sign it). The only exception is a guest or anonymous session when the client logs on
///   as `/GUEST` or anonymously;
/// - a session binding request, for multichannel (the server rejects an unsigned one, 3.3.5.5), except in
///   [`SigningMode::Disabled`], which refuses binding instead.
///
/// So every session that gets keys needs a signer in the build: see the `sign_*` features.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum SigningMode {
    /// Never sign: like [`SigningMode::Enabled`], except that where `Enabled` would sign,
    /// the client refuses instead:
    /// - SMB 3.1.1 can't be used unsigned (MS-SMB2 3.2.4.2.4 signs its TREE_CONNECT), so
    ///   [`ConnectionConfig::validate`] requires [`ConnectionConfig::max_dialect`] to be
    ///   [`Dialect::Smb0302`] or lower
    ///   ([`SecurityPolicyError::SigningDisabledNeedsOlderDialect`]). Set it yourself:
    ///   the client doesn't lower the dialect for you;
    /// - session setup fails, before any credentials are sent, if the server requires
    ///   signing ([`SecurityPolicyError::ServerRequiresSigning`]);
    /// - session binding and multichannel are refused
    ///   ([`SecurityPolicyError::BindingRequiresSigning`]), in
    ///   [`ConnectionConfig::validate`] and when binding;
    /// - the negotiation is not validated after a TREE_CONNECT (FSCTL_VALIDATE_NEGOTIATE_INFO,
    ///   MS-SMB2 3.2.5.5), which must be signed.
    ///
    /// The client still verifies the server's signed final SESSION_SETUP response.
    Disabled,
    /// Sign only when the server requires it. This is the MS-SMB2 client default
    /// (`RequireMessageSigning` is FALSE). Guest and anonymous sessions are allowed, unsigned,
    /// when the client logs on as `/GUEST` or anonymously (an empty user name).
    Enabled,
    /// Sign every authenticated session, whether or not the server requires it.
    /// Guest and anonymous sessions are allowed, unsigned, when the client logs on as
    /// `/GUEST` or anonymously (an empty user name).
    ///
    /// Any other user gets a signed session or none: the server's unsigned final
    /// SESSION_SETUP response is not authenticated, so its guest flag is not trusted, and
    /// setup fails with [`crate::SecurityViolation::UnsignedMessage`]. A server that maps a
    /// named user to its guest account is therefore refused; log on as `/GUEST` instead.
    RequiredUnlessGuest,
    /// Sign every session, and reject guest and anonymous sessions.
    /// The client also tells the server that it requires signing (`SIGNING_REQUIRED`).
    #[default]
    Required,
}

impl SigningMode {
    /// The `SecurityMode` the client sends in a NEGOTIATE request (MS-SMB2 3.2.4.2.2.2).
    ///
    /// `SIGNING_ENABLED` is set whenever the build can sign (`can_sign`), in every mode:
    /// the spec sets it whenever `RequireMessageSigning` is FALSE. `SIGNING_REQUIRED` is
    /// `RequireMessageSigning`, which only [`SigningMode::Required`] sets. Without a
    /// signer, the client claims neither.
    pub(crate) fn negotiate_security_mode(self, can_sign: bool) -> NegotiateSecurityMode {
        NegotiateSecurityMode::new()
            .with_signing_enabled(can_sign)
            .with_signing_required(can_sign && self.requires_message_signing())
    }

    /// The `SecurityMode` the client sends in a SESSION_SETUP request (MS-SMB2 3.2.4.2.3),
    /// with the same bits as [`Self::negotiate_security_mode`].
    pub(crate) fn session_setup_security_mode(self, can_sign: bool) -> SessionSecurityMode {
        SessionSecurityMode::new()
            .with_signing_enabled(can_sign)
            .with_signing_required(can_sign && self.requires_message_signing())
    }

    /// The spec's `Client.RequireMessageSigning` (MS-SMB2 3.2.1.1).
    fn requires_message_signing(self) -> bool {
        self == SigningMode::Required
    }

    /// Whether this mode signs every authenticated session, whatever the server requires,
    /// so the build must have a signer.
    fn always_signs(self) -> bool {
        self >= SigningMode::RequiredUnlessGuest
    }
}

/// Controls POSIX extension negotiation. Individual opens still opt in through their arguments.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[cfg(feature = "posix")]
pub enum PosixExtensionMode {
    /// Do not advertise POSIX extensions.
    #[default]
    Disabled,
    /// Advertise POSIX extensions when available, allowing servers without support.
    Enabled,
    /// Require SMB 3.1.1 and a POSIX negotiation acknowledgement.
    Required,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum MultiChannelConfig {
    /// Multi-channel is disabled.
    #[default]
    Disabled,
    /// Multi-channel is always enabled, if supported by the server and client.
    Always,
    /// Multi-channel is enabled only if using RDMA transport, and if supported by the server and client.
    #[cfg(feature = "rdma")]
    RdmaOnly,
}

impl MultiChannelConfig {
    /// Returns whether multichannel of any form is enabled.
    pub fn is_enabled(&self) -> bool {
        match self {
            MultiChannelConfig::Always => true,
            #[cfg(feature = "rdma")]
            MultiChannelConfig::RdmaOnly => true,
            MultiChannelConfig::Disabled => false,
        }
    }

    /// Returns whether multichannel is enabled only for RDMA transport.
    pub fn is_rdma_only(&self) -> bool {
        #[cfg(feature = "rdma")]
        return matches!(self, MultiChannelConfig::RdmaOnly);
        #[cfg(not(feature = "rdma"))]
        return false;
    }
}

impl EncryptionMode {
    /// Returns true if encryption is required.
    pub fn is_required(&self) -> bool {
        matches!(self, Self::Required)
    }

    /// Returns true if encryption is disabled.
    pub fn is_disabled(&self) -> bool {
        matches!(self, Self::Disabled)
    }
}

/// Specifies the authentication methods (SSPs) to be used for the connection.
///
/// Read with the getters, and change with setters or `with_*` methods:
/// ```
/// use smb::connection::AuthMethodsConfig;
/// let auth = AuthMethodsConfig::default().with_kerberos(false);
/// assert!(auth.ntlm() && !auth.kerberos());
/// ```
#[derive(
    Debug, Clone, PartialEq, Eq, getset::CopyGetters, getset::Setters, getset::WithSetters,
)]
#[getset(get_copy = "pub", set = "pub", set_with = "pub")]
pub struct AuthMethodsConfig {
    /// Whether to try using NTLM authentication.
    /// This is enabled by default.
    pub(crate) ntlm: bool,

    /// Whether to try using Kerberos authentication.
    /// This is supported only if the `kerberos` feature is enabled,
    /// and if so, enabled by default.
    pub(crate) kerberos: bool,
}

impl Default for AuthMethodsConfig {
    fn default() -> Self {
        Self {
            ntlm: true,
            kerberos: cfg!(feature = "kerberos"),
        }
    }
}

/// Specifies the configuration for a connection.
///
/// Start with [`Default`], then customize with setters or `with_*` methods:
/// ```
/// use std::time::Duration;
/// use smb::{ConnectionConfig, connection::EncryptionMode};
/// let mut config = ConnectionConfig::default()
///     .with_timeout(Some(Duration::from_secs(5)))
///     .with_encryption_mode(EncryptionMode::Required);
/// config.auth_methods_mut().set_kerberos(false);
/// assert_eq!(config.timeout(), Duration::from_secs(5));
/// assert!(!config.auth_methods().kerberos());
/// ```
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    getset::Getters,
    getset::CopyGetters,
    getset::MutGetters,
    getset::Setters,
    getset::WithSetters,
)]
#[getset(set = "pub", set_with = "pub")]
pub struct ConnectionConfig {
    /// Specifies the server port to connect to.
    /// If unset, defaults to the default port for the selected transport protocol.
    #[getset(get_copy = "pub")]
    pub(crate) port: Option<u16>,

    /// Specifies the timeout for the connection.
    /// If unset, defaults to [`ConnectionConfig::DEFAULT_TIMEOUT`].
    /// 0 means wait forever.
    /// Read the effective timeout with [`ConnectionConfig::timeout()`].
    pub(crate) timeout: Option<Duration>,

    /// Specifies the minimum and maximum dialects to be used in the connection.
    ///
    /// Note, that if set, the minimum dialect must be less than or equal to the maximum dialect.
    ///
    /// Below SMB 3.1.1, the client can check that the negotiation wasn't changed on the way
    /// only after the first TREE_CONNECT (FSCTL_VALIDATE_NEGOTIATE_INFO, MS-SMB2 3.2.5.5),
    /// and a server on SMB 2.x may not support that. Only a minimum of
    /// [`Dialect::Smb0311`], or [`EncryptionMode::Required`], guarantees that a session the
    /// server would encrypt is encrypted.
    #[getset(get_copy = "pub")]
    pub(crate) min_dialect: Option<Dialect>,

    /// Specifies the minimum and maximum dialects to be used in the connection.
    ///
    /// Note, that if set, the minimum dialect must be less than or equal to the maximum dialect.
    #[getset(get_copy = "pub")]
    pub(crate) max_dialect: Option<Dialect>,

    /// Sets the encryption mode for the connection.
    /// See [EncryptionMode] for more information.
    #[getset(get_copy = "pub")]
    pub(crate) encryption_mode: EncryptionMode,

    /// The only ciphers to encrypt with, or `None` (the default) for all those in the build.
    ///
    /// SMB 3.1.1 offers them to the server in this order. SMB 3.0 and 3.0.2 always use
    /// AES-128-CCM, so without it they can't encrypt.
    #[getset(get = "pub")]
    pub(crate) encryption_ciphers: Option<Vec<EncryptionCipher>>,

    /// Sets the signing policy for sessions on the connection.
    /// See [SigningMode] for more information.
    #[getset(get_copy = "pub")]
    pub(crate) signing_mode: SigningMode,

    /// Whether to enable compression, if supported by the server and specified connection dialects.
    /// Disabled by default.
    ///
    /// Note: you must also have compression features enabled when building the crate, otherwise compression
    /// would not be available. *The compression feature is enabled by default.*
    #[getset(get_copy = "pub")]
    pub(crate) compression: bool,

    /// Controls POSIX negotiation; disabled by default. Requires the `posix` feature.
    #[cfg(feature = "posix")]
    #[getset(get_copy = "pub")]
    pub(crate) posix_extension_mode: PosixExtensionMode,

    /// Multi-channel configuration
    #[getset(get = "pub")]
    pub(crate) multichannel: MultiChannelConfig,

    /// Specifies the client host name to be used in the SMB2 negotiation & session setup.
    #[getset(get = "pub")]
    pub(crate) client_name: Option<String>,

    /// Whether the client supports server-to-client notifications (MS-SMB2 2.2.44).
    /// Enabled by default. Set to false to not advertise or handle notifications.
    /// Notifications are never supported in `single_threaded` builds.
    #[getset(get_copy = "pub")]
    pub(crate) notifications: bool,

    /// Whether to avoid multi-protocol negotiation,
    /// and perform smb2-only negotiation. This results in a
    /// faster negotiation process, but it might fail with some servers,
    #[getset(get_copy = "pub")]
    pub(crate) smb2_only_negotiate: bool,

    /// Specifies the transport protocol to be used for the connection.
    #[getset(get = "pub", get_mut = "pub")]
    pub(crate) transport: TransportConfig,

    /// Configures valid authentication methods (SSPs) for the connection.
    /// See [`AuthMethodsConfig`] for more information.
    #[getset(get = "pub", get_mut = "pub")]
    pub(crate) auth_methods: AuthMethodsConfig,

    /// The number of SMB2 credits to request for the connection.
    /// If not configured, uses a default value.
    ///
    /// The higher number of credits, the more concurrent requests can be sent on the connection.
    /// However, some servers may not issue such high number of credits.
    ///
    /// This is the somewhat similar to the [`-Smb2MaxCredits`](<https://learn.microsoft.com/en-us/powershell/module/smbshare/set-smbserverconfiguration?view=windowsserver2025-ps#-smb2creditsmax>)
    /// parameter in the `Set-SmbServerConfiguration` PowerShell cmdlet, but from the client's side.
    #[getset(get_copy = "pub")]
    pub(crate) credits_backlog: Option<u16>,

    /// The default size, in bytes, of the buffer that can be used for
    /// [`ResourceHandle::query_info`][crate::ResourceHandle::query_info], [`ResourceHandle::query_fs_info`][crate::ResourceHandle::query_fs_info],
    /// [`ResourceHandle::query_security_info`][crate::ResourceHandle::query_security_info], [`Directory::query_quota_info`][crate::Directory::query_quota_info],
    /// their respective `set_*_info` counterparts (such as [`ResourceHandle::set_info`][crate::ResourceHandle::set_info]),
    /// [`Directory::query`][crate::Directory::query] and [`Directory::watch`][crate::Directory::watch] operations.
    /// Read the effective size with [`ConnectionConfig::default_transaction_size()`].
    pub(crate) default_transaction_size: Option<u32>,
}

impl Default for ConnectionConfig {
    fn default() -> Self {
        Self {
            port: None,
            timeout: None,
            min_dialect: None,
            max_dialect: None,
            encryption_mode: EncryptionMode::default(),
            encryption_ciphers: None,
            signing_mode: SigningMode::default(),
            compression: false,
            #[cfg(feature = "posix")]
            posix_extension_mode: PosixExtensionMode::default(),
            multichannel: MultiChannelConfig::default(),
            client_name: None,
            notifications: true,
            smb2_only_negotiate: false,
            transport: TransportConfig::default(),
            auth_methods: AuthMethodsConfig::default(),
            credits_backlog: None,
            default_transaction_size: None,
        }
    }
}

impl ConnectionConfig {
    pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

    /// Validates common configuration settings.
    pub fn validate(&self) -> crate::Result<()> {
        #[cfg(feature = "posix")]
        if self.posix_extension_mode == PosixExtensionMode::Required
            && self.max_dialect.is_some_and(|max| max < Dialect::Smb0311)
        {
            return Err(crate::Error::InvalidConfiguration(
                "Required POSIX extensions need SMB 3.1.1".into(),
            ));
        }
        // Make sure dialects min <= max.
        if let (Some(min), Some(max)) = (self.min_dialect, self.max_dialect)
            && min > max
        {
            return Err(crate::Error::InvalidConfiguration(
                "Minimum dialect is greater than maximum dialect".to_string(),
            ));
        }
        // Make sure transport is supported by the dialects.
        #[cfg(feature = "quic")]
        if let Some(min) = self.min_dialect
            && min < Dialect::Smb0311
            && matches!(self.transport, TransportConfig::Quic(_))
        {
            return Err(crate::Error::InvalidConfiguration(
                "SMB over QUIC is not supported by the selected dialect".to_string(),
            ));
        }

        if let Some(default_transaction_size) = self.default_transaction_size
            && default_transaction_size == 0
        {
            return Err(crate::Error::InvalidConfiguration(
                "Default transaction size cannot be zero".to_string(),
            ));
        }
        self._validate_ciphers()?;
        self._validate_signing(!crate::crypto::SIGNING_ALGOS.is_empty())
    }

    /// Validates that [`Self::encryption_ciphers`] has ciphers, and that the build has them.
    fn _validate_ciphers(&self) -> crate::Result<()> {
        let Some(ciphers) = &self.encryption_ciphers else {
            return Ok(());
        };
        if ciphers.is_empty() && !self.encryption_mode.is_disabled() {
            return Err(crate::Error::InvalidConfiguration(
                "The list of encryption ciphers is empty; use EncryptionMode::Disabled to not encrypt"
                    .to_string(),
            ));
        }
        for cipher in ciphers {
            if !crate::crypto::ENCRYPTING_ALGOS.contains(cipher) {
                return Err(crate::Error::InvalidConfiguration(format!(
                    "Encryption cipher {cipher:?} is not in this build"
                )));
            }
        }
        Ok(())
    }

    /// The ciphers that the connection may use, if it encrypts.
    pub(crate) fn allowed_ciphers(&self) -> &[EncryptionCipher] {
        self.encryption_ciphers
            .as_deref()
            .unwrap_or(crate::crypto::ENCRYPTING_ALGOS)
    }

    /// Validates the signing mode against what the build can sign (`can_sign`: whether any
    /// signing algorithm is compiled in). Whether the negotiated dialect's algorithm is
    /// compiled in is checked before session setup, once the dialect is known.
    fn _validate_signing(&self, can_sign: bool) -> crate::Result<()> {
        // A session binding request is always signed, so multichannel needs signing too.
        if self.multichannel.is_enabled() && self.signing_mode == SigningMode::Disabled {
            return Err(SecurityPolicyError::BindingRequiresSigning.into());
        }
        // An SMB 3.1.1 session that is not guest, anonymous or encrypted signs its
        // TREE_CONNECT (MS-SMB2 3.2.4.2.4), so a client that never signs can't use 3.1.1.
        // The user lowers the dialect; the client doesn't do it for them.
        if self.signing_mode == SigningMode::Disabled
            && !self.max_dialect.is_some_and(|max| max < Dialect::Smb0311)
        {
            return Err(SecurityPolicyError::SigningDisabledNeedsOlderDialect {
                max_dialect: self.max_dialect,
            }
            .into());
        }
        if (self.signing_mode.always_signs() || self.multichannel.is_enabled()) && !can_sign {
            return Err(SecurityPolicyError::SigningUnavailable { algorithm: None }.into());
        }
        Ok(())
    }

    /// Returns the configured timeout, or [`Self::DEFAULT_TIMEOUT`] if it is not set.
    pub fn timeout(&self) -> Duration {
        self.timeout.unwrap_or(Self::DEFAULT_TIMEOUT)
    }

    pub const DEFAULT_TRANSACTION_SIZE: u32 = 0x10_000;

    /// Returns the configured default transaction size, or [`Self::DEFAULT_TRANSACTION_SIZE`] if it is not set.
    pub fn default_transaction_size(&self) -> u32 {
        self.default_transaction_size
            .unwrap_or(Self::DEFAULT_TRANSACTION_SIZE)
    }

    // Old accessor names, kept so existing callers keep compiling (#217).

    /// Returns whether notifications are disabled: the inverse of [`Self::notifications()`].
    #[deprecated(
        since = "0.14.0",
        note = "use `notifications()`; note the inverted meaning"
    )]
    pub fn disable_notifications(&self) -> bool {
        !self.notifications
    }

    /// Disables notifications when `value` is true.
    #[deprecated(
        since = "0.14.0",
        note = "use `set_notifications(!value)`; note the inverted meaning"
    )]
    pub fn set_disable_notifications(&mut self, value: bool) -> &mut Self {
        self.notifications = !value;
        self
    }

    /// Disables notifications when `value` is true.
    #[deprecated(
        since = "0.14.0",
        note = "use `with_notifications(!value)`; note the inverted meaning"
    )]
    pub fn with_disable_notifications(mut self, value: bool) -> Self {
        self.notifications = !value;
        self
    }

    /// Returns whether guest and anonymous sessions may be unsigned: true for every
    /// [`SigningMode`] below [`SigningMode::Required`].
    #[deprecated(
        since = "0.14.0",
        note = "use `signing_mode()`; `true` corresponds to `SigningMode::RequiredUnlessGuest` or weaker"
    )]
    pub fn allow_unsigned_guest_access(&self) -> bool {
        self.signing_mode < SigningMode::Required
    }

    /// Sets [`SigningMode::RequiredUnlessGuest`] when `value` is true, and
    /// [`SigningMode::Required`] otherwise.
    #[deprecated(
        since = "0.14.0",
        note = "use `set_signing_mode()`: `true` is `SigningMode::RequiredUnlessGuest`, `false` is `SigningMode::Required`"
    )]
    pub fn set_allow_unsigned_guest_access(&mut self, value: bool) -> &mut Self {
        self.signing_mode = Self::_signing_mode_for_unsigned_guest(value);
        self
    }

    /// Sets [`SigningMode::RequiredUnlessGuest`] when `value` is true, and
    /// [`SigningMode::Required`] otherwise.
    #[deprecated(
        since = "0.14.0",
        note = "use `with_signing_mode()`: `true` is `SigningMode::RequiredUnlessGuest`, `false` is `SigningMode::Required`"
    )]
    pub fn with_allow_unsigned_guest_access(mut self, value: bool) -> Self {
        self.signing_mode = Self::_signing_mode_for_unsigned_guest(value);
        self
    }

    /// The [`SigningMode`] that matches the old `allow_unsigned_guest_access` value:
    /// `true` signed every authenticated session and allowed unsigned guests.
    fn _signing_mode_for_unsigned_guest(allow: bool) -> SigningMode {
        if allow {
            SigningMode::RequiredUnlessGuest
        } else {
            SigningMode::Required
        }
    }

    /// Returns whether compression is enabled.
    #[deprecated(since = "0.14.0", note = "use `compression()`")]
    pub fn compression_enabled(&self) -> bool {
        self.compression
    }

    /// Enables or disables compression.
    #[deprecated(since = "0.14.0", note = "use `set_compression()`")]
    pub fn set_compression_enabled(&mut self, value: bool) -> &mut Self {
        self.compression = value;
        self
    }

    /// Enables or disables compression.
    #[deprecated(since = "0.14.0", note = "use `with_compression()`")]
    pub fn with_compression_enabled(mut self, value: bool) -> Self {
        self.compression = value;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A mode that signs every authenticated session needs a signing algorithm in the
    /// build; the others are checked against the negotiated dialect at session setup.
    /// `Disabled` refuses multichannel, since binding is always signed (MS-SMB2 3.3.5.5),
    /// and multichannel needs a signing algorithm in the build in every mode.
    #[test]
    fn validate_rejects_multichannel_without_signing() {
        use SigningMode::*;
        let refusal = |config: &ConnectionConfig, can_sign| match config._validate_signing(can_sign)
        {
            Ok(()) => None,
            Err(crate::Error::SecurityPolicy(refusal)) => Some(refusal),
            Err(e) => panic!("unexpected error {e}"),
        };
        for mode in [Disabled, Enabled, RequiredUnlessGuest, Required] {
            let config = ConnectionConfig::default()
                .with_signing_mode(mode)
                .with_max_dialect(Some(Dialect::Smb0302))
                .with_multichannel(MultiChannelConfig::Always);
            let expected =
                (mode == Disabled).then_some(SecurityPolicyError::BindingRequiresSigning);
            assert_eq!(refusal(&config, true), expected, "{mode:?}");
            let expected = expected.or(Some(SecurityPolicyError::SigningUnavailable {
                algorithm: None,
            }));
            assert_eq!(refusal(&config, false), expected, "{mode:?}");
            // Without multichannel, `Disabled` is fine.
            let single = config.with_multichannel(MultiChannelConfig::Disabled);
            assert_eq!(refusal(&single, true), None, "{mode:?}");
        }
    }

    #[test]
    fn validate_rejects_signing_modes_the_build_cannot_sign() {
        use SigningMode::*;
        for (mode, needs_signing) in [
            (Disabled, false),
            (Enabled, false),
            (RequiredUnlessGuest, true),
            (Required, true),
        ] {
            let config = ConnectionConfig::default()
                .with_signing_mode(mode)
                .with_max_dialect(Some(Dialect::Smb0302));
            assert!(config._validate_signing(true).is_ok(), "{mode:?}");
            let actual = config._validate_signing(false);
            if needs_signing {
                assert!(
                    matches!(
                        actual,
                        Err(crate::Error::SecurityPolicy(
                            SecurityPolicyError::SigningUnavailable { algorithm: None }
                        ))
                    ),
                    "{mode:?}: {actual:?}"
                );
            } else {
                assert!(actual.is_ok(), "{mode:?}: {actual:?}");
            }
        }
    }

    /// `SigningMode::Disabled` never signs, so it needs `max_dialect` below SMB 3.1.1,
    /// whose TREE_CONNECT is signed (MS-SMB2 3.2.4.2.4). The other modes allow every
    /// dialect. `Disabled` used to be accepted on 3.1.1 and still signed that request.
    #[test]
    fn validate_rejects_disabled_signing_on_smb311() {
        use SigningMode::*;
        let refused = |max_dialect| {
            Some(SecurityPolicyError::SigningDisabledNeedsOlderDialect { max_dialect })
        };
        #[rustfmt::skip]
        let cases = [
            // mode, max dialect, expected
            (Disabled, None, refused(None)),
            (Disabled, Some(Dialect::Smb0311), refused(Some(Dialect::Smb0311))),
            (Disabled, Some(Dialect::Smb0302), None),
            (Disabled, Some(Dialect::Smb021), None),
            (Enabled, None, None),
            (Enabled, Some(Dialect::Smb0311), None),
            (Required, None, None),
        ];
        for (mode, max_dialect, expected) in cases {
            let config = ConnectionConfig::default()
                .with_signing_mode(mode)
                .with_max_dialect(max_dialect);
            // As if the build could sign: `validate()` refuses `Required` without a signer.
            let actual = match config._validate_signing(true) {
                Ok(()) => None,
                Err(crate::Error::SecurityPolicy(refusal)) => Some(refusal),
                Err(e) => panic!("{mode:?}, {max_dialect:?}: unexpected error {e}"),
            };
            assert_eq!(actual, expected, "{mode:?}, {max_dialect:?}");
        }
    }

    #[test]
    fn validate_rejects_unusable_ciphers() {
        let validate = |ciphers| {
            ConnectionConfig::default()
                .with_encryption_ciphers(ciphers)
                ._validate_ciphers()
        };
        assert!(validate(None).is_ok());
        assert!(validate(Some(vec![])).is_err());
        assert!(
            ConnectionConfig::default()
                .with_encryption_mode(EncryptionMode::Disabled)
                .with_encryption_ciphers(Some(vec![]))
                ._validate_ciphers()
                .is_ok()
        );
        for cipher in [
            EncryptionCipher::Aes128Ccm,
            EncryptionCipher::Aes128Gcm,
            EncryptionCipher::Aes256Ccm,
            EncryptionCipher::Aes256Gcm,
        ] {
            assert_eq!(
                validate(Some(vec![cipher])).is_ok(),
                crate::crypto::ENCRYPTING_ALGOS.contains(&cipher),
                "{cipher:?}"
            );
        }
    }

    #[cfg(feature = "posix")]
    #[test]
    fn required_posix_checks_dialect() {
        let mut config = ConnectionConfig {
            posix_extension_mode: PosixExtensionMode::Required,
            ..Default::default()
        };
        assert!(config.validate().is_ok());
        config.max_dialect = Some(Dialect::Smb0302);
        assert!(config.validate().is_err());
    }
}
