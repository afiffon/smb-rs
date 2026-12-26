//! Connection configuration settings.

use std::time::Duration;

use smb_msg::Dialect;
use smb_transport::config::*;

/// Specifies the encryption mode for the connection.
/// Use this as part of the [ConnectionConfig] to specify the encryption mode for the connection.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EncryptionMode {
    /// Encryption is allowed but not required, it's up to the server to decide.
    #[default]
    Allowed,
    /// Encryption is required, and connection will fail if the server does not support it.
    Required,
    /// Encryption is disabled, server might fail the connection if it requires encryption.
    Disabled,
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

    /// External security context provider (e.g. the system GSS-API or Windows SSPI with
    /// Kerberos). When set, it replaces the built-in `sspi` Negotiate package for session
    /// setup: the provider produces the GSS tokens and the session key.
    #[getset(skip)]
    pub(crate) external: Option<ExternalAuthProvider>,
}

impl AuthMethodsConfig {
    /// The external security context provider, if any.
    pub fn external(&self) -> Option<&ExternalAuthProvider> {
        self.external.as_ref()
    }

    /// Sets (or clears) the external security context provider.
    pub fn set_external(&mut self, external: Option<ExternalAuthProvider>) -> &mut Self {
        self.external = external;
        self
    }

    /// Builder form of [`Self::set_external`].
    pub fn with_external(mut self, external: Option<ExternalAuthProvider>) -> Self {
        self.external = external;
        self
    }
}

/// One security context driven by an external GSS-API / SSPI implementation.
///
/// `step` receives the server's security blob (empty on the first call) and returns the
/// client's next blob (possibly empty). Once `is_complete` is true, `session_key` returns the
/// full session key of the security context (`Session.FullSessionKey`, [MS-SMB2] 3.2.5.3.1).
pub trait ExternalAuth: Send + Sync {
    /// Advances the security context.
    fn step(&mut self, server_token: &[u8]) -> Result<Vec<u8>, String>;
    /// Whether the security context is established.
    fn is_complete(&self) -> bool;
    /// The full session key, available once the context is established.
    fn session_key(&self) -> Result<Vec<u8>, String>;
    /// The user name shown in logs.
    fn user_name(&self) -> String {
        String::new()
    }
}

type ExternalAuthFactory = dyn Fn(&str) -> Result<Box<dyn ExternalAuth>, String> + Send + Sync;

/// Factory of [`ExternalAuth`] contexts, called with the server name for each session setup.
#[derive(Clone)]
pub struct ExternalAuthProvider(std::sync::Arc<ExternalAuthFactory>);

impl ExternalAuthProvider {
    /// Wraps a factory function.
    pub fn new(
        f: impl Fn(&str) -> Result<Box<dyn ExternalAuth>, String> + Send + Sync + 'static,
    ) -> Self {
        Self(std::sync::Arc::new(f))
    }

    /// Creates the security context for `server`.
    pub fn create(&self, server: &str) -> Result<Box<dyn ExternalAuth>, String> {
        (self.0)(server)
    }
}

impl std::fmt::Debug for ExternalAuthProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ExternalAuthProvider")
    }
}

impl PartialEq for ExternalAuthProvider {
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for ExternalAuthProvider {}

impl Default for AuthMethodsConfig {
    fn default() -> Self {
        Self {
            ntlm: true,
            kerberos: cfg!(feature = "kerberos"),
            external: None,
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

    /// Sets whether signing may be skipped for guest or anonymous access.
    #[getset(get_copy = "pub")]
    pub(crate) allow_unsigned_guest_access: bool,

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
            allow_unsigned_guest_access: false,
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

#[cfg(all(test, feature = "posix"))]
mod tests {
    use super::*;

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
