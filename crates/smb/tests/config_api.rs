//! Guards the public API of the config structs (#217).
//!
//! This file uses every public accessor with explicit types, so a removed,
//! renamed or retyped accessor fails to compile, and it asserts the default
//! values, so a changed default fails at runtime. Additions don't break it.
//! Change it only for an intended breaking change, and flag that in the PR.
//! It needs no server.

use std::time::Duration;

use smb::connection::{AuthMethodsConfig, EncryptionMode, MultiChannelConfig, SigningMode};
use smb::rpc::ndr::NdrSyntaxes;
use smb::transport::config::TransportConfig;
use smb::{ClientConfig, ConnectionConfig, Dialect, Guid};

#[test]
fn client_config_api() {
    let mut c = ClientConfig::default();
    assert!(c.dfs());
    assert!(c.rpc_syntaxes() == NdrSyntaxes::all());
    assert_eq!(c.connection(), &ConnectionConfig::default());
    assert_ne!(c.client_guid(), ClientConfig::default().client_guid());
    #[cfg(feature = "rdma")]
    assert_eq!(c.rdma_type(), None);

    let _: bool = c.dfs();
    let _: &mut ClientConfig = c.set_dfs(false);
    let _: &ConnectionConfig = c.connection();
    let _: &mut ConnectionConfig = c.connection_mut();
    let _: &mut ClientConfig = c.set_connection(ConnectionConfig::default());
    let _: Guid = c.client_guid();
    let _: &mut ClientConfig = c.set_client_guid(Guid::generate());
    let _: NdrSyntaxes = c.rpc_syntaxes();
    let _: &mut ClientConfig = c.set_rpc_syntaxes(NdrSyntaxes::NDR20);
    #[cfg(feature = "rdma")]
    {
        let _: Option<smb::transport::RdmaType> = c.rdma_type();
        let _: &mut ClientConfig = c.set_rdma_type(None);
        c = c.with_rdma_type(None);
    }

    let c = c
        .with_dfs(true)
        .with_connection(ConnectionConfig::default())
        .with_client_guid(Guid::generate())
        .with_rpc_syntaxes(NdrSyntaxes::all());
    assert!(c.dfs());
}

#[test]
fn connection_config_api() {
    let mut c = ConnectionConfig::default();
    assert_eq!(c.port(), None);
    assert_eq!(c.timeout(), ConnectionConfig::DEFAULT_TIMEOUT);
    assert_eq!(c.min_dialect(), None);
    assert_eq!(c.max_dialect(), None);
    assert_eq!(c.encryption_mode(), EncryptionMode::Allowed);
    // Both modes are ordered from least to most strict.
    assert!(EncryptionMode::Disabled < EncryptionMode::Allowed);
    assert!(EncryptionMode::Allowed < EncryptionMode::Required);
    assert!(SigningMode::Disabled < SigningMode::Enabled);
    assert!(SigningMode::RequiredUnlessGuest < SigningMode::Required);
    assert_eq!(c.signing_mode(), SigningMode::Required);
    assert!(!c.compression());
    #[cfg(feature = "posix")]
    assert_eq!(
        c.posix_extension_mode(),
        smb::connection::PosixExtensionMode::Disabled
    );
    assert_eq!(c.multichannel(), &MultiChannelConfig::Disabled);
    assert_eq!(c.client_name(), &None);
    assert!(c.notifications());
    assert!(!c.smb2_only_negotiate());
    assert_eq!(c.transport(), &TransportConfig::Tcp);
    assert_eq!(c.auth_methods(), &AuthMethodsConfig::default());
    assert_eq!(c.credits_backlog(), None);
    assert_eq!(
        c.default_transaction_size(),
        ConnectionConfig::DEFAULT_TRANSACTION_SIZE
    );
    assert!(c.validate().is_ok());

    let _: Option<u16> = c.port();
    let _: &mut ConnectionConfig = c.set_port(Some(445));
    let _: Duration = c.timeout();
    let _: &mut ConnectionConfig = c.set_timeout(Some(Duration::from_secs(1)));
    let _: Option<Dialect> = c.min_dialect();
    let _: &mut ConnectionConfig = c.set_min_dialect(None);
    let _: Option<Dialect> = c.max_dialect();
    let _: &mut ConnectionConfig = c.set_max_dialect(None);
    let _: EncryptionMode = c.encryption_mode();
    let _: &mut ConnectionConfig = c.set_encryption_mode(EncryptionMode::Required);
    let _: SigningMode = c.signing_mode();
    let _: &mut ConnectionConfig = c.set_signing_mode(SigningMode::Enabled);
    let _: bool = c.compression();
    let _: &mut ConnectionConfig = c.set_compression(true);
    #[cfg(feature = "posix")]
    {
        use smb::connection::PosixExtensionMode;
        let _: PosixExtensionMode = c.posix_extension_mode();
        let _: &mut ConnectionConfig = c.set_posix_extension_mode(PosixExtensionMode::Enabled);
        c = c.with_posix_extension_mode(PosixExtensionMode::Disabled);
    }
    let _: &MultiChannelConfig = c.multichannel();
    let _: &mut ConnectionConfig = c.set_multichannel(MultiChannelConfig::Always);
    let _: &Option<String> = c.client_name();
    let _: &mut ConnectionConfig = c.set_client_name(Some("client".into()));
    let _: bool = c.notifications();
    let _: &mut ConnectionConfig = c.set_notifications(false);
    let _: bool = c.smb2_only_negotiate();
    let _: &mut ConnectionConfig = c.set_smb2_only_negotiate(true);
    let _: &TransportConfig = c.transport();
    let _: &mut TransportConfig = c.transport_mut();
    let _: &mut ConnectionConfig = c.set_transport(TransportConfig::Tcp);
    let _: &AuthMethodsConfig = c.auth_methods();
    let _: &mut AuthMethodsConfig = c.auth_methods_mut();
    let _: &mut ConnectionConfig = c.set_auth_methods(AuthMethodsConfig::default());
    let _: Option<u16> = c.credits_backlog();
    let _: &mut ConnectionConfig = c.set_credits_backlog(Some(128));
    let _: u32 = c.default_transaction_size();
    let _: &mut ConnectionConfig = c.set_default_transaction_size(Some(0x1000));

    let c = c
        .with_port(None)
        .with_timeout(None)
        .with_min_dialect(Some(Dialect::Smb0202))
        .with_max_dialect(Some(Dialect::MAX))
        .with_encryption_mode(EncryptionMode::Allowed)
        .with_signing_mode(SigningMode::Required)
        .with_compression(false)
        .with_multichannel(MultiChannelConfig::Disabled)
        .with_client_name(None)
        .with_notifications(true)
        .with_smb2_only_negotiate(false)
        .with_transport(TransportConfig::Tcp)
        .with_auth_methods(AuthMethodsConfig::default())
        .with_credits_backlog(None)
        .with_default_transaction_size(None);
    assert!(c.validate().is_ok());
}

/// The old names stay as deprecated shims; `disable_notifications` is the
/// inverse of `notifications`, and `allow_unsigned_guest_access` maps to a
/// [`SigningMode`].
#[test]
#[allow(deprecated)]
fn connection_config_deprecated_names() {
    let c = ConnectionConfig::default();
    assert!(!c.disable_notifications());
    assert!(!c.compression_enabled());
    assert!(!c.allow_unsigned_guest_access());

    let c = c
        .with_disable_notifications(true)
        .with_compression_enabled(true)
        .with_allow_unsigned_guest_access(true);
    assert_eq!(c.signing_mode(), SigningMode::RequiredUnlessGuest);
    assert!(c.allow_unsigned_guest_access());
    assert!(!c.notifications());
    assert!(c.disable_notifications());
    assert!(c.compression());
    assert!(c.compression_enabled());

    let mut c = c;
    let _: &mut ConnectionConfig = c.set_disable_notifications(false);
    let _: &mut ConnectionConfig = c.set_compression_enabled(false);
    let _: &mut ConnectionConfig = c.set_allow_unsigned_guest_access(false);
    assert!(c.notifications());
    assert!(!c.compression());
    assert_eq!(c.signing_mode(), SigningMode::Required);
}

#[test]
fn auth_methods_config_api() {
    let mut a = AuthMethodsConfig::default();
    assert!(a.ntlm());
    assert_eq!(
        a.kerberos(),
        cfg!(any(
            feature = "kerberos",
            all(windows, feature = "native-auth")
        ))
    );

    let _: bool = a.ntlm();
    let _: &mut AuthMethodsConfig = a.set_ntlm(false);
    let _: bool = a.kerberos();
    let _: &mut AuthMethodsConfig = a.set_kerberos(false);

    #[cfg(feature = "native-auth")]
    {
        assert!(a.native_sspi());
        let _: bool = a.native_sspi();
        let _: &mut AuthMethodsConfig = a.set_native_sspi(false);
        a = a.with_native_sspi(true);
    }

    let a = a.with_ntlm(true).with_kerberos(true);
    assert!(a.ntlm() && a.kerberos());
}
