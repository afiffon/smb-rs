//! Guards the public API of the config structs (#217).
//!
//! This file uses every public accessor with explicit types, so a removed,
//! renamed or retyped accessor fails to compile, and it asserts the default
//! values, so a changed default fails at runtime. Additions don't break it.
//! Change it only for an intended breaking change, and flag that in the PR.
//! It needs no server.

use std::time::Duration;

use smb::connection::{AuthMethodsConfig, EncryptionMode, MultiChannelConfig};
use smb::msg_handler::{AsyncMessageIds, ReceiveOptions};
use smb::rpc::ndr::NdrSyntaxes;
use smb::transport::config::TransportConfig;
use smb::{ClientConfig, Command, ConnectionConfig, Dialect, Guid, Status};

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
    assert!(!c.allow_unsigned_guest_access());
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
    let _: bool = c.allow_unsigned_guest_access();
    let _: &mut ConnectionConfig = c.set_allow_unsigned_guest_access(true);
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
        .with_allow_unsigned_guest_access(false)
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
/// inverse of `notifications`.
#[test]
#[allow(deprecated)]
fn connection_config_deprecated_names() {
    let c = ConnectionConfig::default();
    assert!(!c.disable_notifications());
    assert!(!c.compression_enabled());

    let c = c
        .with_disable_notifications(true)
        .with_compression_enabled(true);
    assert!(!c.notifications());
    assert!(c.disable_notifications());
    assert!(c.compression());
    assert!(c.compression_enabled());

    let mut c = c;
    let _: &mut ConnectionConfig = c.set_disable_notifications(false);
    let _: &mut ConnectionConfig = c.set_compression_enabled(false);
    assert!(c.notifications());
    assert!(!c.compression());
}

#[test]
fn auth_methods_config_api() {
    let mut a = AuthMethodsConfig::default();
    assert!(a.ntlm());
    assert_eq!(a.kerberos(), cfg!(feature = "kerberos"));

    let _: bool = a.ntlm();
    let _: &mut AuthMethodsConfig = a.set_ntlm(false);
    let _: bool = a.kerberos();
    let _: &mut AuthMethodsConfig = a.set_kerberos(false);

    let a = a.with_ntlm(true).with_kerberos(true);
    assert!(a.ntlm() && a.kerberos());
}

#[test]
fn receive_options_api() {
    let mut o = ReceiveOptions::default();
    assert_eq!(o.status(), &[Status::Success]);
    assert!(!o.skip_status_check());
    assert_eq!(o.cmd(), None);
    assert_eq!(o.msg_id(), 0);
    assert_eq!(o.channel_id(), None);
    assert!(!o.allow_async());
    assert!(o.async_cancel().is_none());
    assert!(o.async_msg_ids().is_none());
    assert_eq!(o.timeout(), None);

    let _: &[Status] = o.status();
    let _: &mut ReceiveOptions = o.set_status(&[Status::Pending]);
    let _: bool = o.skip_status_check();
    let _: &mut ReceiveOptions = o.set_skip_status_check(true);
    let _: Option<Command> = o.cmd();
    let _: &mut ReceiveOptions = o.set_cmd(Some(Command::Read));
    let _: u64 = o.msg_id();
    let _: &mut ReceiveOptions = o.set_msg_id(1);
    let _: Option<u32> = o.channel_id();
    let _: &mut ReceiveOptions = o.set_channel_id(Some(1));
    let _: bool = o.allow_async();
    let _: &mut ReceiveOptions = o.set_allow_async(true);
    #[cfg(feature = "async")]
    let _: &Option<tokio_util::sync::CancellationToken> = o.async_cancel();
    #[cfg(not(feature = "async"))]
    let _: &Option<std::sync::Arc<std::sync::atomic::AtomicBool>> = o.async_cancel();
    let _: &mut ReceiveOptions = o.set_async_cancel(None);
    let _: &Option<std::sync::Arc<AsyncMessageIds>> = o.async_msg_ids();
    let _: &mut ReceiveOptions = o.set_async_msg_ids(None);
    let _: Option<Duration> = o.timeout();
    let _: &mut ReceiveOptions = o.set_timeout(Some(Duration::from_secs(1)));

    let o = o
        .with_status(&[Status::Success])
        .with_skip_status_check(false)
        .with_cmd(None)
        .with_msg_id(0)
        .with_channel_id(None)
        .with_allow_async(false)
        .with_async_cancel(None)
        .with_async_msg_ids(None)
        .with_timeout(None);
    assert_eq!(o.msg_id(), 0);
}
