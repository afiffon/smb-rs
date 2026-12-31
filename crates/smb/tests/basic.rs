//! A basic create file test.

mod common;
use std::str::FromStr;
use std::time::Duration;

use common::{TestConstants, TestEnv, make_server_connection, use_file};
use serial_test::serial;
use smb::ConnectionConfig;
use smb::connection::{EncryptionMode, SigningMode};
use smb::{AuthenticationError, Client, ClientConfig, SecurityPolicyError, UncPath};
use smb_msg::{Dialect, Status};
use smb_transport::{TransportConfig, TransportError};

#[maybe_async::maybe_async]
async fn _do_minimal_connection_test(
    conn_config: Option<ConnectionConfig>,
    share: Option<&str>,
) -> smb::Result<()> {
    let (client, share_path) =
        make_server_connection(share.unwrap_or(TestConstants::DEFAULT_SHARE), conn_config).await?;
    use_file(&client, &share_path.with_path("basic.txt")).await
}

#[maybe_async::maybe_async]
async fn _test_basic_integration(
    transport: TransportConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    let conn_config = ConnectionConfig::default().with_transport(transport);
    Ok(_do_minimal_connection_test(Some(conn_config), None).await?)
}

/// Guest sessions are never signed (MS-SMB2 3.2.5.3.1), so every signing mode
/// but `Required` accepts them. `Disabled` needs a dialect below SMB 3.1.1.
#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
#[serial]
async fn test_basic_guest() -> smb::Result<()> {
    for (signing_mode, expected) in [
        (SigningMode::Disabled, None),
        (SigningMode::Enabled, None),
        (SigningMode::RequiredUnlessGuest, None),
        (
            SigningMode::Required,
            Some(SecurityPolicyError::GuestSessionRejected),
        ),
    ] {
        log::info!("Guest session with {signing_mode:?}");
        let result = with_temp_env!(
            [
                // A guest has no Kerberos ticket.
                (TestEnv::AUTH, Some(TestEnv::AUTH_NTLM.to_string())),
                (TestEnv::USER, Some(TestEnv::GUEST_USER.to_string())),
                (TestEnv::PASSWORD, Some(TestEnv::GUEST_PASSWORD.to_string())),
            ],
            _do_minimal_connection_test(
                ConnectionConfig::default()
                    .with_signing_mode(signing_mode)
                    .with_max_dialect(
                        (signing_mode == SigningMode::Disabled).then_some(Dialect::Smb0302)
                    )
                    .into(),
                Some(TestConstants::PUBLIC_GUEST_SHARE)
            )
        );
        match (result, expected) {
            (Ok(()), None) => {}
            (Err(smb::Error::SecurityPolicy(refusal)), Some(expected)) if refusal == expected => {}
            (result, expected) => {
                panic!("{signing_mode:?}: expected {expected:?}, got {result:?}")
            }
        }
    }
    Ok(())
}

/// Windows servers have no guest access by default. The refusal isn't signed, so a client that
/// requires signing doesn't trust it (`SigningMode::Required`), and this one lets guests in.
#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
#[serial]
async fn test_guest_is_refused_by_windows() {
    if !TestEnv::is_windows_server() {
        // Samba's test server accepts guests: see `test_basic_guest`.
        return;
    }
    let error = with_temp_env!(
        [
            (TestEnv::USER, Some(TestEnv::GUEST_USER.to_string())),
            (TestEnv::PASSWORD, Some(TestEnv::GUEST_PASSWORD.to_string())),
        ],
        _do_minimal_connection_test(
            Some(ConnectionConfig::default().with_signing_mode(SigningMode::RequiredUnlessGuest)),
            None
        )
    )
    .unwrap_err();
    // Any status that the server gives: Windows 11 sends STATUS_INVALID_PARAMETER.
    assert!(
        matches!(
            error,
            smb::Error::UnexpectedMessageStatus(_) | smb::Error::ReceivedErrorMessage(..)
        ),
        "{error:?}"
    );
}

/// Samba's default `server signing` lets the client choose. `Enabled` and `Disabled`
/// then run unsigned, and `Required` signs. Encryption is disabled so that SMB 3.x
/// traffic after the session setup is plain, and its signing is what protects it.
/// `Disabled` can't use SMB 3.1.1, which signs its TREE_CONNECT (MS-SMB2 3.2.4.2.4):
/// the connection is refused before it reaches the server. The Windows server requires
/// signing, so `Disabled` is refused with every dialect.
#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
#[serial]
async fn test_basic_signing_modes() -> Result<(), Box<dyn std::error::Error>> {
    let mut failures = vec![];
    for dialect in [Dialect::Smb021, Dialect::Smb0302, Dialect::Smb0311] {
        for signing_mode in [
            SigningMode::Disabled,
            SigningMode::Enabled,
            SigningMode::Required,
        ] {
            log::info!("Authenticated session with {dialect:?}, {signing_mode:?}");
            let conn_config = ConnectionConfig::default()
                .with_min_dialect(Some(dialect))
                .with_max_dialect(Some(dialect))
                .with_signing_mode(signing_mode)
                .with_encryption_mode(EncryptionMode::Disabled);
            let expected = if signing_mode != SigningMode::Disabled {
                None
            } else if dialect == Dialect::Smb0311 {
                Some(SecurityPolicyError::SigningDisabledNeedsOlderDialect {
                    max_dialect: Some(dialect),
                })
            } else if TestEnv::is_windows_server() {
                Some(SecurityPolicyError::ServerRequiresSigning)
            } else {
                None
            };
            let result = _do_minimal_connection_test(Some(conn_config), None).await;
            match (result, expected) {
                (Ok(()), None) => {}
                (Err(smb::Error::SecurityPolicy(refusal)), Some(expected))
                    if refusal == expected => {}
                (result, _) => failures.push(format!("{dialect:?}, {signing_mode:?}: {result:?}")),
            }
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("\n").into())
    }
}

#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
#[serial]
async fn test_basic_auth_fail() -> smb::Result<()> {
    with_temp_env!(
        [(
            TestEnv::PASSWORD,
            Some(TestEnv::DEFAULT_PASSWORD.to_string() + "1")
        ),],
        do_test_basic_auth_fail()
    )
}

#[maybe_async::maybe_async]
async fn do_test_basic_auth_fail() -> smb::Result<()> {
    let res = _do_minimal_connection_test(None, None).await.unwrap_err();
    match res {
        smb::Error::UnexpectedMessageStatus(status)
        | smb::Error::ReceivedErrorMessage(status, _) => {
            assert_eq!(status, Status::LogonFailure as u32);
        }
        // Samba can reject the final setup exchange without signing its reply.
        // Signing is required here, so we must reject that unauthenticated reply
        // rather than trust its claimed LogonFailure status (MS-SMB2 3.2.5.1.3).
        smb::Error::SecurityViolation(smb::SecurityViolation::UnsignedMessage { .. }) => {}
        // With Kerberos, the KDC refuses the logon before the server sees any token.
        smb::Error::Authentication(AuthenticationError::Sspi(error)) if TestEnv::is_kerberos() => {
            assert_eq!(error.error_type, sspi::ErrorKind::KdcInvalidRequest);
        }
        error => {
            panic!("Expected LogonFailure or an unauthenticated reply rejection, got {error:?}")
        }
    }
    smb::Result::Ok(())
}

#[maybe_async::maybe_async]
async fn _test_connection_timeout_fail(
    transport_config: TransportConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::time::Instant;

    const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
    let client = Client::new(
        ClientConfig::default().with_connection(
            ConnectionConfig::default()
                .with_timeout(Some(CONNECT_TIMEOUT))
                .with_transport(transport_config),
        ),
    );

    const UNRESPONSIVE_SMB_HOST: &str = "8.8.8.8"; // unless Google decides they like Microsoft...
    let time_before = Instant::now();
    let share_connect_result = client
        .share_connect(
            &UncPath::from_str(&format!("\\\\{}\\share", UNRESPONSIVE_SMB_HOST)).unwrap(),
            "user",
            "password".to_string(),
        )
        .await
        .map(|_| ());
    let time_after = Instant::now();

    if !matches!(
        share_connect_result,
        Err(smb::Error::TransportError(TransportError::ConnectTimeout(
            CONNECT_TIMEOUT
        )))
    ) {
        return Err(format!(
            "Expected OperationTimeout error, got {:?}!",
            share_connect_result
        )
        .into());
    }

    let delta_timeout = time_after.duration_since(time_before);
    let connect_timeout_with_margins_max = CONNECT_TIMEOUT + Duration::from_millis(100);
    let connect_timeout_with_margins_min = CONNECT_TIMEOUT - Duration::from_millis(5);
    if delta_timeout < connect_timeout_with_margins_min
        || delta_timeout > connect_timeout_with_margins_max
    {
        return Err(format!(
            "Expected timeout to be at least {:?}, but it was {:?}!",
            connect_timeout_with_margins_max, delta_timeout
        )
        .into());
    }

    Ok(())
}

/// Generates tests for different transport configurations.
macro_rules! test_transport {
    (
        $($transport_config:ty: $config_value:tt)+
    ) => {
            $(
                pastey::paste!{
#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
#[serial]
async fn [<test_basic_integration_ $transport_config:lower>]() -> Result<(), Box<dyn std::error::Error>> {
    _test_basic_integration(TransportConfig::$config_value).await
}

#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
#[serial]
async fn [<test_connection_timeout_fail_ $transport_config:lower>]() -> Result<(), Box<dyn std::error::Error>> {
    _test_connection_timeout_fail(TransportConfig::$config_value).await
}

            }
        )+
    };

    // Sugary XxxTransport::XxxTransport syntax
    (
        $($transport_config:ty,)+
    ) => {
        test_transport!($($transport_config: $transport_config)+);
    }
}

test_transport!(Tcp,);

#[cfg(feature = "netbios-transport")]
test_transport!(NetBios,);

#[cfg(feature = "test-quic")]
test_transport!(Quic,);

#[cfg(feature = "test-rdma")]
test_transport!(Rdma,);
