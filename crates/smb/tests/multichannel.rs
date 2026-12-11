#![cfg(feature = "test-multichannel")]

mod common;
use common::*;
use serial_test::serial;
use smb::connection::MultiChannelConfig;
use smb::{Connection, Error, Guid, SecurityViolation, SigningMode};
use std::net::ToSocketAddrs;

/// This test is a bit special.
///
/// It must run in the same LAN as the server - otherwise, network interface
/// enumeration will output some unexpected results.
///
/// For example, you cannot run this test from outside of a docker container against a samba container,
/// since the transport is routed through a virtual interface (that we usually bind to localhost:445 on the host).
/// meanwhile, the server detects interfaces with IP addresses in the docker network range.
#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
#[serial]
async fn test_multichannel_connection() -> Result<(), Box<dyn std::error::Error>> {
    let config = default_connection_config().with_multichannel(MultiChannelConfig::Always);
    let (client, share_path) =
        make_server_connection(TestConstants::DEFAULT_SHARE, Some(config)).await?;

    let channels = client.get_channels(&share_path).await?;
    assert!(
        channels.len() > 1,
        "Expected multiple channels, got {}",
        channels.len()
    );

    Ok(())
}

#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
#[serial]
async fn test_multichannel_primary_only() -> smb::Result<()> {
    for mode in [
        MultiChannelConfig::Disabled,
        #[cfg(feature = "rdma")]
        MultiChannelConfig::RdmaOnly,
    ] {
        let config = default_connection_config().with_multichannel(mode);
        let (client, path) =
            make_server_connection(TestConstants::DEFAULT_SHARE, Some(config)).await?;
        assert_eq!(client.get_channels(&path).await?.len(), 1);
    }
    Ok(())
}

#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
#[serial]
async fn test_multichannel_optional_signing() -> Result<(), Box<dyn std::error::Error>> {
    let server = smb_tests_server();
    let address = (server.as_str(), 445).to_socket_addrs()?.next().unwrap();
    let client_guid = Guid::generate();
    let identity = sspi::AuthIdentity {
        username: sspi::Username::parse(
            &std::env::var(TestEnv::USER).unwrap_or_else(|_| TestEnv::DEFAULT_USER.into()),
        )?,
        password: std::env::var(TestEnv::PASSWORD)
            .unwrap_or_else(|_| TestEnv::DEFAULT_PASSWORD.into())
            .into(),
    };
    let config = default_connection_config()
        .with_multichannel(MultiChannelConfig::Always)
        .with_signing_mode(SigningMode::AllowUnsigned);

    let primary = Connection::build(&server, address, client_guid, config.clone())?;
    primary.connect().await?;
    let session = primary.authenticate(identity.clone()).await?;

    let strict = Connection::build(
        &server,
        address,
        client_guid,
        config.clone().with_signing_mode(SigningMode::Required),
    )?;
    strict.connect().await?;
    assert!(matches!(
        strict.bind_session(&session, identity.clone()).await,
        Err(Error::SecurityViolation(
            SecurityViolation::ChannelSigningPolicyMismatch
        ))
    ));

    strict.close().await?;
    let alternate = Connection::build(&server, address, client_guid, config)?;
    alternate.connect().await?;
    let channel_id = alternate.bind_session(&session, identity).await?;
    assert_ne!(channel_id, session.channel_id());

    session.logoff().await?;
    alternate.close().await?;
    primary.close().await?;
    Ok(())
}
