#![cfg(feature = "test-multichannel")]

mod common;
use common::*;
use serial_test::serial;
use smb::connection::MultiChannelConfig;
use smb::{FileCreateArgs, ReadAtChannel, WriteAtChannel};
use smb_fscc::FileDispositionInformation;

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

    // Every channel carries I/O of a file opened on the primary one: a write
    // on each, read back on the next.
    let file = client
        .create_file(
            &share_path.clone().with_path("multichannel.bin"),
            &FileCreateArgs::make_overwrite(Default::default(), Default::default()),
        )
        .await?
        .unwrap_file();
    file.set_info(FileDispositionInformation::default()).await?;
    let mut ids: Vec<u32> = channels.keys().copied().collect();
    ids.sort();
    for (i, &channel) in ids.iter().enumerate() {
        let data = format!("written on channel {channel}");
        let offset = (i * 64) as u64;
        let written = file
            .write_at_channel(data.as_bytes(), offset, Some(channel))
            .await?;
        assert_eq!(written, data.len());

        let next = ids[(i + 1) % ids.len()];
        let mut buf = vec![0u8; data.len()];
        let read = file.read_at_channel(&mut buf, offset, Some(next)).await?;
        assert_eq!(&buf[..read], data.as_bytes(), "read on channel {next}");
    }
    file.close().await?;

    Ok(())
}
