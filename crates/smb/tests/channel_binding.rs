//! Binding more channels to a session, and I/O and block copies over them.
//!
//! Unlike `multichannel.rs`, these tests don't discover the server's other
//! interfaces: each extra channel is a new [`Connection`] to the primary
//! connection's own address. That needs nothing but a server with
//! multichannel support, so the tests run wherever the others do.

mod common;
use std::net::SocketAddr;

use common::*;
use serial_test::serial;
use smb::connection::MultiChannelConfig;
use smb::{
    Client, Connection, FileCreateArgs, ReadAt, ReadAtChannel, UncPath, WriteAt, WriteAtChannel,
};
use smb_fscc::{FileAccessMask, FileDispositionInformation};

/// Connects to the default share with multichannel enabled, which the client
/// must advertise in its NEGOTIATE for the server to allow binding. The
/// client also looks for other server interfaces to bind to; against a
/// server it reaches at an address the server doesn't list, such as
/// `localhost`, it finds none.
#[maybe_async::maybe_async]
async fn connect_multichannel() -> smb::Result<(Client, UncPath)> {
    let config = default_connection_config().with_multichannel(MultiChannelConfig::Always);
    make_server_connection(TestConstants::DEFAULT_SHARE, Some(config)).await
}

/// The logon of the tests, for binding.
fn identity() -> sspi::AuthIdentity {
    let (user, password) = TestEnv::credentials();
    sspi::AuthIdentity {
        username: sspi::Username::parse(&user).expect("invalid user name of the tests"),
        password: password.into(),
    }
}

/// Binds `count` more channels to the session of `share_path`, over new
/// connections to `addresses` in turn, or to the primary connection's address
/// if `addresses` is empty.
///
/// Returns the new connections, which the caller keeps, and the channel IDs.
#[maybe_async::maybe_async]
async fn bind_channels(
    client: &Client,
    share_path: &UncPath,
    addresses: &[SocketAddr],
    count: usize,
) -> smb::Result<(Vec<Connection>, Vec<u32>)> {
    let primary = client.get_connection(share_path.server()).await?;
    let info = primary
        .conn_info()
        .expect("the primary connection is negotiated")
        .clone();
    let session = client.get_session(share_path).await?;

    let mut connections = Vec::new();
    let mut channels = Vec::new();
    for i in 0..count {
        let address = addresses
            .get(i % addresses.len().max(1))
            .copied()
            .unwrap_or(info.server_address);
        // The same client GUID, dialect and configuration as the primary
        // connection, as binding requires (MS-SMB2 3.3.5.5.2).
        let connection = Connection::build(
            &info.server_name,
            address,
            info.client_guid,
            info.config.clone(),
        )?;
        connection.connect().await?;
        let channel = connection.bind_session(&session, identity()).await?;
        log::info!("Bound channel {channel} over {address}");
        connections.push(connection);
        channels.push(channel);
    }
    Ok((connections, channels))
}

/// Deterministic contents that differ in every block, so a block written at
/// the wrong offset shows.
fn pattern(len: usize) -> Vec<u8> {
    let mut state = 0x2545_f491_4f6c_dd1du64;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

/// Creates `name` in the share with `data` in it. With `delete_on_close`,
/// the file is deleted when this handle closes, and can't be opened again.
#[maybe_async::maybe_async]
async fn create_file_with(
    client: &Client,
    share_path: &UncPath,
    name: &str,
    data: &[u8],
    delete_on_close: bool,
) -> smb::Result<smb::File> {
    let file = client
        .create_file(
            &share_path.clone().with_path(name),
            &FileCreateArgs::make_overwrite(Default::default(), Default::default()),
        )
        .await?
        .unwrap_file();
    if delete_on_close {
        file.set_info(FileDispositionInformation::default()).await?;
    }
    const CHUNK: usize = 1 << 16;
    for (i, chunk) in data.chunks(CHUNK).enumerate() {
        let written = file.write_at(chunk, (i * CHUNK) as u64).await?;
        assert_eq!(written, chunk.len());
    }
    Ok(file)
}

/// Opens `name`, which exists, for reading. With `delete_on_close`, as in
/// [`create_file_with`].
#[maybe_async::maybe_async]
async fn open_existing(
    client: &Client,
    share_path: &UncPath,
    name: &str,
    delete_on_close: bool,
) -> smb::Result<smb::File> {
    let file = client
        .create_file(
            &share_path.clone().with_path(name),
            &FileCreateArgs::make_open_existing(
                FileAccessMask::new()
                    .with_generic_read(true)
                    .with_delete(true),
            ),
        )
        .await?
        .unwrap_file();
    if delete_on_close {
        file.set_info(FileDispositionInformation::default()).await?;
    }
    Ok(file)
}

/// Reads all of `file` on `channel`.
#[maybe_async::maybe_async]
async fn read_all(file: &smb::File, len: usize, channel: Option<u32>) -> smb::Result<Vec<u8>> {
    let mut data = vec![0u8; len];
    let mut offset = 0;
    while offset < len {
        let end = (offset + (1 << 16)).min(len);
        let read = file
            .read_at_channel(&mut data[offset..end], offset as u64, channel)
            .await?;
        assert!(read > 0, "unexpected end of file at {offset} of {len}");
        offset += read;
    }
    Ok(data)
}

/// A second channel binds, carries reads and writes of a file opened on the
/// first, and its traffic goes over its own connection: once that connection
/// is closed, I/O on the channel fails, and I/O on the primary still works.
#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
#[serial]
async fn test_channel_bind_io() -> Result<(), Box<dyn std::error::Error>> {
    let (client, share_path) = connect_multichannel().await?;
    let primary = client.get_session(&share_path).await?.channel_id();

    let (connections, channels) = bind_channels(&client, &share_path, &[], 1).await?;
    let alt = channels[0];
    assert_ne!(alt, primary);

    let file = create_file_with(&client, &share_path, "channel_bind.bin", &[], true).await?;

    // Written on the new channel, read on the primary one, and the reverse.
    const FIRST: &[u8] = b"written on the bound channel";
    const SECOND: &[u8] = b"written on the primary channel";
    // Not in the assertions: `maybe_async` leaves an `.await` in a macro.
    let written = file.write_at_channel(FIRST, 0, Some(alt)).await?;
    assert_eq!(written, FIRST.len());
    let read = read_all(&file, FIRST.len(), Some(primary)).await?;
    assert_eq!(read, FIRST);
    let written = file
        .write_at_channel(SECOND, FIRST.len() as u64, Some(primary))
        .await?;
    assert_eq!(written, SECOND.len());
    let both = [FIRST, SECOND].concat();
    let read = read_all(&file, both.len(), Some(alt)).await?;
    assert_eq!(read, both);

    connections[0].close().await?;
    let mut buf = [0u8; 4];
    let result = file.read_at_channel(&mut buf, 0, Some(alt)).await;
    assert!(
        result.is_err(),
        "a read on the closed channel's connection succeeded: {result:?}"
    );
    let read = read_all(&file, both.len(), Some(primary)).await?;
    assert_eq!(read, both);

    file.close().await?;
    Ok(())
}

/// A block copy with its reads and writes spread over three channels, primary
/// included, gives a byte-exact copy. The size isn't a multiple of the copy's
/// block, so the last block is partial. `single_threaded` copies over one
/// channel: a bound one.
#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
#[serial]
async fn test_block_copy_over_channels() -> Result<(), Box<dyn std::error::Error>> {
    const LEN: usize = 4 * 1024 * 1024 + 12345;

    let (client, share_path) = connect_multichannel().await?;
    let primary = client.get_session(&share_path).await?.channel_id();
    let (_connections, channels) = bind_channels(&client, &share_path, &[], 2).await?;

    let data = pattern(LEN);
    let writer =
        create_file_with(&client, &share_path, "channel_copy_from.bin", &data, false).await?;
    // A new handle: a `File`'s length is the one it had when opened.
    let from = open_existing(&client, &share_path, "channel_copy_from.bin", true).await?;
    writer.close().await?;
    let to = create_file_with(&client, &share_path, "channel_copy_to.bin", &[], false).await?;
    // The copy takes both files; this handle keeps the destination open.
    let check = open_existing(&client, &share_path, "channel_copy_to.bin", true).await?;

    #[cfg(not(feature = "single_threaded"))]
    {
        let jobs =
            std::collections::HashMap::from([(primary, 2), (channels[0], 2), (channels[1], 2)]);
        smb::resource::block_copy_channel(from, to, &jobs).await?;
    }
    #[cfg(feature = "single_threaded")]
    {
        let _ = primary;
        smb::resource::block_copy_channel_progress(from, to, None, Some(channels[1]))?;
    }

    let mut len_buf = [0u8; 1];
    let past_end = check.read_at(&mut len_buf, LEN as u64).await?;
    assert_eq!(past_end, 0, "the copy is longer than the source");
    let copied = read_all(&check, LEN, None).await?;
    let first_difference = copied.iter().zip(&data).position(|(a, b)| a != b);
    assert_eq!(first_difference, None, "the copy differs from the source");

    check.close().await?;
    Ok(())
}

/// Copy throughput over 1 to N channels, to check that N channels copy about
/// N times as fast as one. Not a pass/fail test: it prints a table. See
/// `README.md` in this directory for how to run it.
#[cfg(not(feature = "single_threaded"))]
#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
#[ignore = "performance test; run with SMB_RUST_TESTS_PERF=1 (see README.md)"]
#[serial]
async fn test_perf_block_copy_channels() -> Result<(), Box<dyn std::error::Error>> {
    use std::collections::HashMap;
    use std::env::var;
    use std::time::Instant;

    // `--include-ignored` runs it, in CI too, so it asks for a variable.
    if var("SMB_RUST_TESTS_PERF").is_err() {
        log::warn!("SMB_RUST_TESTS_PERF is not set; skipping the performance test");
        return Ok(());
    }
    let env_usize = |name: &str, default: usize| {
        var(name).map_or(default, |v| {
            v.parse()
                .unwrap_or_else(|e| panic!("{name}={v:?} is not a number: {e}"))
        })
    };
    let size_mib = env_usize("SMB_RUST_TESTS_PERF_MB", 256);
    let max_channels = env_usize("SMB_RUST_TESTS_PERF_CHANNELS", 4).max(1);
    let jobs_per_channel = env_usize("SMB_RUST_TESTS_PERF_JOBS", 4);
    let addresses = var("SMB_RUST_TESTS_PERF_ADDRESSES")
        .map(|v| {
            v.split(',')
                .map(|a| a.trim().parse().expect("SMB_RUST_TESTS_PERF_ADDRESSES"))
                .collect::<Vec<SocketAddr>>()
        })
        .unwrap_or_default();

    let (client, share_path) = connect_multichannel().await?;
    let primary = client.get_session(&share_path).await?.channel_id();
    let (_connections, bound) =
        bind_channels(&client, &share_path, &addresses, max_channels - 1).await?;
    let all_channels: Vec<u32> = std::iter::once(primary).chain(bound).collect();

    let len = size_mib * 1024 * 1024;
    let data = pattern(len);
    // Kept open, and deleted once the copies are done.
    let source = create_file_with(&client, &share_path, "perf_from.bin", &data, false).await?;
    drop(data);

    let mut rows = Vec::new();
    for n in 1..=max_channels {
        let from = open_existing(&client, &share_path, "perf_from.bin", false).await?;
        let to_name = format!("perf_to_{n}.bin");
        let to = create_file_with(&client, &share_path, &to_name, &[], true).await?;
        let jobs: HashMap<u32, usize> = all_channels[..n]
            .iter()
            .map(|&c| (c, jobs_per_channel))
            .collect();

        let start = Instant::now();
        smb::resource::block_copy_channel(from, to, &jobs).await?;
        let seconds = start.elapsed().as_secs_f64();
        rows.push((n, size_mib as f64 / seconds));
    }

    source
        .set_info(FileDispositionInformation::default())
        .await?;
    source.close().await?;

    let single = rows[0].1;
    println!(
        "\nBlock copy of {size_mib} MiB, {jobs_per_channel} jobs per channel, {} extra address(es)",
        addresses.len()
    );
    println!("| Channels | MiB/s | MiB/s per channel | Throughput / (channels × 1-channel) |");
    println!("| --- | --- | --- | --- |");
    for (n, mibps) in rows {
        println!(
            "| {n} | {mibps:.1} | {:.1} | {:.2} |",
            mibps / n as f64,
            mibps / (n as f64 * single)
        );
    }
    Ok(())
}
