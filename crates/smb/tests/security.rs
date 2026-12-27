//! Security violations end to end: a proxy between the client and the real server
//! corrupts a response, which Samba itself never does.
#![cfg(feature = "sign")]

mod common;
use binrw::BinRead;
use common::{TestConstants, default_connection_config, make_connection_to, smb_tests_server};
use serial_test::serial;
use smb::{
    ClientConfig, Error, FileCreateArgs, ReadAt, SecurityViolation, WriteAt,
    connection::{EncryptionMode, SigningMode},
};
use smb_fscc::FileDispositionInformation;
use smb_msg::{Command, Header};
use smb_transport::{SmbTcpMessageHeader, TcpTransport, utils::TransportUtils};
use std::{
    io::{Cursor, Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

/// How long the client may take to notice the violation, and each call after it. Well
/// below the connection timeout, so a call that waits that out fails the test.
const LIMIT: Duration = Duration::from_secs(5);

/// How long the whole test may take, including setup and dropping the client.
const TEST_LIMIT: Duration = Duration::from_secs(60);

/// Ends the test process if the test is still running after [`TEST_LIMIT`]. A thread of
/// its own, so it also catches a call that blocks and never returns, in every mode.
struct Watchdog {
    /// Dropped at the end of the test, which ends the thread.
    _running: mpsc::Sender<()>,
}

impl Watchdog {
    fn start() -> Self {
        let (running, done) = mpsc::channel();
        thread::spawn(move || {
            if done.recv_timeout(TEST_LIMIT) == Err(mpsc::RecvTimeoutError::Timeout) {
                // Not `eprintln!`: the test harness captures it, and it would be lost.
                writeln!(std::io::stderr(), "Test still running after {TEST_LIMIT:?}").ok();
                std::process::exit(1);
            }
        });
        Self { _running: running }
    }
}

/// A TCP proxy for one connection to the tests server. It forwards everything as is,
/// until [`corrupt_next_read`](Self::corrupt_next_read).
struct TamperingProxy {
    port: u16,
    armed: Arc<AtomicBool>,
    /// The message ID of the response the proxy corrupted.
    corrupted: mpsc::Receiver<u64>,
    /// Gets a message when the client closes its side of the connection.
    client_closed: mpsc::Receiver<()>,
}

impl TamperingProxy {
    /// A name the server has a Kerberos service principal for, unlike an IP address.
    const HOST: &'static str = "localhost";

    fn start() -> Self {
        let listener = TcpListener::bind((Self::HOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut server_address = TransportUtils::parse_socket_address(&smb_tests_server()).unwrap();
        if server_address.port() == 0 {
            server_address.set_port(TcpTransport::DEFAULT_PORT);
        }

        let armed = Arc::new(AtomicBool::new(false));
        let (corrupted_tx, corrupted) = mpsc::channel();
        let (client_closed_tx, client_closed) = mpsc::channel();
        let armed_in_proxy = armed.clone();
        thread::spawn(move || {
            let (client, _) = listener.accept().unwrap();
            let server = TcpStream::connect(server_address).unwrap();
            for socket in [&client, &server] {
                socket.set_nodelay(true).unwrap();
            }
            let (from_server, to_client) =
                (server.try_clone().unwrap(), client.try_clone().unwrap());
            thread::spawn(move || {
                let result =
                    Self::forward_responses(from_server, to_client, &armed_in_proxy, &corrupted_tx);
                log::debug!("Proxy: server to client ended: {result:?}");
            });
            Self::forward_requests(client, server, &client_closed_tx);
        });
        Self {
            port,
            armed,
            corrupted,
            client_closed,
        }
    }

    /// Corrupts the last byte of the next signed READ response.
    fn corrupt_next_read(&self) {
        self.armed.store(true, Ordering::SeqCst);
    }

    /// Forwards the client's bytes until either side closes, then closes the server's side.
    fn forward_requests(mut client: TcpStream, mut server: TcpStream, closed: &mpsc::Sender<()>) {
        let mut buffer = vec![0; 1 << 16];
        loop {
            match client.read(&mut buffer) {
                // A client that drops a connection with unread data resets it.
                Ok(0) | Err(_) => {
                    closed.send(()).ok();
                    break;
                }
                Ok(length) => {
                    if let Err(e) = server.write_all(&buffer[..length]) {
                        log::debug!("Proxy: client to server ended: {e}");
                        break;
                    }
                }
            }
        }
        server.shutdown(Shutdown::Both).ok();
    }

    /// Forwards the server's messages until either side closes. Closing the server's side
    /// is not passed on to the client: only the client ends its connection.
    fn forward_responses(
        mut server: TcpStream,
        mut client: TcpStream,
        armed: &AtomicBool,
        corrupted: &mpsc::Sender<u64>,
    ) -> std::io::Result<()> {
        loop {
            let mut frame = vec![0; SmbTcpMessageHeader::SIZE];
            server.read_exact(&mut frame)?;
            let length = SmbTcpMessageHeader::read(&mut Cursor::new(&frame))
                .unwrap()
                .stream_protocol_length;
            frame.resize(SmbTcpMessageHeader::SIZE + length as usize, 0);
            let message = &mut frame[SmbTcpMessageHeader::SIZE..];
            server.read_exact(message)?;

            // Not a plain SMB2 message if it doesn't parse: forwarded as is.
            if let Ok(header) = Header::read_le(&mut Cursor::new(&*message))
                && header.command == Command::Read
                && header.flags.signed()
                && armed.swap(false, Ordering::SeqCst)
            {
                *message.last_mut().unwrap() ^= 1;
                corrupted.send(header.message_id).ok();
            }
            client.write_all(&frame)?;
        }
    }
}

/// Watches `directory` in the background, and returns where the watch's result goes.
#[cfg(not(feature = "single_threaded"))]
fn watch_in_background(
    directory: smb::Directory,
) -> mpsc::Receiver<smb::Result<Vec<smb_fscc::FileNotifyInformation>>> {
    // Nothing in this test creates a directory, so the watch gets no notification.
    let filter = smb_msg::NotifyFilter::new().with_dir_name(true);
    let (tx, rx) = mpsc::channel();
    #[cfg(feature = "async")]
    tokio::spawn(async move { tx.send(directory.watch(filter, false).await).ok() });
    #[cfg(not(feature = "async"))]
    thread::spawn(move || tx.send(directory.watch(filter, false)).ok());
    rx
}

/// A response whose signature doesn't verify (MS-SMB2 3.2.5.1.3) fails its request with the
/// violation, and by default drops the connection: a watch that waits without a deadline
/// and later calls fail with the same violation, and closing the client doesn't hang. With
/// `minimal-security-checks`, only that request fails.
#[test_log::test(maybe_async::test(
    not(feature = "async"),
    async(feature = "async", tokio::test(flavor = "multi_thread"))
))]
#[serial]
async fn test_corrupted_signed_response_drops_the_connection() -> smb::Result<()> {
    const DATA: &[u8] = b"Hello, World!";
    let _watchdog = Watchdog::start();
    let proxy = TamperingProxy::start();
    // Encryption would replace the signatures.
    let config = default_connection_config()
        .with_port(Some(proxy.port))
        .with_signing_mode(SigningMode::Required)
        .with_encryption_mode(EncryptionMode::Disabled);
    let (client, share) = make_connection_to(
        TamperingProxy::HOST,
        TestConstants::DEFAULT_SHARE,
        ClientConfig::default().with_connection(config),
    )
    .await?;
    let file = client
        .create_file(
            &share.clone().with_path("corrupted_response.txt"),
            &FileCreateArgs::make_create_new(Default::default(), Default::default()),
        )
        .await?
        .unwrap_file();
    // The server deletes the file once the connection is gone.
    file.set_info(FileDispositionInformation::default()).await?;
    file.write_at(DATA, 0).await?;
    let mut buffer = [0; DATA.len()];
    // The proxy itself breaks nothing.
    let length = file.read_at(&mut buffer, 0).await?;
    assert_eq!(&buffer[..length], DATA);

    #[cfg(not(feature = "single_threaded"))]
    let watch = {
        let access = smb_fscc::DirAccessMask::new().with_list_directory(true);
        let directory = client
            .create_file(&share, &FileCreateArgs::make_open_existing(access.into()))
            .await?
            .unwrap_dir();
        let watch = watch_in_background(directory);
        // Let the watch reach the server.
        thread::sleep(Duration::from_millis(300));
        assert!(matches!(watch.try_recv(), Err(mpsc::TryRecvError::Empty)));
        watch
    };

    proxy.corrupt_next_read();
    let start = Instant::now();
    let read = file.read_at(&mut buffer, 0).await;
    assert!(start.elapsed() < LIMIT, "read took {:?}", start.elapsed());
    let message_id = proxy.corrupted.try_recv().expect("no response corrupted");
    let violation = SecurityViolation::InvalidSignature {
        command: Command::Read,
        message_id,
    };
    assert!(
        matches!(read, Err(Error::SecurityViolation(v)) if v == violation),
        "{read:?}"
    );

    if cfg!(feature = "minimal-security-checks") {
        let length = file.read_at(&mut buffer, 0).await?;
        assert_eq!(&buffer[..length], DATA);
        return client.close().await;
    }

    // The client closes the connection itself, before anyone calls `close`.
    proxy
        .client_closed
        .recv_timeout(LIMIT)
        .expect("the client kept the connection open");

    #[cfg(not(feature = "single_threaded"))]
    {
        let watched = watch
            .recv_timeout(LIMIT)
            .expect("the watch still waits on the dropped connection");
        assert!(
            matches!(watched, Err(Error::SecurityViolation(v)) if v == violation),
            "{watched:?}"
        );
    }

    let start = Instant::now();
    let later = file.read_at(&mut buffer, 0).await;
    assert!(
        matches!(later, Err(Error::SecurityViolation(v)) if v == violation),
        "{later:?}"
    );
    let closed = client.close().await;
    assert!(
        matches!(&closed, Ok(()) | Err(Error::SecurityViolation(_))),
        "{closed:?}"
    );
    drop(file);
    drop(client);
    assert!(
        start.elapsed() < LIMIT,
        "calls on the dropped connection took {:?}",
        start.elapsed()
    );
    Ok(())
}
