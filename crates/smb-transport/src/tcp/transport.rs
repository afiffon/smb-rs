use crate::error::*;
use crate::{SmbTransport, SmbTransportRead, SmbTransportShutdown, SmbTransportWrite};

use maybe_async::*;
use std::net::SocketAddr;
use std::time::Duration;

#[cfg(not(feature = "async"))]
use std::{
    io::{self, Read, Write},
    net::TcpStream,
};
#[cfg(feature = "async")]
use tokio::{
    io::{self, AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, tcp},
    select,
};

use binrw::prelude::*;

#[cfg(feature = "async")]
type TcpRead = tcp::OwnedReadHalf;
#[cfg(feature = "async")]
type TcpWrite = tcp::OwnedWriteHalf;

#[cfg(not(feature = "async"))]
type TcpRead = TcpStream;
#[cfg(not(feature = "async"))]
type TcpWrite = TcpStream;

#[derive(Debug)]
pub struct TcpTransport {
    reader: Option<TcpRead>,
    writer: Option<TcpWrite>,
    timeout: Duration,
}

impl TcpTransport {
    pub const DEFAULT_PORT: u16 = 445;

    pub fn new(timeout: Duration) -> TcpTransport {
        TcpTransport {
            reader: None,
            writer: None,
            timeout,
        }
    }

    /// Connects to a NetBios server in the specified endpoint with a timeout.
    /// This is the threaded version of [connect](SmbTransport::connect) -
    /// using the [std::net::TcpStream] as the underlying socket provider.
    #[cfg(not(feature = "async"))]
    fn connect_timeout(&mut self, endpoint: &SocketAddr) -> Result<TcpStream> {
        if self.timeout == Duration::ZERO {
            log::debug!("Connecting to {endpoint}.");
            return TcpStream::connect(endpoint).map_err(|e| self.map_connect_error(e));
        }

        log::debug!("Connecting to {endpoint} with timeout {:?}.", self.timeout);
        TcpStream::connect_timeout(endpoint, self.timeout).map_err(|e| self.map_connect_error(e))
    }

    /// Connects to a NetBios server in the specified endpoint with a timeout.
    /// This is the async version of [connect](SmbTransport::connect) -
    /// using the [tokio::net::TcpStream] as the underlying socket provider.
    #[cfg(feature = "async")]
    async fn connect_timeout(&mut self, endpoint: &SocketAddr) -> Result<TcpStream> {
        if self.timeout == Duration::ZERO {
            log::debug!("Connecting to {endpoint}.",);
            return TcpStream::connect(&endpoint)
                .await
                .map_err(|e| self.map_connect_error(e));
        }

        log::debug!("Connecting to {endpoint} with timeout {:?}.", self.timeout);
        select! {
            res = TcpStream::connect(&endpoint) => res.map_err(|e| self.map_connect_error(e)),
            _ = tokio::time::sleep(self.timeout) => Err(
                TransportError::ConnectTimeout(self.timeout)
            ),
        }
    }

    /// Async implementation of split socket to read and write halves.
    #[cfg(feature = "async")]
    fn split_socket(socket: TcpStream) -> Result<(TcpRead, TcpWrite)> {
        Ok(socket.into_split())
    }

    /// Sync implementation of split socket to read and write halves.
    #[cfg(not(feature = "async"))]
    fn split_socket(socket: TcpStream) -> Result<(TcpRead, TcpWrite)> {
        let rsocket = socket.try_clone()?;
        Ok((rsocket, socket))
    }

    /// For synchronous implementations, gets the read timeout for the connection.
    #[cfg(not(feature = "async"))]
    pub fn read_timeout(&self) -> Result<Option<std::time::Duration>> {
        self.reader
            .as_ref()
            .ok_or(TransportError::NotConnected)?
            .read_timeout()
            .map_err(|e| e.into())
    }

    /// Maps an I/O error from a read on an open connection to a [`TransportError`]:
    /// - a socket read timeout is [`TransportError::ReadTimeout`] (sync only);
    /// - anything else is mapped as in [`map_io_error`].
    fn map_read_error(&self, e: io::Error) -> TransportError {
        #[cfg(not(feature = "async"))]
        if is_read_timeout_kind(e.kind())
            && let Some(timeout) = self.read_timeout().ok().flatten()
        {
            log::trace!("Read timed out: {e}");
            return TransportError::ReadTimeout(timeout);
        }
        map_io_error(e)
    }

    /// Maps an error from connecting. A connect timeout is [`TransportError::ConnectTimeout`].
    fn map_connect_error(&self, e: io::Error) -> TransportError {
        log::error!("Failed to connect: {e}");
        match e.kind() {
            io::ErrorKind::TimedOut => TransportError::ConnectTimeout(self.timeout),
            _ => e.into(),
        }
    }
}

#[maybe_async]
impl SmbTransport for TcpTransport {
    async fn connect(&mut self, _server_name: &str, server_address: SocketAddr) -> Result<()> {
        let socket = self.connect_timeout(&server_address).await?;
        socket.set_nodelay(true)?;
        let (r, w) = Self::split_socket(socket)?;
        self.reader = Some(r);
        self.writer = Some(w);
        Ok(())
    }

    fn split(self: Box<Self>) -> Result<(Box<dyn SmbTransportRead>, Box<dyn SmbTransportWrite>)> {
        Ok((
            Box::new(Self {
                reader: self.reader,
                writer: None,
                timeout: self.timeout,
            }),
            Box::new(Self {
                reader: None,
                writer: self.writer,
                timeout: self.timeout,
            }),
        ))
    }

    fn default_port(&self) -> u16 {
        Self::DEFAULT_PORT
    }

    fn remote_address(&self) -> Result<SocketAddr> {
        self.reader
            .as_ref()
            .ok_or(TransportError::NotConnected)?
            .peer_addr()
            .map_err(Into::into)
    }

    /// A handle on a duplicate of the socket (a second descriptor for the same connection).
    fn shutdown_handle(&self) -> Result<Box<dyn SmbTransportShutdown>> {
        let writer = self.writer.as_ref().ok_or(TransportError::NotConnected)?;
        #[cfg(feature = "async")]
        let socket = socket2::SockRef::from(writer.as_ref()).try_clone()?.into();
        #[cfg(not(feature = "async"))]
        let socket = writer.try_clone()?;
        Ok(Box::new(TcpShutdownHandle(socket)))
    }
}

/// The [`SmbTransportShutdown`] of a [`TcpTransport`]: a duplicate of its socket.
#[derive(Debug)]
struct TcpShutdownHandle(std::net::TcpStream);

impl SmbTransportShutdown for TcpShutdownHandle {
    fn shutdown(&self) -> Result<()> {
        map_shutdown_result(self.0.shutdown(std::net::Shutdown::Both), Into::into)
    }
}

/// Maps an I/O error on an open connection to a [`TransportError`]. With
/// [`TcpTransport::map_read_error`], this is the only place the TCP transport inspects I/O
/// error kinds:
/// - a closed or reset connection is [`TransportError::NotConnected`];
/// - anything else stays [`TransportError::IoError`].
///
/// Writes and shutdowns use this directly, never the read-timeout check: on Windows a
/// write's `TimedOut` is a dropped connection, even with a read timeout set on the socket.
fn map_io_error(e: io::Error) -> TransportError {
    if is_connection_closed_kind(e.kind()) {
        log::debug!("Connection closed: {e}");
        return TransportError::NotConnected;
    }
    log::error!("TCP I/O error: {e}");
    e.into()
}

/// Maps the result of shutting a socket down: one that is not connected anymore is not an
/// error, and any other error goes through `map_error`.
fn map_shutdown_result(
    result: io::Result<()>,
    map_error: impl FnOnce(io::Error) -> TransportError,
) -> Result<()> {
    match result {
        Err(e) if e.kind() != io::ErrorKind::NotConnected => Err(map_error(e)),
        _ => Ok(()),
    }
}

#[maybe_async]
impl SmbTransportWrite for TcpTransport {
    async fn send_raw(&mut self, buf: &[u8]) -> Result<()> {
        log::trace!("Sending {} bytes.", buf.len());
        let writer = self.writer.as_mut().ok_or(TransportError::NotConnected)?;
        let result = writer.write_all(buf).await;
        result.map_err(map_io_error)?;
        Ok(())
    }

    async fn shutdown(&mut self) -> Result<()> {
        self.shutdown_socket()
    }
}

impl TcpTransport {
    /// Shuts down both directions of the socket. Both halves, and a
    /// [shutdown handle](SmbTransport::shutdown_handle), share it, so this also ends a read
    /// blocked on the read half.
    fn shutdown_socket(&self) -> Result<()> {
        let writer = self.writer.as_ref().ok_or(TransportError::NotConnected)?;
        #[cfg(feature = "async")]
        let result = socket2::SockRef::from(writer.as_ref()).shutdown(std::net::Shutdown::Both);
        #[cfg(not(feature = "async"))]
        let result = writer.shutdown(std::net::Shutdown::Both);
        map_shutdown_result(result, map_io_error)
    }
}

#[maybe_async]
impl SmbTransportRead for TcpTransport {
    async fn receive_exact(&mut self, out_buf: &mut [u8]) -> Result<()> {
        let reader = self.reader.as_mut().ok_or(TransportError::NotConnected)?;
        log::trace!("Reading {} bytes.", out_buf.len());
        let result = reader.read_exact(out_buf).await;
        result.map_err(|e| self.map_read_error(e))?;
        log::trace!("Read {} bytes OK.", out_buf.len());
        Ok(())
    }

    #[cfg(not(feature = "async"))]
    fn set_read_timeout(&self, timeout: Option<std::time::Duration>) -> Result<()> {
        self.reader
            .as_ref()
            .ok_or(TransportError::NotConnected)?
            .set_read_timeout(timeout)
            .map_err(|e| e.into())
    }
}

#[cfg(test)]
mod tests {
    // Not `use super::*`: it would bring `maybe_async::test` into scope next to `#[test]`.
    use super::{TcpTransport, map_io_error};
    use crate::{SmbTcpMessageHeader, SmbTransport, SmbTransportRead, TransportError};
    use binrw::BinWrite;
    use std::io;
    use std::net::{SocketAddr, TcpListener};
    use std::time::Duration;
    // `maybe_async` drops a `#[cfg]` on an expression statement, so pick the sleep here.
    #[cfg(not(feature = "async"))]
    use std::thread::sleep;
    #[cfg(feature = "async")]
    use tokio::time::sleep;

    /// Prefixes `body` with its transport header.
    fn frame(body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        SmbTcpMessageHeader {
            stream_protocol_length: body.len() as u32,
        }
        .write(&mut std::io::Cursor::new(&mut out))
        .unwrap();
        out.extend_from_slice(body);
        out
    }

    /// Starts a server that writes each chunk, sleeping `pause` before each one,
    /// then keeps the connection open for `hold_after`.
    fn serve(
        chunks: Vec<Vec<u8>>,
        pause: Duration,
        hold_after: Duration,
    ) -> (SocketAddr, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            for chunk in chunks {
                std::thread::sleep(pause);
                std::io::Write::write_all(&mut socket, &chunk).unwrap();
            }
            std::thread::sleep(hold_after);
        });
        (addr, handle)
    }

    /// Two messages whose bytes arrive with pauses: in the body of the first,
    /// and in the transport header of the second. Framing must hold in every mode.
    #[maybe_async::test(feature = "is_sync", async(not(feature = "is_sync"), tokio::test))]
    async fn pauses_keep_message_framing() {
        let body1 = (0..200u8).collect::<Vec<_>>();
        let body2 = b"second message".to_vec();
        let msg1 = frame(&body1);
        let msg2 = frame(&body2);
        let chunks = vec![
            msg1[..SmbTcpMessageHeader::SIZE + 10].to_vec(),
            msg1[SmbTcpMessageHeader::SIZE + 10..].to_vec(),
            msg2[..2].to_vec(),
            msg2[2..].to_vec(),
        ];
        let (addr, server) = serve(chunks, Duration::from_millis(150), Duration::ZERO);

        let mut transport = TcpTransport::new(Duration::from_secs(5));
        transport.connect("localhost", addr).await.unwrap();

        let received = SmbTransportRead::receive(&mut transport).await.unwrap();
        assert_eq!(received, body1);
        let received = SmbTransportRead::receive(&mut transport).await.unwrap();
        assert_eq!(received, body2);
        server.join().unwrap();
    }

    /// A reset or closed connection is `NotConnected`, on a read or a write; other I/O
    /// errors stay `IoError`.
    #[test]
    fn io_error_kinds_map_to_explicit_errors() {
        let transport = TcpTransport::new(Duration::from_secs(1));
        for kind in [
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::BrokenPipe,
            io::ErrorKind::UnexpectedEof,
        ] {
            assert!(matches!(
                transport.map_read_error(kind.into()),
                TransportError::NotConnected
            ));
            assert!(matches!(
                map_io_error(kind.into()),
                TransportError::NotConnected
            ));
        }
        assert!(matches!(
            transport.map_read_error(io::ErrorKind::PermissionDenied.into()),
            TransportError::IoError(_)
        ));
        assert!(matches!(
            map_io_error(io::ErrorKind::PermissionDenied.into()),
            TransportError::IoError(_)
        ));
    }

    /// A read-timeout error kind (`WouldBlock` on Unix, `TimedOut` on Windows) from a read
    /// is a `ReadTimeout` only when a read timeout is set. Without one, `TimedOut` is the
    /// connection timing out, which Windows also reports for a dropped connection. A write's
    /// `TimedOut` is always a dropped connection, even with a read timeout set.
    #[cfg(not(feature = "async"))]
    #[test]
    fn read_timeout_needs_a_configured_timeout() {
        let (addr, server) = serve(vec![], Duration::ZERO, Duration::from_secs(5));
        let mut transport = TcpTransport::new(Duration::from_secs(5));
        transport.connect("localhost", addr).unwrap();
        let timeout_kind = if cfg!(windows) {
            io::ErrorKind::TimedOut
        } else {
            io::ErrorKind::WouldBlock
        };

        assert!(matches!(
            transport.map_read_error(io::ErrorKind::TimedOut.into()),
            TransportError::NotConnected
        ));
        transport
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        assert!(matches!(
            transport.map_read_error(timeout_kind.into()),
            TransportError::ReadTimeout(d) if d == Duration::from_millis(500)
        ));
        assert!(matches!(
            map_io_error(io::ErrorKind::TimedOut.into()),
            TransportError::NotConnected
        ));
        drop(server);
    }

    /// `None` clears a read timeout, and a zero timeout is an error, as for a `TcpStream`.
    #[cfg(not(feature = "async"))]
    #[test]
    fn none_clears_the_read_timeout() {
        let (addr, server) = serve(vec![], Duration::ZERO, Duration::from_secs(5));
        let mut transport = TcpTransport::new(Duration::from_secs(5));
        transport.connect("localhost", addr).unwrap();

        transport
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        transport.set_read_timeout(None).unwrap();
        assert_eq!(transport.read_timeout().unwrap(), None);
        let result = transport.set_read_timeout(Some(Duration::ZERO));
        assert!(
            matches!(result, Err(TransportError::IoError(_))),
            "{result:?}"
        );
        drop(server);
    }

    /// The socket accepts the largest timeout, and a read with it still waits for data.
    /// Some BSDs reject large `SO_RCVTIMEO` values; this checks the platform it runs on.
    /// On Linux, `sock_set_timeout` turns values past `MAX_SCHEDULE_TIMEOUT` into an
    /// infinite timeout, which `getsockopt` reports back as zero (`read_timeout()` returns
    /// `None`), so we don't assert `read_timeout().is_some()` here.
    #[cfg(not(feature = "async"))]
    #[test]
    fn max_read_timeout_is_accepted() {
        let body = b"late".to_vec();
        let (addr, server) = serve(
            vec![frame(&body)],
            Duration::from_millis(300),
            Duration::ZERO,
        );
        let mut transport = TcpTransport::new(Duration::from_secs(5));
        transport.connect("localhost", addr).unwrap();

        transport.set_read_timeout(Some(Duration::MAX)).unwrap();
        let received = SmbTransportRead::receive(&mut transport).unwrap();
        assert_eq!(received, body);
        server.join().unwrap();
    }

    /// Shutting down the write half must end a read blocked on the read half at once.
    /// The `multi_threaded` worker relies on this to stop its receive thread.
    #[maybe_async::test(feature = "is_sync", async(not(feature = "is_sync"), tokio::test))]
    async fn shutdown_wakes_a_blocked_read() {
        let (addr, server) = serve(vec![], Duration::ZERO, Duration::from_secs(5));
        let mut transport = Box::new(TcpTransport::new(Duration::from_secs(5)));
        transport.connect("localhost", addr).await.unwrap();
        let (mut rtransport, mut wtransport) = transport.split().unwrap();

        #[cfg(not(feature = "async"))]
        let reader = std::thread::spawn(move || rtransport.receive());
        #[cfg(feature = "async")]
        let reader = tokio::spawn(async move { rtransport.receive().await });
        std::thread::sleep(Duration::from_millis(100));
        let start = std::time::Instant::now();
        let shutdown = wtransport.shutdown().await;
        shutdown.unwrap();
        #[cfg(not(feature = "async"))]
        let result = reader.join().unwrap();
        #[cfg(feature = "async")]
        let result = reader.await.unwrap();

        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(
            matches!(result, Err(TransportError::NotConnected)),
            "{result:?}"
        );
        drop(server);
    }

    /// A shutdown handle taken before `split` ends a read blocked on the read half and a
    /// write blocked on the write half (the peer doesn't read) at once, from outside the
    /// loops that own them. The connection workers rely on this to stop.
    #[maybe_async::test(feature = "is_sync", async(not(feature = "is_sync"), tokio::test))]
    async fn shutdown_handle_wakes_a_blocked_read_and_write() {
        let (addr, server) = serve(vec![], Duration::ZERO, Duration::from_secs(10));
        let mut transport = Box::new(TcpTransport::new(Duration::from_secs(5)));
        transport.connect("localhost", addr).await.unwrap();
        let handle = transport.shutdown_handle().unwrap();
        let (mut rtransport, mut wtransport) = transport.split().unwrap();
        // More than the socket buffers hold, so the write blocks.
        let large = vec![0; 64 << 20];

        #[cfg(not(feature = "async"))]
        let (reader, writer) = (
            std::thread::spawn(move || rtransport.receive().map(|_| ())),
            std::thread::spawn(move || wtransport.send_raw(&large)),
        );
        #[cfg(feature = "async")]
        let (reader, writer) = (
            tokio::spawn(async move { rtransport.receive().await.map(|_| ()) }),
            tokio::spawn(async move { wtransport.send_raw(&large).await }),
        );
        sleep(Duration::from_millis(200)).await;
        assert!(!reader.is_finished() && !writer.is_finished());

        let start = std::time::Instant::now();
        handle.shutdown().unwrap();
        #[cfg(not(feature = "async"))]
        let results = [reader.join().unwrap(), writer.join().unwrap()];
        #[cfg(feature = "async")]
        let results = [reader.await.unwrap(), writer.await.unwrap()];
        for result in results {
            assert!(
                matches!(result, Err(TransportError::NotConnected)),
                "{result:?}"
            );
        }
        assert!(start.elapsed() < Duration::from_secs(2));
        // A second shutdown is not an error.
        handle.shutdown().unwrap();
        drop(server);
    }
}
