use crate::error::*;
use crate::{SmbTransport, SmbTransportRead, SmbTransportWrite};

#[cfg(feature = "async")]
use futures_core::future::BoxFuture;
use maybe_async::*;
use std::net::SocketAddr;
use std::time::Duration;

#[cfg(feature = "async")]
use futures_util::FutureExt;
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
    /// This is the threaded version of [connect](NetBiosClient::connect) -
    /// using the [std::net::TcpStream] as the underlying socket provider.
    #[cfg(not(feature = "async"))]
    fn connect_timeout(&mut self, endpoint: &SocketAddr) -> Result<TcpStream> {
        if self.timeout == Duration::ZERO {
            log::debug!("Connecting to {endpoint}.");
            return TcpStream::connect(endpoint).map_err(Into::into);
        }

        log::debug!("Connecting to {endpoint} with timeout {:?}.", self.timeout);
        TcpStream::connect_timeout(endpoint, self.timeout).map_err(|e| match e.kind() {
            io::ErrorKind::TimedOut => {
                log::error!("Connection timed out after {:?}", self.timeout);
                TransportError::Timeout(self.timeout)
            }
            _ => {
                log::error!("Failed to connect to {endpoint}: {e}");
                e.into()
            }
        })
    }

    /// Connects to a NetBios server in the specified endpoint with a timeout.
    /// This is the async version of [connect](NetBiosClient::connect) -
    /// using the [tokio::net::TcpStream] as the underlying socket provider.
    #[cfg(feature = "async")]
    async fn connect_timeout(&mut self, endpoint: &SocketAddr) -> Result<TcpStream> {
        if self.timeout == Duration::ZERO {
            log::debug!("Connecting to {endpoint}.",);
            return TcpStream::connect(&endpoint).await.map_err(Into::into);
        }

        log::debug!("Connecting to {endpoint} with timeout {:?}.", self.timeout);
        select! {
            res = TcpStream::connect(&endpoint) => res.map_err(Into::into),
            _ = tokio::time::sleep(self.timeout) => Err(
                TransportError::Timeout(self.timeout)
            ),
        }
    }

    /// Async implementation of split socket to read and write halves.
    #[cfg(feature = "async")]
    fn split_socket(socket: TcpStream) -> (TcpRead, TcpWrite) {
        let (r, w) = socket.into_split();
        (r, w)
    }

    /// Sync implementation of split socket to read and write halves.
    #[cfg(not(feature = "async"))]
    fn split_socket(socket: TcpStream) -> (TcpRead, TcpWrite) {
        let rsocket = socket.try_clone().unwrap();
        let wsocket = socket;

        (rsocket, wsocket)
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

    /// Maps a TCP error to a crate error.
    /// Connection aborts and unexpected EOFs are mapped to [Error::NotConnected].
    #[inline]
    fn map_tcp_error(e: io::Error) -> TransportError {
        if e.kind() == io::ErrorKind::ConnectionAborted || e.kind() == io::ErrorKind::UnexpectedEof
        {
            log::error!("Got IO error: {e} -- Connection Error, notify NotConnected!");
            return TransportError::NotConnected;
        }
        if is_read_timeout_kind(e.kind()) {
            log::trace!("Got IO error: {e} -- read timeout.");
            return TransportError::ReadTimeout;
        }
        log::error!("Got IO error: {e} -- Mapping to IO error.",);
        e.into()
    }

    #[maybe_async]
    #[inline]
    async fn receive_exact(&mut self, out_buf: &mut [u8]) -> Result<()> {
        let reader = self.reader.as_mut().ok_or(TransportError::NotConnected)?;
        log::trace!("Reading {} bytes.", out_buf.len());
        reader
            .read_exact(out_buf)
            .await
            .map_err(Self::map_tcp_error)?;
        log::trace!("Read {} bytes OK.", out_buf.len());
        Ok(())
    }

    #[maybe_async::maybe_async]
    #[inline]
    async fn send_raw(&mut self, message: &[u8]) -> Result<()> {
        log::trace!("Sending {} bytes.", message.len());
        let writer = self.writer.as_mut().ok_or(TransportError::NotConnected)?;
        writer
            .write_all(message)
            .await
            .map_err(Self::map_tcp_error)?;
        Ok(())
    }

    #[maybe_async::maybe_async]
    #[inline]
    async fn do_connect(&mut self, _server_name: &str, server_address: SocketAddr) -> Result<()> {
        let socket = self.connect_timeout(&server_address).await?;
        socket.set_nodelay(true)?;
        let (r, w) = Self::split_socket(socket);
        self.reader = Some(r);
        self.writer = Some(w);
        Ok(())
    }
}

impl SmbTransport for TcpTransport {
    #[cfg(feature = "async")]
    fn connect<'a>(
        &'a mut self,
        server_name: &'a str,
        server_address: SocketAddr,
    ) -> BoxFuture<'a, Result<()>> {
        self.do_connect(server_name, server_address).boxed()
    }
    #[cfg(not(feature = "async"))]
    fn connect(&mut self, server_name: &str, server_address: SocketAddr) -> Result<()> {
        self.do_connect(server_name, server_address)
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
}

impl SmbTransportWrite for TcpTransport {
    #[cfg(feature = "async")]
    fn send_raw<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, Result<()>> {
        self.send_raw(buf).boxed()
    }
    #[cfg(not(feature = "async"))]
    fn send_raw(&mut self, buf: &[u8]) -> Result<()> {
        self.send_raw(buf)
    }

    #[cfg(not(feature = "async"))]
    fn shutdown(&mut self) -> Result<()> {
        let writer = self.writer.as_ref().ok_or(TransportError::NotConnected)?;
        // Both halves share one socket (see `split_socket`), so this also wakes a read
        // blocked on the read half. A socket the peer already closed is not an error here.
        match writer.shutdown(std::net::Shutdown::Both) {
            Err(e) if e.kind() != io::ErrorKind::NotConnected => Err(Self::map_tcp_error(e)),
            _ => Ok(()),
        }
    }
}

impl SmbTransportRead for TcpTransport {
    #[cfg(feature = "async")]
    fn receive_exact<'a>(&'a mut self, out_buf: &'a mut [u8]) -> BoxFuture<'a, Result<()>> {
        self.receive_exact(out_buf).boxed()
    }
    #[cfg(not(feature = "async"))]
    fn receive_exact(&mut self, out_buf: &mut [u8]) -> Result<()> {
        self.receive_exact(out_buf)
    }

    #[cfg(not(feature = "async"))]
    fn set_read_timeout(&self, timeout: std::time::Duration) -> Result<()> {
        self.reader
            .as_ref()
            .ok_or(TransportError::NotConnected)?
            .set_read_timeout(Some(timeout))
            .map_err(|e| e.into())
    }
}

#[cfg(test)]
mod tests {
    // Not `use super::*`: it would bring `maybe_async::test` into scope next to `#[test]`.
    use super::TcpTransport;
    use crate::{SmbTcpMessageHeader, SmbTransport, SmbTransportRead, TransportError};
    use binrw::BinWrite;
    use std::io;
    use std::net::{SocketAddr, TcpListener};
    use std::time::Duration;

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

    /// Unix reports a socket read timeout as `WouldBlock`, Windows as `TimedOut`.
    #[test]
    fn read_timeout_kinds_map_to_read_timeout() {
        for kind in [io::ErrorKind::WouldBlock, io::ErrorKind::TimedOut] {
            assert!(matches!(
                TcpTransport::map_tcp_error(kind.into()),
                TransportError::ReadTimeout
            ));
        }
        assert!(matches!(
            TcpTransport::map_tcp_error(io::ErrorKind::ConnectionReset.into()),
            TransportError::IoError(_)
        ));
    }

    /// The threaded worker stops its receive thread by shutting down the write half:
    /// a read blocked on the read half must return at once.
    #[cfg(not(feature = "async"))]
    #[test]
    fn shutdown_wakes_a_blocked_read() {
        let (addr, server) = serve(vec![], Duration::ZERO, Duration::from_secs(5));
        let mut transport = Box::new(TcpTransport::new(Duration::from_secs(5)));
        transport.connect("localhost", addr).unwrap();
        let (mut rtransport, mut wtransport) = transport.split().unwrap();

        let reader = std::thread::spawn(move || rtransport.receive());
        std::thread::sleep(Duration::from_millis(100));
        let start = std::time::Instant::now();
        wtransport.shutdown().unwrap();
        let result = reader.join().unwrap();

        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(
            matches!(result, Err(TransportError::NotConnected)),
            "{result:?}"
        );
        drop(server);
    }
}
