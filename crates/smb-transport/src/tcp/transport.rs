use crate::error::*;
#[cfg(not(feature = "async"))]
use crate::{ShutdownHandle, SmbTcpMessageHeader};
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
    net::{Shutdown, TcpStream},
    sync::Arc,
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
type TcpRead = Arc<TcpStream>;
#[cfg(not(feature = "async"))]
type TcpWrite = Arc<TcpStream>;
pub struct TcpTransport {
    reader: Option<TcpRead>,
    writer: Option<TcpWrite>,
    timeout: Duration,
    #[cfg(not(feature = "async"))]
    receive_frame: ReceiveFrame,
}

/// Keeps the current transport frame intact across socket read timeouts.
#[cfg(not(feature = "async"))]
#[derive(Default)]
struct ReceiveFrame {
    header: [u8; SmbTcpMessageHeader::SIZE],
    body: Option<Vec<u8>>,
    // Offset into the header until it has been parsed, then into the body.
    offset: usize,
}

#[cfg(not(feature = "async"))]
impl ReceiveFrame {
    fn read(&mut self, reader: &TcpStream) -> Result<Vec<u8>> {
        let body = match &mut self.body {
            Some(body) => body,
            slot => {
                Self::read_part(reader, &mut self.header, &mut self.offset)?;
                self.offset = 0;
                let header = SmbTcpMessageHeader::read(&mut io::Cursor::new(self.header))?;
                slot.insert(vec![0; header.stream_protocol_length as usize])
            }
        };

        Self::read_part(reader, body, &mut self.offset)?;
        let data = std::mem::take(body);
        self.body = None;
        self.offset = 0;
        Ok(data)
    }

    fn read_part(mut reader: &TcpStream, buffer: &mut [u8], offset: &mut usize) -> Result<()> {
        while *offset < buffer.len() {
            match reader.read(&mut buffer[*offset..]) {
                Ok(0) => return Err(TransportError::NotConnected),
                Ok(bytes_read) => *offset += bytes_read,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(TcpTransport::map_tcp_error(e)),
            }
        }
        Ok(())
    }
}

impl TcpTransport {
    pub const DEFAULT_PORT: u16 = 445;

    pub fn new(timeout: Duration) -> TcpTransport {
        TcpTransport {
            reader: None,
            writer: None,
            timeout,
            #[cfg(not(feature = "async"))]
            receive_frame: ReceiveFrame::default(),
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
        let socket = Arc::new(socket);
        (socket.clone(), socket)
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
    /// Connection failures and unexpected EOFs are mapped to [TransportError::NotConnected].
    #[inline]
    fn map_tcp_error(e: io::Error) -> TransportError {
        let kind = e.kind();
        let disconnected = match kind {
            io::ErrorKind::ConnectionAborted | io::ErrorKind::UnexpectedEof => true,
            #[cfg(not(feature = "async"))]
            io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::NotConnected => true,
            _ => false,
        };
        if disconnected {
            log::error!("Got IO error: {e} -- Connection Error, notify NotConnected!");
            return TransportError::NotConnected;
        }

        if kind == io::ErrorKind::WouldBlock
            || (cfg!(not(feature = "async")) && kind == io::ErrorKind::TimedOut)
        {
            log::trace!("Socket poll returned {kind:?}: {e}");
        } else {
            log::error!("Got IO error: {e} -- Mapping to IO error.");
        }
        e.into()
    }

    #[maybe_async]
    #[inline]
    async fn receive_exact(&mut self, out_buf: &mut [u8]) -> Result<()> {
        let reader = self.reader.as_mut().ok_or(TransportError::NotConnected)?;
        #[cfg(not(feature = "async"))]
        let mut reader = reader.as_ref();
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
        #[cfg(not(feature = "async"))]
        let mut writer = writer.as_ref();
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
        #[cfg(not(feature = "async"))]
        {
            self.receive_frame = ReceiveFrame::default();
        }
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
                #[cfg(not(feature = "async"))]
                receive_frame: self.receive_frame,
            }),
            Box::new(Self {
                reader: None,
                writer: self.writer,
                ..Self::new(self.timeout)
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
    fn receive(&mut self) -> Result<Vec<u8>> {
        let reader = self.reader.as_ref().ok_or(TransportError::NotConnected)?;
        let data = self.receive_frame.read(reader)?;
        log::trace!(
            "Received SMB message of {} bytes from server: {:?}",
            data.len(),
            data
        );
        Ok(data)
    }

    #[cfg(not(feature = "async"))]
    fn shutdown_handle(&self) -> Result<Option<ShutdownHandle>> {
        let socket = self.reader.as_ref().ok_or(TransportError::NotConnected)?;
        let socket = Arc::downgrade(socket);
        Ok(Some(Box::new(move || {
            if let Some(socket) = socket.upgrade() {
                socket.shutdown(Shutdown::Both)?;
            }
            Ok(())
        })))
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
