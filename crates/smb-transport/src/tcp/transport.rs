#[cfg(not(feature = "async"))]
use crate::SmbTcpMessageHeader;
use crate::error::*;
use crate::{SmbTransport, SmbTransportRead, SmbTransportWrite};

#[cfg(feature = "async")]
use futures_core::future::BoxFuture;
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
    /// The message being received, kept across read timeouts (sync only).
    #[cfg(not(feature = "async"))]
    partial: PartialMessage,
}

/// A message whose bytes have only partly arrived.
///
/// The `multi_threaded` worker polls the socket with a short read timeout. When it fires in
/// the middle of a message, the bytes read so far are kept here, and the next
/// [`receive`][SmbTransportRead::receive] call continues from them. A plain `read_exact`
/// would drop them, and the next message would be parsed from the middle of this one.
#[cfg(not(feature = "async"))]
#[derive(Debug, Default)]
struct PartialMessage {
    header: [u8; SmbTcpMessageHeader::SIZE],
    header_len: usize,
    /// Allocated once the header is complete.
    body: Option<Vec<u8>>,
    body_len: usize,
    last_progress: Option<std::time::Instant>,
}

#[cfg(not(feature = "async"))]
impl PartialMessage {
    /// Reads into `buf[*filled..]` until it is full. On error, `*filled` counts the bytes kept.
    fn fill(
        reader: &mut TcpStream,
        buf: &mut [u8],
        filled: &mut usize,
        last_progress: &mut Option<std::time::Instant>,
    ) -> io::Result<()> {
        while *filled < buf.len() {
            match reader.read(&mut buf[*filled..]) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => {
                    *filled += n;
                    *last_progress = Some(std::time::Instant::now());
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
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
            partial: PartialMessage::default(),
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
        #[cfg(not(feature = "async"))]
        if is_read_timeout_kind(e.kind()) {
            log::trace!("Got IO error: {e} -- read timeout.");
            return TransportError::ReadTimeout;
        }
        log::error!("Got IO error: {e} -- Mapping to IO error.",);
        e.into()
    }

    #[maybe_async::maybe_async]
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

    /// Receives the next message, keeping a partly read message across read timeouts.
    ///
    /// A read timeout is always returned to the caller, so a polling loop can still check
    /// for cancellation, but the bytes read so far stay in [`Self::partial`]. If a message
    /// has started and no byte arrives for the connection timeout, this returns
    /// [`TransportError::NotConnected`]: the stream can no longer be framed.
    #[cfg(not(feature = "async"))]
    fn receive_message(&mut self) -> Result<Vec<u8>> {
        let result = self.continue_message();
        match &result {
            Ok(_) => {}
            Err(TransportError::ReadTimeout) => {
                let stalled = self.partial.header_len > 0
                    && self.timeout != Duration::ZERO
                    && self
                        .partial
                        .last_progress
                        .is_some_and(|t| t.elapsed() >= self.timeout);
                if stalled {
                    log::error!(
                        "No data for {:?} in the middle of a message. Closing the connection.",
                        self.timeout
                    );
                    self.partial = PartialMessage::default();
                    return Err(TransportError::NotConnected);
                }
            }
            // Any other error leaves the stream unusable: drop the partial message.
            Err(_) => self.partial = PartialMessage::default(),
        }
        result
    }

    #[cfg(not(feature = "async"))]
    fn continue_message(&mut self) -> Result<Vec<u8>> {
        let reader = self.reader.as_mut().ok_or(TransportError::NotConnected)?;
        let partial = &mut self.partial;
        if partial.body.is_none() {
            PartialMessage::fill(
                reader,
                &mut partial.header,
                &mut partial.header_len,
                &mut partial.last_progress,
            )
            .map_err(Self::map_tcp_error)?;
            let header = SmbTcpMessageHeader::read(&mut io::Cursor::new(partial.header))?;
            partial.body = Some(vec![0; header.stream_protocol_length as usize]);
        }
        let body = partial.body.as_mut().expect("body allocated above");
        PartialMessage::fill(
            reader,
            body,
            &mut partial.body_len,
            &mut partial.last_progress,
        )
        .map_err(Self::map_tcp_error)?;
        let data = partial.body.take().expect("body allocated above");
        *partial = PartialMessage::default();
        log::trace!("Received SMB message of {} bytes from server.", data.len());
        Ok(data)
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
        // A message partly read from a previous socket does not continue on this one.
        #[cfg(not(feature = "async"))]
        {
            self.partial = PartialMessage::default();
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
                partial: self.partial,
            }),
            Box::new(Self {
                reader: None,
                writer: self.writer,
                timeout: self.timeout,
                #[cfg(not(feature = "async"))]
                partial: PartialMessage::default(),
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
        self.receive_message()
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
    //! Framing tests against a loopback server that pauses in the middle of messages.
    use super::*;
    use crate::SmbTcpMessageHeader;
    use std::net::TcpListener;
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

    /// Unix reports a socket read timeout as `WouldBlock`, Windows as `TimedOut`.
    #[cfg(not(feature = "async"))]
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

    /// Two messages whose bytes arrive with pauses: in the body of the first,
    /// and in the transport header of the second.
    fn split_messages() -> (Vec<Vec<u8>>, Vec<u8>, Vec<u8>) {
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
        (chunks, body1, body2)
    }

    /// Regression test for #207: a read timeout in the middle of a message must not lose
    /// the bytes already read. The `multi_threaded` worker polls with a short timeout like this.
    #[cfg(not(feature = "async"))]
    #[test]
    fn sync_poll_timeouts_keep_message_framing() {
        let (chunks, body1, body2) = split_messages();
        let (addr, server) = serve(chunks, Duration::from_millis(250), Duration::ZERO);

        let mut transport = TcpTransport::new(Duration::from_secs(5));
        transport.connect("localhost", addr).unwrap();
        SmbTransportRead::set_read_timeout(&transport, Duration::from_millis(50)).unwrap();

        let mut poll_timeouts = 0;
        let mut received = vec![];
        while received.len() < 2 {
            match SmbTransportRead::receive(&mut transport) {
                Ok(msg) => received.push(msg),
                Err(TransportError::ReadTimeout) => poll_timeouts += 1,
                Err(e) => panic!("unexpected error: {e}"),
            }
        }
        assert_eq!(received, vec![body1, body2]);
        // Polls between messages report "nothing yet" rather than blocking.
        assert!(poll_timeouts > 0);
        server.join().unwrap();
    }

    /// A poll timeout in the middle of a message still returns to the caller, so a worker
    /// can be stopped while a message trickles in, and the next call completes the message.
    #[cfg(not(feature = "async"))]
    #[test]
    fn sync_poll_returns_in_the_middle_of_a_message() {
        let body = (0..100u8).collect::<Vec<_>>();
        let msg = frame(&body);
        let (addr, server) = serve(
            vec![msg[..20].to_vec(), msg[20..].to_vec()],
            Duration::from_millis(300),
            Duration::ZERO,
        );

        let mut transport = TcpTransport::new(Duration::from_secs(5));
        transport.connect("localhost", addr).unwrap();
        SmbTransportRead::set_read_timeout(&transport, Duration::from_millis(50)).unwrap();

        // Wait until the first part of the message has been read.
        while transport.partial.header_len == 0 {
            let result = SmbTransportRead::receive(&mut transport);
            assert!(matches!(result, Err(TransportError::ReadTimeout)));
        }
        // The rest is still 300 ms away: the call returns a poll timeout and keeps the bytes.
        let result = SmbTransportRead::receive(&mut transport);
        assert!(matches!(result, Err(TransportError::ReadTimeout)));
        assert_eq!(transport.partial.body_len, 16);

        let received = loop {
            match SmbTransportRead::receive(&mut transport) {
                Err(TransportError::ReadTimeout) => continue,
                other => break other.unwrap(),
            }
        };
        assert_eq!(received, body);
        server.join().unwrap();
    }

    /// A message that stops arriving midway for longer than the connection timeout
    /// cannot be framed anymore, so the connection is reported as closed.
    #[cfg(not(feature = "async"))]
    #[test]
    fn sync_stalled_message_reports_not_connected() {
        let msg = frame(&[0u8; 100]);
        let (addr, server) = serve(
            vec![msg[..20].to_vec()],
            Duration::ZERO,
            Duration::from_secs(3),
        );

        let mut transport = TcpTransport::new(Duration::from_millis(300));
        transport.connect("localhost", addr).unwrap();
        SmbTransportRead::set_read_timeout(&transport, Duration::from_millis(50)).unwrap();

        let start = std::time::Instant::now();
        let result = loop {
            match SmbTransportRead::receive(&mut transport) {
                Err(TransportError::ReadTimeout) => continue,
                other => break other,
            }
        };
        let elapsed = start.elapsed();
        assert!(matches!(result, Err(TransportError::NotConnected)));
        assert!(elapsed >= Duration::from_millis(300), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
        drop(transport);
        server.join().unwrap();
    }

    /// The async transport has no poll timeout, but the same pauses must not break framing.
    #[cfg(feature = "async")]
    #[tokio::test]
    async fn async_pauses_keep_message_framing() {
        let (chunks, body1, body2) = split_messages();
        let (addr, server) = serve(chunks, Duration::from_millis(150), Duration::ZERO);

        let mut transport = TcpTransport::new(Duration::from_secs(5));
        transport.connect("localhost", addr).await.unwrap();

        assert_eq!(
            SmbTransportRead::receive(&mut transport).await.unwrap(),
            body1
        );
        assert_eq!(
            SmbTransportRead::receive(&mut transport).await.unwrap(),
            body2
        );
        server.join().unwrap();
    }
}
