use std::{io::Cursor, net::SocketAddr, time::Duration};

use super::msg::*;
use crate::{TcpTransport, TransportError, traits::*};

use binrw::{BinRead, BinWrite};
use maybe_async::*;
pub struct NetBiosTransport {
    tcp: Box<dyn SmbTransport>,
    /// Bounds the TCP connect and the wait for the session response. Zero means no bound,
    /// as in [`TcpTransport`].
    timeout: Duration,
}
use crate::error::Result;

impl NetBiosTransport {
    pub fn new(timeout: Duration) -> NetBiosTransport {
        NetBiosTransport {
            tcp: Box::new(TcpTransport::new(timeout)),
            timeout,
        }
    }

    /// Runs [`Self::netbios_session_setup`] within the transport's timeout, so a server
    /// that never answers the session request fails the connect with
    /// [`TransportError::ConnectTimeout`].
    #[cfg(feature = "async")]
    async fn netbios_session_setup_within_timeout(&mut self) -> Result<()> {
        let timeout = self.timeout;
        if timeout == Duration::ZERO {
            return self.netbios_session_setup().await;
        }
        tokio::time::timeout(timeout, self.netbios_session_setup())
            .await
            .map_err(|_| TransportError::ConnectTimeout(timeout))?
    }

    /// Runs [`Self::netbios_session_setup`] with the transport's timeout as the socket read
    /// timeout, so a server that never answers the session request fails the connect with
    /// [`TransportError::ConnectTimeout`]. The read timeout is cleared afterwards, as a
    /// freshly connected [`TcpTransport`] has none; the connection worker sets its own.
    #[cfg(not(feature = "async"))]
    fn netbios_session_setup_within_timeout(&mut self) -> Result<()> {
        let timeout = self.timeout;
        if timeout == Duration::ZERO {
            return self.netbios_session_setup();
        }
        self.tcp.set_read_timeout(Some(timeout))?;
        match self.netbios_session_setup() {
            Err(TransportError::ReadTimeout(_)) => Err(TransportError::ConnectTimeout(timeout)),
            Err(e) => Err(e),
            Ok(()) => self.tcp.set_read_timeout(None),
        }
    }

    #[maybe_async]
    async fn netbios_session_setup(&mut self) -> Result<()> {
        let session_request = NBSessionRequest {
            called_name: NetBiosName::new("*SMBSERVER".to_string(), 0x20),
            calling_name: NetBiosName::new("SmbClient".to_string(), 0x0),
        };

        let mut req_buf = Vec::new();
        session_request.write(&mut Cursor::new(&mut req_buf))?;
        log::debug!("Sending NetBIOS session request");
        let mut header_cursor = Cursor::new([0u8; NBSSPacketHeader::SIZE]);
        let header = NBSSPacketHeader {
            ptype: NBSSPacketType::SessionRequest,
            flags: 0,
            length: req_buf.len() as u16,
        };
        header.write(&mut header_cursor)?;
        self.tcp
            .send_raw(header_cursor.into_inner().as_slice())
            .await?;
        self.tcp.send_raw(req_buf.as_slice()).await?;

        log::debug!("Waiting for NetBIOS session response");
        let header = self.netbios_receive_header().await?;
        // The server answers a session request with a positive, negative or
        // retarget response (RFC 1002 4.3.3-4.3.5), whose trailers have fixed sizes:
        // none for a positive response, the error code for a negative one.
        // Retargeting is not supported.
        let trailer_size = match header.ptype {
            NBSSPacketType::PositiveSessionResponse => 0,
            NBSSPacketType::NegativeSessionResponse => 1,
            ptype => {
                log::debug!("Expected a NetBIOS session response, got packet type {ptype:?}");
                return Err(TransportError::InvalidMessage);
            }
        };
        if usize::from(header.length) != trailer_size {
            log::debug!(
                "NetBIOS {:?} has a {}-byte trailer, expected {trailer_size}",
                header.ptype,
                header.length
            );
            return Err(TransportError::InvalidMessage);
        }
        // Read the whole trailer, so the next read starts at the next packet.
        let mut trailer = [0u8; 1];
        let trailer = &mut trailer[..trailer_size];
        self.tcp.receive_exact(trailer).await?;

        let nbss_packet = NBSSTrailer::read_args(&mut Cursor::new(trailer), (header.ptype,))?;

        match nbss_packet {
            NBSSTrailer::PositiveSessionResponse(_) => {
                log::debug!("NetBIOS session request succeeded.");
            }
            NBSSTrailer::NegativeSessionResponse(response) => {
                return Err(TransportError::NetBiosSessionRejected(
                    response.error_code as u8,
                ));
            }
            x => unreachable!("packet type is checked above, got {x:?}"),
        }

        Ok(())
    }

    #[maybe_async]
    async fn netbios_receive_header(&mut self) -> Result<NBSSPacketHeader> {
        let mut header = [0u8; NBSSPacketHeader::SIZE];
        self.tcp.receive_exact(&mut header).await?;

        let header = NBSSPacketHeader::read(&mut Cursor::new(&header))?;
        Ok(header)
    }
}

#[maybe_async]
impl SmbTransport for NetBiosTransport {
    /// Starts the underlying TCP connection, and sends NetBIOS session request and expects a session response.
    async fn connect(&mut self, server_name: &str, address: SocketAddr) -> Result<()> {
        log::debug!("Connecting to NetBIOS Session services TCP...");
        self.tcp.connect(server_name, address).await?;

        log::info!("Performing NetBIOS session setup...");
        self.netbios_session_setup_within_timeout().await?;

        log::debug!("NetBIOS session setup completed.");
        Ok(())
    }

    fn default_port(&self) -> u16 {
        139
    }

    fn split(self: Box<Self>) -> Result<(Box<dyn SmbTransportRead>, Box<dyn SmbTransportWrite>)> {
        // SMB2 default transport (TCP) is actuall compatible with NetBIOS,
        // after setting up the session as performed in `connect()` above.
        // So we can just return the TCP transport as the read/write transport.
        // That's also why we don't need to override send/receive methods in trait impls below.
        self.tcp.split()
    }

    fn remote_address(&self) -> Result<std::net::SocketAddr> {
        self.tcp.remote_address()
    }

    fn shutdown_handle(&self) -> Result<Box<dyn SmbTransportShutdown>> {
        self.tcp.shutdown_handle()
    }
}

#[maybe_async]
impl SmbTransportRead for NetBiosTransport {
    async fn receive_exact(&mut self, out_buf: &mut [u8]) -> Result<()> {
        self.tcp.receive_exact(out_buf).await
    }

    #[cfg(not(feature = "async"))]
    fn set_read_timeout(&self, timeout: Option<std::time::Duration>) -> Result<()> {
        self.tcp.set_read_timeout(timeout)
    }
}

#[maybe_async]
impl SmbTransportWrite for NetBiosTransport {
    async fn send_raw(&mut self, buf: &[u8]) -> Result<()> {
        self.tcp.send_raw(buf).await
    }

    async fn shutdown(&mut self) -> Result<()> {
        self.tcp.shutdown().await
    }
}

#[cfg(test)]
mod tests {
    // Not `use super::*`: it would bring `maybe_async::test` into scope next to `#[test]`.
    use super::NetBiosTransport;
    use crate::{SmbTcpMessageHeader, SmbTransport, SmbTransportRead, TransportError};
    use binrw::BinWrite;
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener};
    use std::time::Duration;

    /// Starts a server that reads the session request and answers with `reply`. Then it
    /// closes the connection if `close` is set, and otherwise keeps it open until the
    /// client closes it.
    fn serve(reply: Vec<u8>, close: bool) -> (SocketAddr, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            // Header and two encoded names (34 bytes each).
            let mut request = [0u8; 4 + 2 * 34];
            socket.read_exact(&mut request).unwrap();
            assert_eq!(request[..4], [0x81, 0x00, 0x00, 0x44]);
            socket.write_all(&reply).unwrap();
            if close {
                return;
            }
            // Ends on EOF, or on a reset if the client left bytes unread.
            let closed = socket.read_to_end(&mut Vec::new());
            log::debug!("Client closed the connection: {closed:?}");
        });
        (addr, handle)
    }

    /// Connects to a server that answers the session request with `reply`, and returns the
    /// result of `connect`.
    #[maybe_async::maybe_async]
    async fn connect_with(reply: &[u8], close: bool) -> crate::error::Result<()> {
        let (addr, server) = serve(reply.to_vec(), close);
        let mut transport = NetBiosTransport::new(Duration::from_secs(5));
        let result = transport.connect("localhost", addr).await;
        drop(transport);
        server.join().unwrap();
        result
    }

    /// A server that accepts the connection but never answers the session request makes
    /// `connect` fail with the transport's timeout, instead of waiting for the response
    /// forever. The server gives up after a few seconds, so without the timeout the test
    /// fails (the client sees the connection close) rather than hanging.
    #[maybe_async::test(feature = "is_sync", async(not(feature = "is_sync"), tokio::test))]
    async fn unanswered_session_request_times_out() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            // Reads the request and never replies. Ends when the client closes, or after
            // the read timeout.
            let closed = socket.read_to_end(&mut Vec::new());
            log::debug!("Server stopped waiting: {closed:?}");
        });

        let timeout = Duration::from_millis(300);
        let mut transport = NetBiosTransport::new(timeout);
        let start = std::time::Instant::now();
        let result = transport.connect("localhost", addr).await;
        let elapsed = start.elapsed();
        drop(transport);
        server.join().unwrap();
        assert!(
            matches!(result, Err(TransportError::ConnectTimeout(t)) if t == timeout),
            "{result:?} after {elapsed:?}"
        );
        assert!(elapsed < Duration::from_secs(4), "{elapsed:?}");
    }

    /// After a positive session response (RFC 1002 4.3.3), SMB messages are framed as
    /// over TCP.
    #[maybe_async::test(feature = "is_sync", async(not(feature = "is_sync"), tokio::test))]
    async fn positive_session_response_then_message() {
        let body = b"smb message".to_vec();
        let mut framed = Vec::new();
        SmbTcpMessageHeader {
            stream_protocol_length: body.len() as u32,
        }
        .write(&mut std::io::Cursor::new(&mut framed))
        .unwrap();
        framed.extend_from_slice(&body);
        let mut reply = vec![0x82, 0x00, 0x00, 0x00];
        reply.extend_from_slice(&framed);
        let (addr, server) = serve(reply, false);

        let mut transport = NetBiosTransport::new(Duration::from_secs(5));
        transport.connect("localhost", addr).await.unwrap();
        let received = SmbTransportRead::receive(&mut transport).await.unwrap();
        assert_eq!(received, body);
        drop(transport);
        server.join().unwrap();
    }

    /// A negative session response (RFC 1002 4.3.4) is reported as such, with each error
    /// code RFC 1002 defines read from the trailer.
    #[maybe_async::test(feature = "is_sync", async(not(feature = "is_sync"), tokio::test))]
    async fn negative_session_response_is_rejected() {
        for code in [0x80, 0x81, 0x82, 0x83, 0x8F] {
            let result = connect_with(&[0x83, 0x00, 0x00, 0x01, code], false).await;
            assert!(
                matches!(result, Err(TransportError::NetBiosSessionRejected(c)) if c == code),
                "{code:#04x}: {result:?}"
            );
        }
    }

    /// An error code RFC 1002 doesn't define is a parse error.
    #[maybe_async::test(feature = "is_sync", async(not(feature = "is_sync"), tokio::test))]
    async fn negative_session_response_with_unknown_code_is_a_parse_error() {
        let result = connect_with(&[0x83, 0x00, 0x00, 0x01, 0x84], false).await;
        assert!(
            matches!(result, Err(TransportError::ParseError(_))),
            "{result:?}"
        );
    }

    /// Session response trailers have fixed sizes: none for a positive response, one byte
    /// for a negative one. Any other length is an invalid message, and its bytes are not
    /// read.
    #[maybe_async::test(feature = "is_sync", async(not(feature = "is_sync"), tokio::test))]
    async fn session_response_with_wrong_length_is_rejected() {
        let replies: [&[u8]; 4] = [
            &[0x82, 0x00, 0x00, 0x01, 0x00],
            &[0x82, 0x00, 0xFF, 0xFF],
            &[0x83, 0x00, 0x00, 0x00],
            &[0x83, 0x00, 0x00, 0x02, 0x8F, 0x00],
        ];
        for reply in replies {
            let result = connect_with(reply, false).await;
            assert!(
                matches!(result, Err(TransportError::InvalidMessage)),
                "{reply:02x?}: {result:?}"
            );
        }
    }

    /// A packet other than a positive or negative session response is an invalid message,
    /// whatever its trailer holds: a session request (here with name bytes below `'A'`),
    /// a retarget response (RFC 1002 4.3.5, not supported), and a keep-alive (4.3.7) sent
    /// before the session response, which RFC 1002 only allows once the session is up.
    #[maybe_async::test(feature = "is_sync", async(not(feature = "is_sync"), tokio::test))]
    async fn non_response_packet_is_rejected() {
        let mut request = vec![0x81, 0x00, 0x00, 0x44, 0x20];
        request.extend_from_slice(&[0x00; 0x43]);
        let retarget = [0x84, 0x00, 0x00, 0x06, 127, 0, 0, 1, 0x00, 0x8B];
        let keep_alive = [0x85, 0x00, 0x00, 0x00, 0x82, 0x00, 0x00, 0x00];
        for reply in [&request[..], &retarget, &keep_alive] {
            let result = connect_with(reply, false).await;
            assert!(
                matches!(result, Err(TransportError::InvalidMessage)),
                "{:02x?}: {result:?}",
                &reply[..4]
            );
        }
    }

    /// A header with flags set (RFC 1002 4.3.1; only the length extension bit is defined,
    /// and a session response never needs it) is a parse error.
    #[maybe_async::test(feature = "is_sync", async(not(feature = "is_sync"), tokio::test))]
    async fn header_with_flags_is_a_parse_error() {
        for flags in [0x01, 0x80] {
            let result = connect_with(&[0x82, flags, 0x00, 0x00], false).await;
            assert!(
                matches!(result, Err(TransportError::ParseError(_))),
                "{flags:#04x}: {result:?}"
            );
        }
    }

    /// A server that closes the connection before its response is complete, in the header
    /// or in the trailer, leaves the client not connected.
    #[maybe_async::test(feature = "is_sync", async(not(feature = "is_sync"), tokio::test))]
    async fn connection_closed_during_response_is_not_connected() {
        let replies: [&[u8]; 3] = [&[], &[0x83, 0x00], &[0x83, 0x00, 0x00, 0x01]];
        for reply in replies {
            let result = connect_with(reply, true).await;
            assert!(
                matches!(result, Err(TransportError::NotConnected)),
                "{reply:02x?}: {result:?}"
            );
        }
    }
}
