use std::{io::Cursor, net::SocketAddr, time::Duration};

use super::msg::*;
use crate::{TcpTransport, TransportError, traits::*};

use binrw::{BinRead, BinWrite};
use maybe_async::*;
pub struct NetBiosTransport {
    tcp: Box<dyn SmbTransport>,
}
use crate::error::Result;

impl NetBiosTransport {
    pub fn new(timeout: Duration) -> NetBiosTransport {
        NetBiosTransport {
            tcp: Box::new(TcpTransport::new(timeout)),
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
        self.netbios_session_setup().await?;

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

    /// Starts a server that reads the session request, answers with `reply`
    /// and keeps the connection open until the client closes it.
    fn serve(reply: Vec<u8>) -> (SocketAddr, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            // Header and two encoded names (34 bytes each).
            let mut request = [0u8; 4 + 2 * 34];
            socket.read_exact(&mut request).unwrap();
            assert_eq!(request[..4], [0x81, 0x00, 0x00, 0x44]);
            socket.write_all(&reply).unwrap();
            // Ends on EOF, or on a reset if the client left bytes unread.
            let closed = socket.read_to_end(&mut Vec::new());
            log::debug!("Client closed the connection: {closed:?}");
        });
        (addr, handle)
    }

    /// A negative session response (RFC 1002 4.3.4) is reported as such, with its
    /// error code read from the trailer.
    #[maybe_async::test(feature = "is_sync", async(not(feature = "is_sync"), tokio::test))]
    async fn negative_session_response_is_rejected() {
        let (addr, server) = serve(vec![0x83, 0x00, 0x00, 0x01, 0x8F]);
        let mut transport = NetBiosTransport::new(Duration::from_secs(5));
        let result = transport.connect("localhost", addr).await;
        assert!(
            matches!(result, Err(TransportError::NetBiosSessionRejected(0x8F))),
            "{result:?}"
        );
        drop(transport);
        server.join().unwrap();
    }

    /// After a positive session response, SMB messages are framed as over TCP.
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
        let (addr, server) = serve(reply);

        let mut transport = NetBiosTransport::new(Duration::from_secs(5));
        transport.connect("localhost", addr).await.unwrap();
        let received = SmbTransportRead::receive(&mut transport).await.unwrap();
        assert_eq!(received, body);
        drop(transport);
        server.join().unwrap();
    }

    /// A packet other than a session response is an invalid message, whatever its
    /// trailer holds. Here: a session request whose name bytes are below `'A'`.
    #[maybe_async::test(feature = "is_sync", async(not(feature = "is_sync"), tokio::test))]
    async fn non_response_packet_is_rejected() {
        let mut reply = vec![0x81, 0x00, 0x00, 0x44, 0x20];
        reply.extend_from_slice(&[0x00; 0x43]);
        let (addr, server) = serve(reply);
        let mut transport = NetBiosTransport::new(Duration::from_secs(5));
        let result = transport.connect("localhost", addr).await;
        assert!(
            matches!(result, Err(TransportError::InvalidMessage)),
            "{result:?}"
        );
        drop(transport);
        server.join().unwrap();
    }
}
