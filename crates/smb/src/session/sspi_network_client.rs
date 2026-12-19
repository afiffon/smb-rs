//!
//! MIT License
//!
//! Copyright (c) 2020 Devolutions/IronRDP
//!
//! Permission is hereby granted, free of charge, to any person obtaining a copy
//! of this software and associated documentation files (the "Software"), to deal
//! in the Software without restriction, including without limitation the rights
//! to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
//! copies of the Software, and to permit persons to whom the Software is
//! furnished to do so, subject to the following conditions:
//!
//! The above copyright notice and this permission notice shall be included in all
//! copies or substantial portions of the Software.
//!
//! THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
//! IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
//! FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
//! AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
//! LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
//! OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
//! SOFTWARE.
//!
//! This file was adapted from:
//! <https://github.com/Devolutions/IronRDP/blob/ac291423de6835df855e1b40c8da6b45ac0905d9/crates/ironrdp-tokio/src/reqwest.rs>
//!
//!
//! Modified by Aviv N @afiffon on 2025-08-08
//! This module is async-only, since [sspi] implements a synchronous network client.

use url::Url;

use sspi::NetworkRequest;
use sspi::network_client::*;
use sspi::{Error, ErrorKind, Result};

// The checks shared by the async and the sync client. Exactly one `ReqwestNetworkClient`
// is built, so they live on it once instead of being copied into each backend.
impl client_impl::ReqwestNetworkClient {
    /// Checks the 4-byte length prefix of a KDC reply over TCP, before any of the
    /// reply is read.
    ///
    /// [RFC 4120 section 7.2.2](https://www.rfc-editor.org/rfc/rfc4120#section-7.2.2):
    /// the high bit of the length is reserved and MUST be zero. The length comes
    /// from the network, so the reply is never preallocated from it: the caller
    /// reads at most `len` bytes and then calls [`Self::_check_kdc_tcp_reply`].
    fn _check_kdc_tcp_reply_len(len: u32) -> Result<()> {
        const RESERVED_HIGH_BIT: u32 = 0x8000_0000;
        if len & RESERVED_HIGH_BIT != 0 {
            return Err(Error::new(
                ErrorKind::IllegalMessage,
                format!("KDC TCP reply length {len:#010x} has the reserved high bit set"),
            ));
        }
        Ok(())
    }

    /// Checks that `got`, the number of bytes read after the length prefix, is the
    /// whole `len`-byte reply, not a reply cut short by EOF.
    fn _check_kdc_tcp_reply(len: u32, got: usize) -> Result<()> {
        if got as u64 != u64::from(len) {
            return Err(Error::new(
                ErrorKind::IncompleteMessage,
                format!("KDC TCP reply is {got} bytes, but its length prefix says {len}"),
            ));
        }
        Ok(())
    }
}

#[cfg(feature = "async")]
mod client_impl {
    use core::future::Future;
    use core::net::{IpAddr, Ipv4Addr};
    use core::pin::Pin;

    use super::*;
    use futures_util::TryFutureExt;
    use reqwest::Client;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{TcpStream, UdpSocket};

    pub struct ReqwestNetworkClient;

    impl AsyncNetworkClient for ReqwestNetworkClient {
        fn send<'a>(
            &'a mut self,
            network_request: &'a NetworkRequest,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + 'a>> {
            Box::pin(ReqwestNetworkClient::send(self, network_request))
        }
    }

    impl ReqwestNetworkClient {
        pub fn new() -> Self {
            Self {}
        }
    }

    impl Default for ReqwestNetworkClient {
        fn default() -> Self {
            Self::new()
        }
    }

    impl ReqwestNetworkClient {
        pub async fn send<'a>(&'a mut self, request: &'a NetworkRequest) -> Result<Vec<u8>> {
            log::debug!("Sending SSPI network request to {}", request.url);
            match &request.protocol {
                NetworkProtocol::Tcp => self.send_tcp(&request.url, &request.data).await,
                NetworkProtocol::Udp => self.send_udp(&request.url, &request.data).await,
                NetworkProtocol::Http | NetworkProtocol::Https => {
                    self.send_http(&request.url, &request.data).await
                }
            }
        }

        async fn send_tcp(&self, url: &Url, data: &[u8]) -> sspi::Result<Vec<u8>> {
            let addr = format!(
                "{}:{}",
                url.host_str().unwrap_or_default(),
                url.port().unwrap_or(88)
            );
            let mut stream = TcpStream::connect(addr).await.map_err(|e| {
                Error::new(ErrorKind::NoAuthenticatingAuthority, format!("{:?}", e))
            })?;

            stream
                .write(data)
                .map_err(|e| Error::new(ErrorKind::NoAuthenticatingAuthority, format!("{:?}", e)))
                .await?;

            let len = stream.read_u32().await.map_err(|e| {
                Error::new(ErrorKind::NoAuthenticatingAuthority, format!("{:?}", e))
            })?;

            Self::_check_kdc_tcp_reply_len(len)?;

            let mut buf = len.to_be_bytes().to_vec();
            let got = (&mut stream)
                .take(u64::from(len))
                .read_to_end(&mut buf)
                .map_err(|e| Error::new(ErrorKind::NoAuthenticatingAuthority, format!("{:?}", e)))
                .await?;
            Self::_check_kdc_tcp_reply(len, got)?;

            Ok(buf)
        }

        async fn send_udp(&self, url: &Url, data: &[u8]) -> Result<Vec<u8>> {
            let udp_socket = UdpSocket::bind((IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                .await
                .map_err(|e| Error::new(ErrorKind::NoAuthenticatingAuthority, format!("{e:?}")))?;

            let addr = format!(
                "{}:{}",
                url.host_str().unwrap_or_default(),
                url.port().unwrap_or(88)
            );

            udp_socket
                .send_to(data, addr)
                .await
                .map_err(|e| Error::new(ErrorKind::NoAuthenticatingAuthority, format!("{e:?}")))?;

            // 48 000 bytes: default maximum token len in Windows
            let mut buf = vec![0; 0xbb80];

            let n = udp_socket
                .recv(&mut buf)
                .await
                .map_err(|e| Error::new(ErrorKind::NoAuthenticatingAuthority, format!("{e:?}")))?;
            let buf = &buf[0..n];

            let mut reply_buf = Vec::with_capacity(n + 4);
            let n = u32::try_from(n)
                .map_err(|e| Error::new(ErrorKind::NoAuthenticatingAuthority, format!("{e:?}")))?;
            reply_buf.extend_from_slice(&n.to_be_bytes());
            reply_buf.extend_from_slice(buf);

            Ok(reply_buf)
        }

        async fn send_http(&mut self, url: &Url, data: &[u8]) -> Result<Vec<u8>> {
            let client = Client::new();

            let response = client
                .post(url.clone())
                .body(data.to_vec())
                .send()
                .await
                .map_err(|e| {
                    Error::new(
                        ErrorKind::NoAuthenticatingAuthority,
                        format!("failed to send KDC request over proxy: {e:?}"),
                    )
                })?
                .error_for_status()
                .map_err(|e| {
                    Error::new(
                        ErrorKind::NoAuthenticatingAuthority,
                        format!("KdcProxy: {e:?}"),
                    )
                })?;

            let body = response.bytes().await.map_err(|e| {
                Error::new(
                    ErrorKind::NoAuthenticatingAuthority,
                    format!("failed to receive KDC response: {e:?}"),
                )
            })?;

            // The type bytes::Bytes has a special From implementation for Vec<u8>.
            let body = Vec::from(body);

            Ok(body)
        }
    }
}

#[cfg(not(feature = "async"))]
mod client_impl {
    use super::*;
    use byteorder::{BigEndian, ReadBytesExt};
    use reqwest::blocking::Client;
    use std::io::{Read, Write};
    use std::net::{IpAddr, Ipv4Addr, TcpStream, UdpSocket};

    #[derive(Clone, Default)]
    pub struct ReqwestNetworkClient;

    impl ReqwestNetworkClient {
        fn send_tcp(&self, url: &Url, data: &[u8]) -> Result<Vec<u8>> {
            let addr = format!(
                "{}:{}",
                url.host_str().unwrap_or_default(),
                url.port().unwrap_or(88)
            );
            let mut stream = TcpStream::connect(addr).map_err(|e| {
                Error::new(ErrorKind::NoAuthenticatingAuthority, format!("{:?}", e))
            })?;

            stream.write(data).map_err(|e| {
                Error::new(ErrorKind::NoAuthenticatingAuthority, format!("{:?}", e))
            })?;

            let len = stream.read_u32::<BigEndian>().map_err(|e| {
                Error::new(ErrorKind::NoAuthenticatingAuthority, format!("{:?}", e))
            })?;

            Self::_check_kdc_tcp_reply_len(len)?;

            let mut buf = len.to_be_bytes().to_vec();
            let got = (&mut stream)
                .take(u64::from(len))
                .read_to_end(&mut buf)
                .map_err(|e| {
                    Error::new(ErrorKind::NoAuthenticatingAuthority, format!("{:?}", e))
                })?;
            Self::_check_kdc_tcp_reply(len, got)?;

            Ok(buf)
        }

        fn send_udp(&self, url: &Url, data: &[u8]) -> Result<Vec<u8>> {
            let udp_socket = UdpSocket::bind((IpAddr::V4(Ipv4Addr::LOCALHOST), 0))?;

            let addr = format!(
                "{}:{}",
                url.host_str().unwrap_or_default(),
                url.port().unwrap_or(88)
            );
            udp_socket.send_to(data, addr)?;

            // 48 000 bytes: default maximum token len in Windows
            let mut buf = vec![0; 0xbb80];

            let n = udp_socket.recv(&mut buf)?;

            let mut reply_buf = Vec::with_capacity(n + 4);
            reply_buf.extend_from_slice(&(n as u32).to_be_bytes());
            reply_buf.extend_from_slice(&buf[0..n]);

            Ok(reply_buf)
        }

        fn send_http(&self, url: &Url, data: &[u8]) -> Result<Vec<u8>> {
            let client = Client::new();

            let response = client
                .post(url.clone())
                .body(data.to_vec())
                .send()
                .map_err(|err| match err {
                    err if err.to_string().to_lowercase().contains("certificate") => Error::new(
                        ErrorKind::CertificateUnknown,
                        format!("Invalid certificate data: {:?}", err),
                    ),
                    _ => Error::new(
                        ErrorKind::NoAuthenticatingAuthority,
                        format!("Unable to send the data to the KDC Proxy: {:?}", err),
                    ),
                })?
                .error_for_status()
                .map_err(|err| {
                    Error::new(
                        ErrorKind::NoAuthenticatingAuthority,
                        format!("KDC Proxy: {err}"),
                    )
                })?;

            let body = response.bytes().map_err(|err| {
                Error::new(
                    ErrorKind::NoAuthenticatingAuthority,
                    format!(
                        "Unable to read the response data from the KDC Proxy: {:?}",
                        err
                    ),
                )
            })?;

            // The type bytes::Bytes has a special From implementation for Vec<u8>.
            let body = Vec::from(body);

            Ok(body)
        }
    }

    impl NetworkClient for ReqwestNetworkClient {
        fn send(&self, request: &NetworkRequest) -> Result<Vec<u8>> {
            match request.protocol {
                NetworkProtocol::Tcp => self.send_tcp(&request.url, &request.data),
                NetworkProtocol::Udp => self.send_udp(&request.url, &request.data),
                NetworkProtocol::Http | NetworkProtocol::Https => {
                    self.send_http(&request.url, &request.data)
                }
            }
        }
    }
}

pub use client_impl::*;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread::JoinHandle;

    /// A one-shot KDC on loopback: reads the request, sends `reply`, closes.
    fn fake_kdc(reply: Vec<u8>) -> (Url, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0u8; 4];
            stream.read_exact(&mut request).unwrap();
            stream.write_all(&reply).unwrap();
        });
        let url = Url::parse(&format!("tcp://127.0.0.1:{port}")).unwrap();
        (url, handle)
    }

    #[maybe_async::maybe_async]
    async fn send_to_fake_kdc(reply: Vec<u8>) -> Result<Vec<u8>> {
        let (url, kdc) = fake_kdc(reply);
        let request = NetworkRequest {
            protocol: NetworkProtocol::Tcp,
            url,
            data: vec![0, 0, 0, 0],
        };
        #[cfg(feature = "async")]
        let result = ReqwestNetworkClient::new().send(&request).await;
        #[cfg(not(feature = "async"))]
        let result = NetworkClient::send(&ReqwestNetworkClient, &request);
        kdc.join().unwrap();
        result
    }

    /// RFC 4120 7.2.2: a length with the reserved high bit set is rejected
    /// before anything is allocated for the reply.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn test_kdc_tcp_reply_reserved_bit_rejected() {
        let err = send_to_fake_kdc(vec![0xff, 0xff, 0xff, 0xff])
            .await
            .unwrap_err();
        assert_eq!(err.error_type, ErrorKind::IllegalMessage, "{err}");
    }

    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn test_kdc_tcp_reply_shorter_than_length() {
        // Says 0x10000 bytes, sends 3, then closes.
        let err = send_to_fake_kdc(vec![0x00, 0x01, 0x00, 0x00, 1, 2, 3])
            .await
            .unwrap_err();
        assert_eq!(err.error_type, ErrorKind::IncompleteMessage, "{err}");
    }

    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn test_kdc_tcp_reply_ok() {
        let reply = vec![0x00, 0x00, 0x00, 0x03, 1, 2, 3];
        let result = send_to_fake_kdc(reply.clone()).await;
        assert_eq!(result.unwrap(), reply);
    }
}
