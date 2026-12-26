//! QUIC transport implementation for SMB.
//!
//! This module uses the [quinn](https://docs.rs/quinn/latest/quinn/) crate to implement the QUIC transport protocol for SMB.
//! Therefore, it should only be used when async features are enabled.

// quic => async
#[cfg(all(not(feature = "async"), feature = "quic"))]
compile_error!(
    "QUIC transport requires the async feature to be enabled. \
    Please enable the async feature in your Cargo.toml."
);

use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};

use super::error::*;
use crate::{
    QuicConfig, TransportError,
    traits::{SmbTransport, SmbTransportRead, SmbTransportShutdown, SmbTransportWrite},
};
use quinn::{Endpoint, crypto::rustls::QuicClientConfig};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::CertificateDer;
use rustls_platform_verifier::BuilderVerifierExt;
use tokio::select;

pub struct QuicTransport {
    recv_stream: Option<quinn::RecvStream>,
    send_stream: Option<quinn::SendStream>,

    remote_address: Option<SocketAddr>,

    endpoint: Endpoint,
    timeout: Duration,
}

const LOCALHOST_V4: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(0, 0, 0, 0), 0));

static CRYPTO_PROVIDER_INSTALLED: AtomicBool = AtomicBool::new(false);

impl QuicTransport {
    pub fn new(quic_config: &QuicConfig, timeout: Duration) -> crate::error::Result<Self> {
        Self::_init_crypto_provider();
        let client_config = Self::make_client_config(quic_config)?;

        let client_addr = quic_config.local_address.unwrap_or(LOCALHOST_V4);
        let mut endpoint = Endpoint::client(client_addr)?;
        endpoint.set_default_client_config(client_config);
        Ok(Self {
            recv_stream: None,
            send_stream: None,
            remote_address: None,
            endpoint,
            timeout,
        })
    }

    /// Installs ring as the process-wide rustls provider, unless one is already installed.
    ///
    /// The application, or another library, may have installed its own provider first; rustls
    /// allows only one per process, so that one is used instead.
    fn _init_crypto_provider() {
        if CRYPTO_PROVIDER_INSTALLED.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        if rustls::crypto::ring::default_provider()
            .install_default()
            .is_err()
        {
            log::debug!("A process-wide rustls crypto provider is already installed; using it");
        }
    }

    fn make_client_config(quic_config: &QuicConfig) -> Result<quinn::ClientConfig> {
        // Build every config on an explicit provider, so that a provider installed by someone
        // else that does not fit the default protocol versions is an error, not a panic in
        // `ClientConfig::builder`.
        let provider = CryptoProvider::get_default()
            .cloned()
            .unwrap_or_else(|| Arc::new(rustls::crypto::ring::default_provider()));
        let mut quic_client_config = match &quic_config.cert_validation {
            super::config::QuicCertValidationOptions::PlatformVerifier => {
                rustls::ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()?
                    .with_platform_verifier()?
                    .with_no_client_auth()
            }
            super::config::QuicCertValidationOptions::PinnedFingerprints(fingerprints) => {
                if fingerprints.is_empty() {
                    return Err(QuicError::InvalidFingerprint(
                        "no fingerprints were given to pin".to_string(),
                    ));
                }
                let verifier = super::fingerprint::PinnedFingerprintVerifier::new(
                    fingerprints.clone(),
                    provider.clone(),
                );
                rustls::ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()?
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(verifier))
                    .with_no_client_auth()
            }
            super::config::QuicCertValidationOptions::CustomRootCerts(items) => {
                let mut roots = rustls::RootCertStore::empty();
                for cert in items {
                    match std::fs::read(cert) {
                        Ok(cert) => {
                            roots.add(CertificateDer::from(cert))?;
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::NotFound => {
                            log::info!("local server certificate not found");
                        }
                        Err(e) => {
                            log::error!("failed to open local server certificate: {e}");
                        }
                    }
                }
                rustls::ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()?
                    .with_root_certificates(roots)
                    .with_no_client_auth()
            }
        };
        quic_client_config.alpn_protocols = vec![b"smb".to_vec()];
        Ok(quinn::ClientConfig::new(Arc::new(
            QuicClientConfig::try_from(quic_client_config)?,
        )))
    }

    async fn inner_connect(
        &mut self,
        server_name: &str,
        server_address: SocketAddr,
    ) -> crate::error::Result<()> {
        let connection = self
            .endpoint
            .connect(server_address, server_name)
            .map_err(QuicError::from)?
            .await
            .map_err(|e| match e {
                quinn::ConnectionError::TimedOut => {
                    log::error!("Connection timed out after {:?}", self.timeout);
                    crate::TransportError::ConnectTimeout(self.timeout)
                }
                _ => {
                    log::error!("Failed to connect to {server_name} at {server_address}: {e}");
                    QuicError::ConnectionError(e).into()
                }
            })?;
        let remote_address = connection.remote_address();
        let (send, recv) = connection.open_bi().await.map_err(|e| {
            log::error!("Failed to open bidirectional stream: {e}");
            QuicError::ConnectionError(e)
        })?;

        self.send_stream = Some(send);
        self.recv_stream = Some(recv);
        self.remote_address = Some(remote_address);
        Ok(())
    }

    pub fn can_read(&self) -> bool {
        self.recv_stream.is_some()
    }

    pub fn can_write(&self) -> bool {
        self.send_stream.is_some()
    }
}

#[maybe_async::maybe_async]
impl SmbTransport for QuicTransport {
    async fn connect(
        &mut self,
        server_name: &str,
        server_address: SocketAddr,
    ) -> crate::error::Result<()> {
        let timeout = self.timeout;
        select! {
            res = self.inner_connect(server_name, server_address) => {
                res
            },
            _ = tokio::time::sleep(timeout) => {
                log::debug!("QUIC Connection timed out after {:?}", timeout);
                Err(crate::TransportError::ConnectTimeout(timeout))
            }
        }
    }

    fn split(
        mut self: Box<Self>,
    ) -> crate::error::Result<(Box<dyn SmbTransportRead>, Box<dyn SmbTransportWrite>)> {
        let (Some(recv_stream), Some(send_stream)) =
            (self.recv_stream.take(), self.send_stream.take())
        else {
            return Err(crate::TransportError::NotConnected);
        };

        // TODO: Is this actually needed?
        let endpoint_clone = self.endpoint.clone();

        Ok((
            Box::new(Self {
                recv_stream: Some(recv_stream),
                send_stream: None,
                remote_address: self.remote_address,
                endpoint: self.endpoint,
                timeout: self.timeout,
            }),
            Box::new(Self {
                recv_stream: None,
                send_stream: Some(send_stream),
                remote_address: self.remote_address,
                endpoint: endpoint_clone,
                timeout: self.timeout,
            }),
        ))
    }

    fn default_port(&self) -> u16 {
        443
    }

    fn remote_address(&self) -> crate::error::Result<SocketAddr> {
        self.remote_address.ok_or(TransportError::NotConnected)
    }

    /// A handle on a clone of the endpoint, which owns the connection.
    fn shutdown_handle(&self) -> crate::error::Result<Box<dyn SmbTransportShutdown>> {
        if !self.can_write() {
            return Err(TransportError::NotConnected);
        }
        Ok(Box::new(QuicShutdownHandle(self.endpoint.clone())))
    }
}

/// The [`SmbTransportShutdown`] of a [`QuicTransport`]: a clone of its endpoint.
#[derive(Debug)]
struct QuicShutdownHandle(Endpoint);

impl SmbTransportShutdown for QuicShutdownHandle {
    fn shutdown(&self) -> crate::error::Result<()> {
        // Closing the endpoint closes the connection, which ends a read or a write blocked
        // on either stream. Closing it again does nothing.
        self.0.close(0u32.into(), b"");
        Ok(())
    }
}

#[maybe_async::maybe_async]
impl SmbTransportWrite for QuicTransport {
    async fn send_raw(&mut self, buf: &[u8]) -> crate::error::Result<()> {
        let send_stream = self.send_stream.as_mut().ok_or(QuicError::NotConnected)?;
        send_stream.write_all(buf).await.map_err(QuicError::from)?;
        Ok(())
    }

    async fn shutdown(&mut self) -> crate::error::Result<()> {
        let send_stream = self
            .send_stream
            .as_mut()
            .ok_or(TransportError::NotConnected)?;
        if let Err(e) = send_stream.finish() {
            log::debug!("QUIC send stream already closed: {e}");
        }
        // Closing the endpoint closes the connection, which ends a read on the other half.
        self.endpoint.close(0u32.into(), b"");
        Ok(())
    }
}

#[maybe_async::maybe_async]
impl SmbTransportRead for QuicTransport {
    async fn receive_exact(&mut self, out_buf: &mut [u8]) -> crate::error::Result<()> {
        let recv_stream = self.recv_stream.as_mut().ok_or(QuicError::NotConnected)?;
        recv_stream
            .read_exact(out_buf)
            .await
            .map_err(QuicError::from)?;
        Ok(())
    }
}
