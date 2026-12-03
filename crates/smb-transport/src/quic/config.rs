use std::net::SocketAddr;

use super::Fingerprint;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum QuicCertValidationOptions {
    /// Use the default platform verifier for the certificate.
    /// See `quinn::ClientConfig::with_platform_verifier`.
    /// This is the default option.
    #[default]
    PlatformVerifier,
    /// Use a store with the provided root certificates.
    CustomRootCerts(Vec<String>),
    /// Accept the server's certificate only if its SHA-256 fingerprint is one
    /// of these. The TLS handshake signature is still verified to prove that
    /// the peer holds the matching private key.
    ///
    /// This option does not check the certificate chain, server name, validity
    /// period (including expiration and not-before dates), or revocation status.
    /// Only configure fingerprints obtained through a trusted channel.
    ///
    /// For a server whose certificate cannot chain to a public CA but whose
    /// identity is known in advance - a self-signed certificate on an internal
    /// file server, say. Unlike [`QuicCertValidationOptions::CustomRootCerts`]
    /// nothing has to be copied to the client: a fingerprint is short enough to
    /// pass along by hand.
    ///
    /// Fingerprints are hex, over the certificate's DER encoding, as
    /// `openssl x509 -fingerprint -sha256` prints them. An optional `sha256:`
    /// prefix (in any case) and colon, hyphen, space, or tab separators are accepted
    /// by [`Fingerprint`]'s parser. An empty pin list is rejected.
    ///
    /// ```
    /// # use smb_transport::{Fingerprint, QuicCertValidationOptions};
    /// let pin: Fingerprint =
    ///     "sha256:2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae".parse()?;
    /// let validation = QuicCertValidationOptions::PinnedFingerprints(vec![pin]);
    /// # Ok::<(), smb_transport::QuicError>(())
    /// ```
    PinnedFingerprints(Vec<Fingerprint>),
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct QuicConfig {
    pub local_address: Option<SocketAddr>,
    pub cert_validation: QuicCertValidationOptions,
}
