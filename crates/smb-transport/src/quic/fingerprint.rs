//! Certificate pinning by SHA-256 fingerprint.
//!
//! Pinning a fingerprint is useful wherever the server's certificate cannot be
//! chained to a public CA but its identity is known ahead of time: a self-signed
//! certificate on an internal file server, or a short-lived share whose operator
//! reads the fingerprint out over another channel.
//!
//! It is stronger than trust-on-first-use, which accepts whatever it sees the
//! first time, and unlike [`super::config::QuicCertValidationOptions::CustomRootCerts`]
//! it needs no file to be copied to the client - a fingerprint is short enough
//! to paste into a command line or read aloud.

use std::{fmt, str::FromStr, sync::Arc};

use super::QuicError;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use sha2::{Digest, Sha256};

const FINGERPRINT_LEN: usize = 32;

/// A SHA-256 fingerprint of a certificate's DER encoding.
///
/// Parse fingerprints using [`FromStr`] and format them with [`fmt::Display`].
/// Parsing accepts an optional case-insensitive `sha256:` prefix, hexadecimal
/// digits in either case, and colon, hyphen, space, or tab separators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint([u8; FINGERPRINT_LEN]);

impl Fingerprint {
    /// Hash the certificate's DER encoding, as `openssl x509 -fingerprint -sha256` does.
    pub fn from_certificate(certificate: &CertificateDer<'_>) -> Self {
        Self(Sha256::digest(certificate.as_ref()).into())
    }
}

impl FromStr for Fingerprint {
    type Err = QuicError;

    fn from_str(fingerprint: &str) -> Result<Self, Self::Err> {
        let trimmed = fingerprint.trim();
        let body = trimmed
            .get(..7)
            .filter(|prefix| prefix.eq_ignore_ascii_case("sha256:"))
            .map_or(trimmed, |_| &trimmed[7..]);
        let hex: String = body
            .chars()
            .filter(|c| !matches!(c, ':' | '-' | ' ' | '\t'))
            .collect();
        if hex.len() != FINGERPRINT_LEN * 2 {
            return Err(QuicError::InvalidFingerprint(format!(
                "a SHA-256 fingerprint is {} hex characters, got {} in {fingerprint:?}",
                FINGERPRINT_LEN * 2,
                hex.len()
            )));
        }
        if !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(QuicError::InvalidFingerprint(format!(
                "{fingerprint:?} is not hexadecimal"
            )));
        }
        let mut out = [0; FINGERPRINT_LEN];
        for (index, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16)
                .map_err(|e| QuicError::InvalidFingerprint(e.to_string()))?;
        }
        Ok(Self(out))
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("sha256:")?;
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// Accepts a server certificate only if its fingerprint is one of the pinned
/// set.
///
/// The certificate chain, server name, validity period, and revocation status
/// are deliberately not checked. The handshake signature is still verified to
/// prove the peer holds the matching private key.
#[derive(Debug)]
pub(crate) struct PinnedFingerprintVerifier {
    fingerprints: Vec<Fingerprint>,
    provider: Arc<CryptoProvider>,
}

impl PinnedFingerprintVerifier {
    pub(crate) fn new(fingerprints: Vec<Fingerprint>, provider: Arc<CryptoProvider>) -> Self {
        Self {
            fingerprints,
            provider,
        }
    }
}

impl ServerCertVerifier for PinnedFingerprintVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let actual = Fingerprint::from_certificate(end_entity);

        if !self.fingerprints.contains(&actual) {
            log::error!("server certificate fingerprint {actual} is not pinned");
            return Err(TlsError::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXPECTED: Fingerprint = Fingerprint([
        0x8e, 0xc2, 0x7e, 0x4c, 0x0e, 0xc7, 0x83, 0xbf, 0x4f, 0xa1, 0x2f, 0xc6, 0x96, 0x38, 0x29,
        0x4f, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
        0xee, 0xff,
    ]);

    fn canonical() -> String {
        EXPECTED.0.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn parses_the_spellings_people_actually_paste() {
        let hex = canonical();
        assert_eq!(Fingerprint::from_str(&hex).unwrap(), EXPECTED);
        assert_eq!(
            Fingerprint::from_str(&hex.to_uppercase()).unwrap(),
            EXPECTED
        );
        assert_eq!(
            Fingerprint::from_str(&format!("sha256:{hex}")).unwrap(),
            EXPECTED
        );
        assert_eq!(
            Fingerprint::from_str(&format!("SHA256:{hex}")).unwrap(),
            EXPECTED
        );
        assert_eq!(
            Fingerprint::from_str(&format!("  {hex}  ")).unwrap(),
            EXPECTED
        );

        // Colon-separated, the way openssl prints it.
        let colons = EXPECTED
            .0
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":");
        for separator in [":", "-", " ", "\t"] {
            assert_eq!(
                Fingerprint::from_str(&colons.replace(':', separator)).unwrap(),
                EXPECTED
            );
        }
        assert_eq!(
            Fingerprint::from_str(&format!("sHa256:{hex}")).unwrap(),
            EXPECTED
        );
    }

    #[test]
    fn round_trips_through_its_own_rendering() {
        assert_eq!(
            Fingerprint::from_str(&EXPECTED.to_string()).unwrap(),
            EXPECTED
        );
    }

    /// A truncated fingerprint would silently pin fewer bits, so length is
    /// checked rather than padded.
    #[test]
    fn rejects_the_wrong_length() {
        let hex = canonical();
        assert!(Fingerprint::from_str(&hex[..62]).is_err());
        assert!(Fingerprint::from_str(&format!("{hex}00")).is_err());
        assert!(Fingerprint::from_str("").is_err());
    }

    #[test]
    fn rejects_non_hexadecimal() {
        let bad = "z".repeat(64);
        assert!(Fingerprint::from_str(&bad).is_err());
        // Exactly 64 bytes with a multibyte character crossing a slice boundary.
        assert!(Fingerprint::from_str(&format!("0é{}", "0".repeat(61))).is_err());
        assert!(Fingerprint::from_str(&"é".repeat(32)).is_err());
    }

    #[test]
    fn hashes_the_der_bytes() {
        let certificate = CertificateDer::from(vec![1, 2, 3, 4]);
        assert_eq!(
            Fingerprint::from_certificate(&certificate).to_string(),
            "sha256:9f64a747e1b97f131fabb6b447296c9b6f0201e79fb3c5356e6c77e89b6a806a"
        );
    }
}
