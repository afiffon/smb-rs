//! Implements SMB-dialect-specific types and functions.

use std::sync::Arc;

use crate::{
    ConnectionConfig, Error,
    connection::{connection_info::NegotiatedProperties, preauth_hash},
    crypto,
};
use smb_msg::{
    Dialect, GlobalCapabilities, NegotiateResponse, ShareCacheMode, ShareFlags, SigningAlgorithmId,
    TreeCapabilities,
};

#[cfg(feature = "posix")]
use crate::connection::PosixExtensionMode;

#[cfg(feature = "posix")]
use smb_msg::{NegotiateContextType, PosixExtensionsAvailable};

/// This is a utility struct that returns constants and functions for the given dialect.
#[derive(Debug)]
pub struct DialectImpl {
    pub dialect: Dialect,
}

impl DialectImpl {
    pub fn new(dialect: Dialect) -> Arc<Self> {
        Arc::new(Self { dialect })
    }

    pub fn get_negotiate_caps_mask(&self) -> GlobalCapabilities {
        let mut mask = GlobalCapabilities::new().with_dfs(true);

        mask.set_leasing(self.dialect > Dialect::Smb0202);
        mask.set_large_mtu(self.dialect > Dialect::Smb0202);

        mask.set_multi_channel(self.dialect > Dialect::Smb021);
        mask.set_persistent_handles(self.dialect > Dialect::Smb021);
        mask.set_directory_leasing(self.dialect > Dialect::Smb021);

        mask.set_encryption(Dialect::Smb030 <= self.dialect && self.dialect <= Dialect::Smb0302);

        mask.set_notifications(self.dialect == Dialect::Smb0311);

        mask
    }

    pub fn get_share_flags_mask(&self) -> ShareFlags {
        let mut mask = ShareFlags::new()
            .with_caching_mode(ShareCacheMode::All)
            .with_dfs(true)
            .with_dfs_root(true)
            .with_restrict_exclusive_opens(true)
            .with_force_shared_delete(true)
            .with_allow_namespace_caching(true)
            .with_access_based_directory_enum(true)
            .with_force_levelii_oplock(true)
            .with_identity_remoting(true)
            .with_isolated_transport(true);

        if self.dialect > Dialect::Smb0202 {
            mask.set_enable_hash_v1(true);
        }
        if self.dialect >= Dialect::Smb021 {
            mask.set_enable_hash_v2(true);
        }
        if self.dialect.is_smb3() {
            mask.set_encrypt_data(true);
        }
        if self.dialect >= Dialect::Smb0311 {
            mask.set_compress_data(true);
        }

        mask
    }

    pub fn get_tree_connect_caps_mask(&self) -> TreeCapabilities {
        let mut mask = TreeCapabilities::new().with_dfs(true);

        if self.dialect.is_smb3() {
            mask = mask
                .with_continuous_availability(true)
                .with_scaleout(true)
                .with_cluster(true);
        }

        if self.dialect >= Dialect::Smb0302 {
            mask.set_asymmetric(true);
        }

        if self.dialect == Dialect::Smb0311 {
            mask = mask.with_redirect_to_owner(true);
        }

        mask
    }

    pub fn process_negotiate_request(
        &self,
        response: &NegotiateResponse,
        state: &mut NegotiatedProperties,
        config: &ConnectionConfig,
    ) -> crate::Result<()> {
        #[cfg(feature = "posix")]
        if config.posix_extension_mode == PosixExtensionMode::Required
            && self.dialect != Dialect::Smb0311
        {
            return Err(Error::NegotiationError(
                "POSIX extensions are required but unavailable for this dialect".into(),
            ));
        }
        match self.dialect {
            Dialect::Smb0311 => Smb311.process_negotiate_request(response, state, config),
            Dialect::Smb0302 | Dialect::Smb030 => {
                Smb30X.process_negotiate_request(response, state, config)
            }
            Dialect::Smb021 | Dialect::Smb0202 => {
                Smb201.process_negotiate_request(response, state, config)
            }
        }
    }

    pub fn get_signing_derive_label(&self) -> &[u8] {
        match self.dialect {
            Dialect::Smb0311 => Smb311::SIGNING_KEY_LABEL,
            Dialect::Smb0302 | Dialect::Smb030 => Smb30X::SIGNING_KEY_LABEL,
            _ => panic!("Signing key derivation is not supported for this dialect!"),
        }
    }

    pub fn preauth_hash_supported(&self) -> bool {
        self.dialect == Dialect::Smb0311
    }

    pub fn default_signing_algo(&self) -> SigningAlgorithmId {
        match self.dialect {
            Dialect::Smb0311 | Dialect::Smb0302 | Dialect::Smb030 => SigningAlgorithmId::AesCmac,
            Dialect::Smb0202 | Dialect::Smb021 => SigningAlgorithmId::HmacSha256,
        }
    }

    pub fn supports_compression(&self) -> bool {
        self.dialect == Dialect::Smb0311
    }

    pub fn supports_encryption(&self) -> bool {
        self.dialect.is_smb3()
    }

    pub fn s2c_encrypt_key_derive_label(&self) -> &[u8] {
        match self.dialect {
            Dialect::Smb0311 => Smb311::ENCRYPTION_S2C_KEY_LABEL,
            Dialect::Smb0302 | Dialect::Smb030 => Smb30X::ENCRYPTION_KEY_LABEL,
            _ => panic!("Encryption is not supported for this dialect!"),
        }
    }
    pub fn c2s_encrypt_key_derive_label(&self) -> &[u8] {
        match self.dialect {
            Dialect::Smb0311 => Smb311::ENCRYPTION_C2S_KEY_LABEL,
            Dialect::Smb0302 | Dialect::Smb030 => Smb30X::ENCRYPTION_KEY_LABEL,
            _ => panic!("Encryption is not supported for this dialect!"),
        }
    }
}

trait DialectMethods {
    const SIGNING_KEY_LABEL: &'static [u8];
    fn process_negotiate_request(
        &self,
        response: &NegotiateResponse,
        _state: &mut NegotiatedProperties,
        config: &ConnectionConfig,
    ) -> crate::Result<()>;
}

struct Smb311;
impl Smb311 {
    pub const ENCRYPTION_S2C_KEY_LABEL: &'static [u8] = b"SMBS2CCipherKey\x00";
    pub const ENCRYPTION_C2S_KEY_LABEL: &'static [u8] = b"SMBC2SCipherKey\x00";
}

impl DialectMethods for Smb311 {
    const SIGNING_KEY_LABEL: &'static [u8] = b"SMBSigningKey\x00";
    fn process_negotiate_request(
        &self,
        response: &NegotiateResponse,
        state: &mut NegotiatedProperties,
        config: &ConnectionConfig,
    ) -> crate::Result<()> {
        if response.negotiate_context_list.is_none() {
            return Err(Error::InvalidMessage(
                "Expected negotiate context list".to_string(),
            ));
        }

        let ctx_signing = response.get_ctx_signing_capabilities();
        let signing_algo = if let Some(signing_algo) =
            ctx_signing.and_then(|ctx| ctx.signing_algorithms.first())
        {
            if !crypto::SIGNING_ALGOS.contains(signing_algo) {
                return Err(Error::NegotiationError(
                    "Unsupported signing algorithm selected!".into(),
                ));
            }
            Some(signing_algo)
        } else {
            None
        };

        // Make sure preauth integrity capability is SHA-512, if it exists in response:
        let ctx_integrity = response.get_ctx_preauth_integrity_capabilities();
        if let Some(algo) = ctx_integrity.and_then(|ctx| ctx.hash_algorithms.first())
            && !preauth_hash::SUPPORTED_ALGOS.contains(algo)
        {
            return Err(Error::NegotiationError(
                "Unsupported preauth integrity algorithm received".into(),
            ));
        }

        // And verify that the encryption algorithm is supported.
        let encryption = response.get_ctx_encryption_capabilities();
        let first_cipher = encryption.and_then(|ctx| ctx.ciphers.first());
        if let Some(encryption_cipher) = first_cipher {
            if !crypto::ENCRYPTING_ALGOS.contains(encryption_cipher) {
                return Err(Error::NegotiationError(
                    "Unsupported encryption algorithm received".into(),
                ));
            }
        } else if config.encryption_mode.is_required() {
            return Err(Error::NegotiationError(
                "Encryption is required, but no algorithms provided by the server".into(),
            ));
        }

        let compression = response.get_ctx_compression_capabilities().cloned();

        #[cfg(feature = "posix")]
        if config.posix_extension_mode != PosixExtensionMode::Disabled {
            let posix_contexts = response
                .negotiate_context_list
                .as_ref()
                .expect("checked to be Some at the top of process_negotiate_request")
                .iter()
                .filter(|ctx| ctx.context_type == NegotiateContextType::PosixExtensionsAvailable)
                .count();
            if posix_contexts > 1 {
                return Err(Error::NegotiationError(
                    "Server returned duplicate POSIX negotiate contexts".into(),
                ));
            }
            let posix_version = response
                .get_ctx_posix_extensions_available()
                .map(PosixExtensionsAvailable::version)
                .transpose()
                .map_err(|error| Error::NegotiationError(error.to_string()))?;
            if posix_version.is_none()
                && config.posix_extension_mode == PosixExtensionMode::Required
            {
                return Err(Error::NegotiationError(
                    "Server did not acknowledge the required POSIX extensions".into(),
                ));
            }
            state.posix_version = posix_version.unwrap_or_default();
        }

        state.signing_algo = signing_algo.copied();
        state.encryption_cipher = first_cipher.copied();
        state.compression = compression;

        Ok(())
    }
}

/// SMB 3.0 and 3.0.2
struct Smb30X;
impl Smb30X {
    pub const ENCRYPTION_KEY_LABEL: &'static [u8] = b"SMB2AESCCM\x00";
}

impl DialectMethods for Smb30X {
    const SIGNING_KEY_LABEL: &'static [u8] = b"SMB2AESCMAC\x00";
    fn process_negotiate_request(
        &self,
        response: &NegotiateResponse,
        _state: &mut NegotiatedProperties,
        config: &ConnectionConfig,
    ) -> crate::Result<()> {
        if response.negotiate_context_list.is_some() {
            return Err(Error::InvalidMessage(
                "Negotiate context list not expected".to_string(),
            ));
        }

        if config.encryption_mode.is_required() && !response.capabilities.encryption() {
            return Err(Error::NegotiationError(
                "Encryption is required, but cap not supported by the server.".into(),
            ));
        }

        Ok(())
    }
}

struct Smb201;

impl DialectMethods for Smb201 {
    const SIGNING_KEY_LABEL: &'static [u8] = b"";

    fn process_negotiate_request(
        &self,
        response: &NegotiateResponse,
        _state: &mut NegotiatedProperties,
        _config: &ConnectionConfig,
    ) -> crate::Result<()> {
        if response.negotiate_context_list.is_some() {
            return Err(Error::InvalidMessage(
                "Negotiate context list not expected".to_string(),
            ));
        }

        Ok(())
    }
}

#[cfg(all(test, feature = "posix"))]
mod tests {
    use super::*;
    use smb_dtyp::{Guid, binrw_util::prelude::FileTime};
    use smb_msg::{NegotiateDialect, NegotiateSecurityMode, PosixVersion};

    fn negotiate_posix(tags: &[[u8; 16]], mode: PosixExtensionMode) -> crate::Result<PosixVersion> {
        let response = NegotiateResponse {
            security_mode: NegotiateSecurityMode::new(),
            dialect_revision: NegotiateDialect::Smb0311,
            server_guid: Guid::ZERO,
            capabilities: GlobalCapabilities::new(),
            max_transact_size: 0,
            max_read_size: 0,
            max_write_size: 0,
            system_time: FileTime::default(),
            server_start_time: FileTime::default(),
            buffer: vec![],
            negotiate_context_list: Some(
                tags.iter()
                    .map(|tag| PosixExtensionsAvailable { posix_tag: *tag }.into())
                    .collect(),
            ),
        };
        let mut state = NegotiatedProperties {
            server_guid: response.server_guid,
            caps: response.capabilities,
            max_transact_size: 0,
            max_read_size: 0,
            max_write_size: 0,
            auth_buffer: vec![],
            signing_algo: None,
            encryption_cipher: None,
            compression: None,
            posix_version: PosixVersion::Unsupported,
            dialect_rev: Dialect::Smb0311,
        };
        Smb311.process_negotiate_request(
            &response,
            &mut state,
            &ConnectionConfig {
                posix_extension_mode: mode,
                ..Default::default()
            },
        )?;
        Ok(state.posix_version)
    }

    #[test]
    fn posix_negotiation_checks_version_and_availability() {
        assert_eq!(
            ConnectionConfig::default().posix_extension_mode,
            PosixExtensionMode::Disabled
        );
        assert!(matches!(
            negotiate_posix(&[], PosixExtensionMode::Required),
            Err(Error::NegotiationError(_))
        ));
        assert_eq!(
            negotiate_posix(
                &[PosixExtensionsAvailable::VERSION_1],
                PosixExtensionMode::Enabled
            )
            .unwrap(),
            PosixVersion::Version1
        );
        assert!(matches!(
            negotiate_posix(&[[0; 16]], PosixExtensionMode::Enabled),
            Err(Error::NegotiationError(_))
        ));
        assert!(
            negotiate_posix(
                &[PosixExtensionsAvailable::VERSION_1; 2],
                PosixExtensionMode::Enabled
            )
            .is_err()
        );
        assert_eq!(
            negotiate_posix(&[], PosixExtensionMode::Enabled).unwrap(),
            PosixVersion::Unsupported
        );
        assert_eq!(
            negotiate_posix(
                &[PosixExtensionsAvailable::VERSION_1],
                PosixExtensionMode::Required
            )
            .unwrap(),
            PosixVersion::Version1
        );
        // Unrequested contexts must be ignored, including unrecognized versions.
        assert_eq!(
            negotiate_posix(&[[0; 16]], PosixExtensionMode::Disabled).unwrap(),
            PosixVersion::Unsupported
        );
    }
}
