use sspi::ErrorKind;
use windows::Win32::Security::Authentication::Identity::{
    ISC_REQ_DELEGATE, ISC_REQ_FLAGS, ISC_REQ_FRAGMENT_TO_FIT, ISC_REQ_INTEGRITY,
    ISC_REQ_MUTUAL_AUTH, ISC_RET_INTEGRITY, ISC_RET_MUTUAL_AUTH,
};

use super::{
    NativeCredentials,
    native::{ContextHandle, WideString},
};
use crate::{Error, Package, Result, Step, package_list::PackageList};

/// One authentication exchange with a server, which blocks.
pub(super) struct SecurityContext {
    handle: ContextHandle,
    requirements: ISC_REQ_FLAGS,
    /// The service principal name.
    target: WideString,
}

impl SecurityContext {
    /// Fails if Windows couldn't acquire the credentials for `packages`.
    pub(super) fn new(
        credentials: &NativeCredentials,
        packages: PackageList,
        server_name: &str,
    ) -> Result<Self> {
        Ok(Self {
            handle: ContextHandle::new(credentials.handle(packages)?),
            requirements: Self::_requirements(credentials.delegation),
            target: WideString::new(&format!("cifs/{server_name}")),
        })
    }

    /// Processes the server's token, and returns the next one to send.
    ///
    /// The first input is the token of the server's NEGOTIATE response, or empty if it has
    /// none. Without it, Windows sends NTLM outside SPNEGO when it can't use Kerberos, as
    /// for an IP address.
    ///
    /// NTLM completes even if the server didn't prove that it knows the password. The caller
    /// must check that `token` had a SPNEGO MIC. Don't call this again after an error, because
    /// Windows may still complete the exchange.
    ///
    /// Blocks: Windows may contact a domain controller.
    pub(super) fn step(&mut self, token: &[u8]) -> Result<Step> {
        let output = self
            .handle
            .initialize(&self.target, self.requirements, token)?;
        let (completed, session_key) = if output.completed {
            let package = self.handle.package()?;
            Self::_check_attributes(&package, output.attributes)?;
            (Some(package), Some(self.handle.session_key()?))
        } else {
            (None, None)
        };
        Ok(Step {
            token: output.token,
            completed,
            session_key,
        })
    }

    /// What MS-SMB2 3.2.4.2.3 requires, and integrity.
    ///
    /// Never `ISC_REQ_USE_SESSION_KEY`: it asks for Kerberos user-to-user authentication (#255).
    pub(super) fn _requirements(delegation: bool) -> ISC_REQ_FLAGS {
        let requirements = ISC_REQ_MUTUAL_AUTH | ISC_REQ_FRAGMENT_TO_FIT | ISC_REQ_INTEGRITY;
        if delegation {
            requirements | ISC_REQ_DELEGATE
        } else {
            requirements
        }
    }

    /// Fails if Windows didn't grant what was requested, which the `ISC_REQ_*` flags alone don't
    /// guarantee. `attributes` are the context's `ISC_RET_*` flags.
    fn _check_attributes(package: &Package, attributes: u32) -> Result<()> {
        // Windows reports mutual authentication for NTLM whatever the server proved. NTLM's MIC
        // proves nothing without integrity.
        let required = match package {
            Package::Ntlm => ISC_RET_INTEGRITY,
            _ => ISC_RET_MUTUAL_AUTH,
        };
        if attributes & required == 0 {
            let message = format!("{package} completed without authenticating the server");
            return Err(Error::sspi(ErrorKind::MutualAuthFailed, message));
        }
        Ok(())
    }
}
