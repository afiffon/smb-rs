use std::{ffi::c_void, ptr};

use windows::{
    Win32::{
        Foundation::LUID,
        Security::{
            Authentication::Identity::{
                AcquireCredentialsHandleW, FreeCredentialsHandle, QueryCredentialsAttributesW,
                SEC_WINNT_AUTH_IDENTITY_EXW, SEC_WINNT_AUTH_IDENTITY_VERSION,
                SECPKG_CRED_ATTR_NAMES, SECPKG_CRED_OUTBOUND, SecPkgCredentials_NamesW,
            },
            Credentials::SecHandle,
        },
        System::Rpc::SEC_WINNT_AUTH_IDENTITY_UNICODE,
    },
    core::{PCWSTR, PWSTR, w},
};

use super::{SspiBuffer, WideString};
use crate::{Error, Result};

/// A user name and a password.
pub(in crate::windows_sspi) struct PasswordIdentity {
    pub user_name: WideString,
    pub domain: Option<WideString>,
    pub password: WideString,
}

/// An outbound Negotiate credentials handle. Windows allows several threads to use one.
pub(in crate::windows_sspi) struct CredentialsHandle(SecHandle);

impl CredentialsHandle {
    /// `package_list` is a list as of `SEC_WINNT_AUTH_IDENTITY_EXW`. `logon_session` is a LUID.
    /// Without it and an `identity`, the credentials are those of the calling thread.
    pub fn acquire(
        package_list: &str,
        logon_session: Option<u64>,
        identity: Option<&PasswordIdentity>,
    ) -> Result<Self> {
        // An identity without a user is the default one, restricted to the package list.
        let mut auth_data = SEC_WINNT_AUTH_IDENTITY_EXW {
            Version: SEC_WINNT_AUTH_IDENTITY_VERSION,
            Length: size_of::<SEC_WINNT_AUTH_IDENTITY_EXW>() as u32,
            Flags: SEC_WINNT_AUTH_IDENTITY_UNICODE.0,
            ..Default::default()
        };
        if let Some(identity) = identity {
            (auth_data.User, auth_data.UserLength) = identity.user_name.as_raw_parts()?;
            (auth_data.Password, auth_data.PasswordLength) = identity.password.as_raw_parts()?;
            if let Some(domain) = &identity.domain {
                (auth_data.Domain, auth_data.DomainLength) = domain.as_raw_parts()?;
            }
        }
        let package_list = WideString::new(package_list);
        (auth_data.PackageList, auth_data.PackageListLength) = package_list.as_raw_parts()?;

        let luid = logon_session.map(|luid| LUID {
            LowPart: luid as u32,
            HighPart: (luid >> 32) as i32,
        });
        let mut handle = SecHandle::default();
        // SAFETY: every pointer is to a value, of the type that Negotiate documents, that
        // outlives the call. Windows copies what it needs, and doesn't write to the inputs.
        unsafe {
            AcquireCredentialsHandleW(
                PCWSTR::null(),
                w!("Negotiate"),
                SECPKG_CRED_OUTBOUND,
                luid.as_ref()
                    .map(ptr::from_ref::<LUID>)
                    .map(<*const _>::cast),
                Some((&raw const auth_data).cast::<c_void>()),
                None,
                None,
                &mut handle,
                None,
            )
        }
        .map_err(|e| Error::windows("AcquireCredentialsHandle", e))?;
        Ok(Self(handle))
    }

    /// The account's name, if Windows reports one.
    pub fn account_name(&self) -> Option<String> {
        let mut names = SecPkgCredentials_NamesW::default();
        // SAFETY: the handle is valid, and `names` is the attribute's documented type.
        let result = unsafe {
            QueryCredentialsAttributesW(&self.0, SECPKG_CRED_ATTR_NAMES, (&raw mut names).cast())
        };
        if let Err(e) = result {
            log::debug!("Windows reports no account name for the credentials: {e}");
            return None;
        }
        let name = PWSTR(names.sUserName.cast());
        // SAFETY: Windows allocated the name, or left the default, which is null.
        let _memory = unsafe { SspiBuffer::new(name.0) };
        if name.is_null() {
            return None;
        }
        // SAFETY: Windows returned a NUL-terminated string, which `_memory` keeps until the end.
        Some(String::from_utf16_lossy(unsafe { name.as_wide() }))
    }

    pub(super) fn as_raw(&self) -> &SecHandle {
        &self.0
    }
}

impl Drop for CredentialsHandle {
    fn drop(&mut self) {
        // SAFETY: acquired by AcquireCredentialsHandleW, and freed once. Contexts keep their
        // credentials until they are deleted.
        if let Err(e) = unsafe { FreeCredentialsHandle(&self.0) } {
            log::debug!("Failed to free a credentials handle: {e}");
        }
    }
}
