use std::{ptr, sync::Arc};

use sspi::ErrorKind;
use windows::{
    Win32::{
        Foundation::{SEC_E_OK, SEC_I_CONTINUE_NEEDED},
        Security::{
            Authentication::Identity::{
                DeleteSecurityContext, ISC_REQ_ALLOCATE_MEMORY, ISC_REQ_FLAGS,
                InitializeSecurityContextW, QueryContextAttributesW, SECBUFFER_TOKEN,
                SECBUFFER_VERSION, SECPKG_ATTR, SECPKG_ATTR_NEGOTIATION_INFO,
                SECPKG_ATTR_SESSION_KEY, SECURITY_NATIVE_DREP, SecBuffer, SecBufferDesc,
                SecPkgContext_NegotiationInfoW, SecPkgContext_SessionKey,
            },
            Credentials::SecHandle,
        },
    },
    core::PCWSTR,
};

use super::{CredentialsHandle, SspiBuffer, WideString};
use crate::{Error, Package, Result, SessionKey};

/// The client's security context.
///
/// It may move between threads. Windows doesn't allow two threads to use a context at once, so
/// only methods that borrow it mutably pass its handle to Windows.
pub(in crate::windows_sspi) struct ContextHandle {
    /// None before the first [`Self::initialize`].
    handle: Option<SecHandle>,
    /// Windows uses them for this context, so they are freed after it.
    credentials: Arc<CredentialsHandle>,
}

/// The result of [`ContextHandle::initialize`].
pub(in crate::windows_sspi) struct Output {
    pub completed: bool,
    /// The context's `ISC_RET_*` flags.
    pub attributes: u32,
    pub token: Vec<u8>,
}

impl ContextHandle {
    pub fn new(credentials: Arc<CredentialsHandle>) -> Self {
        Self {
            handle: None,
            credentials,
        }
    }

    /// `InitializeSecurityContextW`. `token` is the peer's, or empty.
    pub fn initialize(
        &mut self,
        target: &WideString,
        requirements: ISC_REQ_FLAGS,
        token: &[u8],
    ) -> Result<Output> {
        let mut input = SecBuffer {
            cbBuffer: u32::try_from(token.len()).map_err(|_| {
                Error::sspi(ErrorKind::InvalidToken, "The server's token is too long")
            })?,
            BufferType: SECBUFFER_TOKEN,
            // Windows only reads the input token.
            pvBuffer: token.as_ptr().cast_mut().cast(),
        };
        let input = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 1,
            pBuffers: &mut input,
        };
        let mut output = SecBuffer {
            cbBuffer: 0,
            BufferType: SECBUFFER_TOKEN,
            pvBuffer: ptr::null_mut(),
        };
        let mut output_desc = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 1,
            pBuffers: &mut output,
        };
        let old = self.handle;
        let mut new = old.unwrap_or_default();
        let mut attributes = 0;
        // SAFETY: every pointer outlives the call, and `target` is NUL-terminated. `&mut self`
        // makes this the only use of the context.
        let status = unsafe {
            InitializeSecurityContextW(
                Some(self.credentials.as_raw()),
                old.as_ref().map(ptr::from_ref),
                Some(target.as_ptr()),
                requirements | ISC_REQ_ALLOCATE_MEMORY,
                0,
                SECURITY_NATIVE_DREP,
                // A first call without a token has no input at all.
                (old.is_some() || !token.is_empty()).then_some(&raw const input),
                0,
                Some(&mut new),
                Some(&mut output_desc),
                &mut attributes,
                None,
            )
        };
        // SAFETY: with ISC_REQ_ALLOCATE_MEMORY, Windows allocated it, or left it null.
        let memory = unsafe { SspiBuffer::new(output.pvBuffer) };
        if status.is_err() {
            return Err(Error::windows("InitializeSecurityContext", status.into()));
        }
        // Windows may change the handle, but it is still the same context.
        self.handle = Some(new);
        let completed = match status {
            SEC_E_OK => true,
            SEC_I_CONTINUE_NEEDED => false,
            // The COMPLETE_NEEDED statuses are for DCE and Digest, not Negotiate.
            status => {
                let message = format!("Unexpected InitializeSecurityContext status {status:?}");
                return Err(Error::sspi(ErrorKind::InternalError, message));
            }
        };
        Ok(Output {
            completed,
            attributes,
            // SAFETY: Windows wrote `cbBuffer` bytes there.
            token: unsafe { memory.as_slice(output.cbBuffer) }.to_vec(),
        })
    }

    pub fn session_key(&mut self) -> Result<SessionKey> {
        let mut key = SecPkgContext_SessionKey::default();
        // SAFETY: `key` is the attribute's documented type.
        let result = unsafe { self._query(SECPKG_ATTR_SESSION_KEY, &mut key) };
        // SAFETY: Windows allocated the key, or left the default, which is null.
        let memory = unsafe { SspiBuffer::new(key.SessionKey) };
        result?;
        // SAFETY: Windows wrote `SessionKeyLength` bytes there.
        SessionKey::new(unsafe { memory.as_slice(key.SessionKeyLength) })
    }

    /// The package that Negotiate chose.
    pub fn package(&mut self) -> Result<Package> {
        let mut info = SecPkgContext_NegotiationInfoW::default();
        // SAFETY: `info` is the attribute's documented type.
        let result = unsafe { self._query(SECPKG_ATTR_NEGOTIATION_INFO, &mut info) };
        // SAFETY: Windows allocated the information, or left the default, which is null.
        let _memory = unsafe { SspiBuffer::new(info.PackageInfo) };
        result?;
        let name = if info.PackageInfo.is_null() {
            PCWSTR::null()
        } else {
            // SAFETY: Windows returned a valid SecPkgInfoW, which `_memory` keeps until the end.
            PCWSTR(unsafe { (*info.PackageInfo).Name })
        };
        if name.is_null() {
            return Err(Error::sspi(
                ErrorKind::InternalError,
                "Windows names no package",
            ));
        }
        // SAFETY: the package's name is NUL-terminated, and in the same allocation.
        let name = String::from_utf16_lossy(unsafe { name.as_wide() });
        Ok(Package::from(name.as_str()))
    }

    /// # Safety
    ///
    /// `T` must be the type that Windows documents for `attribute`.
    unsafe fn _query<T>(&mut self, attribute: SECPKG_ATTR, value: &mut T) -> Result<()> {
        let handle = self.handle.as_ref().ok_or_else(|| {
            Error::sspi(ErrorKind::OutOfSequence, "The exchange hasn't started yet")
        })?;
        // SAFETY: the context is valid, and the caller guarantees the type of `value`.
        unsafe { QueryContextAttributesW(handle, attribute, ptr::from_mut(value).cast()) }
            .map_err(|e| Error::windows("QueryContextAttributes", e))
    }
}

impl Drop for ContextHandle {
    fn drop(&mut self) {
        let Some(handle) = &self.handle else { return };
        // SAFETY: created by InitializeSecurityContextW, and deleted once.
        if let Err(e) = unsafe { DeleteSecurityContext(handle) } {
            log::debug!("Failed to delete a security context: {e}");
        }
    }
}
