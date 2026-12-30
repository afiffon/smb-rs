//! The calls to Windows that only the tests need.

use std::ptr;

use windows::{
    Win32::{
        Foundation::{CloseHandle, HANDLE, SEC_E_OK, SEC_I_CONTINUE_NEEDED},
        Security::{
            Authentication::Identity::*, Credentials::SecHandle, ImpersonateLoggedOnUser,
            LOGON32_LOGON_NEW_CREDENTIALS, LOGON32_PROVIDER_WINNT50, LogonUserW, RevertToSelf,
        },
    },
    core::{PCWSTR, w},
};

use super::SspiBuffer;

/// The server's side of an exchange, by Windows' own acceptor.
pub(in crate::windows_sspi) struct Acceptor {
    credentials: SecHandle,
    context: Option<SecHandle>,
}

impl Acceptor {
    pub fn new() -> Self {
        let mut credentials = SecHandle::default();
        // SAFETY: every pointer outlives the call.
        unsafe {
            AcquireCredentialsHandleW(
                PCWSTR::null(),
                w!("Negotiate"),
                SECPKG_CRED_INBOUND,
                None,
                None,
                None,
                None,
                &mut credentials,
                None,
            )
        }
        .unwrap();
        Self {
            credentials,
            context: None,
        }
    }

    /// The token of an SMB server's NEGOTIATE response.
    pub fn negotiate_token() -> Vec<u8> {
        let (completed, token) = Self::new().accept(&[]);
        assert!(!completed && !token.is_empty());
        token
    }

    /// Returns whether the exchange completed, and the next token.
    pub fn accept(&mut self, token: &[u8]) -> (bool, Vec<u8>) {
        let mut input = SecBuffer {
            cbBuffer: token.len() as u32,
            BufferType: SECBUFFER_TOKEN,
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
        let old = self.context;
        let mut new = old.unwrap_or_default();
        let mut attributes = 0;
        // SAFETY: every pointer outlives the call.
        let status = unsafe {
            AcceptSecurityContext(
                Some(&self.credentials),
                old.as_ref().map(ptr::from_ref),
                Some(&input),
                ASC_REQ_INTEGRITY | ASC_REQ_ALLOCATE_MEMORY,
                SECURITY_NATIVE_DREP,
                Some(&mut new),
                Some(&mut output_desc),
                &mut attributes,
                None,
            )
        };
        // SAFETY: with ASC_REQ_ALLOCATE_MEMORY, Windows allocated it, or left it null.
        let memory = unsafe { SspiBuffer::new(output.pvBuffer) };
        assert!(
            [SEC_E_OK, SEC_I_CONTINUE_NEEDED].contains(&status),
            "{status:?}"
        );
        self.context = Some(new);
        // SAFETY: Windows wrote `cbBuffer` bytes there.
        let output = unsafe { memory.as_slice(output.cbBuffer) }.to_vec();
        (status == SEC_E_OK, output)
    }

    pub fn session_key(&self) -> Vec<u8> {
        let mut key = SecPkgContext_SessionKey::default();
        // SAFETY: `key` is the attribute's documented type.
        unsafe {
            QueryContextAttributesW(
                self.context.as_ref().unwrap(),
                SECPKG_ATTR_SESSION_KEY,
                (&raw mut key).cast(),
            )
        }
        .unwrap();
        // SAFETY: Windows allocated the key.
        let memory = unsafe { SspiBuffer::new(key.SessionKey) };
        // SAFETY: Windows wrote `SessionKeyLength` bytes there.
        unsafe { memory.as_slice(key.SessionKeyLength) }.to_vec()
    }
}

impl Drop for Acceptor {
    fn drop(&mut self) {
        // SAFETY: both handles are valid, and freed once.
        unsafe {
            if let Some(context) = &self.context {
                DeleteSecurityContext(context).unwrap();
            }
            FreeCredentialsHandle(&self.credentials).unwrap();
        }
    }
}

/// Calls `function` while the thread impersonates the user `smb-rs-test`. A "new credentials"
/// logon needs no privilege, and doesn't check the password.
pub(in crate::windows_sspi) fn impersonate<T>(function: impl FnOnce() -> T) -> T {
    let mut token = HANDLE::default();
    // SAFETY: every pointer outlives the call.
    unsafe {
        LogonUserW(
            w!("smb-rs-test"),
            w!("DOMAIN"),
            w!("password"),
            LOGON32_LOGON_NEW_CREDENTIALS,
            LOGON32_PROVIDER_WINNT50,
            &mut token,
        )
        .unwrap();
        ImpersonateLoggedOnUser(token).unwrap();
    }
    let result = function();
    // SAFETY: the token is closed once, after its last use.
    unsafe {
        RevertToSelf().unwrap();
        CloseHandle(token).unwrap();
    }
    result
}
