use std::ptr;

use windows::{
    Win32::{
        Foundation::{
            SEC_E_INTERNAL_ERROR, SEC_E_INVALID_TOKEN, SEC_E_MUTUAL_AUTH_FAILED, SEC_E_OK,
            SEC_I_CONTINUE_NEEDED,
        },
        Security::{
            Authentication::Identity::{
                DeleteSecurityContext, ISC_REQ_ALLOCATE_MEMORY, ISC_REQ_DELEGATE, ISC_REQ_FLAGS,
                ISC_REQ_FRAGMENT_TO_FIT, ISC_REQ_INTEGRITY, ISC_REQ_MUTUAL_AUTH, ISC_RET_INTEGRITY,
                ISC_RET_MUTUAL_AUTH, InitializeSecurityContextW, QueryContextAttributesW,
                SECBUFFER_TOKEN, SECBUFFER_VERSION, SECPKG_ATTR, SECPKG_ATTR_NEGOTIATION_INFO,
                SECPKG_ATTR_SESSION_KEY, SECURITY_NATIVE_DREP, SecBuffer, SecBufferDesc,
                SecPkgContext_NegotiationInfoW, SecPkgContext_SessionKey,
            },
            Credentials::SecHandle,
        },
    },
    core::PCWSTR,
};
use zeroize::Zeroizing;

use crate::{Error, Packages, Result, WindowsCredentials, credentials::SspiBuffer};

/// One authentication exchange with a server.
///
/// It may move between threads. Windows doesn't allow two threads to use a context at once,
/// so only [`Self::step`], which borrows it mutably, passes its handle to Windows.
pub struct SecurityContext {
    /// Before `credentials`, to be dropped first: Windows uses them for this context.
    handle: Option<ContextHandle>,
    credentials: WindowsCredentials,
    packages: Packages,
    /// The NUL-terminated service principal name.
    target: Vec<u16>,
}

/// The result of one [`SecurityContext::step`].
pub struct Step {
    /// The next token for the server, or empty.
    pub token: Vec<u8>,
    /// Set if this step completed the exchange.
    pub completed: Option<Completed>,
}

/// How an exchange completed.
pub struct Completed {
    /// The package that authenticated, such as `NTLM` or `Kerberos`.
    pub package: String,
    /// The whole session key. Not empty.
    pub session_key: Zeroizing<Vec<u8>>,
}

impl SecurityContext {
    pub(crate) fn new(
        credentials: WindowsCredentials,
        packages: Packages,
        server_name: &str,
    ) -> Self {
        Self {
            handle: None,
            credentials,
            packages,
            target: format!("cifs/{server_name}\0").encode_utf16().collect(),
        }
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
    pub fn step(&mut self, token: &[u8]) -> Result<Step> {
        let mut input = SecBuffer {
            cbBuffer: u32::try_from(token.len())
                .map_err(|_| Error::new(SEC_E_INVALID_TOKEN, "The server's token is too long"))?,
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
        let old = self.handle.as_ref().map(|handle| handle.0);
        let mut new = old.unwrap_or_default();
        let mut attributes = 0;
        // SAFETY: every pointer outlives the call, and `target` is NUL-terminated. `&mut self`
        // makes this the only use of the context.
        let status = unsafe {
            InitializeSecurityContextW(
                Some(self.credentials.handle(self.packages)?),
                old.as_ref().map(ptr::from_ref),
                Some(self.target.as_ptr()),
                self.requirements(),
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
        let output_memory = SspiBuffer(output.pvBuffer);
        if status.is_err() {
            return Err(Error::windows("InitializeSecurityContext", status.into()));
        }
        // Windows may change the handle, but it is still the same context.
        let handle = self.handle.get_or_insert_with(|| ContextHandle(new));
        handle.0 = new;
        let token = if output_memory.0.is_null() {
            vec![]
        } else {
            // SAFETY: Windows allocated and wrote `cbBuffer` bytes there, which
            // `output_memory` keeps until the end.
            unsafe {
                std::slice::from_raw_parts(
                    output_memory.0.cast::<u8>().cast_const(),
                    output.cbBuffer as usize,
                )
            }
            .to_vec()
        };
        let completed = match status {
            SEC_E_OK => Some(handle.completed(attributes)?),
            SEC_I_CONTINUE_NEEDED => None,
            // The COMPLETE_NEEDED statuses are for DCE and Digest, not Negotiate.
            status => {
                let message = format!("Unexpected InitializeSecurityContext status {status:?}");
                return Err(Error::new(SEC_E_INTERNAL_ERROR, message));
            }
        };
        Ok(Step { token, completed })
    }

    /// What MS-SMB2 3.2.4.2.3 requires, and integrity.
    ///
    /// Never `ISC_REQ_USE_SESSION_KEY`: it asks for Kerberos user-to-user authentication (#255).
    pub(crate) fn requirements(&self) -> ISC_REQ_FLAGS {
        let requirements = ISC_REQ_MUTUAL_AUTH
            | ISC_REQ_FRAGMENT_TO_FIT
            | ISC_REQ_INTEGRITY
            | ISC_REQ_ALLOCATE_MEMORY;
        if self.credentials.delegation {
            requirements | ISC_REQ_DELEGATE
        } else {
            requirements
        }
    }
}

struct ContextHandle(SecHandle);

impl ContextHandle {
    /// Fails if Windows didn't grant what was requested, which the `ISC_REQ_*` flags alone
    /// don't guarantee. `attributes` are the context's `ISC_RET_*` flags.
    fn completed(&self, attributes: u32) -> Result<Completed> {
        let package = self.package()?;
        // Windows reports mutual authentication for NTLM whatever the server proved. NTLM's MIC
        // proves nothing without integrity.
        let required = if package.eq_ignore_ascii_case("NTLM") {
            ISC_RET_INTEGRITY
        } else {
            ISC_RET_MUTUAL_AUTH
        };
        if attributes & required == 0 {
            let message = format!("{package} completed without authenticating the server");
            return Err(Error::new(SEC_E_MUTUAL_AUTH_FAILED, message));
        }
        Ok(Completed {
            package,
            session_key: self.session_key()?,
        })
    }

    fn session_key(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut key = SecPkgContext_SessionKey::default();
        // SAFETY: `key` is the attribute's documented type.
        let result = unsafe { self.query(SECPKG_ATTR_SESSION_KEY, &mut key) };
        let _free = SspiBuffer(key.SessionKey.cast());
        result?;
        if key.SessionKey.is_null() || key.SessionKeyLength == 0 {
            return Err(Error::new(
                SEC_E_INTERNAL_ERROR,
                "Windows has no session key",
            ));
        }
        // SAFETY: Windows allocated and wrote `SessionKeyLength` bytes there, which `_free`
        // keeps until the end.
        let key =
            unsafe { std::slice::from_raw_parts(key.SessionKey, key.SessionKeyLength as usize) };
        Ok(Zeroizing::new(key.to_vec()))
    }

    fn package(&self) -> Result<String> {
        let mut info = SecPkgContext_NegotiationInfoW::default();
        // SAFETY: `info` is the attribute's documented type.
        let result = unsafe { self.query(SECPKG_ATTR_NEGOTIATION_INFO, &mut info) };
        let _free = SspiBuffer(info.PackageInfo.cast());
        result?;
        let name = if info.PackageInfo.is_null() {
            PCWSTR::null()
        } else {
            // SAFETY: Windows returned a valid SecPkgInfoW, which `_free` keeps until the end.
            PCWSTR(unsafe { (*info.PackageInfo).Name })
        };
        if name.is_null() {
            return Err(Error::new(SEC_E_INTERNAL_ERROR, "Windows names no package"));
        }
        // SAFETY: the package's name is NUL-terminated, and in the same allocation.
        Ok(String::from_utf16_lossy(unsafe { name.as_wide() }))
    }

    /// # Safety
    ///
    /// `T` must be the type that Windows documents for `attribute`.
    unsafe fn query<T>(&self, attribute: SECPKG_ATTR, value: &mut T) -> Result<()> {
        // SAFETY: the context is valid, and the caller guarantees the type of `value`.
        unsafe { QueryContextAttributesW(&self.0, attribute, ptr::from_mut(value).cast()) }
            .map_err(|e| Error::windows("QueryContextAttributes", e))
    }
}

impl Drop for ContextHandle {
    fn drop(&mut self) {
        // SAFETY: created by InitializeSecurityContextW, and deleted once.
        if let Err(e) = unsafe { DeleteSecurityContext(&self.0) } {
            log::debug!("Failed to delete a security context: {e}");
        }
    }
}
