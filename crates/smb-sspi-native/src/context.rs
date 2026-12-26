use std::{fmt, ptr};

use windows::{
    Win32::{
        Foundation::{SEC_E_OK, SEC_I_CONTINUE_NEEDED},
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

use crate::{Error, Packages, Result, WindowsCredentials, credentials::SspiBuffer, spnego};

/// One authentication exchange with a server.
///
/// It may move between threads. Windows doesn't allow two threads to use a context at once,
/// so only [`Self::next`], which borrows it mutably, passes its handle to Windows.
pub struct SecurityContext {
    /// Before `credentials`, to be dropped first: Windows uses them for this context.
    handle: Option<ContextHandle>,
    credentials: WindowsCredentials,
    packages: Packages,
    /// The NUL-terminated service principal name.
    target: Vec<u16>,
    state: State,
}

#[derive(Debug)]
enum State {
    InProgress,
    Completed {
        package: String,
        session_key: SessionKey,
    },
    /// Windows can still complete an exchange after a step that this crate refused, so no
    /// other step may follow.
    Failed,
}

/// Kept out of `Debug`.
struct SessionKey(Vec<u8>);

impl fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl SecurityContext {
    const NTLM: &str = "NTLM";
    const KERBEROS: &str = "Kerberos";
    /// The start of every NTLM message (MS-NLMP 2.2.1).
    const NTLM_SIGNATURE: &[u8] = b"NTLMSSP\0";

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
            state: State::InProgress,
        }
    }

    /// Processes the server's token, and returns the next one to send, or an empty one.
    ///
    /// The first input is the token of the server's NEGOTIATE response, or empty if it has
    /// none. Without it, Windows sends NTLM outside SPNEGO when it can't use Kerberos, as
    /// for an IP address. There is no SPNEGO MIC then, so the exchange fails with
    /// [`Error::MissingServerMic`].
    ///
    /// An error ends the exchange. Blocks: Windows may contact a domain controller.
    pub fn next(&mut self, token: &[u8]) -> Result<Vec<u8>> {
        if !matches!(self.state, State::InProgress) {
            return Err(Error::AlreadyEnded);
        }
        // Until this step succeeds.
        self.state = State::Failed;
        let step = self.initialize(token)?;

        // Before returning a token that the caller would send.
        if self.packages == Packages::Kerberos && Self::has_ntlm_message(&step.output) {
            return Err(Error::NtlmNotAllowed);
        }
        self.state = if step.completed {
            let Some(handle) = &self.handle else {
                return Err(Error::NoData {
                    function: "InitializeSecurityContext",
                });
            };
            let package = handle.package()?;
            log::debug!("Windows completed the authentication with {package}.");
            self.check_completed(&package, token, &step)?;
            State::Completed {
                package,
                session_key: SessionKey(handle.session_key()?),
            }
        } else {
            State::InProgress
        };
        Ok(step.output)
    }

    /// Whether the exchange has ended, and authenticated the server.
    pub fn is_completed(&self) -> bool {
        matches!(self.state, State::Completed { .. })
    }

    /// The whole session key (`Session.FullSessionKey`), once [`Self::is_completed`].
    pub fn session_key(&self) -> Option<&[u8]> {
        match &self.state {
            State::Completed { session_key, .. } => Some(&session_key.0),
            _ => None,
        }
    }

    /// The package that authenticated, `NTLM` or `Kerberos`, once [`Self::is_completed`].
    pub fn package(&self) -> Option<&str> {
        match &self.state {
            State::Completed { package, .. } => Some(package),
            _ => None,
        }
    }

    fn has_ntlm_message(token: &[u8]) -> bool {
        token
            .windows(Self::NTLM_SIGNATURE.len())
            .any(|window| window == Self::NTLM_SIGNATURE)
    }

    /// `token` is the server's last one, which completed the exchange.
    fn check_completed(&self, package: &str, token: &[u8], step: &Step) -> Result<()> {
        let is_ntlm = package.eq_ignore_ascii_case(Self::NTLM);
        let is_kerberos = package.eq_ignore_ascii_case(Self::KERBEROS);
        let allowed = match self.packages {
            Packages::All => is_kerberos || is_ntlm,
            Packages::Kerberos => is_kerberos,
            Packages::Ntlm => is_ntlm,
        };
        if !allowed {
            return Err(Error::PackageNotAllowed {
                allowed: self.packages,
                actual: package.to_string(),
            });
        }
        if is_ntlm {
            // Windows reports ISC_RET_MUTUAL_AUTH for NTLM too, whatever the server proved.
            // The MIC proves nothing if NTLM doesn't sign, or if this token isn't the last.
            if !step.output.is_empty()
                || step.attributes & ISC_RET_INTEGRITY == 0
                || !spnego::has_mech_list_mic(token)
            {
                return Err(Error::MissingServerMic);
            }
        } else if step.attributes & ISC_RET_MUTUAL_AUTH == 0 {
            // The request flag alone doesn't guarantee it.
            return Err(Error::NoMutualAuthentication {
                package: package.to_string(),
            });
        }
        Ok(())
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

    fn initialize(&mut self, token: &[u8]) -> Result<Step> {
        let requirements = self.requirements();
        let mut input = SecBuffer {
            cbBuffer: u32::try_from(token.len()).map_err(|_| Error::TooLong {
                what: "the server's token",
                len: token.len(),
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
                requirements,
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
        match &mut self.handle {
            Some(handle) => handle.0 = new,
            None => self.handle = Some(ContextHandle(new)),
        }
        let completed = match status {
            SEC_E_OK => true,
            SEC_I_CONTINUE_NEEDED => false,
            // The COMPLETE_NEEDED statuses are for DCE and Digest, not Negotiate.
            status => return Err(Error::UnexpectedStatus(status.0 as u32)),
        };
        let output = if output_memory.0.is_null() {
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
        Ok(Step {
            output,
            completed,
            attributes,
        })
    }
}

impl fmt::Debug for SecurityContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecurityContext")
            .field("credentials", &self.credentials)
            .field("packages", &self.packages)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// The result of a successful `InitializeSecurityContextW`.
struct Step {
    output: Vec<u8>,
    completed: bool,
    /// `ISC_RET_*`.
    attributes: u32,
}

struct ContextHandle(SecHandle);

impl ContextHandle {
    /// Fails before the exchange completes.
    fn session_key(&self) -> Result<Vec<u8>> {
        const FUNCTION: &str = "QueryContextAttributes(SESSION_KEY)";
        let mut key = SecPkgContext_SessionKey::default();
        // SAFETY: `key` is the attribute's documented type.
        let result = unsafe { self.query(SECPKG_ATTR_SESSION_KEY, &mut key) };
        let _free = SspiBuffer(key.SessionKey.cast());
        result.map_err(|e| Error::windows(FUNCTION, e))?;
        if key.SessionKey.is_null() || key.SessionKeyLength == 0 {
            return Err(Error::NoData { function: FUNCTION });
        }
        // SAFETY: Windows allocated and wrote `SessionKeyLength` bytes there, which `_free`
        // keeps until the end.
        let key =
            unsafe { std::slice::from_raw_parts(key.SessionKey, key.SessionKeyLength as usize) };
        Ok(key.to_vec())
    }

    fn package(&self) -> Result<String> {
        const FUNCTION: &str = "QueryContextAttributes(NEGOTIATION_INFO)";
        let mut info = SecPkgContext_NegotiationInfoW::default();
        // SAFETY: `info` is the attribute's documented type.
        let result = unsafe { self.query(SECPKG_ATTR_NEGOTIATION_INFO, &mut info) };
        let _free = SspiBuffer(info.PackageInfo.cast());
        result.map_err(|e| Error::windows(FUNCTION, e))?;
        if info.PackageInfo.is_null() {
            return Err(Error::NoData { function: FUNCTION });
        }
        // SAFETY: Windows returned a valid SecPkgInfoW, which `_free` keeps until the end.
        let name = PCWSTR(unsafe { (*info.PackageInfo).Name });
        if name.is_null() {
            return Err(Error::NoData { function: FUNCTION });
        }
        // SAFETY: the package's name is NUL-terminated, and in the same allocation.
        Ok(String::from_utf16_lossy(unsafe { name.as_wide() }))
    }

    /// # Safety
    ///
    /// `T` must be the type that Windows documents for `attribute`.
    unsafe fn query<T>(&self, attribute: SECPKG_ATTR, value: &mut T) -> windows::core::Result<()> {
        // SAFETY: the context is valid, and the caller guarantees the type of `value`.
        unsafe { QueryContextAttributesW(&self.0, attribute, ptr::from_mut(value).cast()) }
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
