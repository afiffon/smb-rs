use std::{ffi::c_void, fmt, ptr, sync::Arc};

use secrecy::ExposeSecret;
use sspi::{AuthIdentity, ErrorKind, UsernameParts};
use windows::{
    Win32::{
        Foundation::{CloseHandle, ERROR_NO_TOKEN, HANDLE, LUID},
        Security::{
            Authentication::Identity::{
                AcquireCredentialsHandleW, FreeContextBuffer, FreeCredentialsHandle,
                QueryCredentialsAttributesW, SEC_WINNT_AUTH_IDENTITY_EXW,
                SEC_WINNT_AUTH_IDENTITY_VERSION, SECPKG_CRED_ATTR_NAMES, SECPKG_CRED_OUTBOUND,
                SecPkgCredentials_NamesW,
            },
            Credentials::SecHandle,
            GetTokenInformation, TOKEN_QUERY, TOKEN_STATISTICS, TokenStatistics,
        },
        System::{
            Rpc::SEC_WINNT_AUTH_IDENTITY_UNICODE,
            Threading::{GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken},
        },
    },
    core::{HRESULT, PCWSTR, PWSTR, w},
};
use zeroize::Zeroizing;

use crate::{AuthMethodsConfig, Error, Result};

/// The authentication packages that Windows may negotiate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Packages {
    /// Kerberos if Windows can get a ticket, otherwise NTLM.
    All,
    Kerberos,
    Ntlm,
}

impl Packages {
    pub(super) fn allowed_by(methods: &AuthMethodsConfig) -> Result<Self> {
        match (methods.kerberos, methods.ntlm) {
            (true, true) => Ok(Self::All),
            (true, false) => Ok(Self::Kerberos),
            (false, true) => Ok(Self::Ntlm),
            (false, false) => Err(Error::NoMethodEnabled),
        }
    }

    /// The `PackageList` of `SEC_WINNT_AUTH_IDENTITY_EXW`.
    fn list(self) -> &'static str {
        match self {
            Packages::All => "!pku2u",
            Packages::Kerberos => "!ntlm,!pku2u",
            Packages::Ntlm => "!kerberos,!pku2u",
        }
    }
}

/// An identity that Windows logs on with: the caller's own, another logon session's, or a
/// user name and a password.
///
/// It is fixed when this is created, whichever thread uses it later. Clones share it.
#[derive(Clone)]
pub struct NativeCredentials {
    /// One for each of [`Packages`], because the caller only knows which it needs once it has
    /// a connection. An error is kept until its handle is needed.
    handles: Arc<[Result<CredentialsHandle>; 3]>,
    account_name: Option<String>,
    /// Whether the server may use this identity to access other servers.
    pub(crate) delegation: bool,
}

impl NativeCredentials {
    /// The calling thread's identity: the client it impersonates, or else the process's user.
    pub(crate) fn current_user() -> Result<Self> {
        Self::_check_not_anonymous(Self::current_logon_session()?)?;
        Self::acquire(None, None)
    }

    /// The computer account, from LocalSystem's logon session.
    pub(crate) fn local_machine() -> Result<Self> {
        /// `SYSTEM_LUID` in winnt.h.
        const LOCAL_SYSTEM: u64 = 0x3e7;
        Self::logon_session(LOCAL_SYSTEM)
    }

    /// Another logon session, by its LUID.
    pub(crate) fn logon_session(luid: u64) -> Result<Self> {
        Self::_check_not_anonymous(luid)?;
        Self::acquire(Some(luid), None)
    }

    /// Windows would only fail during the logon.
    fn _check_not_anonymous(session: u64) -> Result<()> {
        // `ANONYMOUS_LOGON_LUID` and `LOCALSERVICE_LUID` in winnt.h.
        const ANONYMOUS_LOGON: u64 = 0x3e6;
        const LOCAL_SERVICE: u64 = 0x3e5;
        if [ANONYMOUS_LOGON, LOCAL_SERVICE].contains(&session) {
            let message = format!("Logon session {session:#x} is anonymous on the network");
            return Err(Error::sspi(ErrorKind::NoCredentials, message));
        }
        Ok(())
    }

    /// A user name and a password. Quick: Windows contacts no server.
    pub(crate) fn from_identity(identity: &AuthIdentity) -> Result<Self> {
        let (user_name, domain) = match identity.username.parts() {
            // Windows takes a user principal name whole, without a domain.
            UsernameParts::UserPrincipalName(name) => (name.upn(), None),
            UsernameParts::DownLevelLogonName(name) => (name.account_name(), name.netbios_domain()),
        };
        Self::password(user_name, domain, identity.password.expose_secret())
    }

    /// `user_name` may be a user principal name (`user@domain`), without a `domain`.
    ///
    /// Windows doesn't check them until it logs on to a server. Fails if `user_name` is empty.
    pub(super) fn password(user_name: &str, domain: Option<&str>, password: &str) -> Result<Self> {
        if user_name.is_empty() {
            return Err(Error::sspi(
                ErrorKind::UnknownCredentials,
                "The user name is empty",
            ));
        }
        Self::acquire(
            None,
            Some(&PasswordIdentity {
                user_name: wide(user_name),
                domain: domain.map(wide),
                password: wide(password),
            }),
        )
    }

    /// The account's name as Windows reports it, for logs.
    pub(crate) fn account_name(&self) -> Option<&str> {
        self.account_name.as_deref()
    }

    pub(super) fn handle(&self, packages: Packages) -> Result<&SecHandle> {
        match &self.handles[packages as usize] {
            Ok(handle) => Ok(&handle.0),
            Err(e) => Err(e.clone()),
        }
    }

    fn acquire(luid: Option<u64>, identity: Option<&PasswordIdentity>) -> Result<Self> {
        let handles = [Packages::All, Packages::Kerberos, Packages::Ntlm]
            .map(|packages| CredentialsHandle::acquire(packages, luid, identity));
        if let [Err(e), Err(_), Err(_)] = &handles {
            return Err(e.clone());
        }
        Ok(Self {
            account_name: handles
                .iter()
                .flatten()
                .find_map(CredentialsHandle::account_name),
            handles: Arc::new(handles),
            delegation: true,
        })
    }

    /// The logon session of the calling thread's token, or else of the process's.
    fn current_logon_session() -> Result<u64> {
        let mut token = HANDLE::default();
        // SAFETY: the pseudo-handle is always valid, and `token` outlives the call.
        match unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token) } {
            Err(e) if e.code() == HRESULT::from_win32(ERROR_NO_TOKEN.0) => {
                // SAFETY: as above.
                unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
                    .map_err(|e| Error::windows("OpenProcessToken", e))?;
            }
            result => result.map_err(|e| Error::windows("OpenThreadToken", e))?,
        }

        let mut statistics = TOKEN_STATISTICS::default();
        let mut written = 0;
        // SAFETY: `token` is open, and the buffer is the documented type of TokenStatistics,
        // with its size.
        let result = unsafe {
            GetTokenInformation(
                token,
                TokenStatistics,
                Some((&raw mut statistics).cast()),
                size_of::<TOKEN_STATISTICS>() as u32,
                &mut written,
            )
        };
        // SAFETY: `token` was opened above, and is closed once.
        if let Err(e) = unsafe { CloseHandle(token) } {
            log::debug!("Failed to close an access token: {e}");
        }
        result.map_err(|e| Error::windows("GetTokenInformation", e))?;
        let LUID { LowPart, HighPart } = statistics.AuthenticationId;
        Ok((u64::from(HighPart as u32) << 32) | u64::from(LowPart))
    }
}

impl fmt::Debug for NativeCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeCredentials")
            .field("account_name", &self.account_name)
            .field("delegation", &self.delegation)
            .finish_non_exhaustive()
    }
}

/// A NUL-terminated UTF-16 string that is erased when dropped, since it may be a password.
fn wide(value: &str) -> Zeroizing<Vec<u16>> {
    // Reserved up front, so that growing doesn't leave copies behind.
    let mut wide = Zeroizing::new(Vec::with_capacity(value.len() + 1));
    wide.extend(value.encode_utf16());
    wide.push(0);
    wide
}

/// The pointer and length of a [`wide`] string, without the terminator, for a structure that
/// only reads it.
fn as_raw(wide: &[u16]) -> Result<(*mut u16, u32)> {
    let len = u32::try_from(wide.len() - 1)
        .map_err(|_| Error::sspi(ErrorKind::InvalidParameter, "A credential is too long"))?;
    Ok((wide.as_ptr().cast_mut(), len))
}

struct PasswordIdentity {
    user_name: Zeroizing<Vec<u16>>,
    domain: Option<Zeroizing<Vec<u16>>>,
    password: Zeroizing<Vec<u16>>,
}

/// An outbound Negotiate credentials handle. Windows allows several threads to use one.
struct CredentialsHandle(SecHandle);

impl CredentialsHandle {
    fn acquire(
        packages: Packages,
        luid: Option<u64>,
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
            (auth_data.User, auth_data.UserLength) = as_raw(&identity.user_name)?;
            (auth_data.Password, auth_data.PasswordLength) = as_raw(&identity.password)?;
            if let Some(domain) = &identity.domain {
                (auth_data.Domain, auth_data.DomainLength) = as_raw(domain)?;
            }
        }
        let list = wide(packages.list());
        (auth_data.PackageList, auth_data.PackageListLength) = as_raw(&list)?;

        let luid = luid.map(|luid| LUID {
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

    fn account_name(&self) -> Option<String> {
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
        let _free = SspiBuffer(name.0.cast());
        if name.is_null() {
            return None;
        }
        // SAFETY: Windows returned a NUL-terminated string, which `_free` keeps until the end.
        Some(String::from_utf16_lossy(unsafe { name.as_wide() }))
    }
}

impl Drop for CredentialsHandle {
    fn drop(&mut self) {
        // SAFETY: acquired by AcquireCredentialsHandleW, and freed once. Contexts drop
        // their own handle before their credentials.
        if let Err(e) = unsafe { FreeCredentialsHandle(&self.0) } {
            log::debug!("Failed to free a credentials handle: {e}");
        }
    }
}

/// Memory that SSPI allocated, or null.
pub(super) struct SspiBuffer(pub(super) *mut c_void);

impl Drop for SspiBuffer {
    fn drop(&mut self) {
        if self.0.is_null() {
            return;
        }
        // SAFETY: allocated by SSPI, and freed once.
        if let Err(e) = unsafe { FreeContextBuffer(self.0) } {
            log::debug!("Failed to free an SSPI buffer: {e}");
        }
    }
}
