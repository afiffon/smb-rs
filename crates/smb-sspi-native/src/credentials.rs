use std::{ffi::c_void, fmt, ptr, sync::Arc};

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

use crate::{Error, Result, SecurityContext};

/// The authentication packages that Windows may negotiate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Packages {
    /// Kerberos if Windows can get a ticket, otherwise NTLM.
    All,
    Kerberos,
    Ntlm,
}

impl Packages {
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
pub struct WindowsCredentials {
    pub(crate) handles: Arc<Handles>,
    pub(crate) delegation: bool,
}

/// One handle for each [`Packages`], because the caller only knows which it needs once it
/// has a connection. An error is kept until its handle is needed.
pub(crate) struct Handles {
    pub(crate) all: Result<CredentialsHandle>,
    pub(crate) kerberos: Result<CredentialsHandle>,
    pub(crate) ntlm: Result<CredentialsHandle>,
    pub(crate) account_name: Option<String>,
}

impl WindowsCredentials {
    /// The identity of the calling thread: the client it impersonates, or else the
    /// process's user. LocalSystem and NetworkService log on as the computer account.
    ///
    /// This is not an `async` function, because Windows takes the identity from the calling
    /// thread. If you impersonate a client, call it before any `.await`, which may move the
    /// task to another thread. You may stop impersonating once it returns.
    ///
    /// Fails for an account that is anonymous on the network, such as LocalService.
    pub fn current() -> Result<Self> {
        Self::check_not_anonymous(Self::current_logon_session()?)?;
        Self::acquire(None, None)
    }

    /// The identity of another logon session, by its LUID. Requires the `SeTcbPrivilege`
    /// (`SE_TCB_NAME`), which LocalSystem has.
    pub fn logon_session(luid: u64) -> Result<Self> {
        Self::check_not_anonymous(luid)?;
        Self::acquire(Some(luid), None)
    }

    /// For `smb`, whose `Credentials` take a password and apply its configuration.
    ///
    /// `user_name` may be a user principal name (`user@domain`),
    /// without a `domain`.
    ///
    /// Windows doesn't check them until it logs on to a server. Fails if `user_name` is empty.
    #[doc(hidden)]
    pub fn password(user_name: &str, domain: Option<&str>, password: &str) -> Result<Self> {
        if user_name.is_empty() {
            return Err(Error::EmptyUserName);
        }
        Self::acquire(
            None,
            Some(&PasswordIdentity {
                user_name: WideString::new(user_name),
                domain: domain.map(WideString::new),
                password: WideString::new(password),
            }),
        )
    }

    /// Whether the server may use this identity to access other servers. On by default,
    /// as MS-SMB2 3.2.4.2.3 requires; Kerberos delegates only to a server that the domain
    /// trusts for delegation.
    pub fn with_delegation(mut self, delegation: bool) -> Self {
        self.delegation = delegation;
        self
    }

    /// The account's name as Windows reports it, for logs.
    pub fn account_name(&self) -> Option<&str> {
        self.handles.account_name.as_deref()
    }

    /// For `smb`: starts an authentication to `server_name`'s SMB service (`cifs/<server_name>`) with one
    /// of `packages`. Each session setup needs a context of its own, and so does each channel.
    ///
    /// Fails if Windows couldn't acquire the credentials for `packages`.
    #[doc(hidden)]
    pub fn context(&self, packages: Packages, server_name: &str) -> Result<SecurityContext> {
        self.handle(packages)?;
        Ok(SecurityContext::new(self.clone(), packages, server_name))
    }

    pub(crate) fn handle(&self, packages: Packages) -> Result<&SecHandle> {
        match packages {
            Packages::All => &self.handles.all,
            Packages::Kerberos => &self.handles.kerberos,
            Packages::Ntlm => &self.handles.ntlm,
        }
        .as_ref()
        .map(|handle| &handle.0)
        .map_err(Clone::clone)
    }

    fn acquire(luid: Option<u64>, identity: Option<&PasswordIdentity>) -> Result<Self> {
        let acquire = |packages| CredentialsHandle::acquire(packages, luid, identity);
        let all = acquire(Packages::All);
        let kerberos = acquire(Packages::Kerberos);
        let ntlm = acquire(Packages::Ntlm);
        if let (Err(e), Err(_), Err(_)) = (&all, &kerberos, &ntlm) {
            return Err(e.clone());
        }
        let account_name = [&all, &kerberos, &ntlm]
            .into_iter()
            .flatten()
            .find_map(CredentialsHandle::account_name);
        Ok(Self {
            handles: Arc::new(Handles {
                all,
                kerberos,
                ntlm,
                account_name,
            }),
            delegation: true,
        })
    }

    fn check_not_anonymous(luid: u64) -> Result<()> {
        // From winnt.h: ANONYMOUS_LOGON_LUID and LOCALSERVICE_LUID.
        const ANONYMOUS_LOGON: u64 = 0x3e6;
        const LOCAL_SERVICE: u64 = 0x3e5;
        match luid {
            ANONYMOUS_LOGON | LOCAL_SERVICE => Err(Error::AnonymousLogonSession { luid }),
            _ => Ok(()),
        }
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

impl fmt::Debug for WindowsCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowsCredentials")
            .field("account_name", &self.handles.account_name)
            .field("delegation", &self.delegation)
            .finish_non_exhaustive()
    }
}

/// A UTF-16 string that is erased when dropped, since it may be a password.
struct WideString(Vec<u16>);

impl WideString {
    fn new(value: &str) -> Self {
        // Reserved up front, so that growing doesn't leave copies behind.
        let mut wide = Vec::with_capacity(value.len() + 1);
        wide.extend(value.encode_utf16());
        wide.push(0);
        Self(wide)
    }

    /// The pointer and length, without the terminator, for a structure that only reads it.
    fn as_raw(&self) -> Result<(*mut u16, u32)> {
        let len = self.0.len() - 1;
        let raw_len = u32::try_from(len).map_err(|_| Error::TooLong {
            what: "a credential",
            len,
        })?;
        Ok((self.0.as_ptr().cast_mut(), raw_len))
    }
}

impl Drop for WideString {
    fn drop(&mut self) {
        for unit in &mut self.0 {
            // SAFETY: a valid, exclusive reference. The compiler may drop ordinary writes to
            // memory that is about to be freed, but not volatile ones.
            unsafe { ptr::write_volatile(unit, 0) };
        }
    }
}

pub(crate) struct PasswordIdentity {
    user_name: WideString,
    domain: Option<WideString>,
    password: WideString,
}

/// An outbound Negotiate credentials handle. Windows allows several threads to use one.
pub(crate) struct CredentialsHandle(SecHandle);

impl CredentialsHandle {
    pub(crate) fn acquire(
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
            (auth_data.User, auth_data.UserLength) = identity.user_name.as_raw()?;
            (auth_data.Password, auth_data.PasswordLength) = identity.password.as_raw()?;
            if let Some(domain) = &identity.domain {
                (auth_data.Domain, auth_data.DomainLength) = domain.as_raw()?;
            }
        }
        let list = WideString::new(packages.list());
        (auth_data.PackageList, auth_data.PackageListLength) = list.as_raw()?;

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
pub(crate) struct SspiBuffer(pub(crate) *mut c_void);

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
