use std::{fmt, sync::Arc};

use secrecy::ExposeSecret;
use sspi::{AuthIdentity, ErrorKind, UsernameParts};

use super::native::{AccessToken, CredentialsHandle, PasswordIdentity, WideString};
use crate::{Error, Result, package_list::PackageList};

/// An identity that Windows logs on with: the caller's own, another logon session's, or a
/// user name and a password.
///
/// It is fixed when this is created, whichever thread uses it later. Clones share it.
#[derive(Clone)]
pub struct NativeCredentials {
    /// One for each [`PackageList`], because the caller only knows which it needs once it has
    /// a connection. An error is kept until its handle is needed.
    handles: Arc<[Result<Arc<CredentialsHandle>>; 3]>,
    account_name: Option<String>,
    /// Whether the server may use this identity to access other servers.
    pub(crate) delegation: bool,
}

impl NativeCredentials {
    /// The calling thread's identity: the client it impersonates, or else the process's user.
    pub(crate) fn current_user() -> Result<Self> {
        Self::_check_not_anonymous(AccessToken::current()?.logon_session()?)?;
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
                user_name: WideString::new(user_name),
                domain: domain.map(WideString::new),
                password: WideString::new(password),
            }),
        )
    }

    /// The account's name as Windows reports it, for logs.
    pub(crate) fn account_name(&self) -> Option<&str> {
        self.account_name.as_deref()
    }

    pub(super) fn handle(&self, packages: PackageList) -> Result<Arc<CredentialsHandle>> {
        self.handles[packages as usize].clone()
    }

    fn acquire(luid: Option<u64>, identity: Option<&PasswordIdentity>) -> Result<Self> {
        let handles =
            [PackageList::All, PackageList::Kerberos, PackageList::Ntlm].map(|packages| {
                CredentialsHandle::acquire(packages.as_str(), luid, identity).map(Arc::new)
            });
        if let [Err(e), Err(_), Err(_)] = &handles {
            return Err(e.clone());
        }
        Ok(Self {
            account_name: handles
                .iter()
                .flatten()
                .find_map(|handle| handle.account_name()),
            handles: Arc::new(handles),
            delegation: true,
        })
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
