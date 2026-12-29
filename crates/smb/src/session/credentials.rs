use std::fmt;

#[cfg(windows)]
use smb_sspi_native::{WindowsCredentials, WindowsIdentity};
use sspi::AuthIdentity;

/// Who to log on as.
///
/// Only [`Credentials::Password`] exists in every build. The others are identities that the
/// system already has, and exist only where the build can log on with them.
///
/// Use one [`Client`][crate::Client] per identity. A client reuses its connections and shares
/// by address and path, whatever the credentials are, so a service that acts for several users
/// must not share a client between them.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Credentials {
    /// A user name and a password.
    Password(AuthIdentity),
    /// The user who runs the process. See [`Credentials::current_user`].
    #[cfg(windows)]
    CurrentUser(NativeCredentials),
    /// The computer account. See [`Credentials::local_machine`].
    #[cfg(windows)]
    LocalMachine(NativeCredentials),
    /// The user of another Windows logon session. See [`Credentials::logon_session`].
    #[cfg(windows)]
    LogonSession(NativeCredentials),
}

/// An identity that the system already has, fixed when the [`Credentials`] were created.
/// Clones share it.
#[cfg(windows)]
#[derive(Debug, Clone)]
pub struct NativeCredentials(pub(crate) WindowsCredentials);

impl Credentials {
    /// A user name, which may be `user`, `DOMAIN\user` or `user@domain`, and a password.
    pub fn password(user_name: &str, password: String) -> crate::Result<Self> {
        Ok(Self::Password(AuthIdentity {
            username: sspi::Username::parse(user_name).map_err(sspi::Error::from)?,
            password: password.into(),
        }))
    }

    /// The user who runs the process, or the client that the calling thread impersonates.
    /// LocalSystem and NetworkService log on as the computer account.
    ///
    /// Fixed by this call, whichever thread uses it later, so this is not an `async` function.
    /// If you impersonate a client, call it before any `.await`, which may move the task to
    /// another thread. You may stop impersonating once it returns.
    ///
    /// Fails for an account that is anonymous on the network, such as LocalService.
    #[cfg(windows)]
    pub fn current_user() -> crate::Result<Self> {
        Ok(Self::CurrentUser(NativeCredentials::new(
            WindowsIdentity::CurrentUser,
        )?))
    }

    /// The computer account. Requires the `SeTcbPrivilege`, which LocalSystem has and
    /// administrators don't. Without it, Windows says that there are no credentials.
    #[cfg(windows)]
    pub fn local_machine() -> crate::Result<Self> {
        Ok(Self::LocalMachine(NativeCredentials::new(
            WindowsIdentity::LocalMachine,
        )?))
    }

    /// The user of another logon session, by its LUID. Requires the `SeTcbPrivilege`, like
    /// [`Credentials::local_machine`]. Exists only on Windows.
    #[cfg(windows)]
    pub fn logon_session(luid: u64) -> crate::Result<Self> {
        Ok(Self::LogonSession(NativeCredentials::new(
            WindowsIdentity::LogonSession(luid),
        )?))
    }

    /// Whether the server may use this identity to access other servers. On by default,
    /// as MS-SMB2 3.2.4.2.3 requires; Kerberos delegates only to a server that the domain
    /// trusts for delegation.
    ///
    /// Fails for [`Credentials::Password`], which doesn't support it.
    #[cfg(windows)]
    pub fn with_delegation(mut self, delegation: bool) -> crate::Result<Self> {
        match &mut self {
            Self::Password(_) => {
                return Err(crate::Error::UnsupportedOperation(
                    "Delegation can't be set for a user name and a password.".into(),
                ));
            }
            Self::CurrentUser(native) | Self::LocalMachine(native) | Self::LogonSession(native) => {
                native.0 = native.0.clone().with_delegation(delegation);
            }
        }
        Ok(self)
    }

    /// Whether this is `/GUEST`, the user name that logs on as a guest.
    pub(crate) fn is_guest(&self) -> bool {
        matches!(self, Self::Password(identity)
            if identity.username.inner().eq_ignore_ascii_case("/GUEST"))
    }
}

#[cfg(windows)]
impl NativeCredentials {
    fn new(identity: WindowsIdentity) -> crate::Result<Self> {
        Ok(Self(WindowsCredentials::new(identity)?))
    }
}

/// The account's name, for logs.
impl fmt::Display for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Password(identity) => f.write_str(identity.username.inner()),
            #[cfg(windows)]
            Self::CurrentUser(native) | Self::LocalMachine(native) | Self::LogonSession(native) => {
                f.write_str(native.0.account_name().unwrap_or("<unknown account>"))
            }
        }
    }
}

impl From<AuthIdentity> for Credentials {
    fn from(identity: AuthIdentity) -> Self {
        Self::Password(identity)
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn delegation_applies_only_to_native_credentials() {
        // Its only public trace: Windows doesn't delegate without a domain.
        let has = |credentials: &Credentials, value| {
            format!("{credentials:?}").contains(&format!("delegation: {value}"))
        };
        let on = Credentials::current_user().unwrap();
        let off = on.clone().with_delegation(false).unwrap();
        assert!(has(&off, false));
        assert!(has(&on, true), "clones have their own setting");

        let password = Credentials::password("user", "password".into()).unwrap();
        assert!(password.with_delegation(false).is_err());
    }
}
