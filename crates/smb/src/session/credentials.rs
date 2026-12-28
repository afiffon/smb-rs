use std::fmt;

#[cfg(all(windows, feature = "native-auth"))]
use smb_sspi_native::{WindowsCredentials, WindowsIdentity};
use sspi::AuthIdentity;

/// Who to log on as.
///
/// Use one [`Client`][crate::Client] per identity. A client reuses its connections and shares
/// by address and path, whatever the credentials are, so a service that acts for several users
/// must not share a client between them.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Credentials {
    /// A user name and a password.
    Password(AuthIdentity),
    /// An identity that Windows already has, such as the user who runs the process.
    /// See [`Credentials::windows`].
    #[cfg(all(windows, feature = "native-auth"))]
    Windows(WindowsCredentials),
}

impl Credentials {
    /// A user name, which may be `user`, `DOMAIN\user` or `user@domain`, and a password.
    pub fn password(user_name: &str, password: String) -> crate::Result<Self> {
        Ok(Self::Password(AuthIdentity {
            username: sspi::Username::parse(user_name).map_err(sspi::Error::from)?,
            password: password.into(),
        }))
    }

    /// An identity that Windows already has. Fixed by this call, whichever thread uses it later:
    /// see [`WindowsCredentials::new`].
    #[cfg(all(windows, feature = "native-auth"))]
    pub fn windows(identity: WindowsIdentity) -> crate::Result<Self> {
        Ok(Self::Windows(WindowsCredentials::new(identity)?))
    }

    /// Whether this is `/GUEST`, the user name that logs on as a guest.
    pub(crate) fn is_guest(&self) -> bool {
        matches!(self, Self::Password(identity)
            if identity.username.inner().eq_ignore_ascii_case("/GUEST"))
    }
}

/// The account's name, for logs.
impl fmt::Display for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Password(identity) => f.write_str(identity.username.inner()),
            #[cfg(all(windows, feature = "native-auth"))]
            Self::Windows(credentials) => f.write_str(
                credentials
                    .account_name()
                    .unwrap_or("<unknown Windows account>"),
            ),
        }
    }
}

impl From<AuthIdentity> for Credentials {
    fn from(identity: AuthIdentity) -> Self {
        Self::Password(identity)
    }
}

#[cfg(all(windows, feature = "native-auth"))]
impl From<WindowsCredentials> for Credentials {
    fn from(credentials: WindowsCredentials) -> Self {
        Self::Windows(credentials)
    }
}
