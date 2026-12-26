use std::fmt;

#[cfg(all(windows, feature = "native-auth"))]
use smb_sspi_native::WindowsCredentials;
use sspi::AuthIdentity;

use crate::Error;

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
    /// See [`WindowsCredentials::current`].
    #[cfg(all(windows, feature = "native-auth"))]
    Windows(WindowsCredentials),
}

impl Credentials {
    /// A user name, which may be `user`, `DOMAIN\user` or `user@domain`, and a password.
    pub fn password(user_name: &str, password: String) -> crate::Result<Self> {
        Ok(Self::Password(AuthIdentity {
            username: sspi::Username::parse(user_name).map_err(|e| Error::SspiError(e.into()))?,
            password: password.into(),
        }))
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
