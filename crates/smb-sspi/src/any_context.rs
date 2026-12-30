use crate::{Credentials, ExchangeConfig, Result, SspiContext, SspiRsContext, Step};
#[cfg(windows)]
use crate::{NativeCredentials, WindowsContext};
use maybe_async::maybe_async;

/// The SSPI implementation in use.
pub enum AnyContext {
    SspiRs(Box<SspiRsContext>),
    #[cfg(windows)]
    Windows(WindowsContext),
}

impl AnyContext {
    /// The only place that chooses the implementation. Only the build and the credentials decide.
    pub(crate) fn new(credentials: Credentials, config: &ExchangeConfig) -> Result<Self> {
        match credentials {
            #[cfg(windows)]
            Credentials::CurrentUser(native)
            | Credentials::LocalMachine(native)
            | Credentials::LogonSession(native) => {
                Ok(Self::Windows(WindowsContext::new(&native, config)?))
            }
            // Windows' SSPI supports neither a guest nor an NT hash.
            #[cfg(windows)]
            Credentials::Password(ref identity)
                if cfg!(not(feature = "sspi-rs"))
                    && !credentials.is_guest()
                    && !SspiRsContext::is_nt_hash(identity) =>
            {
                let native = NativeCredentials::from_identity(identity)?;
                Ok(Self::Windows(WindowsContext::new(&native, config)?))
            }
            Credentials::Password(identity) => Ok(Self::SspiRs(Box::new(SspiRsContext::new(
                identity, config,
            )?))),
        }
    }
}

#[maybe_async(AFIT)]
impl SspiContext for AnyContext {
    async fn step(&mut self, token: &[u8]) -> Result<Step> {
        match self {
            Self::SspiRs(context) => context.step(token).await,
            #[cfg(windows)]
            Self::Windows(context) => context.step(token).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Error,
        tests::{config, methods},
    };

    /// Password logons use Windows' SSPI, unless this build prefers `sspi-rs` or only
    /// `sspi-rs` supports them.
    #[test]
    fn implementation_is_chosen_by_credentials() {
        let native = cfg!(all(windows, not(feature = "sspi-rs")));
        let password = |user, password: &str| Credentials::password(user, password.into()).unwrap();
        let nt_hash = format!("{}{}", sspi::NTLM_HASH_PREFIX, "0".repeat(32));
        let new = |credentials: &Credentials, kerberos, ntlm| {
            AnyContext::new(credentials.clone(), &config(methods(kerberos, ntlm)))
        };
        #[rustfmt::skip]
        let cases = [
            // credentials, guest, uses Windows' SSPI
            (password("user", "password"), false, native),
            (password("user@example.com", "password"), false, native),
            (password("DOMAIN\\user", "password"), false, native),
            (password("/guest", ""), true, false),
            (password("user", &nt_hash), false, false),
            #[cfg(windows)]
            (Credentials::current_user().unwrap(), false, true),
        ];
        for (credentials, guest, native) in cases {
            assert_eq!(credentials.is_guest(), guest, "{credentials}");
            let context = new(&credentials, false, true).unwrap();
            let sspi_rs = matches!(context, AnyContext::SspiRs(_));
            assert_eq!(sspi_rs, !native, "{credentials}");

            // Without NTLM, sspi-rs needs a feature.
            let kerberos = new(&credentials, true, false);
            let supported = native || cfg!(feature = "kerberos");
            assert_eq!(kerberos.is_ok(), supported, "{credentials}");
            let none = new(&credentials, false, false);
            assert!(matches!(none, Err(Error::NoMethodEnabled)), "{credentials}");
        }
    }
}
