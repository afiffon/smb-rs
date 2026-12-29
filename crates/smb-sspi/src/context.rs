use crate::{AuthMethodsConfig, Credentials, Error, Result, SspiRsContext};
#[cfg(windows)]
use crate::{NativeCredentials, WindowsContext};
use maybe_async::maybe_async;

/// The start of an SMB session key, from which SMB derives its keys (MS-SMB2 3.2.5.3.1).
pub type SessionKey = [u8; 16];

/// What an exchange needs to know about the connection.
#[derive(Debug, Clone)]
pub struct ExchangeConfig {
    pub methods: AuthMethodsConfig,
    /// The name of the server's service is `cifs/<server_name>`.
    pub server_name: String,
    /// The token of the server's NEGOTIATE response, or empty.
    pub negotiate_token: Vec<u8>,
    /// The client's computer name, which only `sspi-rs` uses.
    pub client_name: Option<String>,
}

/// One authentication exchange with a server, by one SSPI implementation.
///
/// An implementation only runs the exchange. Whether the result is acceptable is up to
/// [`Authenticator`][crate::Authenticator], except for what only the implementation knows: it must
/// fail if it asked for integrity or mutual authentication and learns that it didn't get it.
// `smb` awaits these futures only with a concrete context, so it sees whether they are `Send`.
#[allow(async_fn_in_trait)]
#[maybe_async(AFIT)]
pub trait SspiContext {
    /// Processes the server's token (empty in the first round). Not called again after it
    /// completes, fails or is cancelled.
    async fn step(&mut self, token: &[u8]) -> Result<Step>;
}

/// The result of one [`SspiContext::step`].
pub struct Step {
    /// The next token for the server, or empty.
    pub token: Vec<u8>,
    /// The package that authenticated, such as `NTLM` or `Kerberos`, if this step completed the
    /// exchange.
    pub completed: Option<String>,
    /// The key as of this step, if there is one. It may change until the exchange completes:
    /// Kerberos replaces the ticket's key with the acceptor's subkey in the server's AP-REP.
    pub session_key: Option<SessionKey>,
}

impl Step {
    /// The first 16 bytes of the whole session key, padded with zeros (MS-SMB2 3.2.5.3.1).
    pub(crate) fn truncate_key(full_key: &[u8]) -> Result<SessionKey> {
        // Padding it would make a key that anyone knows.
        if full_key.is_empty() {
            return Err(Error::NoSessionKey);
        }
        let mut key = SessionKey::default();
        let len = full_key.len().min(key.len());
        key[..len].copy_from_slice(&full_key[..len]);
        Ok(key)
    }
}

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
#[test]
fn session_key_is_16_bytes() {
    let bytes = [0x11; 32];
    let mut padded = [0; 16];
    padded[..5].copy_from_slice(&bytes[..5]);
    for (len, expected) in [
        (0, None),
        (5, Some(padded)),
        (16, Some([0x11; 16])),
        (32, Some([0x11; 16])),
    ] {
        assert_eq!(Step::truncate_key(&bytes[..len]).ok(), expected, "{len}");
    }
}
