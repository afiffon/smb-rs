use crate::{AuthMethodsConfig, Package, Result, SessionKey};
use maybe_async::maybe_async;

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
/// An implementation runs the exchange, and enforces what SSPI itself can: it must use only the
/// packages that [`ExchangeConfig::methods`] enables, and fail if it asked for integrity or mutual
/// authentication and learns that it didn't get it. What SSPI leaves to its caller is up to
/// [`Authenticator`][crate::Authenticator].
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
    /// The package that authenticated, if this step completed the exchange.
    pub completed: Option<Package>,
    /// The key as of this step, if there is one. It may change until the exchange completes:
    /// Kerberos replaces the ticket's key with the acceptor's subkey in the server's AP-REP.
    pub session_key: Option<SessionKey>,
}
