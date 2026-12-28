use super::Credentials;
use crate::connection::{AuthMethodsConfig, connection_info::ConnectionInfo};
use crate::crypto::KeyToDerive;
use crate::{AuthenticationError, Error};
use maybe_async::maybe_async;

#[cfg(all(windows, feature = "native-auth"))]
mod native;
mod spnego;
mod sspi_rs;

#[cfg(all(windows, feature = "native-auth"))]
use native::NativeContext;
use sspi_rs::SspiRsContext;

/// A security context of one SSPI implementation. It only runs the exchange: whether the
/// result is acceptable is up to [`Authenticator`].
#[maybe_async(AFIT)]
pub(crate) trait SspiContext {
    /// Processes the server's token (empty in the first round). Not called again after it
    /// completes, fails or is cancelled.
    async fn step(&mut self, token: &[u8]) -> crate::Result<Step>;
}

/// The result of one [`SspiContext::step`].
pub(crate) struct Step {
    /// The next token for the server, or empty.
    pub token: Vec<u8>,
    /// The package that authenticated, if this step completed the exchange.
    pub completed: Option<String>,
    /// The key as of this step, if there is one. It may change until the exchange completes:
    /// Kerberos replaces the ticket's key with the acceptor's subkey in the server's AP-REP.
    pub session_key: Option<KeyToDerive>,
}

impl Step {
    /// The first 16 bytes of the whole session key, padded with zeros (MS-SMB2 3.2.5.3.1).
    fn key_to_derive(full_key: &[u8]) -> crate::Result<KeyToDerive> {
        // Padding it would make a key that anyone knows.
        if full_key.is_empty() {
            return Err(Error::InvalidState("The session key is empty.".into()));
        }
        let mut key = KeyToDerive::default();
        let len = full_key.len().min(key.len());
        key[..len].copy_from_slice(&full_key[..len]);
        Ok(key)
    }
}

/// The SSPI implementation in use.
pub(crate) enum AnyContext {
    SspiRs(Box<SspiRsContext>),
    #[cfg(all(windows, feature = "native-auth"))]
    Native(NativeContext),
}

#[maybe_async(AFIT)]
impl SspiContext for AnyContext {
    async fn step(&mut self, token: &[u8]) -> crate::Result<Step> {
        match self {
            Self::SspiRs(context) => context.step(token).await,
            #[cfg(all(windows, feature = "native-auth"))]
            Self::Native(context) => context.step(token).await,
        }
    }
}

/// The client side of an authentication exchange: turns the server's tokens into the client's,
/// and ends with a session key. Its rules are the same for every SSPI implementation.
pub(crate) struct Authenticator<C: SspiContext = AnyContext> {
    context: C,
    methods: AuthMethodsConfig,
    /// Set only by the caller's credentials, never by the server. A guest has no password, so
    /// the server can't prove that it knows it.
    guest: bool,
    state: State,
    session_key: Option<KeyToDerive>,
}

#[derive(Debug, PartialEq)]
enum State {
    InProgress,
    Completed,
    Failed,
}

impl Authenticator {
    /// The only place that chooses the SSPI implementation.
    pub fn build(credentials: Credentials, conn_info: &ConnectionInfo) -> crate::Result<Self> {
        log::debug!("Authenticating user {credentials}.");
        let guest = credentials.is_guest();
        let context = match credentials {
            #[cfg(all(windows, feature = "native-auth"))]
            Credentials::Windows(credentials) => {
                AnyContext::Native(NativeContext::new(&credentials, conn_info)?)
            }
            // Windows' SSPI supports neither a guest nor an NT hash.
            #[cfg(all(windows, feature = "native-auth"))]
            Credentials::Password(identity)
                if conn_info.config.auth_methods.native_sspi
                    && !guest
                    && !SspiRsContext::is_nt_hash(&identity) =>
            {
                let credentials = NativeContext::password_credentials(&identity)?;
                AnyContext::Native(NativeContext::new(&credentials, conn_info)?)
            }
            Credentials::Password(identity) => {
                AnyContext::SspiRs(Box::new(SspiRsContext::new(identity, conn_info)?))
            }
        };
        let methods = conn_info.config.auth_methods.clone();
        Ok(Self::new(context, methods, guest))
    }
}

impl<C: SspiContext> Authenticator<C> {
    /// The start of every NTLM message (MS-NLMP 2.2.1).
    const NTLM_SIGNATURE: &[u8] = b"NTLMSSP\0";

    pub fn new(context: C, methods: AuthMethodsConfig, guest: bool) -> Self {
        Self {
            context,
            methods,
            guest,
            state: State::InProgress,
            session_key: None,
        }
    }

    /// Processes the server's token (empty in the first round), and returns the next one to
    /// send, or an empty one. An error ends the exchange.
    #[maybe_async]
    pub async fn next(&mut self, token: &[u8]) -> crate::Result<Vec<u8>> {
        if self.state != State::InProgress {
            return Err(AuthenticationError::AlreadyEnded.into());
        }
        // Until this step succeeds, also if it is cancelled: SSPI could still complete an
        // exchange after a step that is refused here.
        self.state = State::Failed;
        let step = self.context.step(token).await?;
        // SSPI may choose NTLM although it was told not to.
        if !self.methods.ntlm && Self::has_ntlm_message(&step.token) {
            return Err(AuthenticationError::NtlmNotAllowed.into());
        }
        self.state = match &step.completed {
            Some(package) => {
                log::debug!("Authenticated with {package}.");
                self.check_completed(package, token, &step.token)?;
                State::Completed
            }
            None => State::InProgress,
        };
        self.session_key = step.session_key;
        Ok(step.token)
    }

    /// Whether the exchange has ended successfully.
    pub fn is_completed(&self) -> bool {
        self.state == State::Completed
    }

    /// Whether there is a session key as of the last successful step. It may not be the final
    /// one before [`Self::is_completed`].
    pub fn has_session_key(&self) -> bool {
        self.session_key.is_some()
    }

    /// The final session key. Fails before [`Self::is_completed`].
    pub fn session_key(&self) -> crate::Result<KeyToDerive> {
        self.session_key
            .filter(|_| self.is_completed())
            .ok_or_else(|| Error::InvalidState("There is no final session key.".into()))
    }

    fn has_ntlm_message(token: &[u8]) -> bool {
        token
            .windows(Self::NTLM_SIGNATURE.len())
            .any(|window| window == Self::NTLM_SIGNATURE)
    }

    /// `server_token` completed the exchange, and `output` is the client's answer to it.
    fn check_completed(
        &self,
        package: &str,
        server_token: &[u8],
        output: &[u8],
    ) -> Result<(), AuthenticationError> {
        let ntlm = package.eq_ignore_ascii_case(sspi::ntlm::PKG_NAME);
        let kerberos = package.eq_ignore_ascii_case(sspi::kerberos::PKG_NAME);
        if !(ntlm && self.methods.ntlm || kerberos && self.methods.kerberos) {
            return Err(AuthenticationError::PackageNotAllowed {
                package: package.to_string(),
            });
        }
        // NTLM proves that the server knows the password only with the MIC in its last token.
        // If there is an output, that token wasn't the last.
        if ntlm && !self.guest && !(output.is_empty() && spnego::has_mech_list_mic(server_token)) {
            return Err(AuthenticationError::MissingServerMic);
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests;
