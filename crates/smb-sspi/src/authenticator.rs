use crate::{
    AnyContext, Credentials, Error, ExchangeConfig, Package, Result, SessionKey, SspiContext,
    spnego,
};
use maybe_async::maybe_async;

/// The client side of an authentication exchange: turns the server's tokens into the client's,
/// and ends with a session key. It adds what SSPI leaves to its caller.
pub struct Authenticator<C: SspiContext = AnyContext> {
    context: C,
    /// Set only by the caller's credentials, never by the server. A guest has no password, so
    /// the server can't prove that it knows it.
    guest: bool,
    state: State,
    session_key: Option<SessionKey>,
}

#[derive(Debug, PartialEq)]
enum State {
    InProgress,
    Completed,
    Failed,
}

impl Authenticator {
    /// Authenticates with the implementation that [`AnyContext`] chooses.
    pub fn build(credentials: Credentials, config: &ExchangeConfig) -> Result<Self> {
        log::debug!("Authenticating user {credentials}.");
        let guest = credentials.is_guest();
        Ok(Self::new(AnyContext::new(credentials, config)?, guest))
    }
}

impl<C: SspiContext> Authenticator<C> {
    /// `guest` is whether the user is `/GUEST`, who needs no proof of the server's identity.
    pub fn new(context: C, guest: bool) -> Self {
        Self {
            context,
            guest,
            state: State::InProgress,
            session_key: None,
        }
    }

    /// Processes the server's token (empty in the first round), and returns the next one to
    /// send, or an empty one. An error ends the exchange.
    #[maybe_async]
    pub async fn next(&mut self, token: &[u8]) -> Result<Vec<u8>> {
        if self.state != State::InProgress {
            return Err(Error::AlreadyEnded);
        }
        // Until this step succeeds, also if it is cancelled: SSPI could still complete an
        // exchange after a step that is refused here.
        self.state = State::Failed;
        let step = self.context.step(token).await?;
        self.state = match &step.completed {
            Some(package) => {
                log::debug!("Authenticated with {package}.");
                // Kerberos authenticates the server itself. No other package is trusted to.
                if *package != Package::Kerberos && !self.guest {
                    Self::_check_server_mic(token, &step.token)?;
                }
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
    pub fn session_key(&self) -> Result<&SessionKey> {
        self.session_key
            .as_ref()
            .filter(|_| self.is_completed())
            .ok_or(Error::NoSessionKey)
    }

    /// NTLM proves that the server knows the password only with the SPNEGO MIC in its last
    /// token, and no SSPI implementation requires it in every case. `server_token` completed the
    /// exchange. If the client answered it with an `output`, it wasn't the last token.
    fn _check_server_mic(server_token: &[u8], output: &[u8]) -> Result<()> {
        if output.is_empty() && spnego::has_mech_list_mic(server_token) {
            Ok(())
        } else {
            Err(Error::MissingServerMic)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Step;
    use std::collections::VecDeque;

    /// Follows a script instead of a real mechanism.
    struct ScriptedContext(VecDeque<ScriptStep>);

    /// The server token that a step must be called with, and its result.
    type ScriptStep = (&'static [u8], Result<Step>);

    #[maybe_async(AFIT)]
    impl SspiContext for ScriptedContext {
        async fn step(&mut self, token: &[u8]) -> Result<Step> {
            let (expected, result) = self.0.pop_front().expect("the script has ended");
            assert_eq!(token, expected, "unexpected server token");
            result
        }
    }

    const KEY: &[u8] = &[0x33; 32];

    fn step(token: &[u8], completed: Option<Package>, session_key: Option<&[u8]>) -> Step {
        Step {
            token: token.to_vec(),
            completed,
            session_key: session_key.map(|key| SessionKey::new(key).unwrap()),
        }
    }

    fn scripted(steps: Vec<ScriptStep>, guest: bool) -> Authenticator<ScriptedContext> {
        Authenticator::new(ScriptedContext(steps.into()), guest)
    }

    #[maybe_async]
    async fn assert_ended<C: SspiContext>(mut authenticator: Authenticator<C>, case: &str) {
        let result = authenticator.next(b"").await;
        assert!(
            matches!(result, Err(Error::AlreadyEnded)),
            "{case}: {result:?}"
        );
    }

    /// NTLM needs the MIC of the server's last token, unless the user is a guest.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn ntlm_needs_the_servers_mic() {
        const MIC: &[u8] = &[0xa1, 7, 0x30, 5, 0xa3, 3, 4, 1, 0x55];
        const EMPTY_MIC: &[u8] = &[0xa1, 6, 0x30, 4, 0xa3, 2, 4, 0];
        const USER: bool = false;
        const GUEST: bool = true;
        #[rustfmt::skip]
        let cases = [
            // package, guest, server token, output, accepted
            (Package::Ntlm, USER, MIC, &b""[..], true),
            (Package::Ntlm, USER, b"", b"", false),
            (Package::Ntlm, USER, EMPTY_MIC, b"", false),
            (Package::Ntlm, USER, MIC, b"output", false),
            (Package::Ntlm, GUEST, b"", b"output", true),
            (Package::Other("other".into()), USER, b"", b"", false),
            (Package::Kerberos, USER, b"", b"", true),
            (Package::Kerberos, USER, b"ap-rep", b"output", true),
        ];
        for (package, guest, server_token, output, accepted) in cases {
            let case = format!("{package}, {guest}, {server_token:02x?}, {output:02x?}");
            let steps = vec![(server_token, Ok(step(output, Some(package), Some(KEY))))];
            let mut authenticator = scripted(steps, guest);
            let result = authenticator.next(server_token).await;
            assert_eq!(authenticator.is_completed(), accepted, "{case}");
            if accepted {
                assert_eq!(result.unwrap(), output, "{case}");
                assert_eq!(authenticator.session_key().unwrap().expose(), KEY, "{case}");
            } else {
                assert!(matches!(result, Err(Error::MissingServerMic)), "{case}");
                assert!(authenticator.session_key().is_err(), "{case}");
            }
            assert_ended(authenticator, &case).await;
        }
    }

    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn failed_step_ends_the_exchange() {
        let steps = vec![(&b""[..], Err(Error::NoSessionKey))];
        let mut authenticator = scripted(steps, false);
        let result = authenticator.next(b"").await;
        assert!(result.is_err());
        assert_ended(authenticator, "failed").await;
    }

    #[cfg(feature = "async")]
    #[tokio::test]
    async fn cancelled_step_ends_the_exchange() {
        struct Hangs;
        impl SspiContext for Hangs {
            async fn step(&mut self, _: &[u8]) -> Result<Step> {
                std::future::pending().await
            }
        }
        let mut authenticator = Authenticator::new(Hangs, false);
        let cancelled = futures_util::FutureExt::now_or_never(authenticator.next(b""));
        assert!(cancelled.is_none());
        assert_ended(authenticator, "cancelled").await;
    }

    /// The key may change until the exchange completes, so it is only available then.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn session_key_is_available_once_completed() {
        for final_key in [Some(KEY), None] {
            let last = step(b"", Some(Package::Kerberos), final_key);
            let steps = vec![
                (&b""[..], Ok(step(b"negotiate", None, None))),
                (b"rep", Ok(step(b"ap-req", None, Some(&[0x22; 16])))),
                (b"ap-rep", Ok(last)),
            ];
            let mut authenticator = scripted(steps, false);
            for (token, has_key) in [(&b""[..], false), (b"rep", true)] {
                authenticator.next(token).await.unwrap();
                assert_eq!(authenticator.has_session_key(), has_key);
                assert!(authenticator.session_key().is_err());
            }
            authenticator.next(b"ap-rep").await.unwrap();
            let key = authenticator.session_key().ok().map(SessionKey::expose);
            assert_eq!(key, final_key);
        }
    }
}
