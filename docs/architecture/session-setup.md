# Session setup

How `smb-rs` authenticates a session (or binds a channel to one) and decides
that it is ready. The code is `SessionSetup` in
`crates/smb/src/session/setup.rs`. It is generic over an `Authenticator`
(`session/authenticator.rs`): the client side of the exchange, which turns the
server's tokens into the client's. `SspiAuthenticator` is the implementation,
over the `sspi` crate.

See also: [signing.md](signing.md) for what a ready session signs.

## 1. One loop for every mechanism

`_setup_loop` knows nothing about NTLM or Kerberos. Each round sends the
security context's token and acts on the **status of the server's response**:

| Status | Action |
| --- | --- |
| `MORE_PROCESSING_REQUIRED` | Add the response to the preauthentication hash, and give its token to the context in the next round. Fails if the context has already completed. |
| `SUCCESS`, in any round | `complete_setup` (section 2). |
| Anything else | Setup fails with that status (section 3). |

The number of rounds is the server's and the mechanism's choice:

- NTLM takes two. The final response carries the SPNEGO MIC.
- Kerberos usually takes one: the first request carries an AP-REQ, and the
  server answers `SUCCESS` with an AP-REP. It takes more if the server picks
  another mechanism than the client's first choice.

**Don't decide from the client's state whether the exchange is over** (#255).
"The context has a key" doesn't mean "this is the final key": for Kerberos,
SSPI exposes the ticket's key once it has built the AP-REQ, and replaces it
with the acceptor's subkey when it processes the AP-REP. The key is final only
when `Authenticator::authentication_completed()`.

## 2. The final response

`complete_setup` follows the order of MS-SMB2 3.2.5.3.1:

1. A response that is neither signed nor encrypted is a
   `SecurityViolation::UnsignedMessage`, unless its flags make it a guest or
   anonymous session.
2. Finalize the preauthentication hash. It ends with the last request: the
   successful response is not part of it.
3. Give the response's token to the context. It must complete, with nothing
   more to send.
4. Take the session key, and derive the session's and the channel's keys.
5. Verify the response's signature with the new channel's key.
6. Only now install the channel, register the session with the worker, and
   make it ready.

The signature can't be checked earlier, because its key may depend on the
token inside the same response. So the transformer
(`Transformer::verify_plain_incoming`) passes every `SUCCESS` SESSION_SETUP
response on **unverified**, with `form.signed` unset. `complete_setup` is the
only code that accepts one. Elsewhere it fails the usual checks (a ready
session treats it as `UnexpectedSessionSetupResponse`).

A new session is registered last because registering replaces any session with
the same ID, and the ID comes from the response being verified.
`SessionSetup::registered` tells the cleanup whether there is something to
remove.

## 3. Failures

A failure status is reported to the caller. The exception is
`SigningMode::Required` on a new session, once a session ID and a key exist:
an unsigned failure is then a `SecurityViolation::UnsignedMessage`, because it
may be forged. In the first round nothing could have signed it, so its status
is reported. A Kerberos failure (for example, clock skew) is therefore usually
reported with its real status.

## 4. Binding a channel

`SmbSessionBind` (`SessionSetupProperties::BINDING`) runs the same loop over
the ready primary session:

- The setup starts with the primary's channel, registered on the new
  connection. It signs the requests, and the transformer verifies interim
  responses with it (`Session.SigningKey`, 3.2.5.1.3).
- The final response is signed with the new channel's key (3.3.5.5.3), and
  verified in `complete_setup` like any other.
- A failure never touches the primary session.

## 5. SSPI flags

`SspiAuthenticator::get_context_requirements` must not contain `USE_SESSION_KEY`.
It asks Kerberos for user-to-user authentication: the first token is a TGT-REQ
rather than an AP-REQ. Windows then needs more rounds, and Samba answers
`LOGON_FAILURE`. NTLM doesn't need the flag: SSPI requires the SPNEGO MIC
anyway when the server selects NTLM.

With both methods enabled, SSPI may fall back from Kerberos to NTLM. To test
Kerberos itself, disable NTLM (`AuthMethodsConfig::with_ntlm(false)`, or
`--no-ntlm` in `smb-cli`).

## 6. Tests

`setup::exchange_tests` runs whole setups in every threading mode against a
loopback server that hashes and signs like a real one, with an `Authenticator`
that follows a script. They need no KDC. The integration tests in
`crates/smb/tests` use NTLM only.
