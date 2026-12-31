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

1. An unsigned response is a `SecurityViolation::UnsignedMessage`, unless its
   flags make a **new** session a guest or anonymous one. A binding's response
   is always signed, whatever its flags. Encryption doesn't replace the
   signature: the new session has no keys yet, so only another session's keys
   could have decrypted the response.
2. Finalize the preauthentication hash. It ends with the last request: the
   successful response is not part of it.
3. Give the response's token to the context. It must complete, with nothing
   more to send.
4. Take the session key, and derive the session's and the channel's keys.
   AES-256 ciphers use all of the authentication's key, everything else its
   first 16 bytes. Kerberos gives a 32-byte key, so the two differ.
5. Verify the response's signature with the new channel's key.
6. Only now install the channel, make the session ready (which may still
   reject it, for example a guest), and register it with the worker.

The signature can't be checked earlier, because its key may depend on the
token inside the same response. So the transformer
(`Transformer::verify_plain_incoming`) passes a `SUCCESS` SESSION_SETUP
response on **unverified**, with `form.signed` unset, but only for a setup in
progress (`Transformer::is_in_setup`): a session ID with no registered session
(a new session registers last, below), a registered session that isn't ready,
or a binding in progress (`SessionAndChannel::binding`, set by the binding setup
and cleared when it installs the new channel). `complete_setup` is the only code
that accepts one. On a ready session it answers no request, so the transformer
verifies it like any other response, and judges it against the session's
protection (see section 3 of [signing.md](signing.md)): an unprotected one is a
`SecurityViolation::UnsignedMessage` (or `UnencryptedMessage`). A protected one
is `UnexpectedSessionSetupResponse` in the session's handler.

The signature covers the header as the server sent it, so step 5 reads it from
the raw message. The worker changes the parsed one: it adds the credits of an
earlier `STATUS_PENDING` response.

A new session is registered last because its ID comes from the server.
`Transformer::session_started` also refuses an ID that another session object
still uses, since even an accepted guest response isn't signed: a ready one, or
one that ended (logged off, or closed by the server) while a handler still holds
it. Otherwise the old session's handlers would find the new session's keys under
their ID. `session_ended` removes only the very session it is given, and keeps a
weak reference to it for that check. This is stricter than MS-SMB2 3.2.5.3, which
handles a response with an ID no longer in `Connection.SessionTable` as a new
authentication (see "Where smb-rs is stricter than MS-SMB2" in
[signing.md](signing.md)). `SessionSetup::registered` tells the cleanup whether
there is something to remove.

Until it is registered, the worker doesn't know the session. An encrypted
message for it is then a `SecurityViolation::UnknownEncryptedSession`, which
drops the connection. The client has sent nothing on the session yet, so only an
unsolicited message could arrive that early.

## 3. Failures

A failure status is reported to the caller. The exception is
`SigningMode::Required` on a new session, once a session ID and a key exist:
an unsigned failure is then a `SecurityViolation::UnsignedMessage`, because it
may be forged. In the first round nothing could have signed it, so its status
is reported. The worker can't verify a *signed* failure of a new session either,
because the session isn't registered; that is an error too, without the status.
Servers don't sign one, since the request wasn't signed (3.3.4.1.1).
A Kerberos failure (for example, clock skew) is therefore usually
reported with its real status.

## 4. Binding a channel

`SmbSessionBind` (`SessionSetupProperties::BINDING`) runs the same loop over
the ready primary session:

- The setup starts with the primary's channel, registered on the new
  connection and marked as a binding in progress
  (`SessionAndChannel::binding`). It signs the requests, and the transformer
  verifies interim responses with it (`Session.SigningKey`, 3.2.5.1.3).
- The final response is signed with the new channel's key (3.3.5.5.3), and
  verified in `complete_setup` like any other.
- A guest or anonymous flag fails the binding (3.2.5.3.3).
- A failure never touches the primary session.

## 5. SSPI flags

`SspiAuthenticator::get_context_requirements` must not contain `USE_SESSION_KEY`.
It asks Kerberos for user-to-user authentication: the first token is a TGT-REQ
rather than an AP-REQ. Windows then needs more rounds, and Samba answers
`LOGON_FAILURE`.

The flag had a side effect: it made SSPI require the server's SPNEGO MIC, which
proves that the server knows the password. Without it, SSPI requires the MIC for
NTLM only if the server's challenge has `supportedMech`.
`SspiAuthenticator::_check_ntlm_mic` closes that gap: it fails if NTLM completes
before the server's last token, except for the `/GUEST` user. It matters for
guest sessions, whose final response has no signature.

**With both methods enabled, Kerberos is not guaranteed.** SSPI falls back to
NTLM if it can't get a ticket, for example because the KDC is unreachable, and
an attacker on the network can cause that. To require Kerberos, or to test it,
disable NTLM (`AuthMethodsConfig::with_ntlm(false)`, or `--no-ntlm` in
`smb-cli`). The debug log names the mechanism of each step.

## 6. Compression and pending responses

- SESSION_SETUP requests are never compressed. The preauthentication hash covers
  the SMB2 message, not its compressed form, and a Kerberos token is large
  enough to be compressed.
- The server may send `STATUS_PENDING` before any response. It isn't part of the
  hash.

## 7. Tests

`setup::exchange_tests` runs whole setups in every threading mode against a
loopback server that hashes and signs like a real one, with an `Authenticator`
that follows a script. They need no KDC. The integration tests in
`crates/smb/tests` run with NTLM or with Kerberos, never with both enabled; CI
does both. See `crates/smb/tests/README.md`.
