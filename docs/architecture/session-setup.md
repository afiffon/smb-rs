# Session setup

How `smb-rs` authenticates a session (or binds a channel to one) and decides
that it is ready. The code is `SessionSetup` in
`crates/smb/src/session/setup.rs`. The authentication itself is in the crate
`smb-sspi` (sections 5 to 7): `SessionSetup` passes tokens between the server and
its `Authenticator`, and takes the session key at the end.

See also: [signing.md](signing.md) for what a ready session signs, and
[native-gssapi.md](native-gssapi.md) for how a Linux backend would fit in.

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
when `Authenticator::is_completed()`, and `session_key()` fails before that.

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
5. Verify the response's signature with the new channel's key.
6. Only now install the channel, make the session ready (which may still
   reject it, for example a guest), and register it with the worker.

The signature can't be checked earlier, because its key may depend on the
token inside the same response. So the transformer
(`Transformer::verify_plain_incoming`) passes every `SUCCESS` SESSION_SETUP
response on **unverified**, with `form.signed` unset. `complete_setup` is the
only code that accepts one. Elsewhere it fails the usual checks (a ready
session treats it as `UnexpectedSessionSetupResponse`).

The signature covers the header as the server sent it, so step 5 reads it from
the raw message. The worker changes the parsed one: it adds the credits of an
earlier `STATUS_PENDING` response.

A new session is registered last because its ID comes from the server.
`Transformer::session_started` also refuses an ID that another ready session
has, since even an accepted guest response isn't signed. `session_ended` removes
only the very session it is given. `SessionSetup::registered` tells the cleanup
whether there is something to remove.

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
  connection. It signs the requests, and the transformer verifies interim
  responses with it (`Session.SigningKey`, 3.2.5.1.3).
- The final response is signed with the new channel's key (3.3.5.5.3), and
  verified in `complete_setup` like any other.
- A guest or anonymous flag fails the binding (3.2.5.3.3).
- A failure never touches the primary session.

## 5. smb-sspi

```text
Credentials ──> Authenticator ──> SspiContext (trait)
                 the MIC rule      ├── SspiRsContext    sspi-rs
                 the state         ├── WindowsContext   Windows' own SSPI
                 the session key   └── (GSSAPI, see native-gssapi.md)
```

- **`SspiContext` is the one interface of every implementation.** Its only method,
  `step`, takes the server's token and returns a `Step`: the next token, the package
  if the exchange completed, and the session key if there is one.
- **`Authenticator` drives any of them,** and adds what SSPI leaves to its caller
  (section 6).
- **`PackageList`** turns `AuthMethodsConfig` into the list of allowed packages that every
  SSPI takes. SSPI enforces it.
- **`AnyContext::new` is the only place that chooses one** (section 7).
- **`ExchangeConfig`** is all it knows of the connection. The crate depends on no other
  crate of this workspace.
- **`Error`** is shared too. `smb` re-exports it as `AuthenticationError`.

To add an implementation: write a module with an `SspiContext`, add it to `AnyContext`,
and add its identities to `Credentials`. Keep the calls to a system library in a `native`
module of thin, safe wrappers, and the logic outside it. Then call each `check_*` function
of `smb-sspi`'s `tests.rs` for it, to run the same exchanges against it.

## 6. Who checks what

A refusal, an error or a cancelled step ends the exchange, because SSPI could still
complete it in another step.

**SSPI** decides which packages it uses:

- **Only NTLM and Kerberos, and only if enabled.** The list names the allowed packages
  (`kerberos,ntlm`, `kerberos` or `ntlm`), so PKU2U and NEGOEX are out too. If NTLM is not
  in it, neither implementation sends an NTLM message, whatever the server's name is or
  what it offers (`check_disabled_ntlm`). Windows ignores a name it doesn't know, and with
  no other name in the list allows everything, so spell them right.

**`Authenticator`** adds the one check that no SSPI makes in every case:

- **NTLM completes only with the server's SPNEGO MIC** (RFC 4178 section 5;
  MS-SPNG 3.1.5.1 and Appendix A note 8). The MIC proves that the server knows
  the password, which matters most for a guest session, whose final response has
  no signature. SSPI verifies a MIC that is there, but doesn't always require one:
  Windows never does, and `sspi-rs` doesn't if the server's challenge has no
  `supportedMech`. Only the `/GUEST` user is exempt. The server's guest flag
  exempts nobody.

**An implementation** checks what only it knows: if it asked for integrity or mutual
authentication and learns that it didn't get it, `step` fails.

**`smb`** derives its keys. `SessionKey` is the whole key, whatever its length, and never
empty. SMB uses its first 16 bytes, padded with zeros (MS-SMB2 3.2.5.3.1).

The context requirements must not contain `USE_SESSION_KEY`. It asks Kerberos for
user-to-user authentication: the first token is a TGT-REQ rather than an AP-REQ.
Windows then needs more rounds, and Samba answers `LOGON_FAILURE`.

**With both methods enabled, Kerberos is not guaranteed.** SSPI falls back to
NTLM if it can't get a ticket, for example because the KDC is unreachable, and
an attacker on the network can cause that. To require Kerberos, or to test it,
disable NTLM (`AuthMethodsConfig::with_ntlm(false)`, or `--no-ntlm` in
`smb-cli`). The debug log names the mechanism of each step.

## 7. Windows' own SSPI

On Windows, its own SSPI authenticates by default. `sspi-rs` has its own NTLM and
Kerberos code and never calls Windows, so it can't use an identity that Windows already has.

| Credentials | Default build on Windows | With the `sspi-rs` feature |
| --- | --- | --- |
| `Credentials::CurrentUser`, `LocalMachine` and `LogonSession` | `WindowsContext` | `WindowsContext` |
| `Credentials::Password` | `WindowsContext` | `SspiRsContext` |
| A `/GUEST` user, or an NT hash as the password | `SspiRsContext`: Windows supports neither | `SspiRsContext` |

Only the build and the caller's credentials decide, never the server or a failure.

The unsafe code is in the module `windows_sspi::native`: one safe type for each kind of
handle or memory, without decisions. `smb-sspi` denies unsafe code elsewhere, and `smb`
forbids it.

- **The identity is fixed when the `Credentials` are created.** Windows takes it from
  the calling thread, so `Credentials::current_user` isn't `async`. Clones share the handles, so one
  object serves every channel and DFS target. It holds one handle per set of methods
  (both, Kerberos, NTLM), because `AuthMethodsConfig` is known only per connection.
- **The first input is the token of the server's NEGOTIATE response.** The spec allows to
  ignore it (MS-SMB2 3.2.4.2.3), and `SspiRsContext` does. But without it, Windows
  sends NTLM outside SPNEGO when it can't use Kerberos, for example for an IP
  address. NTLM then completes with the AUTHENTICATE message, and there is no MIC.
- **Windows' own flags are checked:** a completed context must have integrity (NTLM) or
  mutual authentication (Kerberos), which requesting them alone doesn't guarantee.
- **Errors use the same codes as `sspi-rs`,** so both give `AuthenticationError::Sspi`. A code
  without an `sspi::ErrorKind` becomes `AuthenticationError::Windows`.
- **Each step runs in `spawn_blocking`** in async builds, because Windows may contact a
  domain controller.
- **No key before the end.** `WindowsContext` has a key only once the exchange completes, so
  with `SigningMode::Required` an unsigned `LOGON_FAILURE` is reported with its status
  (section 3), unlike with `sspi-rs`.
- Windows ignores `ConnectionConfig::client_name` and the variables of `sspi-rs`, such as
  `SSPI_KDC_URL`.

Not verified yet, for lack of a domain: Kerberos, computer and service accounts,
`Credentials::local_machine` and `logon_session`, delegation, and Credential Guard.

## 8. Compression and pending responses

- SESSION_SETUP requests are never compressed. The preauthentication hash covers
  the SMB2 message, not its compressed form, and a Kerberos token is large
  enough to be compressed.
- The server may send `STATUS_PENDING` before any response. It isn't part of the
  hash.

## 9. Tests

`setup::exchange_tests` runs whole setups in every threading mode against a
loopback server that hashes and signs like a real one, with an `SspiContext`
that follows a script. They need no KDC. The integration tests in
`crates/smb/tests` run with NTLM or with Kerberos, never with both enabled; CI
does both. See `crates/smb/tests/README.md`.

`smb-sspi`'s `tests.rs` runs the same real exchanges with each implementation, against the
server of `sspi-rs`. `windows_sspi/tests.rs` has what is special about Windows, with its own
acceptor. The tests of one type are in that type's file. `current_user.rs`
logs on to a real Windows server, so it is ignored by default.
