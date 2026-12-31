# Message signing policy

How `smb-rs` decides whether a session signs its requests and requires signed
responses, who enforces that decision, and which messages are exceptions.
Signature computation itself (`crypto/`, the channel's signer) is not covered.

See also: [overview.md](overview.md) and
[connection-worker.md](connection-worker.md).

## 1. Inputs

| Input | Where it comes from | Stored in |
| --- | --- | --- |
| `SigningMode` | `ConnectionConfig::signing_mode` (`connection/config.rs`), default `Required` | `conn_info.config.signing_mode` |
| Server requires signing | `SIGNING_REQUIRED` in the NEGOTIATE response, `Connection.RequireSigning` (MS-SMB2 3.2.5.2) | `NegotiatedProperties::server_requires_signing`, set in `Connection::_negotiate_smb2` (`connection.rs`) |
| Session kind | `SessionFlags` from the final SESSION_SETUP response: guest, null (anonymous), `ENCRYPT_DATA` | passed to `SessionInfo::ready` |

The modes are ordered from least to most strict (`SigningMode` derives `Ord`),
so code can compare with `>=`.

`Disabled` means "never sign". It behaves as `Enabled`, except where
`Enabled` would sign, `Disabled` refuses with a `SecurityPolicyError`:
when the server requires signing (`ServerRequiresSigning`, before any
credentials are sent), and for session binding (`BindingRequiresSigning`).
SMB 3.1.1 can't be used unsigned: an authenticated 3.1.1 session signs its
TREE_CONNECT in every mode (3.2.4.2.4, section 4). So
`ConnectionConfig::validate()` refuses `Disabled` unless `max_dialect` is
below 3.1.1 (`SigningDisabledNeedsOlderDialect`). The error tells the user
to set `max_dialect` to 3.0.2 or lower; the client doesn't lower it itself
(conventions: "Fail, don't guess"). With `Disabled`, the client therefore
signs nothing. It still verifies the server's signed final SESSION_SETUP
response, as in every mode: the spec requires that check only on 3.1.1
(3.2.5.3.1), but the server signs that response on every dialect
(3.3.5.5.3).

## 2. The decision

How a ready session protects its messages, `Session.EncryptData` and
`Session.SigningRequired` (MS-SMB2 3.2.5.3.1), is decided in one place:
`SessionInfo::_determine_protection` in `crates/smb/src/session/state.rs`, a
private function whose only caller is `SessionInfo::ready`. It returns a
`SessionProtection` (`Encrypted`, `Signed` or `Unprotected`), stored in
`SessionInfoState::Ready { protection, .. }`. Reason: one function is easy
to test and to read against the spec, and no other code re-derives the
policy from the config or the session flags.

| Mode | Authenticated, server doesn't require | Authenticated, server requires | Encrypted session | Guest or anonymous |
| --- | --- | --- | --- | --- |
| `Disabled` | unsigned | `ServerRequiresSigning` | encrypted | unsigned |
| `Enabled` | unsigned | signed | encrypted | unsigned |
| `RequiredUnlessGuest` | signed | signed | encrypted | unsigned |
| `Required` | signed | signed | encrypted | `GuestSessionRejected` |

A session is encrypted when the server sets `ENCRYPT_DATA` on an SMB 3.x
dialect, or when the config sets `EncryptionMode::Required`. Other dialects
have no encryption, so the flag means nothing there. `Encrypted` needs an
encryptor and a decryptor: without them, `ready()` fails
(`SecurityPolicyError::EncryptionUnavailable`) instead of sending plaintext. A guest or
anonymous session that must be encrypted fails the same way: MS-SMB2
3.2.4.1.8 never encrypts a guest session (and should not encrypt an
anonymous one), and the server derives no encryption keys for either
(3.3.5.5.3). Reason: a session the user required to be encrypted must never
silently become plaintext.

The checks run in this order: a guest or null session under `Required`
fails first, then encryption (it already protects every message; a guest or
null session that must be encrypted fails), then guest or null (no keys, so
never signed), then the mode. Policy errors are
`SecurityPolicyError` variants (`crates/smb/src/error.rs`): the client's
policy refuses what the server offers, and the connection stays usable.
The encryption refusals are policy errors too: `EncryptionUnavailable`
above, `ServerCannotEncrypt` when `EncryptionMode::Required` meets a server
that negotiated no encryption (`dialects.rs`), and `ServerRequiresEncryption`
when a share sets `ENCRYPT_DATA` under `EncryptionMode::Disabled`
(`tree.rs`). A server that picks an algorithm the build lacks is still a
`NegotiationError`: it broke negotiation, not a policy.

`Disabled` with a server that requires signing also fails earlier, in
`SessionSetup::_check_signing` (`session/setup.rs`), before any credentials
are sent.

While a session is setting up, `SessionInfoState::SettingUp { sign_requests }`
is `mode == Required`. Only a client that rejects guest sessions knows the
session will have keys, so only that mode signs setup requests before the
server answers.

Accessors on `SessionInfo`:

- `should_encrypt()`: ready sessions only. `protection == Encrypted`.
- `should_sign()`: outgoing signing. `protection == Signed` when ready,
  `sign_requests` while setting up.
- `signing_required()`: ready sessions only. `protection == Signed`: whether
  every response must be signed (an encrypted session's responses must be
  encrypted instead).
- `is_guest_or_null()`: ready sessions only. Used by `Session` to refuse
  binding a guest session (`BindRejection::GuestOrAnonymousSession`,
  MS-SMB2 3.3.5.5).

## 3. Who reads it

- **Outgoing:** `ChannelMessageHandler::sendo` (`session/channel.rs`). If the
  session encrypts, the message is encrypted; otherwise it sets the `SIGNED`
  header flag when `should_sign()` is true. The transformer
  (`Transformer::transform_outgoing`) signs whatever has the flag set and
  is not encrypted. Encryption supersedes signing (MS-SMB2 3.2.4.1.1): an
  encrypted message is never signed, and the transformer clears its
  `SIGNED` flag, even one the request's own code set (section 4). The one
  exception is session binding: `sendo` sets `SIGNED` on any SESSION_SETUP
  with `SMB2_SESSION_FLAG_BINDING` and never encrypts it, because
  3.2.4.1.8 exempts only that SESSION_SETUP from encryption and the server
  fails an unsigned one (3.3.5.5). Any other SESSION_SETUP on a session
  that encrypts is encrypted.
- **Incoming:** checks are split between two layers.

| Layer | Function | Checks |
| --- | --- | --- |
| Transformer | `verify_plain_incoming` (`connection/transformer.rs`) | Verifies the signature when the `SIGNED` flag is set. Skips `UNSOLICITED_MESSAGE_ID` (`0xFFFFFFFFFFFFFFFF`, `msg_handler.rs`), `STATUS_PENDING`, and messages that were decrypted (MS-SMB2 3.2.5.1.3). Leaves a successful SESSION_SETUP response of a setup in progress to the session setup ([session-setup.md](session-setup.md)). Records the session object whose keys verified or decrypted the message (`IncomingMessage::authenticated_by`). |
| Transformer | `check_protection` (`connection/transformer.rs`) | Judges a response against the protection of the session of its request (MS-SMB2 3.2.5.1.3; for SESSION_SETUP, the session its header names), before the worker hands it to a waiter or counts its credits: encrypted if the session encrypts, signed or encrypted if it signs. See below for what it leaves to the session. |
| Session | `_verify_protection` (`session/channel.rs`) | The session is ready (a session that ended accepts nothing); session ID matches; encrypted if the session encrypts; signed or encrypted if `signing_required()`, except an unsolicited message (`UNSOLICITED_MESSAGE_ID`, MS-SMB2 3.2.5.1.3). Signed or encrypted counts only if `authenticated_by` is this session's own object. A binding SESSION_SETUP response must be signed, and need not be encrypted; any other SESSION_SETUP response on a ready session is a violation (section 4). |

Reason for the split: the transformer has the keys, and the session has the
policy. The transformer marks `form.signed`/`form.encrypted`, and the session
judges them. A message that fails the policy is
`SecurityViolation::UnsignedMessage` (or `UnencryptedMessage` on a session that
encrypts), and a bad signature is `SecurityViolation::InvalidSignature`. See
section 6 for what a violation does to the connection.

The transformer also reads the policy of the session it finds
(`SessionInfo::protection`), because the worker acts on a response before any
session sees it: it wakes the request with that MessageId, adds the credits,
and stores an `AsyncId` from an interim response. An injected message that
passed would fail the waiting request with whatever its command or status says,
and the real response would be dropped. `check_protection` makes it a violation
instead.

The session it judges is the request's, as 3.2.5.1.3 says (`Request.Message`):
`transform_outgoing` records the SessionId of each request it sends, except
CANCEL, which gets no response (`Transformer::outstanding`), and
`transform_incoming` forgets it at the final response. A response whose header
names another session than its request's counts as unprotected for the
request's session: whatever keys verified it were the other session's.
SESSION_SETUP is judged by the session its header names, since a new session
gets its ID from that response. A response with no recorded request is judged
by its header too.

It leaves these to the session's handler:

- a session ID with no registered session, or a session that never became
  ready (setup responses, [session-setup.md](session-setup.md));
- a binding in progress (`SessionAndChannel::binding`): its responses are
  signed, not encrypted (section 4);
- unsolicited messages: never signed, and checked by
  `ChannelMessageHandler::notify`;
- `STATUS_PENDING` on a session that signs: 3.2.5.1.3 doesn't verify interim
  responses (encrypted ones are still required on a session that encrypts);
- `STATUS_USER_SESSION_DELETED` and `STATUS_NETWORK_SESSION_EXPIRED`, which a
  server may send for a session whose keys it no longer has
  (`ChannelMessageHandler::_check_session_status`).

Why `authenticated_by`: the transformer finds the keys by the header's
SessionId, and a SessionId can name another session object than the
handler's (see "Session lifecycle" below). The handler compares the objects
(`Arc::ptr_eq`), not the IDs.

### Session lifecycle

A session that ended keeps its rules. `SessionInfo::invalidate` keeps the
protection the session had when ready (`SessionInfoState::Invalid`), so
`check_protection` still applies it, and `_verify_protection` fails for any
session that is not ready. A session ends in two ways:

- **Logoff** (`SessionMessageHandler::logoff`): once the server answers, the
  session is invalidated, and the requests of its channels that still wait for a
  response fail (`Worker::fail_session_requests`, `Error::InvalidState`); a
  response that arrives for them later is dropped. The session is removed from
  every connection it has a channel on (`ChannelMessageHandler::end_session`,
  MS-SMB2 3.2.5.4).
- **SmbNotifySessionClosed** (`ChannelMessageHandler::_invalidate`): accepted
  unsigned (section 4), it invalidates the session, fails its waiting requests,
  and removes it from the transformer (`Worker::session_ended`). A notification
  for a session that already ended does nothing (one may arrive until the
  LOGOFF response, 3.2.5.20).

Either way, later sends fail (`sendo` checks `is_invalid()`), and the ID is
not given to another session while a handler still holds the old one
(`Transformer::session_started`, [session-setup.md](session-setup.md)).

## 4. Exceptions, kept with their request

Request-specific checks belong with that request, not in the shared pipeline
(see "Where code belongs" in [../conventions.md](../conventions.md)).

- **Session binding is always signed.** `SmbSessionBind::_make_binding_request`
  (`session/setup.rs`) sets `SIGNED` whatever the mode: the server fails an
  unsigned binding request (MS-SMB2 3.3.5.5). `Disabled` refuses binding
  instead (`SecurityPolicyError::BindingRequiresSigning`), in
  `ConnectionConfig::validate()` when multichannel is enabled, and in
  `Session::bind`.
- **Binding responses are signed, not encrypted.** The binding setup's
  handler wraps the primary session, which is ready, so its replies go
  through `_verify_protection`. `SessionSetup::set_session` builds that
  handler with `binding: true` (`ChannelMessageHandler::make_for_setup`),
  and only through such a handler is a SESSION_SETUP response a binding
  reply: it never has to be encrypted and must always be signed. The server
  doesn't encrypt it, because the request wasn't encrypted and it is a
  SESSION_SETUP (3.3.4.1.4); it signs it because the request was signed
  (3.3.4.1.1), and MUST sign the final one (3.3.5.5.3). The transformer
  verifies interim replies with the setup's channel, which has the primary
  channel's key (`Session.SigningKey`, 3.2.5.1.3). `SessionSetup::complete_setup`
  verifies the `STATUS_SUCCESS` reply with the new channel's key. MS-SMB2 3.2.5.1.3 itself checks only when
  `Session.SigningRequired`, which an encrypted session clears; requiring
  the signature anyway is stricter than the spec. Through any other handler,
  a SESSION_SETUP response on a ready session answers no request (smb-rs
  doesn't reauthenticate), and is
  `SecurityViolation::UnexpectedSessionSetupResponse`.
- **TREE_CONNECT on SMB 3.1.1 is signed** for a session that is not guest,
  anonymous or encrypted, whatever the mode (MS-SMB2 3.2.4.2.4; it replaces
  VALIDATE_NEGOTIATE_INFO in 3.1.1). `Disabled` never gets here: it can't
  use 3.1.1 (section 1). `Tree::connect` decides with
  `Tree::_must_sign_connect`, from the ready session it reads through
  `SessionMessageHandler::session_state`. Samba answers an unsigned one with
  `STATUS_ACCESS_DENIED`.
- **Session setup responses** are checked by the setup itself, in
  `SessionSetup::complete_setup`: a successful non-guest response is signed or
  encrypted (`SecurityViolation::UnsignedMessage`, MS-SMB2 3.2.5.3.1), and its
  signature is valid. With `SigningMode::Required`, once there is a session ID
  and a key, `ChannelMessageHandler::recvo_session_setup` rejects an unsigned
  failure reply, such as a forged `STATUS_LOGON_FAILURE`, rather than trust it.
  See [session-setup.md](session-setup.md).
- **Unsolicited messages are not signed.** An OPLOCK_BREAK notification or a
  SERVER_TO_CLIENT_NOTIFICATION has MessageId `0xFFFFFFFFFFFFFFFF`
  (`UNSOLICITED_MESSAGE_ID`, MS-SMB2 3.2.5.20). It answers no request, and the
  server signs only responses to signed requests (3.3.4.1.1), so servers send
  these unsigned (example in 4.11). 3.2.5.1.3 skips signature verification
  for that MessageId, and so does `_verify_protection`, by the MessageId,
  not by the caller. The session ID and encryption checks still apply: a
  plaintext notification on a session that encrypts is `UnencryptedMessage`.
  `ChannelMessageHandler::notify` first checks that the message really is a
  notification (`UNSOLICITED_MESSAGE_ID`, `SERVER_TO_REDIR`,
  `ServerToClientNotification` content) for a ready session. It refuses an
  OPLOCK_BREAK notification, which the worker only logs: smb-rs has no oplock
  handling.

## 5. The `SIGNING_REQUIRED` bit we send

The client sets `SIGNING_REQUIRED` in NEGOTIATE (MS-SMB2 3.2.4.2.2.2,
`Connection::_make_smb2_neg_request`) and in SESSION_SETUP (3.2.4.2.3,
`SessionSetupProperties::_make_default_request`). Both mean
`Client.RequireMessageSigning` is TRUE, so they are sent only for
`SigningMode::Required`.

`RequiredUnlessGuest` deliberately does not send it:

- It keeps the old behavior of `allow_unsigned_guest_access` set to true,
  which this mode replaces. The deprecated
  `with_allow_unsigned_guest_access(true)` maps to it, and `false` maps to
  `Required`.
- A server that sees required signing may refuse a guest session: 3.2.5.3.1
  rejects guest when `RequireMessageSigning` is TRUE unless insecure guest
  access is allowed. A mode that accepts guests must not ask for that.

Both requests take their bits from `SigningMode` (`connection/config.rs`):
`negotiate_security_mode(can_sign)` builds NEGOTIATE's
`NegotiateSecurityMode`, and `session_setup_security_mode(can_sign)`
SESSION_SETUP's `SessionSecurityMode`, with the same bits:
`SIGNING_ENABLED` whenever the build can sign, in every mode (the spec sets it
whenever `RequireMessageSigning` is FALSE), and `SIGNING_REQUIRED` only for
`Required`. NEGOTIATE
asks whether any signing algorithm is compiled in, before a dialect is chosen;
SESSION_SETUP asks `ConnectionInfo::can_sign()`, for the negotiated dialect.

### What the build can sign

Each dialect signs with one algorithm (MS-SMB2 3.1.4.1):
`ConnectionInfo::signing_algorithm()` is HMAC-SHA256 on 2.0.2 and 2.1
(`sign_hmac`), AES-CMAC on 3.0 and 3.0.2 (`sign_cmac`), and the negotiated
one on 3.1.1, from the algorithms compiled in (`sign_hmac`, `sign_cmac`,
`sign_gmac`; AES-CMAC if the server sends no signing context). The `sign`
feature enables all three. Two checks keep a build from failing late:

- **`ConnectionConfig::validate()`**, when the connection is built: a mode
  that signs every authenticated session (`RequiredUnlessGuest`, `Required`)
  needs at least one signing algorithm, so the default config is rejected
  in a build without `sign_*` features.
- **`SessionSetup::_check_signing`** (`session/setup.rs`), before the first
  SESSION_SETUP request: the connection's algorithm must be compiled in.
  Every session that gets keys needs it, in every mode: setup installs it as
  the channel's signer and checks the server's signed final response with it
  (3.2.5.3.1). Without this check, setup would fail after sending
  credentials.

Both refusals are `SecurityPolicyError::SigningUnavailable`, with the missing
algorithm, or `None` when the build has none.

| Build | `Disabled`, `Enabled` | `RequiredUnlessGuest`, `Required` |
| --- | --- | --- |
| `sign` (all algorithms) | works on every dialect | works on every dialect |
| Some `sign_*` features | session setup fails before credentials on dialects whose algorithm is missing | the same |
| No `sign_*` feature | session setup fails before credentials | `validate()` fails when the connection is built |

## 6. Security violations and disconnect

A `SecurityViolation` (`crates/smb/src/error.rs`) means the server broke a
signing or encryption rule. A refusal by the client's own policy is a
`SecurityPolicyError` instead, and never drops the connection.

| Violation | Found by | MS-SMB2 |
| --- | --- | --- |
| `UnknownEncryptedSession`: no session with the transform header's SessionId | `Transformer::transform_incoming` | 3.2.5.1.1.1 |
| `DecryptionFailed`: decryption or authentication fails | `Transformer::transform_incoming` | 3.2.5.1.1.1 |
| `EncryptedSessionIdMismatch`: decrypted header's SessionId differs from the transform header's | `Transformer::transform_incoming` | 3.2.5.1.1.1 |
| `InvalidSignature` | `MessageSigner::verify_signature`, from the transformer or `SessionSetup::complete_setup` | 3.2.5.1.3 |
| `UnsignedMessage` | `Transformer::check_protection`, `ChannelMessageHandler::_verify_protection` and `recvo_session_setup`, `SessionSetup::complete_setup` | 3.2.5.1.3, 3.2.5.3.1 |
| `UnencryptedMessage` | `Transformer::check_protection`, `ChannelMessageHandler::_verify_protection` | `Session.EncryptData` (set in 3.2.5.3.1) |
| `UnexpectedSessionSetupResponse`: a SESSION_SETUP response on a ready session outside a binding | `ChannelMessageHandler::_verify_protection` | none: smb-rs sent no request it answers |

**Default: every violation drops the connection.** The request that saw it,
every pending request, and every later call on the connection fail with
`Error::SecurityViolation(v)`. Reason: once the server breaks a protection
rule, nothing else on the connection can be trusted.

**`minimal-security-checks` feature (off by default):** only the three
3.2.5.1.1.1 violations drop the connection, as the spec requires. The others
discard the message and fail only the request it answers (3.2.5.1.3). CI's
feature list does not include it.

`SecurityViolation::should_disconnect` is the one place that decides, for
both behaviors. Each worker records why its connection stopped in a
`StopState` (`worker/worker_trait.rs`): `StopReason::Requested`,
`ConnectionClosed` or `SecurityViolation(v)`, the first one winning. How the
connection is dropped:

- **Violations the worker finds** (the transformer's): the worker records
  the violation in its `StopState`, then ends the connection the way a
  server close does. `ParallelWorker::incoming_data_callback`
  (`worker/parallel/base.rs`, both backends) returns
  `Error::ConnectionStopped` to end the receive loop, whose cleanup fails
  every waiter and closes the connection, also ending a send blocked on a
  server that doesn't read. `SingleWorker::_on_error` (`single_worker.rs`)
  closes the connection and drops the transport.
  Reason: the worker loops end on `ConnectionStopped` only (see "Errors" in
  the conventions), so this reuses one path in all three modes.
- **Violations a session finds** (above the worker):
  `ChannelMessageHandler::_verify_protection`, `recvo_session_setup` and
  `SessionSetup::complete_setup` report them through
  `ChannelMessageHandler::report_violation`, which calls
  `Worker::security_violation`. That provided trait method is the only
  caller of `Worker::disconnect_on`, and calls it only if
  `should_disconnect()`. `ParallelWorker` fails its waiters and closes the
  connection through `MultiWorkerBackend::disconnect`, without waiting for
  the loops; `SingleWorker` closes the connection through its shutdown
  handle, which wakes a call blocked reading it, then drops the transport.
- **What callers see:** `StopState::error` gives `Error::SecurityViolation(v)`
  for a connection dropped for `v`, and `ConnectionStopped` otherwise,
  wherever an error leaves the worker: waiters, `send`, `receive_next`, and
  `SingleWorker::stop`. A response that arrived before the violation is still
  returned.
- Under `minimal-security-checks`, an `InvalidSignature` names its message
  ID (`Error::associated_msg_id`), so `ParallelWorker` passes it to the one
  waiting request only. An `UnsignedMessage` or `UnencryptedMessage` from
  `check_protection` names none: `ParallelWorker` discards the message, and the
  request still waits for its real response (3.2.5.1.3).

## 7. ksmbd compatibility

`Transformer::is_message_signed_ksmbd`, behind the `ksmbd-multichannel-compat`
feature, treats a SESSION_SETUP response on a binding channel as signed when it
has a signature but no `SIGNED` flag. ksmbd omits the flag there. This path is
unchanged by the signing-mode work.

## 8. Known gaps

- **Compound responses** are not parsed as compounds, so only the
  single-message SessionId rule of 3.2.5.1.1.1 applies after decryption.
- **Unsigned interim responses** on a session that signs are accepted, as
  3.2.5.1.3 allows: such a response can still set the request's `AsyncId`
  and grant credits. On a session that encrypts, a plaintext one is rejected.
- **Lost-session statuses** (`STATUS_USER_SESSION_DELETED`,
  `STATUS_NETWORK_SESSION_EXPIRED`) are reported without being signed or
  encrypted, because the server may no longer have the session's keys. A
  forged one fails its request with that status. MS-SMB2 3.2.5.1.3 has no such
  exception: it would discard an unsigned one on a session that signs.
- **Responses with no recorded request** are judged by the SessionId in their
  header, and their credits are counted. 3.2.5.1.2 discards them first.

### Where smb-rs is stricter than MS-SMB2

- **A session that encrypts** rejects a plaintext response. 3.2.5.3.1 sets
  `Session.SigningRequired` to FALSE when `Session.EncryptData` is set, and
  3.2.5.1.3 then verifies nothing; the spec has no client rule that discards
  an unencrypted response. The server encrypts them all (3.3.4.1.4).
- **A SessionId stays taken** while a handler still holds the session object
  that had it, even after the session ended (`Transformer::session_started`).
  3.2.5.3 would handle a SESSION_SETUP response with that ID as a new
  authentication.
