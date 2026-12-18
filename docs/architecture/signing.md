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
(`Error::InvalidMessage`) instead of sending plaintext.

The checks run in this order: a guest or null session under `Required`
fails first, then encryption (it already protects every message), then
guest or null (no keys, so never signed), then the mode. Policy errors are
`SigningPolicyError` variants (`crates/smb/src/error.rs`): the client's
policy refuses what the server offers, and the connection stays usable.

`Disabled` with a server that requires signing also fails earlier, in
`SessionSetup::new` (`session/setup.rs`), before any credentials are sent.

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
  binding a guest session (`GuestChannelBinding`, MS-SMB2 3.3.5.5).

## 3. Who reads it

- **Outgoing:** `ChannelMessageHandler::sendo` (`session/channel.rs`). If the
  session encrypts, the message is encrypted; otherwise it sets the `SIGNED`
  header flag when `should_sign()` is true. The transformer
  (`Transformer::transform_outgoing`) signs whatever has the flag set.
- **Incoming:** checks are split between two layers.

| Layer | Function | Checks |
| --- | --- | --- |
| Transformer | `verify_plain_incoming` (`connection/transformer.rs`) | Verifies the signature when the `SIGNED` flag is set. Skips MessageId `0xFFFFFFFFFFFFFFFF`, `STATUS_PENDING`, and messages that were decrypted (MS-SMB2 3.2.5.1.3). |
| Session | `_verify_incoming` → `_verify_protection` (`session/channel.rs`) | Session ID matches; encrypted if the session encrypts; signed or encrypted if `signing_required()` (MS-SMB2 3.2.5.1.3). |

Reason for the split: the transformer has the keys but not the policy, and the
session has the policy but not the keys. The transformer marks
`form.signed`/`form.encrypted`, and the session judges them. A message that
fails the policy is `SecurityViolation::UnsignedMessage` (or
`UnencryptedMessage` on a session that encrypts), and a bad signature is
`SecurityViolation::InvalidSignature`. See section 6 for what a violation does
to the connection.

## 4. Exceptions, kept with their request

Request-specific checks belong with that request, not in the shared pipeline
(see "Where code belongs" in [../conventions.md](../conventions.md)).

- **Session binding is always signed.** `SmbSessionBind::_make_binding_request`
  (`session/setup.rs`) sets `SIGNED` whatever the mode, as MS-SMB2 3.2.5.3.1
  requires for binding.
- **TREE_CONNECT on SMB 3.1.1 is signed** for a session that is not guest,
  anonymous or encrypted, whatever the mode (MS-SMB2 3.2.4.2.4; it replaces
  VALIDATE_NEGOTIATE_INFO in 3.1.1). `Tree::connect` decides with
  `_must_sign_connect`; `Session::tree_connect` tells it what kind of session it
  is. Samba answers an unsigned one with `STATUS_ACCESS_DENIED`.
- **Session setup responses** are checked by the setup itself, in
  `SessionSetup::validate_setup_response`: status, session ID, and that a
  successful non-guest response is signed or encrypted
  (`SecurityViolation::UnsignedMessage`, MS-SMB2 3.2.5.3.1). While setting up,
  `_verify_protection` requires signing only if the setup requests are signed
  (`SigningMode::Required`), so an unsigned failure reply, such as a forged
  `STATUS_LOGON_FAILURE`, is rejected rather than trusted.
- **Server-to-client notifications** go through
  `ChannelMessageHandler::notify` → `_verify_notification`. It checks that the
  message really is a notification (MessageId `0xFFFFFFFFFFFFFFFF`,
  `SERVER_TO_REDIR`, `ServerToClientNotification` content) for a ready session,
  then calls `_verify_protection(.., check_signing: false)`. Signing is exempt
  because 3.2.5.1.3 skips verification for that MessageId and servers send
  notifications unsigned (MS-SMB2 3.2.5.20, example in 4.11). The session ID
  and encryption checks still apply.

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

## 6. Security violations and disconnect

A `SecurityViolation` (`crates/smb/src/error.rs`) means the server broke a
signing or encryption rule. A refusal by the client's own policy is a
`SigningPolicyError` instead, and never drops the connection.

| Violation | Found by | MS-SMB2 |
| --- | --- | --- |
| `UnknownEncryptedSession`: no session with the transform header's SessionId | `Transformer::transform_incoming` | 3.2.5.1.1.1 |
| `DecryptionFailed`: decryption or authentication fails | `Transformer::transform_incoming` | 3.2.5.1.1.1 |
| `EncryptedSessionIdMismatch`: decrypted header's SessionId differs from the transform header's | `Transformer::transform_incoming` | 3.2.5.1.1.1 |
| `InvalidSignature` | `MessageSigner::verify_signature`, from the transformer | 3.2.5.1.3 |
| `UnsignedMessage` | `ChannelMessageHandler::_verify_protection`, `SessionSetup::validate_setup_response` | 3.2.5.1.3, 3.2.5.3.1 |
| `UnencryptedMessage` | `ChannelMessageHandler::_verify_protection` | `Session.EncryptData` (set in 3.2.5.3.1) |

**Default: every violation drops the connection.** The request that saw it,
every pending request, and every later call on the connection fail with
`Error::SecurityViolation(v)`. Reason: once the server breaks a protection
rule, nothing else on the connection can be trusted.

**`minimal-security-checks` feature (off by default):** only the three
3.2.5.1.1.1 violations drop the connection, as the spec requires. The others
discard the message and fail only the request it answers (3.2.5.1.3). CI's
feature list does not include it.

`SecurityViolation::requires_disconnect` is the one place that decides, for
both behaviors. How the connection is dropped:

- **Violations the worker finds** (the transformer's): the worker records the
  violation in its `DisconnectReason` (`worker/worker_trait.rs`), then ends
  the connection the way a server close does. `ParallelWorker::incoming_data_callback`
  (`worker/parallel/base.rs`, both backends) returns `Error::ConnectionStopped`
  to end the receive loop, whose cleanup fails every waiter.
  `SingleWorker::_on_error` (`single_worker.rs`) drops the transport.
  Reason: the worker loops end on `ConnectionStopped` only (see "Errors" in
  the conventions), so this reuses one path in all three modes.
- **Violations a session finds** (above the worker): the session reports them
  through `ConnectionMessageHandler::security_violation`, which calls
  `Worker::disconnect_on`. `ParallelWorker` fails its waiters and closes the
  connection through `MultiWorkerBackend::disconnect`, without waiting for
  the loops; `SingleWorker` drops the transport.
- **What callers see:** `DisconnectReason::error` turns the stopped
  connection's `ConnectionStopped` into `Error::SecurityViolation(v)` wherever
  an error leaves the worker: waiters, `send`, `receive_next`, and
  `SingleWorker::stop`. A response that arrived before the violation is still
  returned.
- Under `minimal-security-checks`, an `InvalidSignature` names its message
  ID, so `ParallelWorker` passes it to the one waiting request only.

## 7. ksmbd compatibility

`Transformer::is_message_signed_ksmbd`, behind the `ksmbd-multichannel-compat`
feature, treats a SESSION_SETUP response on a binding channel as signed when it
has a signature but no `SIGNED` flag. ksmbd omits the flag there. This path is
unchanged by the signing-mode work.

## 8. Known gaps

- **Compound responses** are not parsed as compounds, so only the
  single-message SessionId rule of 3.2.5.1.1.1 applies after decryption.
- **Session closed notifications:** `_invalidate`
  (`session/channel.rs`) removes the session from the transformer through
  `Worker::session_ended`, but does not mark `SessionInfo` invalid. `sendo`'s
  `is_invalid()` check still passes; a later signed or encrypted send fails in
  the transformer (session not found), and an unsigned one is sent.
