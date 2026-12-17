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

`Session.SigningRequired` (MS-SMB2 3.2.5.3.1) is computed in one place:
`session_signing_required` in `crates/smb/src/session/state.rs`. Its only
caller is `SessionInfo::ready`, which stores the result in
`SessionInfoState::Ready { signing_required, .. }`. Reason: one function is
easy to test and to read against the spec, and no other code re-derives the
policy from the config.

| Mode | Authenticated, server doesn't require | Authenticated, server requires | Server sets `ENCRYPT_DATA` | Guest or anonymous |
| --- | --- | --- | --- | --- |
| `Disabled` | unsigned | `ServerRequiresSigning` | unsigned (encrypted) | unsigned |
| `Enabled` | unsigned | signed | unsigned (encrypted) | unsigned |
| `RequiredUnlessGuest` | signed | signed | unsigned (encrypted) | unsigned |
| `Required` | signed | signed | unsigned (encrypted) | `GuestSessionRejected` |

The checks run in this order: guest or null first (they have no keys, so they
are never signed), then `ENCRYPT_DATA` (encryption already protects every
message), then the mode. Errors are `SecurityViolation` variants
(`crates/smb/src/error.rs`).

`Disabled` with a server that requires signing also fails earlier, in
`SessionSetup::new` (`session/setup.rs`), before any credentials are sent.

While a session is setting up, `SessionInfoState::SettingUp { sign_requests }`
is `mode == Required`. Only a client that rejects guest sessions knows the
session will have keys, so only that mode signs setup requests before the
server answers.

Accessors on `SessionInfo`:

- `should_sign()`: outgoing signing. `signing_required` when ready,
  `sign_requests` while setting up.
- `signing_required()`: ready sessions only. Whether every response must be
  signed or encrypted.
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
fails the policy is `SecurityViolation::UnsignedMessage`; it fails that
request only.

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
  successful non-guest response is signed or encrypted. While setting up,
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

## 6. Encrypted messages and disconnect

`Transformer::transform_incoming` applies the MS-SMB2 3.2.5.1.1.1 checks on a
transform header:

| Failure | Error |
| --- | --- |
| No session with the header's SessionId | `SecurityViolation::UnknownEncryptedSession` |
| Decryption or authentication fails | `SecurityViolation::DecryptionFailed` |
| Decrypted header's SessionId differs from the transform header's | `SecurityViolation::EncryptedSessionIdMismatch` |

3.2.5.1.1.1 requires a disconnect for each. `SecurityViolation::requires_disconnect`
names these three, and `Error::disconnect_if_required` turns them into
`Error::ConnectionStopped`. Every worker calls it on a transform error:
`ParallelWorker::incoming_data_callback` (`worker/parallel/base.rs`, both
backends) and `SingleWorker::receive_next` (`single_worker.rs`, which then
drops the transport through `drop_if_closed`). Reason: the worker loops end on
`ConnectionStopped` only, so this reuses the path a server-closed connection
takes, the same way in all three modes (see "Errors" in the conventions).
Other violations fail only the operation they concern.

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
