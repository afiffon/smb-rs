# A native GSSAPI backend (design note)

Can the authentication design take the system's Kerberos libraries on Linux (MIT
krb5 or Heimdal), so that a domain-joined machine logs on with the credentials it
already has? **Yes, and nothing public has to change first.** This backend doesn't
exist yet.

See [session-setup.md](session-setup.md) for the design it would join.

**Nothing here was run.** It comes from reading this repository and the sources of
MIT krb5 1.22.1, Heimdal 7.8.0, gss-ntlmssp, gssproxy and Samba. Statements marked
*(unverified)* are general knowledge that wasn't checked in a source.

## 1. What already fits

| Part | Why |
| --- | --- |
| `SspiContext::step` | `gss_init_sec_context` also takes a token, and returns a token and "complete" or "continue". |
| Blocking calls | It may contact a KDC, DNS or a cache daemon. `WindowsContext::step` shows the pattern: move the context into `spawn_blocking`, and lose it if the step is cancelled. |
| `Send` | The context moves between threads, but only one uses it at a time. |
| Multichannel and DFS | Each setup builds its own context from cloned credentials, for `ConnectionInfo::server_name`. An alternate channel uses the name, not the interface's address. |
| Key only at the end | `Step::session_key` may be `None` before completion, as with `WindowsContext`. MIT refuses to give a key earlier. |
| The rules of `Authenticator` | They work on tokens and a package name, not on SSPI types (section 4). |
| Public enums | `Credentials`, `Error` and `AuthenticationError` are `#[non_exhaustive]`, so new variants don't break callers. |

If a step returns a last token as it completes, `Step` can carry it. GSSAPI may also
return an error token when it fails; dropping it, as `step` does, is fine for SMB.

## 2. The exchange

- **Start with no input token.** Unlike Windows, neither library reads the token of the
  server's NEGOTIATE response. MIT's SPNEGO ignores it. Heimdal 7.8 passes it on to
  its Kerberos code, which fails if the first call has a token. So drop it, as `SspiRsContext` does.
- **Always use the SPNEGO mechanism**, with `gss_set_neg_mechs` for the methods that
  `AuthMethodsConfig` allows. MIT has it since 1.8, Heimdal only after 7.8. Without it,
  `Authenticator` still refuses an NTLM token.
- **Flags:** mutual authentication, integrity, and `GSS_C_DELEG_POLICY_FLAG`.
  **Never `GSS_C_DELEG_FLAG`:** by default, MIT then forwards the user's ticket-granting
  ticket to any server, even if the domain doesn't trust it for delegation. Windows'
  `ISC_REQ_DELEGATE` is safe where this flag isn't.
- **Target name:** `cifs@<server_name>` as `GSS_C_NT_HOSTBASED_SERVICE`, which gives
  `cifs/<server_name>`. By default (`dns_canonicalize_hostname`, `rdns`), MIT first
  replaces the host name with what DNS says, so the ticket may be for another name than
  the caller asked for. The name type for a whole principal avoids DNS, but also the
  usual choice of realm. See the open questions.

## 3. The session key

`gss_inquire_sec_context_by_oid` with `GSS_C_INQ_SSPI_SESSION_KEY`
(1.2.840.113554.1.2.2.5.5). The first buffer is the key. Samba's client gets it the
same way.

| Library | Since | What it returns |
| --- | --- | --- |
| MIT krb5 | In 1.7, the oldest release checked | The acceptor's subkey if there is one, otherwise the initiator's. Fails before the context is established. |
| Heimdal | In 1.5.3, the oldest release checked | The same order. It is an error if the server promised a subkey and there is none. |
| gss-ntlmssp | Current `main` | NTLM's exported session key. |

After completion this is the key SMB needs, and `Step::truncate_key` already takes
its first 16 bytes. Ask only once SPNEGO has completed. Heimdal doesn't refuse
earlier, and would return a key that may still change.

Don't use `GSS_C_INQ_ODBC_SESSION_KEY`: it gives the ticket's session key.

## 4. The shared rules

- **Package names.** The backend maps the mechanism that authenticated to `Kerberos` or
  `NTLM`, and any other one to its dotted OID, which `check_completed` refuses. MIT
  treats Microsoft's old Kerberos OID as Kerberos, and so should the mapping.
- **The server's MIC for NTLM.** The rule stays necessary. MIT requires the MIC only
  if the server or the mechanism asks for one, and Heimdal doesn't verify one when it
  still has a token to send. `check_completed` refuses both cases.
- **NTLM is there only if gss-ntlmssp is installed** and has credentials for the user.
  MIT tries the next mechanism if the first one fails at the start, so Kerberos may fall
  back to NTLM, as on Windows.
- **Mutual authentication.** Requesting it isn't proof, so the flags must be checked at
  the end: mutual authentication for Kerberos, integrity for NTLM. gss-ntlmssp never
  reports mutual authentication, correctly.

An implementation makes that last check itself, as `ContextHandle::completed` does for
Windows: `step` must fail if it learns that it didn't get what it asked for. With a second
backend that reports flags, consider moving it to `Authenticator::check_completed`, with
`Step::completed` as a struct of the package and the two flags. `sspi-rs` returns no flags,
so `SspiRsContext` would have to state them some other way. `smb` doesn't re-export `Step`,
so it can wait for the backend.

## 5. Credentials

| Source | How GSSAPI gets it |
| --- | --- |
| The user's tickets (`FILE`, `DIR`, `KEYRING`, `KCM`) | The default cache, from `KRB5CCNAME` or `krb5.conf`. SSSD and winbind put tickets there at logon *(winbind unverified)*, so they need no code. |
| A service with its own keytab | MIT's default client keytab, if there are no tickets. MIT also renews from it. |
| The computer account | `/etc/krb5.keytab`, normally readable by root only. It is not a client keytab, so it must be named, with the principal `HOST$@REALM`: a domain controller gives no ticket-granting ticket to `host/...` *(unverified)*. Samba keeps this password in `secrets.tdb` by default, so there may be no keytab. |
| gssproxy | Transparent, if `GSS_USE_PROXY=yes` is set. A service then needs no access to the keytab. Its plugin supports the key query of section 3. |
| Delegated credentials | A cache by name, or a handle from the application's own GSSAPI context. The handle needs an unsafe API, so leave it out at first. |

### API

`Credentials` is one flat, platform-neutral enum. Each identity is a variant with a
constructor of its own, and exists only in builds that can log on with it. This backend
extends the `#[cfg]` of the variants it shares, and adds its own:

| `Credentials` | Windows | Linux, with the `gssapi` feature |
| --- | --- | --- |
| `Password` | Yes | Yes, through `sspi-rs`, which needs no system library |
| `CurrentUser` | Yes | The default credentials of the process's user |
| `LocalMachine` | Yes | The computer account's key in the default keytab, for the principal that ends in `$` |
| `LogonSession` | Yes | No counterpart |
| `CredentialCache` (new) | No | A cache by name, such as `FILE:/run/service/krb5cc` |
| `Keytab` (new) | No | A principal and the keytab that has its key |

The variants hold `NativeCredentials`, which is opaque: each system's module in `smb-sspi`
defines its own type of that name. `Credentials::with_delegation` applies
there too.

### When the identity is fixed

When the `Credentials` are created, as on Windows, which is why a variant holds the
credentials and not only a name for them. A later step runs on another thread, where
a thread keyring, a cache name set with `gss_krb5_ccache_name`, or a changed user
ID may differ.

`gss_acquire_cred` alone doesn't fix it: without a name, MIT waits and chooses from the
target's realm. `gss_inquire_cred` makes it choose now. That has two consequences:

- It fixes the principal and its cache, not the tickets, so renewed tickets are used.
- With tickets for several realms, the default cache is used, not the one that suits the
  server. `CredentialCache` is the way to choose another.

Creating credentials may block, for example to get a first ticket with a keytab. The
function still can't be `async`, for the reason above, so its documentation must say so.

`gss_acquire_cred_from` selects a cache or keytab per credential. MIT has it since 1.11,
Heimdal only after 7.8. Setting environment variables instead isn't thread-safe.

As on Windows, keep one handle per set of methods, since `AuthMethodsConfig` is known
only per connection.

## 6. Errors

GSSAPI has a major status, a minor status that belongs to the mechanism, and a text for
each. Add a variant next to `Windows`:

```rust
Gssapi { major: u32, minor: u32, message: String }
```

Follow `Error::windows`: a status with an obvious
`sspi::ErrorKind`, such as no credentials, becomes `Sspi`, with both codes in its message,
and the rest become `Gssapi`. Then one `match` works on every system.

Don't merge the two into a general variant. A `HRESULT` is one number, GSSAPI has two,
and a caller must know which it is to look it up. Read the texts on the thread that
failed: MIT keeps the detailed one per thread.

## 7. Build

- **A `gssapi` feature, off by default, that only adds `Credentials`.** Windows'
  SSPI is always there; the krb5 libraries aren't. So it can't be a default.
- **`sspi-rs` keeps its meaning:** names and passwords go through `sspi-rs` even if the
  system has its own implementation. On Linux they always do, so it does nothing there.
  Neither feature affects the other.
- **`kerberos` stays the Kerberos of `sspi-rs`.** `gssapi` doesn't need it, so
  `AuthMethodsConfig::default` must turn Kerberos on for `gssapi` too.
- **Load the library at run time** (`libgssapi_krb5.so.2`, then Heimdal's
  `libgssapi.so.3`). The build then needs no headers or krb5, one
  binary works with either library, and a missing one is an ordinary error. The cost
  is that packagers don't see the dependency. Only about 15 functions are needed, so
  declare them by hand, and define the OIDs too rather than load them as variables.
- **A new module in `crates/smb-sspi`,** next to `windows_sspi`, only on Unix and with the
  feature. It holds the unsafe code, implements `SspiContext`, and is one more variant of
  `AnyContext`. `smb` only forwards the feature.

| Existing crate | Licence | Last release | Fit |
| --- | --- | --- | --- |
| `libgssapi` 0.11 | MIT | May 2026 | Its contexts give no session key. |
| `libgssapi-sys` 0.3 | MIT | May 2026 | Has the raw functions, but links at build time, and needs the headers and `bindgen`. |
| `cross-krb5` 0.5 | MIT | May 2026 | Built on `libgssapi`. Its Unix part gives no session key either. |
| `kerberos-sys` 0.1 | GPL-3.0 | May 2024 | The licence doesn't suit an MIT project. |

`libgssapi-sys` is a fair alternative if linking at build time turns out to be acceptable.

## 8. Open questions

- **DNS in the target name.** Leave it to `krb5.conf`, as other Linux programs do, or
  insist on the caller's name? The first is expected on Linux, the second is safer.
- **Heimdal 7.** It lacks `gss_acquire_cred_from` and `gss_set_neg_mechs`. Support only
  `CurrentUser` there, or only MIT at first?
- **macOS** has its own GSS framework. It is not covered here.

### To prove first, against a test KDC

1. A setup completes against Samba and a Windows server, and the key verifies the signature
   of the final response. That proves section 3.
2. Dropping the NEGOTIATE token works with both libraries.
3. The MIC rule holds with gss-ntlmssp, whose last token must have the form that
   `spnego::has_mech_list_mic` accepts.
4. A credential used from several threads at once, as in multichannel.
5. The computer account's keytab against a real domain controller.

The Samba container of `crates/smb/tests` already has a KDC for 1, 2 and 4.
