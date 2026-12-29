# smb-sspi

Client authentication for [`smb`](https://crates.io/crates/smb), with NTLM or Kerberos.

One interface, `SspiContext`, over several implementations: the
[`sspi`](https://crates.io/crates/sspi) crate (`sspi-rs`) on every system, and Windows' own SSPI.
`Authenticator` drives any of them, and applies the same security rules to all.

Use it through `smb`, which re-exports the credentials, the allowed methods and the error. The rest
is internal and may change in any release.
