# smb-sspi

Client authentication for [`smb`](https://crates.io/crates/smb), with NTLM or Kerberos.

One interface, `SspiContext`, over several implementations: the
[`sspi`](https://crates.io/crates/sspi) crate (`sspi-rs`) on every system, and Windows' own SSPI.
`Authenticator` drives any of them, and applies the same security rules to all.

`smb` re-exports what its users need. This crate has no API of its own to depend on: it may change in
any release.
