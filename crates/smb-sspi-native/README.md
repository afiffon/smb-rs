# smb-sspi-native

Part of the [`smb-rs`](https://github.com/afiffon/smb-rs) project, and used by its [`smb`](https://crates.io/crates/smb) crate.

Authenticates SMB clients with NTLM or Kerberos through Windows' own SSPI, as the current user or with a password.
It holds all the project's unsafe code, and is empty on other systems.

Use it through `smb`, which authenticates with it by default on Windows.
