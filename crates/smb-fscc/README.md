# smb-fscc

Part of the [`smb-rs`](https://github.com/afiffon/smb-rs) project, and used by its [`smb`](https://crates.io/crates/smb) crate.

File system structures from
[MS-FSCC](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/efbfe127-73ad-4140-9967-ec6500e66d5e)
(File System Control Codes), which SMB uses to:

- Query and set file and file system information.
- List directories, and report changes in them.
- Describe file attributes, access masks, and quotas.
