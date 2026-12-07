//! POSIX extensions to file, directory, and file system information.

use binrw::prelude::*;
use smb_dtyp::{SID, binrw_util::prelude::*};

use crate::FileAttributes;

/// Permission and file-type bits used by the SMB3 POSIX extensions.
///
/// Reference: POSIX-FSCC 2.1.1
#[smb_dtyp::mbitfield(u32)]
pub struct PosixMode {
    pub other_execute: bool,
    pub other_write: bool,
    pub other_read: bool,
    pub group_execute: bool,
    pub group_write: bool,
    pub group_read: bool,
    pub owner_execute: bool,
    pub owner_write: bool,
    pub owner_read: bool,
    pub sticky: bool,
    pub set_gid: bool,
    pub set_uid: bool,
    /// Compact protocol type: regular file, directory, symlink, character device,
    /// block device, FIFO, or socket, in that order starting at zero.
    /// These are not native UNIX file-type bits.
    #[bits(4)]
    pub file_type: u8,
    __: u16,
}

impl PosixMode {
    /// Construct a protocol mode. Permission bits use UNIX octal notation, such as `0o644`.
    pub fn from_mode(mode: u32) -> Self {
        Self::from_bits(mode)
    }

    /// Return the protocol mode, whose permission bits use UNIX octal notation.
    pub fn mode(self) -> u32 {
        self.into_bits()
    }
}

/// POSIX metadata returned by file queries and directory enumeration.
///
/// Reference: POSIX-FSCC 2.2.1
#[binrw::binrw]
#[derive(Debug, PartialEq, Eq)]
#[brw(little)]
pub struct FilePosixInformation {
    pub creation_time: FileTime,
    pub last_access_time: FileTime,
    pub last_write_time: FileTime,
    pub change_time: FileTime,
    pub end_of_file: u64,
    pub allocation_size: u64,
    pub file_attributes: FileAttributes,
    pub inode: u64,
    pub device: u32,
    #[br(temp)]
    #[bw(calc = 0)]
    _reserved: u32,
    pub number_of_links: u32,
    pub reparse_tag: u32,
    pub posix_perms: PosixMode,
    pub owner_sid: SID,
    pub group_sid: SID,
}

/// POSIX allocation and inode statistics for a file system.
///
/// Reference: POSIX-FSCC 2.3.1
#[binrw::binrw]
#[derive(Debug, PartialEq, Eq)]
#[brw(little)]
pub struct FileFsPosixInformation {
    /// Preferred I/O request size, in bytes.
    pub optimal_transfer_size: u32,
    /// Allocation unit size, in bytes.
    pub block_size: u32,
    pub total_blocks: u64,
    pub blocks_available: u64,
    /// Free allocation units available to unprivileged users.
    pub user_blocks_available: u64,
    pub total_file_nodes: u64,
    pub free_file_nodes: u64,
    pub fs_identifier: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use smb_tests::*;
    use time::macros::datetime;

    // Samba 4.23.8, capture frame 9683: the 124-byte POSIX QUERY_INFO output buffer.
    test_binrw! {
        struct FilePosixInformation {
            // FILETIME timestamps are expressed in UTC.
            creation_time: datetime!(2026-12-04 18:04:39.3336351).into(),
            last_access_time: datetime!(2026-12-04 18:04:39.3336351).into(),
            last_write_time: datetime!(2026-12-04 18:04:39.3336351).into(),
            change_time: datetime!(2026-12-04 18:04:39.3386354).into(),
            end_of_file: 0,
            allocation_size: 0,
            file_attributes: FileAttributes::new().with_archive(true),
            inode: 0x3fa70,
            device: 0x29,
            number_of_links: 1,
            reparse_tag: 0,
            posix_perms: PosixMode::from_mode(0o640),
            owner_sid: "S-1-5-21-3399641105-25165438-808421506-3000".parse().unwrap(),
            group_sid: "S-1-22-2-1000".parse().unwrap(),
        } => "
            1ffe04ee1984dd01 1ffe04ee1984dd01 1ffe04ee1984dd01 72c105ee1984dd01
            0000000000000000 0000000000000000 20000000 70fa030000000000
            29000000 00000000 01000000 00000000 a0010000
            0105000000000005 15000000 1168a2ca 7efe7f01 82882f30 b80b0000
            0102000000000016 02000000 e8030000"
    }

    test_binrw! {
        struct FileFsPosixInformation {
            optimal_transfer_size: 4096,
            block_size: 4096,
            total_blocks: 2015232,
            blocks_available: 725999,
            user_blocks_available: 725999,
            total_file_nodes: 0,
            free_file_nodes: 0,
            fs_identifier: 0x000000001f9faa3b,
        } => "001000000010000000c01e0000000000ef130b0000000000ef130b0000000000000000000000000000000000000000003baa9f1f00000000"
    }

    #[test]
    fn compact_file_type_preserves_permissions() {
        for (permissions, file_type, expected_mode) in [
            (0o644, 0, 0x01a4), // Regular file
            (0o755, 1, 0x11ed), // Directory
            (0o777, 2, 0x21ff), // Symlink
            (0o600, 3, 0x3180), // Character device
            (0o660, 4, 0x41b0), // Block device
            (0o640, 5, 0x51a0), // FIFO
            (0o640, 6, 0x61a0), // Socket
        ] {
            let mode = PosixMode::from_mode(permissions).with_file_type(file_type);
            assert_eq!(mode.mode(), expected_mode);
            assert_eq!(PosixMode::from_mode(expected_mode).file_type(), file_type);
        }
    }

    #[test]
    fn mode_is_little_endian_even_in_a_big_endian_stream() {
        let wire = [0xed, 0x11, 0, 0];
        let mode = PosixMode::from_mode(0o755).with_file_type(1);

        let mut output = binrw::io::Cursor::new([0; 4]);
        mode.write_be(&mut output).unwrap();
        assert_eq!(output.into_inner(), wire);
        assert_eq!(
            PosixMode::read_be(&mut binrw::io::Cursor::new(wire)).unwrap(),
            mode
        );
    }
}
