//! POSIX extensions to file, directory, and file system information.

use binrw::prelude::*;
use modular_bitfield::prelude::*;
use smb_dtyp::{SID, binrw_util::prelude::*};

use crate::FileAttributes;

/// Permission and file-type bits used by the SMB3 POSIX extensions.
///
/// Reference: POSIX-FSCC 2.1.1
#[smb_dtyp::mbitfield]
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
    pub file_type: B4,
    #[skip]
    __: B16,
}

impl PosixMode {
    /// Construct a protocol mode. Permission bits use UNIX octal notation, such as `0o644`.
    pub fn from_mode(mode: u32) -> Self {
        Self::from_bytes(mode.to_le_bytes())
    }

    /// Return the protocol mode, whose permission bits use UNIX octal notation.
    pub fn mode(self) -> u32 {
        u32::from_le_bytes(self.into_bytes())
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

/// A POSIX directory entry, wrapped in [`crate::ChainedItemList`] for enumeration.
///
/// The directory framing adds a resume index and filename to the file metadata.
///
/// Reference: POSIX-FSCC 2.2.1
#[binrw::binrw]
#[derive(Debug, PartialEq, Eq)]
#[brw(little)]
pub struct FilePosixDirectoryInformation {
    pub file_index: u32,
    pub information: FilePosixInformation,
    #[bw(try_calc = file_name.size().try_into())]
    file_name_length: u32,
    #[br(parse_with = read_directory_name, args(file_name_length))]
    pub file_name: SizedWideString,
}

#[binrw::parser(reader, endian)]
fn read_directory_name(length: u32) -> BinResult<SizedWideString> {
    use binrw::io::SeekFrom;
    let position = reader.stream_position()?;
    let end = reader.seek(SeekFrom::End(0))?;
    reader.seek(SeekFrom::Start(position))?;
    if u64::from(length) > end.saturating_sub(position) {
        return Err(binrw::Error::AssertFail {
            pos: position,
            message: "POSIX filename length exceeds the available bytes".into(),
        });
    }
    SizedWideString::read_options(
        reader,
        endian,
        binrw::args! {
            size: SizedStringSize::bytes(length),
        },
    )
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
    use std::io::Cursor;

    use super::*;
    use crate::{
        ChainedItemList, QueryDirectoryInfo, QueryDirectoryInfoClass, QueryDirectoryInfoValue,
        QueryFileInfo, QueryFileInfoClass, QueryFileInfoValue, QueryFileSystemInfo,
        QueryFileSystemInfoClass, QueryFileSystemInfoValue,
    };
    use smb_tests::*;

    // TODO: Replace modeled fixtures for file, directory, and filesystem information
    // with bytes from a live packet capture before merging.
    // Metadata ends at the group SID; only directory enumeration appends a filename.
    const FILE_INFO: &str = "
        0100000000000000 0200000000000000 0300000000000000 0400000000000000
        0700000000000000 0010000000000000 20000000 8877665544332211
        09000000 00000000 02000000 00000000 a0010000
        0102000000000016 01000000 e8030000
        0102000000000016 02000000 e8030000";
    const FS_INFO: &str = "
        00000100 00100000 e803000000000000 f401000000000000
        9001000000000000 6400000000000000 5a00000000000000 8877665544332211";

    fn file_info() -> FilePosixInformation {
        FilePosixInformation {
            creation_time: 1.into(),
            last_access_time: 2.into(),
            last_write_time: 3.into(),
            change_time: 4.into(),
            end_of_file: 7,
            allocation_size: 4096,
            file_attributes: FileAttributes::new().with_archive(true),
            inode: 0x1122334455667788,
            device: 9,
            number_of_links: 2,
            reparse_tag: 0,
            posix_perms: PosixMode::from_mode(0o640),
            owner_sid: "S-1-22-1-1000".parse().unwrap(),
            group_sid: "S-1-22-2-1000".parse().unwrap(),
        }
    }

    test_binrw! { FilePosixInformation: file_info() => FILE_INFO }
    test_binrw! {
        struct FileFsPosixInformation {
            optimal_transfer_size: 65536,
            block_size: 4096,
            total_blocks: 1000,
            blocks_available: 500,
            user_blocks_available: 400,
            total_file_nodes: 100,
            free_file_nodes: 90,
            fs_identifier: 0x1122334455667788,
        } => FS_INFO
    }

    #[test]
    fn compact_file_type() {
        let mode = PosixMode::from_mode(0o755).with_file_type(1);
        assert_eq!(mode.into_bytes(), [0xed, 0x11, 0, 0]);
        assert_eq!(PosixMode::from_mode(0x61a0).file_type(), 6);
    }

    #[test]
    fn directory_framing_and_class_dispatch() {
        let entry = || FilePosixDirectoryInformation {
            file_index: 42,
            information: file_info(),
            file_name: "test".into(),
        };
        let mut bytes = Vec::new();
        for next in [136u32, 0] {
            bytes.extend_from_slice(&next.to_le_bytes());
            bytes.extend_from_slice(&42u32.to_le_bytes());
            bytes.extend(hex_to_u8_array!(FILE_INFO));
            bytes.extend_from_slice(&8u32.to_le_bytes());
            bytes.extend_from_slice(&[b't', 0, b'e', 0, b's', 0, b't', 0]);
            if next != 0 {
                bytes.extend_from_slice(&[0; 4]);
            }
        }
        let expected = ChainedItemList::<_, 8>::from(vec![entry(), entry()]);
        let parsed =
            ChainedItemList::<FilePosixDirectoryInformation, 8>::read_le(&mut Cursor::new(&bytes))
                .unwrap();
        assert_eq!(parsed, expected);
        let mut encoded = Cursor::new(Vec::new());
        expected.write_le(&mut encoded).unwrap();
        assert_eq!(encoded.into_inner(), bytes);
        let mut invalid = bytes.clone();
        let name_length_offset = 8 + hex_to_u8_array!(FILE_INFO).len();
        invalid[name_length_offset..name_length_offset + 4].copy_from_slice(&100u32.to_le_bytes());
        // Enough bytes remain in the response, but not within the first entry.
        assert!(ChainedItemList::<FilePosixDirectoryInformation, 8>::read_le(
            &mut Cursor::new(invalid),
        ).is_err());

        let mut cursor = Cursor::new(&bytes[4..]);
        let info = QueryDirectoryInfo::read_le_args(
            &mut cursor,
            (QueryDirectoryInfoClass::PosixDirectoryInformation,),
        )
        .unwrap();
        assert_eq!(
            FilePosixDirectoryInformation::try_from(info).unwrap(),
            entry()
        );
        assert_eq!(
            <FilePosixDirectoryInformation as QueryDirectoryInfoValue>::CLASS_ID as u8,
            0x64
        );
    }

    #[test]
    fn file_and_file_system_class_dispatch() {
        let info = QueryFileInfo::read_le_args(
            &mut Cursor::new(hex_to_u8_array!(FILE_INFO)),
            (QueryFileInfoClass::PosixInformation,),
        )
        .unwrap();
        assert_eq!(FilePosixInformation::try_from(info).unwrap(), file_info());
        assert_eq!(
            <FilePosixInformation as QueryFileInfoValue>::CLASS_ID as u8,
            0x64
        );
        let info = QueryFileSystemInfo::read_le_args(
            &mut Cursor::new(hex_to_u8_array!(FS_INFO)),
            (QueryFileSystemInfoClass::FsPosixInformation,),
        )
        .unwrap();
        assert_eq!(
            FileFsPosixInformation::try_from(info).unwrap().block_size,
            4096
        );
        assert_eq!(
            <FileFsPosixInformation as QueryFileSystemInfoValue>::CLASS_ID as u8,
            0x64
        );
    }

    #[test]
    fn filename_length_is_checked_before_allocation() {
        let entry = FilePosixDirectoryInformation {
            file_index: 0,
            information: file_info(),
            file_name: "".into(),
        };
        let mut encoded = Cursor::new(Vec::new());
        entry.write_le(&mut encoded).unwrap();
        let mut bytes = encoded.into_inner();
        assert_eq!(
            FilePosixDirectoryInformation::read_le(&mut Cursor::new(&bytes)).unwrap(),
            entry
        );
        let length_offset = bytes.len() - 4;
        bytes[length_offset..].copy_from_slice(&0xffff_fffeu32.to_le_bytes());
        assert!(FilePosixDirectoryInformation::read_le(&mut Cursor::new(bytes)).is_err());
    }

    #[test]
    fn reject_truncated_sid_and_filename() {
        let mut metadata = hex_to_u8_array!(FILE_INFO);
        metadata.pop();
        assert!(FilePosixInformation::read_le(&mut Cursor::new(metadata)).is_err());
        let mut directory = Cursor::new(Vec::new());
        FilePosixDirectoryInformation {
            file_index: 42,
            information: file_info(),
            file_name: "test".into(),
        }
        .write_le(&mut directory)
        .unwrap();
        let mut bytes = directory.into_inner();
        bytes.pop();
        assert!(FilePosixDirectoryInformation::read_le(&mut Cursor::new(bytes)).is_err());
    }
}
