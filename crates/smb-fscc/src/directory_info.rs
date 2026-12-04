//! File Information Classes for directory enumeration.
//!
//! This module mostly exports the [`QueryDirectoryInfo`] enum, which contains all directory information types,
//! and all the structs for each information type.
//!
//! [MS-FSCC 2.4](<https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/4718fc40-e539-4014-8e33-b675af74e3e1>)

use binrw::prelude::*;

use crate::info_classes::file_info_classes;
use smb_dtyp::binrw_util::{fixed_string::FixedWideString, prelude::*};

use super::{FileAttributes, PosixMode, ReparseTag};

use smb_dtyp::SID;

// Note: here, the information types should be wrapped around [`ChainedItemList<T>`][crate::ChainedItemList]`.

file_info_classes! {
    /// Query (list) directory information classes.
    pub QueryDirectoryInfo {
        pub Directory = 0x01,
        pub FullDirectory = 0x02,
        pub IdFullDirectory = 0x26,
        pub BothDirectory = 0x03,
        pub IdBothDirectory = 0x25,
        pub Names = 0x0c,
        pub IdExtdDirectory = 0x3c,

        pub Id64ExtdDirectory = 0x4e,
        pub Id64ExtdBothDirectory = 0x4f,
        pub IdAllExtdDirectory = 0x50,
        pub IdAllExtdBothDirectory = 0x51,
        pub PosixDirectory = 0x64,
    }
}

impl QueryDirectoryInfoClass {
    /// Whether this class requests POSIX extension information.
    pub const fn is_posix(self) -> bool {
        matches!(self, Self::PosixDirectoryInformation)
    }
}

impl QueryDirectoryInfo {
    /// All directory information structures must be aligned to 8-byte boundaries.
    pub const CHAINED_ALIGNMENT: u32 = 8;
}

/// Since most of the directory information types are very similar (or at least share a lot of fields in their beginning),
/// we use this macro to reduce code duplication when defining them.
macro_rules! query_dir_type {
    (
        @base
        $(#[$meta:meta])*
        $svis:vis struct $name:ident {
            $(
                $(#[$field_meta:meta])*
                $vis:vis $field_name:ident : $field_ty:ty,
            )*
        }; $($actual_field:ident)*
    ) => {
        pastey::paste! {
            #[binrw::binrw]
            #[derive(Debug, PartialEq, Eq)]
            $(#[$meta])*
            ///
            /// > Note: This should be wrapped in [`ChainedItemList<T>`][crate::ChainedItemList] to represent a list of these structures.
            $svis struct $name {
                /// The byte offset of the file within the parent directory. This member is undefined for file systems, such as NTFS, in which the position of a file within the parent directory is not fixed and can be changed at any time to maintain sort order.
                pub file_index: u32,
                /// The time when the file was created.
                pub creation_time: FileTime,
                /// The time when the file was last accessed.
                pub last_access_time: FileTime,
                /// The time when data was last written to the file.
                pub last_write_time: FileTime,
                /// The time when the file was last changed.
                pub change_time: FileTime,
                /// The absolute new end-of-file position as a byte offset from the start of the file.
                pub end_of_file: u64,
                /// The number of bytes allocated for the file.
                pub allocation_size: u64,
                /// The file attributes.
                pub file_attributes: FileAttributes,

                // Fields
                $(
                    $(#[$field_meta])*
                    $vis $field_name: $field_ty,
                )*

                #[bw(try_calc = file_name.size().try_into())]
                _file_name_length: u32,
                /// The name of the file.
                #[br(args { size: SizedStringSize::bytes(_file_name_length)})]
                pub file_name: SizedWideString,
            }

            impl $name {
                #[cfg(test)]
                /// This is a test helper function to quickly initialize common fields for test cases.
                #[allow(dead_code)]
                fn make_common_test_dir(file_index: u32, created: time::PrimitiveDateTime, access_time: time::PrimitiveDateTime, write_time: time::PrimitiveDateTime,
                    change_time: time::PrimitiveDateTime, file_name: &str) -> Self {
                    Self {
                        file_index,
                        creation_time: created.into(),
                        last_access_time: access_time.into(),
                        last_write_time: write_time.into(),
                        change_time: change_time.into(),
                        end_of_file: 0,
                        allocation_size: 0,
                        file_attributes: FileAttributes::new().with_directory(true),
                        $(
                            $actual_field: Default::default(),
                        )*
                        file_name: SizedWideString::from(file_name),
                    }
                }
            }
        }
    };
    (
    $(#[$meta:meta])*
        $svis:vis struct $name:ident {
            $(
                $(#[$field_meta:meta])*
                $vis:vis $field_name:ident : $field_ty:ty,
            )*
        }; $($actual_field:ident)*
    ) => {
        pastey::paste! {
            #[binrw::binrw]
            #[derive(Debug, PartialEq, Eq)]
            $(#[$meta])*
            ///
            /// > Note: This should be wrapped in [`ChainedItemList<T>`][crate::ChainedItemList] to represent a list of these structures.
            $svis struct $name {
                /// The byte offset of the file within the parent directory. This member is undefined for file systems, such as NTFS, in which the position of a file within the parent directory is not fixed and can be changed at any time to maintain sort order.
                pub file_index: u32,
                /// The time when the file was created.
                pub creation_time: FileTime,
                /// The time when the file was last accessed.
                pub last_access_time: FileTime,
                /// The time when data was last written to the file.
                pub last_write_time: FileTime,
                /// The time when the file was last changed.
                pub change_time: FileTime,
                /// The absolute new end-of-file position as a byte offset from the start of the file.
                pub end_of_file: u64,
                /// The number of bytes allocated for the file.
                pub allocation_size: u64,
                /// The file attributes.
                pub file_attributes: FileAttributes,
                #[bw(try_calc = file_name.size().try_into())]
                _file_name_length: u32, // bytes

                #[br(if(!file_attributes.reparse_point()))]
                // ea_size and reparse_tag are the same field, parsed differently, based on attributes.
                #[bw(assert(reparse_tag.is_some() != ea_size.is_some()))]
                /// The size of the extended attributes for the file.
                pub ea_size: Option<u32>,
                #[br(if(file_attributes.reparse_point()))]
                // Must set file_attributes.reparse_point() to true for this to be some.
                #[bw(assert(reparse_tag.is_some() == file_attributes.reparse_point()))]
                /// The reparse point tag. If the file is not a reparse point, this value is 0.
                pub reparse_tag: Option<ReparseTag>,

                $(
                    $(#[$field_meta])*
                    $vis $field_name: $field_ty,
                )*

                /// The name of the file.
                 #[br(args { size: SizedStringSize::bytes(_file_name_length)})]
                pub file_name: SizedWideString,
            }

            impl $name {
                #[cfg(test)]
                /// This is a test helper function to quickly initialize common fields for test cases.
                #[allow(dead_code)]
                fn make_common_test_dir(file_index: u32, created: time::PrimitiveDateTime, access_time: time::PrimitiveDateTime, write_time: time::PrimitiveDateTime,
                    change_time: time::PrimitiveDateTime, file_name: &str) -> Self {
                    Self {
                        file_index,
                        creation_time: created.into(),
                        last_access_time: access_time.into(),
                        last_write_time: write_time.into(),
                        change_time: change_time.into(),
                        end_of_file: 0,
                        allocation_size: 0,
                        file_attributes: FileAttributes::new().with_directory(true),
                        ea_size: Some(0),
                        reparse_tag: None,
                        $(
                            $actual_field: Default::default(),
                        )*
                        file_name: SizedWideString::from(file_name),
                    }
                }
            }
        }
    };
}

/// Fixed-size wide string for 8.3 filenames.
type FileName83 = FixedWideString<12>; // 8.3 => 8+1+3 = 12

query_dir_type! {
    @base
    /// Query detailed information for the files in a directory.
    ///
    /// [MS-FSCC 2.4.10](<https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/b38bf518-9057-4c88-9ddd-5e2d3976a64b>)
    ///
    /// This should be wrapped in [`ChainedItemList<T>`][crate::ChainedItemList] to represent a list of these structures.
    pub struct FileDirectoryInformation {};
}

query_dir_type! {
    /// Query detailed information for the files in a directory.
    ///
    /// [MS-FSCC 2.4.17](<https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/46021e52-29b1-475c-b6d3-fe5497d23277>)
    pub struct FileFullDirectoryInformation {};
}

query_dir_type! {
    /// Query detailed information for the files in a directory.
    ///
    /// [MS-FSCC 2.4.18](<https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/b3a27a50-454f-4f8f-b8ea-decfedc5c454>)
    pub struct FileId64ExtdBothDirectoryInformation {
        /// The reparse point tag. If the file is not a reparse point, this value is 0.
        pub reparse_point_tag: u32,
        /// The file ID.
        pub file_id: u64,
        /// The length, in bytes, of the short name string.
        pub short_name_length: u8,
        #[bw(calc = 0)]
        #[br(temp)]
        _reserved1: u8,
        /// The short (8.3) name of the file.
        pub short_name: FileName83, // 8.3
    }; reparse_point_tag file_id short_name_length short_name
}

query_dir_type! {
    /// Query detailed information for the files in a directory.
    ///
    /// [MS-FSCC 2.4.19](<https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/174921dd-9be2-42ed-8220-58c310b1b916>)
    pub struct FileId64ExtdDirectoryInformation {
        /// The reparse point tag. If the file is not a reparse point, this value is 0.
        pub reparse_point_tag: u32,
        /// The file ID.
        pub file_id: u64,
    }; reparse_point_tag file_id
}

query_dir_type! {
    /// Query detailed information for the files in a directory.
    ///
    /// [MS-FSCC 2.4.20](<https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/1dbb9619-873e-4834-af01-849dcce87d7d>)
    pub struct FileIdAllExtdBothDirectoryInformation {
        /// The reparse point tag. If the file is not a reparse point, this value is 0.
        pub reparse_point_tag: u32,
        /// The file ID.
        pub file_id: u64,
        /// The 128-bit file identifier for the file.
        pub file_id_128: u128,
        /// The length, in bytes, of the short name string.
        pub short_name_length: u8,
        #[bw(calc = 0)]
        #[br(temp)]
        _reserved1: u8,
        /// The short (8.3) name of the file.
        pub short_name: FileName83, // 8.3
    }; reparse_point_tag file_id file_id_128 short_name_length short_name
}

query_dir_type! {
    /// Query detailed information for the files in a directory.
    ///
    /// [MS-FSCC 2.4.21](<https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/02991a71-6610-4127-93ef-76b8ea80fef6>)
    pub struct FileIdAllExtdDirectoryInformation {
        /// The reparse point tag. If the file is not a reparse point, this value is 0.
        pub reparse_point_tag: u32,
        /// The file ID.
        pub file_id: u64,
        /// The 128-bit file identifier for the file.
        pub file_id_128: u128,
    }; reparse_point_tag file_id file_id_128
}

query_dir_type! {
    /// Query detailed information for the files in a directory.
    ///
    /// [MS-FSCC 2.4.22](<https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/1e144bff-c056-45aa-bd29-c13d214ee2ba>)
    pub struct FileIdBothDirectoryInformation {
        /// The length, in bytes, of the short name string.
        pub short_name_length: u8,
        #[bw(calc = 0)]
        #[br(temp)]
        _reserved1: u8,
        /// The short (8.3) name of the file.
        pub short_name: FileName83, // 8.3
        #[bw(calc = 0)]
        #[br(temp)]
        _reserved2: u16,
        /// The file ID.
        pub file_id: u64,
    }; short_name_length short_name file_id
}

query_dir_type! {
    /// Query detailed information for the files in a directory.
    ///
    /// [MS-FSCC 2.4.23](<https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/36172f0b-8dce-435a-8748-859978d632f8>)
    pub struct FileIdExtdDirectoryInformation {
        /// The reparse point tag. If the file is not a reparse point, this value is 0.
        pub reparse_point_tag: u32,
        /// The 128-bit file identifier for the file.
        pub file_id: u128,
    }; reparse_point_tag file_id
}

query_dir_type! {
    /// Query detailed information for the files in a directory.
    ///
    /// [MS-FSCC 2.4.24](<https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/ab8e7558-899c-4be1-a7c5-3a9ae8ab76a0>)
    pub struct FileIdFullDirectoryInformation {
        #[bw(calc = 0)]
        #[br(temp)]
        _reserved: u32,
        /// The file ID.
        pub file_id: u64,
    }; file_id
}

/// Query the names of the files in a directory.
///
/// [MS-FSCC 2.4.33](<https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/a289f7a8-83d2-4927-8c88-b2d328dde5a5>)
///
/// This should be wrapped in [`ChainedItemList<T>`][crate::ChainedItemList] to represent a list of these structures.
#[binrw::binrw]
#[derive(Debug, PartialEq, Eq)]
pub struct FileNamesInformation {
    /// The byte offset of the file within the parent directory. This member is undefined for file systems, such as NTFS, in which the position of a file within the parent directory is not fixed and can be changed at any time to maintain sort order.
    pub file_index: u32,
    #[bw(try_calc = file_name.size().try_into())]
    pub file_name_length: u32,
    /// The name of the file.
    #[br(args { size: SizedStringSize::bytes(file_name_length) })]
    pub file_name: SizedWideString,
}

query_dir_type! {
    /// Query detailed information for the files in a directory.
    ///
    /// [MS-FSCC 2.4.8](<https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/270df317-9ba5-4ccb-ba00-8d22be139bc5>)
    pub struct FileBothDirectoryInformation {
        /// The length, in bytes, of the short name string.
        pub short_name_length: u8,
        #[bw(calc = 0)]
        #[br(temp)]
        _reserved1: u8,
        /// The short (8.3) name of the file.
        pub short_name: FileName83, // 8.3
    }; short_name_length short_name
}

query_dir_type! {
    @base
    /// A POSIX directory entry, wrapped in [`crate::ChainedItemList`] for enumeration.
    ///
    /// The directory framing adds a resume index and filename to the file metadata.
    ///
    /// Reference: POSIX-FSCC 2.2.1
    pub struct FilePosixDirectoryInformation {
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
    }; inode device number_of_links reparse_tag posix_perms owner_sid group_sid
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ChainedItemList;
    use smb_tests::*;
    use time::macros::datetime;

    macro_rules! make_id_all_extd_both_directory {
        ($file_index:expr, $created:expr, $access_write_time:expr, $change_time:expr, $file_name:expr, $file_id:literal) => {{
            let mut result = FileIdAllExtdBothDirectoryInformation::make_common_test_dir(
                $file_index,
                $created,
                $access_write_time,
                $access_write_time,
                $change_time,
                $file_name,
            );

            result.file_id = $file_id;
            result.file_id_128 = $file_id;

            result
        }};
        ($file_index:expr, $created:expr, $access_time:expr, $write_time:expr, $change_time:expr, $file_name:expr, $file_id:literal, $size:literal, $alloc_size:literal, $ea_size:literal) => {{
            let mut result = make_id_all_extd_both_directory!(
                $file_index,
                $created,
                $access_time,
                $change_time,
                $file_name,
                $file_id
            );
            result.last_access_time = $access_time.into();
            result.last_write_time = $write_time.into();
            result.end_of_file = $size;
            result.allocation_size = $alloc_size;
            result.ea_size = Some($ea_size);
            result.file_attributes = FileAttributes::new().with_archive(true);
            result
        }};
    }

    macro_rules! make_id_all_extd_directory {
        ($file_index:expr, $created:expr, $access_write_time:expr, $change_time:expr, $file_name:expr, $file_id:literal) => {{
            let mut result = FileIdAllExtdDirectoryInformation::make_common_test_dir(
                $file_index,
                $created,
                $access_write_time,
                $access_write_time,
                $change_time,
                $file_name,
            );

            result.file_id = $file_id;
            result.file_id_128 = $file_id;

            result
        }};
        ($file_index:expr, $created:expr, $access_time:expr, $write_time:expr, $change_time:expr, $file_name:expr, $file_id:literal, $size:literal, $alloc_size:literal, $ea_size:literal) => {{
            let mut result = make_id_all_extd_directory!(
                $file_index,
                $created,
                $access_time,
                $change_time,
                $file_name,
                $file_id
            );
            result.last_access_time = $access_time.into();
            result.last_write_time = $write_time.into();
            result.end_of_file = $size;
            result.allocation_size = $alloc_size;
            result.ea_size = Some($ea_size);
            result.file_attributes = FileAttributes::new().with_archive(true);
            result
        }};
    }

    macro_rules! make_id_both_directory {
        ($file_index:expr, $created:expr, $access_write_time:expr, $change_time:expr, $file_name:expr, $file_id:literal) => {{
            let mut result = FileIdBothDirectoryInformation::make_common_test_dir(
                $file_index,
                $created,
                $access_write_time,
                $access_write_time,
                $change_time,
                $file_name,
            );

            result.file_id = $file_id;

            result
        }};
        ($file_index:expr, $created:expr, $access_time:expr, $write_time:expr, $change_time:expr, $file_name:expr, $file_id:literal, $size:literal, $alloc_size:literal, $ea_size:literal) => {{
            let mut result = make_id_both_directory!(
                $file_index,
                $created,
                $access_time,
                $change_time,
                $file_name,
                $file_id
            );
            result.last_access_time = $access_time.into();
            result.last_write_time = $write_time.into();
            result.end_of_file = $size;
            result.allocation_size = $alloc_size;
            result.ea_size = Some($ea_size);
            result.file_attributes = FileAttributes::new().with_archive(true);
            result
        }};
    }

    macro_rules! make_names {
        ($file_index:expr, $created:expr, $access_write_time:expr, $change_time:expr, $file_name:expr, $file_id:literal) => {{
            FileNamesInformation {
                file_index: $file_index,
                file_name: SizedWideString::from($file_name),
            }
        }};
        ($file_index:expr, $created:expr, $access_time:expr, $write_time:expr, $change_time:expr, $file_name:expr, $file_id:literal, $size:literal, $alloc_size:literal, $ea_size:literal) => {{
            make_names!(
                $file_index,
                $created,
                $access_time,
                $change_time,
                $file_name,
                $file_id
            )
        }};
    }

    macro_rules! make_directory {
        ($file_index:expr, $created:expr, $access_write_time:expr, $change_time:expr, $file_name:expr, $file_id:literal) => {{
            FileDirectoryInformation {
                file_index: $file_index,
                creation_time: $created.into(),
                last_access_time: $access_write_time.into(),
                last_write_time: $access_write_time.into(),
                change_time: $change_time.into(),
                end_of_file: 0,
                allocation_size: 0,
                file_attributes: FileAttributes::new().with_directory(true),
                file_name: SizedWideString::from($file_name),
            }
        }};
        ($file_index:expr, $created:expr, $access_time:expr, $write_time:expr, $change_time:expr, $file_name:expr, $file_id:literal, $size:literal, $alloc_size:literal, $ea_size:literal) => {{
            let mut result = FileDirectoryInformation::make_common_test_dir(
                $file_index,
                $created,
                $access_time,
                $write_time,
                $change_time,
                $file_name,
            );
            result.end_of_file = $size;
            result.allocation_size = $alloc_size;
            result.file_attributes = FileAttributes::new().with_archive(true);
            result
        }};
    }

    macro_rules! make_id64_extd_both_directory {
        ($file_index:expr, $created:expr, $access_write_time:expr, $change_time:expr, $file_name:expr, $file_id:literal) => {{
            let mut result = FileId64ExtdBothDirectoryInformation::make_common_test_dir(
                $file_index,
                $created,
                $access_write_time,
                $access_write_time,
                $change_time,
                $file_name,
            );

            result.file_id = $file_id;

            result
        }};
        ($file_index:expr, $created:expr, $access_time:expr, $write_time:expr, $change_time:expr, $file_name:expr, $file_id:literal, $size:literal, $alloc_size:literal, $ea_size:literal) => {{
            let mut result = make_id64_extd_both_directory!(
                $file_index,
                $created,
                $access_time,
                $change_time,
                $file_name,
                $file_id
            );
            result.last_access_time = $access_time.into();
            result.last_write_time = $write_time.into();
            result.end_of_file = $size;
            result.allocation_size = $alloc_size;
            result.ea_size = Some($ea_size);
            result.file_attributes = FileAttributes::new().with_archive(true);
            result
        }};
    }

    macro_rules! make_id_extd_directory {
        ($file_index:expr, $created:expr, $access_write_time:expr, $change_time:expr, $file_name:expr, $file_id:literal) => {{
            let mut result = FileIdExtdDirectoryInformation::make_common_test_dir(
                $file_index,
                $created,
                $access_write_time,
                $access_write_time,
                $change_time,
                $file_name,
            );

            result.file_id = $file_id;

            result
        }};
        ($file_index:expr, $created:expr, $access_time:expr, $write_time:expr, $change_time:expr, $file_name:expr, $file_id:literal, $size:literal, $alloc_size:literal, $ea_size:literal) => {{
            let mut result = make_id_extd_directory!(
                $file_index,
                $created,
                $access_time,
                $change_time,
                $file_name,
                $file_id
            );
            result.last_access_time = $access_time.into();
            result.last_write_time = $write_time.into();
            result.end_of_file = $size;
            result.allocation_size = $alloc_size;
            result.ea_size = Some($ea_size);
            result.file_attributes = FileAttributes::new().with_archive(true);
            result
        }};
    }

    macro_rules! make_id64_extd_directory {
        ($file_index:expr, $created:expr, $access_write_time:expr, $change_time:expr, $file_name:expr, $file_id:literal) => {{
            let mut result = FileId64ExtdDirectoryInformation::make_common_test_dir(
                $file_index,
                $created,
                $access_write_time,
                $access_write_time,
                $change_time,
                $file_name,
            );

            result.file_id = $file_id;

            result
        }};
        ($file_index:expr, $created:expr, $access_time:expr, $write_time:expr, $change_time:expr, $file_name:expr, $file_id:literal, $size:literal, $alloc_size:literal, $ea_size:literal) => {{
            let mut result = make_id64_extd_directory!(
                $file_index,
                $created,
                $access_time,
                $change_time,
                $file_name,
                $file_id
            );
            result.last_access_time = $access_time.into();
            result.last_write_time = $write_time.into();
            result.end_of_file = $size;
            result.allocation_size = $alloc_size;
            result.ea_size = Some($ea_size);
            result.file_attributes = FileAttributes::new().with_archive(true);
            result
        }};
    }

    macro_rules! make_id_full_directory {
        ($file_index:expr, $created:expr, $access_write_time:expr, $change_time:expr, $file_name:expr, $file_id:literal) => {{
            let mut result = FileIdFullDirectoryInformation::make_common_test_dir(
                $file_index,
                $created,
                $access_write_time,
                $access_write_time,
                $change_time,
                $file_name,
            );

            result.file_id = $file_id;

            result
        }};
        ($file_index:expr, $created:expr, $access_time:expr, $write_time:expr, $change_time:expr, $file_name:expr, $file_id:literal, $size:literal, $alloc_size:literal, $ea_size:literal) => {{
            let mut result = make_id_full_directory!(
                $file_index,
                $created,
                $access_time,
                $change_time,
                $file_name,
                $file_id
            );
            result.last_access_time = $access_time.into();
            result.last_write_time = $write_time.into();
            result.end_of_file = $size;
            result.allocation_size = $alloc_size;
            result.ea_size = Some($ea_size);
            result.file_attributes = FileAttributes::new().with_archive(true);
            result
        }};
    }

    macro_rules! make_full_directory {
        ($file_index:expr, $created:expr, $access_write_time:expr, $change_time:expr, $file_name:expr, $file_id:literal) => {{
            FileFullDirectoryInformation::make_common_test_dir(
                $file_index,
                $created,
                $access_write_time,
                $access_write_time,
                $change_time,
                $file_name,
            )
        }};
        ($file_index:expr, $created:expr, $access_time:expr, $write_time:expr, $change_time:expr, $file_name:expr, $file_id:literal, $size:literal, $alloc_size:literal, $ea_size:literal) => {{
            let mut result = make_full_directory!(
                $file_index,
                $created,
                $access_time,
                $change_time,
                $file_name,
                $file_id
            );
            result.last_access_time = $access_time.into();
            result.last_write_time = $write_time.into();
            result.end_of_file = $size;
            result.allocation_size = $alloc_size;
            result.ea_size = Some($ea_size);
            result.file_attributes = FileAttributes::new().with_archive(true);
            result
        }};
    }

    macro_rules! make_both_directory {
        ($file_index:expr, $created:expr, $access_write_time:expr, $change_time:expr, $file_name:expr, $file_id:literal) => {{
            FileBothDirectoryInformation::make_common_test_dir(
                $file_index,
                $created,
                $access_write_time,
                $access_write_time,
                $change_time,
                $file_name,
            )
        }};
        ($file_index:expr, $created:expr, $access_time:expr, $write_time:expr, $change_time:expr, $file_name:expr, $file_id:literal, $size:literal, $alloc_size:literal, $ea_size:literal) => {{
            let mut result = make_both_directory!(
                $file_index,
                $created,
                $access_time,
                $change_time,
                $file_name,
                $file_id
            );
            result.last_access_time = $access_time.into();
            result.last_write_time = $write_time.into();
            result.end_of_file = $size;
            result.allocation_size = $alloc_size;
            result.ea_size = Some($ea_size);
            result.file_attributes = FileAttributes::new().with_archive(true);
            result
        }};
    }

    macro_rules! make_posix_directory {
        ($file_index:expr, $created:expr, $access_write_time:expr, $change_time:expr, $file_name:expr) => {{
            FilePosixDirectoryInformation::make_common_test_dir(
                $file_index,
                $created,
                $access_write_time,
                $access_write_time,
                $change_time,
                $file_name,
            )
        }};
        ($file_index:expr, $created:expr, $access_time:expr, $write_time:expr, $change_time:expr, $file_name:expr, $end_of_file:literal, $allocation_size:literal, $inode:literal, $device:literal, $num_links:literal, $posix_perms:literal, $owner_sid:literal, $group_sid:literal) => {{
            let mut result = make_posix_directory!(
                $file_index,
                $created,
                $access_time,
                $change_time,
                $file_name
            );
            result.last_write_time = $write_time.into();
            result.end_of_file = $end_of_file;
            result.allocation_size = $allocation_size;
            result.file_attributes = FileAttributes::new().with_archive(true);
            result.inode = $inode;
            result.device = $device;
            result.number_of_links = $num_links;
            result.reparse_tag = 0;
            result.posix_perms = PosixMode::from_mode($posix_perms);
            result.owner_sid = $owner_sid.parse().unwrap();
            result.group_sid = $group_sid.parse().unwrap();
            result
        }};
    }

    // Some might think I'm more of a POSIX guy, since I use macOS,
    // but tbh, I actually love windows, especially legacy edge DLLs,
    // which are the content of this test directory listing dump!
    // anyway, anybody who reads this code - I'm sorry.
    // ---
    // Update Dec 4th, 2026: I just read this code, while adding POSIX support.
    // I am very sad right now, underanding that I have no real useful way to
    // generate the tests besides synthesizing the packets myself, which is absolutely stupid.
    // So no POSIX tests using this fabulous framework and macros. Srry :()
    // PS: I used to be smart before AI, now I'm just a slop boy.

    macro_rules! make_test_chained_list {
        ($struct_name:ident) => {
            pastey::paste! {
                type [<$struct_name TestList>] = ChainedItemList<
                    [<File $struct_name Information>],
                    { QueryDirectoryInfo::CHAINED_ALIGNMENT },
                >;
            }
        };
    }

    /// Creates `test_binrw!` for directory information structures.
    ///
    /// Calls the appropriate `make_` macro to create test data.
    /// The binary data matching each test must be taken on the same directory,
    /// at the same time, so the hard-coded test data matches all the binary dumps.
    macro_rules! make_dir_test {
        ($struct_name:ident: $data:literal) => {
        make_test_chained_list!($struct_name);
    pastey::paste! {

        test_binrw! {
            [<$struct_name TestList>]: [<$struct_name TestList>]::from(vec![
                [<make_ $struct_name:snake>]!(0, datetime!(2025-06-19 10:22:45.5282237), datetime!(2025-06-19 10:23:34.0915427), datetime!(2025-06-19 10:23:34.3246503), ".", 2814749767159075),
                [<make_ $struct_name:snake>]!(0, datetime!(2025-04-04 22:18:11.7121314), datetime!(2025-10-13 17:58:05.9388514), datetime!(2025-10-13 17:58:05.9388514), "..", 1970324836975477),
                [<make_ $struct_name:snake>]!(0, datetime!(2025-06-19 10:22:45.6273816), datetime!(2025-06-19 10:22:50.4411921), datetime!(2025-04-04 23:07:27.4722084), datetime!(2025-06-19 10:22:50.4411921),"BingMaps.dll",0x6900000000cd5a,16_757_760,16760832,128),
                [<make_ $struct_name:snake>]!(0, datetime!(2025-06-19 10:22:50.8778222), datetime!(2025-06-19 10:22:54.6758575), datetime!(2025-04-13 23:00:30.4054831), datetime!(2025-10-17 16:01:03.3860342), "edgehtml.dll", 0x3300000000cd68, 51_103_232, 51105792, 120 ),
                [<make_ $struct_name:snake>]!(0, datetime!(2025-06-19 10:23:09.8691232), datetime!(2025-06-19 10:23:14.1817596), datetime!(2025-04-13 23:00:31.9102213), datetime!(2025-06-19 10:23:14.1817596), "mshtml.dll", 0x1000000000ce21, 42_358_272, 42360832, 120),
            ]) => $data
        }
    }

        };
        ($($struct_name:ident: $data:literal),+) => {
            $(
                make_dir_test!($struct_name: $data);
            )+
        };
    }

    make_dir_test!(
        IdAllExtdBothDirectory: "80000000000000003d22211904e1db01e34e133604e1db01e34e133604e1db01a7e0363604e1db01000000000000000000000000000000001000000002000000000000000000000023cd000000000a0023cd000000000a00000000000000000000000000000000000000000000000000000000000000000000002e0000000000800000000000000022fdbb73afa5db0162f647ed6a3cdc0162f647ed6a3cdc0162f647ed6a3cdc01000000000000000000000000000000001000000004000000000000000000000075030000000007007503000000000700000000000000000000000000000000000000000000000000000000000000000000002e002e00000098000000000000009843301904e1db0111cb0e1c04e1db01242f8155b6a5db0111cb0e1c04e1db0100b4ff000000000000c0ff0000000000200000001800000080000000000000005acd0000000069005acd00000000690000000000000000000000000000000000000000000000000000000000000000000000420069006e0067004d006100700073002e0064006c006c000000000000009800000000000000ee6a511c04e1db01aff3941e04e1db012f9aa1dac7acdb01f6702a3d7f3fdc0100c60b030000000000d00b03000000002000000018000000780000000000000068cd00000000330068cd000000003300000000000000000000000000000000000000000000000000000000000000000000006500640067006500680074006d006c002e0064006c006c000000000000000000000000000000a042a32704e1db01fc50352a04e1db01053587dbc7acdb01fc50352a04e1db01005686020000000000608602000000002000000014000000780000000000000021ce00000000100021ce000000001000000000000000000000000000000000000000000000000000000000000000000000006d007300680074006d006c002e0064006c006c00",
        IdBothDirectory: "70000000000000003d22211904e1db01e34e133604e1db01e34e133604e1db01a7e0363604e1db01000000000000000000000000000000001000000002000000000000000000000000000000000000000000000000000000000000000000000023cd000000000a002e00000000000000700000000000000022fdbb73afa5db0162f647ed6a3cdc0162f647ed6a3cdc0162f647ed6a3cdc01000000000000000000000000000000001000000004000000000000000000000000000000000000000000000000000000000000000000000075030000000007002e002e000000000080000000000000009843301904e1db0111cb0e1c04e1db01242f8155b6a5db0111cb0e1c04e1db0100b4ff000000000000c0ff0000000000200000001800000080000000000000000000000000000000000000000000000000000000000000005acd000000006900420069006e0067004d006100700073002e0064006c006c008000000000000000ee6a511c04e1db01aff3941e04e1db012f9aa1dac7acdb01f6702a3d7f3fdc0100c60b030000000000d00b03000000002000000018000000780000000000000000000000000000000000000000000000000000000000000068cd0000000033006500640067006500680074006d006c002e0064006c006c000000000000000000a042a32704e1db01fc50352a04e1db01053587dbc7acdb01fc50352a04e1db01005686020000000000608602000000002000000014000000780000000000000000000000000000000000000000000000000000000000000021ce0000000010006d007300680074006d006c002e0064006c006c00",
        IdAllExtdDirectory: "68000000000000003d22211904e1db01e34e133604e1db01e34e133604e1db01a7e0363604e1db01000000000000000000000000000000001000000002000000000000000000000023cd000000000a0023cd000000000a0000000000000000002e00000000000000680000000000000022fdbb73afa5db0162f647ed6a3cdc0162f647ed6a3cdc0162f647ed6a3cdc0100000000000000000000000000000000100000000400000000000000000000007503000000000700750300000000070000000000000000002e002e000000000078000000000000009843301904e1db0111cb0e1c04e1db01242f8155b6a5db0111cb0e1c04e1db0100b4ff000000000000c0ff0000000000200000001800000080000000000000005acd0000000069005acd0000000069000000000000000000420069006e0067004d006100700073002e0064006c006c007800000000000000ee6a511c04e1db01aff3941e04e1db012f9aa1dac7acdb01f6702a3d7f3fdc0100c60b030000000000d00b03000000002000000018000000780000000000000068cd00000000330068cd00000000330000000000000000006500640067006500680074006d006c002e0064006c006c000000000000000000a042a32704e1db01fc50352a04e1db01053587dbc7acdb01fc50352a04e1db01005686020000000000608602000000002000000014000000780000000000000021ce00000000100021ce00000000100000000000000000006d007300680074006d006c002e0064006c006c00",
        Names: "1000000000000000020000002e0000001000000000000000040000002e002e00280000000000000018000000420069006e0067004d006100700073002e0064006c006c00000000002800000000000000180000006500640067006500680074006d006c002e0064006c006c00000000000000000000000000140000006d007300680074006d006c002e0064006c006c00",
        Id64ExtdBothDirectory: "70000000000000003d22211904e1db01e34e133604e1db01e34e133604e1db01a7e0363604e1db01000000000000000000000000000000001000000002000000000000000000000023cd000000000a0000000000000000000000000000000000000000000000000000002e0000000000700000000000000022fdbb73afa5db0162f647ed6a3cdc0162f647ed6a3cdc0162f647ed6a3cdc010000000000000000000000000000000010000000040000000000000000000000750300000000070000000000000000000000000000000000000000000000000000002e002e00000088000000000000009843301904e1db0111cb0e1c04e1db01242f8155b6a5db0111cb0e1c04e1db0100b4ff000000000000c0ff0000000000200000001800000080000000000000005acd0000000069000000000000000000000000000000000000000000000000000000420069006e0067004d006100700073002e0064006c006c000000000000008800000000000000ee6a511c04e1db01aff3941e04e1db012f9aa1dac7acdb01f6702a3d7f3fdc0100c60b030000000000d00b03000000002000000018000000780000000000000068cd00000000330000000000000000000000000000000000000000000000000000006500640067006500680074006d006c002e0064006c006c000000000000000000000000000000a042a32704e1db01fc50352a04e1db01053587dbc7acdb01fc50352a04e1db01005686020000000000608602000000002000000014000000780000000000000021ce00000000100000000000000000000000000000000000000000000000000000006d007300680074006d006c002e0064006c006c00",
        Id64ExtdDirectory: "58000000000000003d22211904e1db01e34e133604e1db01e34e133604e1db01a7e0363604e1db01000000000000000000000000000000001000000002000000000000000000000023cd000000000a002e00000000000000580000000000000022fdbb73afa5db0162f647ed6a3cdc0162f647ed6a3cdc0162f647ed6a3cdc01000000000000000000000000000000001000000004000000000000000000000075030000000007002e002e000000000068000000000000009843301904e1db0111cb0e1c04e1db01242f8155b6a5db0111cb0e1c04e1db0100b4ff000000000000c0ff0000000000200000001800000080000000000000005acd000000006900420069006e0067004d006100700073002e0064006c006c006800000000000000ee6a511c04e1db01aff3941e04e1db012f9aa1dac7acdb01f6702a3d7f3fdc0100c60b030000000000d00b03000000002000000018000000780000000000000068cd0000000033006500640067006500680074006d006c002e0064006c006c000000000000000000a042a32704e1db01fc50352a04e1db01053587dbc7acdb01fc50352a04e1db01005686020000000000608602000000002000000014000000780000000000000021ce0000000010006d007300680074006d006c002e0064006c006c00",
        IdExtdDirectory: "60000000000000003d22211904e1db01e34e133604e1db01e34e133604e1db01a7e0363604e1db01000000000000000000000000000000001000000002000000000000000000000023cd000000000a0000000000000000002e00000000000000600000000000000022fdbb73afa5db0162f647ed6a3cdc0162f647ed6a3cdc0162f647ed6a3cdc010000000000000000000000000000000010000000040000000000000000000000750300000000070000000000000000002e002e000000000070000000000000009843301904e1db0111cb0e1c04e1db01242f8155b6a5db0111cb0e1c04e1db0100b4ff000000000000c0ff0000000000200000001800000080000000000000005acd0000000069000000000000000000420069006e0067004d006100700073002e0064006c006c007000000000000000ee6a511c04e1db01aff3941e04e1db012f9aa1dac7acdb01f6702a3d7f3fdc0100c60b030000000000d00b03000000002000000018000000780000000000000068cd00000000330000000000000000006500640067006500680074006d006c002e0064006c006c000000000000000000a042a32704e1db01fc50352a04e1db01053587dbc7acdb01fc50352a04e1db01005686020000000000608602000000002000000014000000780000000000000021ce00000000100000000000000000006d007300680074006d006c002e0064006c006c00",
        BothDirectory: "60000000000000003d22211904e1db01e34e133604e1db01e34e133604e1db01a7e0363604e1db010000000000000000000000000000000010000000020000000000000000000000000000000000000000000000000000000000000000002e00680000000000000022fdbb73afa5db0162f647ed6a3cdc0162f647ed6a3cdc0162f647ed6a3cdc010000000000000000000000000000000010000000040000000000000000000000000000000000000000000000000000000000000000002e002e0000000000000078000000000000009843301904e1db0111cb0e1c04e1db01242f8155b6a5db0111cb0e1c04e1db0100b4ff000000000000c0ff00000000002000000018000000800000000000000000000000000000000000000000000000000000000000420069006e0067004d006100700073002e0064006c006c0000007800000000000000ee6a511c04e1db01aff3941e04e1db012f9aa1dac7acdb01f6702a3d7f3fdc0100c60b030000000000d00b030000000020000000180000007800000000000000000000000000000000000000000000000000000000006500640067006500680074006d006c002e0064006c006c0000000000000000000000a042a32704e1db01fc50352a04e1db01053587dbc7acdb01fc50352a04e1db010056860200000000006086020000000020000000140000007800000000000000000000000000000000000000000000000000000000006d007300680074006d006c002e0064006c006c00",
        IdFullDirectory: "58000000000000003d22211904e1db01e34e133604e1db01e34e133604e1db01a7e0363604e1db01000000000000000000000000000000001000000002000000000000000000000023cd000000000a002e00000000000000580000000000000022fdbb73afa5db0162f647ed6a3cdc0162f647ed6a3cdc0162f647ed6a3cdc01000000000000000000000000000000001000000004000000000000000000000075030000000007002e002e000000000068000000000000009843301904e1db0111cb0e1c04e1db01242f8155b6a5db0111cb0e1c04e1db0100b4ff000000000000c0ff0000000000200000001800000080000000000000005acd000000006900420069006e0067004d006100700073002e0064006c006c006800000000000000ee6a511c04e1db01aff3941e04e1db012f9aa1dac7acdb01f6702a3d7f3fdc0100c60b030000000000d00b03000000002000000018000000780000000000000068cd0000000033006500640067006500680074006d006c002e0064006c006c000000000000000000a042a32704e1db01fc50352a04e1db01053587dbc7acdb01fc50352a04e1db01005686020000000000608602000000002000000014000000780000000000000021ce0000000010006d007300680074006d006c002e0064006c006c00",
        FullDirectory: "48000000000000003d22211904e1db01e34e133604e1db01e34e133604e1db01a7e0363604e1db01000000000000000000000000000000001000000002000000000000002e000000480000000000000022fdbb73afa5db0162f647ed6a3cdc0162f647ed6a3cdc0162f647ed6a3cdc01000000000000000000000000000000001000000004000000000000002e002e0060000000000000009843301904e1db0111cb0e1c04e1db01242f8155b6a5db0111cb0e1c04e1db0100b4ff000000000000c0ff0000000000200000001800000080000000420069006e0067004d006100700073002e0064006c006c00000000006000000000000000ee6a511c04e1db01aff3941e04e1db012f9aa1dac7acdb01f6702a3d7f3fdc0100c60b030000000000d00b03000000002000000018000000780000006500640067006500680074006d006c002e0064006c006c00000000000000000000000000a042a32704e1db01fc50352a04e1db01053587dbc7acdb01fc50352a04e1db01005686020000000000608602000000002000000014000000780000006d007300680074006d006c002e0064006c006c00",
        Directory: "48000000000000003d22211904e1db01e34e133604e1db01e34e133604e1db01a7e0363604e1db010000000000000000000000000000000010000000020000002e00000000000000480000000000000022fdbb73afa5db0162f647ed6a3cdc0162f647ed6a3cdc0162f647ed6a3cdc010000000000000000000000000000000010000000040000002e002e000000000058000000000000009843301904e1db0111cb0e1c04e1db01242f8155b6a5db0111cb0e1c04e1db0100b4ff000000000000c0ff00000000002000000018000000420069006e0067004d006100700073002e0064006c006c005800000000000000ee6a511c04e1db01aff3941e04e1db012f9aa1dac7acdb01f6702a3d7f3fdc0100c60b030000000000d00b030000000020000000180000006500640067006500680074006d006c002e0064006c006c000000000000000000a042a32704e1db01fc50352a04e1db01053587dbc7acdb01fc50352a04e1db010056860200000000006086020000000020000000140000006d007300680074006d006c002e0064006c006c00"
    );

    make_test_chained_list!(PosixDirectory);

    test_binrw! {
        PosixDirectoryTestList: PosixDirectoryTestList::from(vec![
            make_posix_directory!(
                0,
                datetime!(2026-12-04 18:04:34.0432718),
                datetime!(2026-12-04 18:04:34.0432718),
                datetime!(2026-12-04 18:04:34.0432718),
                datetime!(2026-12-04 18:04:34.0442719),
                "test_file_with_a_long_name_to_take_up_some_space_when_dir_query_performed_and_consume_buffer_size_26",
                0, 0, 0x3f939, 0x29, 1, 0o766,
                "S-1-5-21-3399641105-25165438-808421506-3000", "S-1-22-2-1000"
            ),
            make_posix_directory!(
                0,
                datetime!(2026-12-04 18:04:34.0472721),
                datetime!(2026-12-04 18:04:34.0472721),
                datetime!(2026-12-04 18:04:34.0472721),
                datetime!(2026-12-04 18:04:34.0488590),
                "test_file_with_a_long_name_to_take_up_some_space_when_dir_query_performed_and_consume_buffer_size_27",
                0, 0, 0x3f93a, 0x29, 1, 0o766,
                "S-1-5-21-3399641105-25165438-808421506-3000", "S-1-22-2-1000"
            ),
        ]) => "50010000000000004ebfddea1984dd014ebfddea1984dd014ebfddea1984dd015fe6ddea1984dd01000000000000000000000000000000002000000039f903000000000029000000000000000100000000000000f60100000105000000000005150000001168a2ca7efe7f0182882f30b80b0000010200000000001602000000e8030000c800000074006500730074005f00660069006c0065005f0077006900740068005f0061005f006c006f006e0067005f006e0061006d0065005f0074006f005f00740061006b0065005f00750070005f0073006f006d0065005f00730070006100630065005f007700680065006e005f006400690072005f00710075006500720079005f0070006500720066006f0072006d00650064005f0061006e0064005f0063006f006e00730075006d0065005f006200750066006600650072005f00730069007a0065005f00320036000000000000000000915bdeea1984dd01915bdeea1984dd01915bdeea1984dd018e99deea1984dd0100000000000000000000000000000000200000003af903000000000029000000000000000100000000000000f60100000105000000000005150000001168a2ca7efe7f0182882f30b80b0000010200000000001602000000e8030000c800000074006500730074005f00660069006c0065005f0077006900740068005f0061005f006c006f006e0067005f006e0061006d0065005f0074006f005f00740061006b0065005f00750070005f0073006f006d0065005f00730070006100630065005f007700680065006e005f006400690072005f00710075006500720079005f0070006500720066006f0072006d00650064005f0061006e0064005f0063006f006e00730075006d0065005f006200750066006600650072005f00730069007a0065005f0032003700"
    }
}
