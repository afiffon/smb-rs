use std::ops::{Deref, DerefMut};

use super::{NdrWord, align::*};
use binrw::{endian, prelude::*};

pub const REF_ID_UNIQUE_DEFAULT: u64 = 0x20000;
pub const NULL_PTR_REF_ID: u64 = 0x0;

#[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
pub enum NdrPtrReadMode {
    // Default: do not write in multi stages (ref id, data)
    #[default]
    NoArraySupport,
    // Write in two stages: first write the reference ID, then write the data.
    // This should generally be used by internal NDR structures.
    WithArraySupport,
}

#[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
pub enum NdrPtrWriteStage {
    #[default]
    NoArraySupport,
    ArraySupportWriteRefId,
    ArraySupportWriteData,
}

/// Ndr represents a pointer.
///
/// *Note*: This is only aligned if the type argument `T` is aligned!
#[derive(Debug, Default, PartialEq, Eq)]
pub enum NdrPtr<T, const ALIGN: usize = NDR64_ALIGNMENT>
where
    for<'a, 'b> T: BinRead + BinWrite,
{
    // read started, with no value yet.
    #[default]
    Uninit,
    // read started, with a reference ID read.
    RefIdRead(u64),
    // read done, with a value resolved.
    Resolved(Option<NdrAlign<T, ALIGN>>),
}

impl<T, const ALIGN: usize> BinRead for NdrPtr<T, ALIGN>
where
    T: BinRead + BinWrite + 'static,
{
    type Args<'a> = (
        Option<&'a Self>,
        NdrPtrReadMode,
        <NdrAlign<Option<T>, ALIGN> as BinRead>::Args<'a>,
    );

    fn read_options<R: binrw::io::Read + binrw::io::Seek>(
        reader: &mut R,
        endian: endian::Endian,
        args: Self::Args<'_>,
    ) -> binrw::BinResult<Self> {
        let (parent, read_mode, align_args) = args;
        let ref_id = match (read_mode, parent) {
            (NdrPtrReadMode::WithArraySupport, Some(Self::RefIdRead(ref_id))) => *ref_id,
            (_, None) => {
                let NdrWord(ref_id) = NdrWord::<ALIGN>::read_options(reader, endian, ())?;
                if read_mode == NdrPtrReadMode::WithArraySupport {
                    return Ok(Self::RefIdRead(ref_id));
                }
                ref_id
            }
            _ => unreachable!("Invalid NDR pointer read stage"),
        };

        // A unique pointer's referent ID only indicates whether its pointee is present.
        let value = if ref_id != NULL_PTR_REF_ID {
            Some(NdrAlign::<T, ALIGN>::read_options(
                reader, endian, align_args,
            )?)
        } else {
            None
        };
        Ok(Self::Resolved(value))
    }
}

pub struct NdrPtrWriteArgs<'a, T, const ALIGN: usize = NDR64_ALIGNMENT>(
    pub NdrPtrWriteStage,
    pub <NdrAlign<Option<T>, ALIGN> as BinWrite>::Args<'a>,
)
where
    T: BinRead + BinWrite + 'static;

impl<T, const ALIGN: usize> Default for NdrPtrWriteArgs<'_, T, ALIGN>
where
    T: BinRead + BinWrite + 'static,
    for<'a> <T as BinWrite>::Args<'a>: Default,
{
    fn default() -> Self {
        Self(NdrPtrWriteStage::NoArraySupport, Default::default())
    }
}

impl<T, const ALIGN: usize> BinWrite for NdrPtr<T, ALIGN>
where
    T: BinRead + BinWrite + 'static,
{
    type Args<'a> = NdrPtrWriteArgs<'a, T, ALIGN>;

    fn write_options<W: binrw::io::Write + binrw::io::Seek>(
        &self,
        writer: &mut W,
        endian: endian::Endian,
        args: Self::Args<'_>,
    ) -> binrw::BinResult<()> {
        let NdrPtrWriteArgs(write_stage, align_args) = args;
        debug_assert!(
            matches!(self, Self::Resolved(_)),
            "NdrPtr must be in Resolved state to write"
        );
        let write_refid = matches!(
            write_stage,
            NdrPtrWriteStage::NoArraySupport | NdrPtrWriteStage::ArraySupportWriteRefId
        );
        let write_data = matches!(
            write_stage,
            NdrPtrWriteStage::NoArraySupport | NdrPtrWriteStage::ArraySupportWriteData
        );

        let resolved_val = match self {
            Self::Resolved(x) => x,
            _ => {
                panic!("NdrPtr must be in Resolved state to write data");
            }
        };

        if write_refid {
            let ref_id = match resolved_val {
                Some(_) if ALIGN == NDR32_ALIGNMENT => 1,
                Some(_) => REF_ID_UNIQUE_DEFAULT,
                None => NULL_PTR_REF_ID,
            };
            NdrWord::<ALIGN>(ref_id).write_options(writer, endian, ())?;
        }

        if write_data {
            // Let's trust T to be aligned if it desires to.
            resolved_val.write_options(writer, endian, align_args)?;
        }

        Ok(())
    }
}

impl<T, const ALIGN: usize> NdrAligned for NdrPtr<T, ALIGN> where T: BinRead + BinWrite + NdrAligned {}

impl<T, const ALIGN: usize> Deref for NdrPtr<T, ALIGN>
where
    T: BinRead + BinWrite,
{
    type Target = Option<NdrAlign<T, ALIGN>>;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Resolved(value) => value,
            Self::RefIdRead(_) => panic!("Cannot deref on a pointer that is in RefIdRead state"),
            Self::Uninit => panic!("Cannot deref on an uninitialized pointer"),
        }
    }
}

impl<T, const ALIGN: usize> DerefMut for NdrPtr<T, ALIGN>
where
    T: BinRead + BinWrite,
{
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Resolved(value) => value,
            _ => panic!("Cannot deref_mut on an uninitialized or unresolved pointer"),
        }
    }
}

impl<T, const ALIGN: usize> From<T> for NdrPtr<T, ALIGN>
where
    T: BinRead + BinWrite,
{
    fn from(value: T) -> Self {
        Self::from(Some(value))
    }
}

impl<T, const ALIGN: usize> From<Option<T>> for NdrPtr<T, ALIGN>
where
    T: BinRead + BinWrite,
{
    fn from(value: Option<T>) -> Self {
        Self::Resolved(value.map(NdrAlign::from))
    }
}

impl<T, const ALIGN: usize> Clone for NdrPtr<T, ALIGN>
where
    T: BinRead + BinWrite + Clone,
{
    fn clone(&self) -> Self {
        match self {
            Self::Uninit => Self::Uninit,
            Self::RefIdRead(ref_id) => Self::RefIdRead(*ref_id),
            Self::Resolved(value) => Self::Resolved(value.clone()),
        }
    }
}

impl<T, const ALIGN: usize> NdrPtr<T, ALIGN>
where
    T: BinRead + BinWrite,
{
    pub(crate) fn into_value(self) -> Option<T> {
        match self {
            Self::Resolved(value) => value.map(|value| value.value),
            _ => unreachable!("NDR pointer must be resolved"),
        }
    }
}

#[cfg(test)]

mod tests {
    use smb_tests::*;

    use super::*;

    #[binrw::binrw]
    #[derive(Debug, PartialEq, Eq)]
    struct TestNdrU32Ptr {
        unalign: u8,
        null_ptr: NdrPtr<u32>,
        other: u32,
    }

    test_binrw! {
        TestNdrU32Ptr => nullptr: TestNdrU32Ptr {
            unalign: 0x1,
            null_ptr: None.into(),
            other: 0x12345678,
        } => [
                0x1, // unaligned byte
                0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, // alignment padding
                0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, // null pointer, no data!
                0x78, 0x56, 0x34, 0x12 // other value
            ]
    }

    test_binrw! {
        TestNdrU32Ptr => with_data: TestNdrU32Ptr {
            unalign: 0x2,
            null_ptr: Some(0xdeadbeef).into(),
            other: 0x12345678,
        } =>
            [
                0x2, // unaligned byte
                0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, // alignment padding
                0x0, 0x0, 0x2, 0x0, 0x0, 0x0, 0x0, 0x0, // reference ID for unique value
                0xef, 0xbe, 0xad, 0xde, // value data
                0x78, 0x56, 0x34, 0x12 // other value
            ]
    }
}
