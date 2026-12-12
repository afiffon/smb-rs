use binrw::{BinRead, BinResult, BinWrite, Endian};

use super::{NDR32_ALIGNMENT, NDR64_ALIGNMENT, NdrAlign};

/// The unsigned word used for counts and referent IDs in a transfer syntax.
#[derive(Clone, Copy)]
pub(crate) struct NdrWord<const ALIGN: usize>(pub u64);

impl<const ALIGN: usize> BinRead for NdrWord<ALIGN> {
    type Args<'a> = ();

    fn read_options<R: binrw::io::Read + binrw::io::Seek>(
        reader: &mut R,
        endian: Endian,
        (): Self::Args<'_>,
    ) -> BinResult<Self> {
        const { assert!(ALIGN == NDR32_ALIGNMENT || ALIGN == NDR64_ALIGNMENT) };
        let value = if ALIGN == NDR32_ALIGNMENT {
            u64::from(*NdrAlign::<u32, ALIGN>::read_options(reader, endian, ())?)
        } else {
            *NdrAlign::<u64, ALIGN>::read_options(reader, endian, ())?
        };
        Ok(Self(value))
    }
}

impl<const ALIGN: usize> BinWrite for NdrWord<ALIGN> {
    type Args<'a> = ();

    fn write_options<W: binrw::io::Write + binrw::io::Seek>(
        &self,
        writer: &mut W,
        endian: Endian,
        (): Self::Args<'_>,
    ) -> BinResult<()> {
        const { assert!(ALIGN == NDR32_ALIGNMENT || ALIGN == NDR64_ALIGNMENT) };
        if ALIGN == NDR32_ALIGNMENT {
            let value = u32::try_from(self.0).map_err(|error| {
                binrw::Error::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, error))
            })?;
            NdrAlign::<u32, ALIGN>::from(value).write_options(writer, endian, ())
        } else {
            NdrAlign::<u64, ALIGN>::from(self.0).write_options(writer, endian, ())
        }
    }
}
