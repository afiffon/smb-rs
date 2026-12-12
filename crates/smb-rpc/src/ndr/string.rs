use std::{fmt::Display, str::FromStr};

use super::{NdrWord, align::*};
use binrw::prelude::*;

#[binrw::binrw]
#[derive(Debug, PartialEq, Eq, Clone)]
#[br(import_raw(args: <E as BinRead>::Args<'_>))]
#[bw(import_raw(args: <E as BinWrite>::Args<'_>))]
pub struct NdrString<E, const SIZE: u32 = 0, const ALIGN: usize = NDR64_ALIGNMENT>
where
    E: BinRead + BinWrite + Clone + 'static,
    for<'a> <E as BinRead>::Args<'a>: Clone,
    for<'a> <E as BinWrite>::Args<'a>: Clone,
{
    // Conformant strings put their maximum element count on the wire.
    #[bw(if(SIZE == 0), calc = Some(NdrWord(data.len() as u64)))]
    #[br(if(SIZE == 0))]
    alloc_length: Option<NdrWord<ALIGN>>,

    #[bw(calc = NdrWord(0))]
    #[br(assert(offset.0 == 0))]
    offset: NdrWord<ALIGN>,
    #[bw(calc = NdrWord(data.len() as u64))]
    #[br(assert(
        usize::try_from(actual_count.0).is_ok()
            && actual_count.0 <= alloc_length.map_or(u64::from(SIZE), |count| count.0)
    ))]
    actual_count: NdrWord<ALIGN>,
    #[br(count = actual_count.0 as usize, args { inner: args })]
    #[bw(args_raw(args))]
    pub data: NdrAlign<Vec<E>, ALIGN>,
}

impl<E, const SIZE: u32, const ALIGN: usize> NdrAligned for NdrString<E, SIZE, ALIGN>
where
    E: BinRead + BinWrite + Clone + 'static,
    for<'a> <E as BinRead>::Args<'a>: Clone,
    for<'a> <E as BinWrite>::Args<'a>: Clone,
{
}

// String to NdrString<u16> conversion:
impl<const ALIGN: usize> FromStr for NdrString<u16, 0, ALIGN> {
    type Err = std::string::FromUtf16Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let data = s.encode_utf16().chain([0]).collect();
        Ok(Self {
            data: NdrAlign { value: data },
        })
    }
}

impl<const SIZE: u32, const ALIGN: usize> Display for NdrString<u16, SIZE, ALIGN> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let units = self.data.value.as_slice();
        f.write_str(&String::from_utf16_lossy(
            units.strip_suffix(&[0]).unwrap_or(units),
        ))
    }
}
