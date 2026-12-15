use std::{fmt::Display, str::FromStr};

use binrw::BinResult;

use super::{Ndr, NdrFormat, NdrReader, NdrWriter};

/// A conformant varying string ([C706] 14.3.4.2): maximum count, offset and
/// actual count, then the characters, including the terminating NUL.
///
/// The type is [`Ndr::CONFORMANT`]: put it behind an
/// [`NdrPtr`](super::NdrPtr), or use it as a top-level parameter. Inline in
/// a structure or a union, `#[derive(Ndr)]` rejects it ([C706] 14.3.7).
///
/// The characters are [`NdrChar`]s: `u8` or `u16`.
///
/// [C706]: https://pubs.opengroup.org/onlinepubs/9629399/chap14.htm
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct NdrString<E: NdrChar = u16> {
    /// The characters, including the terminating NUL.
    pub data: Vec<E>,
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for u8 {}
    impl Sealed for u16 {}
}

/// A character of an [`NdrString`]: `u8` or `u16` (the trait is sealed).
///
/// Characters are leaves: they hold no pointers, and each one encodes to
/// exactly `size_of::<Self>()` bytes, which [`NdrString`] relies on to
/// bound its count and to skip the deferred part.
pub trait NdrChar: Ndr + sealed::Sealed {}

impl NdrChar for u8 {}
impl NdrChar for u16 {}

impl<E: NdrChar> Ndr for NdrString<E> {
    const CONFORMANT: bool = true;

    fn ndr_align<F: NdrFormat>() -> usize {
        F::INT_SIZE.max(E::ndr_align::<F>())
    }

    fn write_inline<F: NdrFormat>(&self, w: &mut NdrWriter<F>) -> BinResult<()> {
        w.write_count(self.data.len())?; // maximum count
        w.write_count(0)?; // offset
        w.write_count(self.data.len())?; // actual count
        for c in &self.data {
            c.write_inline(w)?;
        }
        Ok(())
    }

    /// The characters are leaves: there are no pointers to write.
    fn write_deferred<F: NdrFormat>(&self, _w: &mut NdrWriter<F>) -> BinResult<()> {
        Ok(())
    }

    fn read_inline<F: NdrFormat>(r: &mut NdrReader<'_, F>) -> BinResult<Self> {
        let max_count = r.read_count()?;
        let pos = r.position();
        let offset = r.read_count()?;
        // Each character takes exactly its size (see `NdrChar`).
        let actual = r.read_bounded_count(size_of::<E>())?;
        if offset != 0 || actual as u64 > max_count {
            return Err(binrw::Error::AssertFail {
                pos,
                message: format!(
                    "Unsupported NDR string: offset {offset}, actual count {actual}, maximum count {max_count}"
                ),
            });
        }
        let data = (0..actual)
            .map(|_| E::read_inline(r))
            .collect::<BinResult<_>>()?;
        Ok(Self { data })
    }

    fn read_deferred<F: NdrFormat>(&mut self, _r: &mut NdrReader<'_, F>) -> BinResult<()> {
        Ok(())
    }
}

impl FromStr for NdrString<u16> {
    type Err = std::convert::Infallible;

    /// Encodes `s` as UTF-16 and appends the terminating NUL.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self {
            data: s.encode_utf16().chain(std::iter::once(0)).collect(),
        })
    }
}

impl Display for NdrString<u16> {
    /// Decodes UTF-16 up to the first NUL. Invalid units are replaced.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let end = self
            .data
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(self.data.len());
        write!(f, "{}", String::from_utf16_lossy(&self.data[..end]))
    }
}

#[cfg(test)]
mod tests {
    use super::super::*;

    #[test]
    fn display_stops_at_nul() {
        let s: NdrString<u16> = "Share ü".parse().unwrap();
        assert_eq!(s.to_string(), "Share ü");
    }

    /// The error points at the offset, after the pointer's referent ID, not
    /// at the start of the stub.
    #[test]
    fn non_zero_offset_error_has_its_position() {
        let ndr20 = [
            0, 0, 2, 0, // referent
            1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, // max, offset 1, actual
            0, 0,
        ];
        let err = from_bytes::<NdrPtr<NdrString<u16>>>(&ndr20, NdrSyntax::Ndr20).unwrap_err();
        assert!(
            matches!(err, binrw::Error::AssertFail { pos: 8, .. }),
            "{err:?}"
        );
    }

    #[test]
    fn unique_pointer_to_string() {
        let value = NdrPtr::from("ab".parse::<NdrString<u16>>().unwrap());
        let ndr20 = [
            0, 0, 2, 0, // referent
            3, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, // max, offset, actual
            b'a', 0, b'b', 0, 0, 0,
        ];
        let ndr64 = [
            0, 0, 2, 0, 0, 0, 0, 0, // referent
            3, 0, 0, 0, 0, 0, 0, 0, // max
            0, 0, 0, 0, 0, 0, 0, 0, // offset
            3, 0, 0, 0, 0, 0, 0, 0, // actual
            b'a', 0, b'b', 0, 0, 0,
        ];
        assert_eq!(to_bytes(&value, NdrSyntax::Ndr20).unwrap(), ndr20);
        assert_eq!(to_bytes(&value, NdrSyntax::Ndr64).unwrap(), ndr64);
        assert_eq!(
            from_bytes::<NdrPtr<NdrString<u16>>>(&ndr20, NdrSyntax::Ndr20).unwrap(),
            value
        );
    }
}
