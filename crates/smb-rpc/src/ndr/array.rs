use std::ops::{Deref, DerefMut};

use binrw::BinResult;

use super::{Ndr, NdrFormat, NdrReader, NdrWriter};

/// A conformant array ([C706] 14.3.3.2): the maximum count, then the
/// elements' inline parts; the deferred part holds the elements' deferred
/// parts, in order.
///
/// Only arrays behind a pointer, or at the top level, are supported: the type
/// is [`Ndr::CONFORMANT`], so `#[derive(Ndr)]` rejects it inline in a
/// structure or a union, where the count would move to the start of the
/// structure ([C706] 14.3.7). Its elements may not be conformant either:
///
/// ```compile_fail,E0080
/// use smb_rpc::ndr::*;
/// let strings = NdrArray::from(vec!["a".parse::<NdrString<u16>>().unwrap()]);
/// to_bytes(&strings, NdrSyntax::Ndr20).unwrap();
/// ```
///
/// [C706]: https://pubs.opengroup.org/onlinepubs/9629399/chap14.htm
#[derive(Debug, PartialEq, Eq, Clone, Default)]
pub struct NdrArray<T> {
    pub data: Vec<T>,
}

impl<T: Ndr> Ndr for NdrArray<T> {
    const CONFORMANT: bool = true;

    fn ndr_align<F: NdrFormat>() -> usize {
        F::INT_SIZE.max(T::ndr_align::<F>())
    }

    /// The count is aligned for the syntax, then each element aligns itself
    /// ([C706] 14.3.3.2).
    ///
    /// [C706]: https://pubs.opengroup.org/onlinepubs/9629399/chap14.htm
    fn write_inline<F: NdrFormat>(&self, w: &mut NdrWriter<F>) -> BinResult<()> {
        Self::assert_elements_not_conformant();
        w.write_count(self.data.len())?;
        for item in &self.data {
            item.write_inline(w)?;
        }
        Ok(())
    }

    fn write_deferred<F: NdrFormat>(&self, w: &mut NdrWriter<F>) -> BinResult<()> {
        for item in &self.data {
            item.write_deferred(w)?;
        }
        Ok(())
    }

    /// The count is checked against the bytes left at 1 byte per element:
    /// an element's alignment is not a lower bound on its size (an NDR20
    /// union aligned to 8 may take 5 bytes), but no NDR type is zero-sized.
    fn read_inline<F: NdrFormat>(r: &mut NdrReader<'_, F>) -> BinResult<Self> {
        Self::assert_elements_not_conformant();
        let count = r.read_bounded_count(1)?;
        let data = (0..count)
            .map(|_| T::read_inline(r))
            .collect::<BinResult<_>>()?;
        Ok(Self { data })
    }

    fn read_deferred<F: NdrFormat>(&mut self, r: &mut NdrReader<'_, F>) -> BinResult<()> {
        for item in &mut self.data {
            item.read_deferred(r)?;
        }
        Ok(())
    }
}

impl<T: Ndr> NdrArray<T> {
    /// Fails to compile for conformant elements: each element's count
    /// would move to the start of the array ([C706] 14.3.7). Put such
    /// elements behind an [`NdrPtr`](super::NdrPtr).
    ///
    /// [C706]: https://pubs.opengroup.org/onlinepubs/9629399/chap14.htm
    fn assert_elements_not_conformant() {
        const {
            assert!(
                !T::CONFORMANT,
                "NdrArray elements cannot be conformant (NdrArray or NdrString); put them behind an NdrPtr"
            )
        }
    }
}

impl<T> From<Vec<T>> for NdrArray<T> {
    fn from(data: Vec<T>) -> Self {
        Self { data }
    }
}

impl<T> Deref for NdrArray<T> {
    type Target = Vec<T>;

    fn deref(&self) -> &Self::Target {
        &self.data
    }
}

impl<T> DerefMut for NdrArray<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.data
    }
}

#[cfg(test)]
mod tests {
    use super::super::*;

    /// The count aligns for the syntax, then the elements for themselves: in
    /// NDR20 a `u64` element after the 4-byte count at offset 0 is padded to
    /// 8. Behind a pointer the count would end at 8 and hide the padding, so
    /// the array is encoded bare.
    #[test]
    fn count_aligns_before_elements() {
        let value = NdrArray::from(vec![7u64]);
        let ndr20 = [
            1, 0, 0, 0, // count
            0, 0, 0, 0, // padding to the element's alignment
            7, 0, 0, 0, 0, 0, 0, 0, // element
        ];
        let ndr64 = [
            1, 0, 0, 0, 0, 0, 0, 0, // count
            7, 0, 0, 0, 0, 0, 0, 0, // element
        ];
        for (syntax, bytes) in [
            (NdrSyntax::Ndr20, &ndr20[..]),
            (NdrSyntax::Ndr64, &ndr64[..]),
        ] {
            assert_eq!(to_bytes(&value, syntax).unwrap(), bytes, "{syntax:?}");
            assert_eq!(from_bytes::<NdrArray<u64>>(bytes, syntax).unwrap(), value);
        }
    }
}
