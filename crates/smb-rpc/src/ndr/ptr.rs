use std::ops::{Deref, DerefMut};

use binrw::BinResult;

use super::{Ndr, NdrFormat, NdrReader, NdrWriter};

/// A unique pointer (`[unique]` in IDL): a referent ID inline, and the
/// pointee in the deferred part. Null is `None`.
///
/// It dereferences to `Option<T>`.
pub struct NdrPtr<T> {
    value: Option<T>,
    /// Set by [`Ndr::read_inline`] when the referent ID was not null, until
    /// [`Ndr::read_deferred`] reads the pointee.
    pending: bool,
}

impl<T> NdrPtr<T> {
    pub fn new(value: Option<T>) -> Self {
        Self {
            value,
            pending: false,
        }
    }

    /// The pointee, or `None` for null.
    pub fn into_inner(self) -> Option<T> {
        self.assert_not_pending();
        self.value
    }

    /// Checks that the pointee was read: a pointer read by
    /// [`Ndr::read_inline`] alone is `None` until [`Ndr::read_deferred`]
    /// reads it, so its value would look null.
    fn assert_not_pending(&self) {
        debug_assert!(
            !self.pending,
            "NdrPtr accessed after read_inline, before read_deferred read its pointee"
        );
    }
}

impl<T: Ndr> Ndr for NdrPtr<T> {
    fn ndr_align<F: NdrFormat>() -> usize {
        F::INT_SIZE
    }

    fn write_inline<F: NdrFormat>(&self, w: &mut NdrWriter<F>) -> BinResult<()> {
        w.write_referent(self.value.is_some())
    }

    fn write_deferred<F: NdrFormat>(&self, w: &mut NdrWriter<F>) -> BinResult<()> {
        if let Some(value) = &self.value {
            value.write_inline(w)?;
            value.write_deferred(w)?;
        }
        Ok(())
    }

    fn read_inline<F: NdrFormat>(r: &mut NdrReader<'_, F>) -> BinResult<Self> {
        let referent = r.read_referent()?;
        Ok(Self {
            value: None,
            pending: referent != 0,
        })
    }

    fn read_deferred<F: NdrFormat>(&mut self, r: &mut NdrReader<'_, F>) -> BinResult<()> {
        if self.pending {
            let mut value = T::read_inline(r)?;
            value.read_deferred(r)?;
            self.value = Some(value);
            self.pending = false;
        }
        Ok(())
    }
}

impl<T> Deref for NdrPtr<T> {
    type Target = Option<T>;

    fn deref(&self) -> &Self::Target {
        self.assert_not_pending();
        &self.value
    }
}

impl<T> DerefMut for NdrPtr<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.assert_not_pending();
        &mut self.value
    }
}

impl<T> From<T> for NdrPtr<T> {
    fn from(value: T) -> Self {
        Self::new(Some(value))
    }
}

impl<T> From<Option<T>> for NdrPtr<T> {
    fn from(value: Option<T>) -> Self {
        Self::new(value)
    }
}

impl<T> Default for NdrPtr<T> {
    fn default() -> Self {
        Self::new(None)
    }
}

impl<T: Clone> Clone for NdrPtr<T> {
    fn clone(&self) -> Self {
        Self {
            value: self.value.clone(),
            pending: self.pending,
        }
    }
}

impl<T: std::fmt::Debug> std::fmt::Debug for NdrPtr<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.value.fmt(f)
    }
}

impl<T: PartialEq> PartialEq for NdrPtr<T> {
    fn eq(&self, other: &Self) -> bool {
        self.value == other.value
    }
}

impl<T: Eq> Eq for NdrPtr<T> {}

#[cfg(test)]
mod tests {
    use super::super::*;

    #[test]
    fn null_and_non_null() {
        let null = NdrPtr::<u32>::from(None);
        let some = NdrPtr::from(0xdeadbeefu32);
        let cases: [(&NdrPtr<u32>, NdrSyntax, &[u8]); 4] = [
            (&null, NdrSyntax::Ndr20, &[0, 0, 0, 0]),
            (&null, NdrSyntax::Ndr64, &[0, 0, 0, 0, 0, 0, 0, 0]),
            (
                &some,
                NdrSyntax::Ndr20,
                &[0, 0, 2, 0, 0xef, 0xbe, 0xad, 0xde],
            ),
            (
                &some,
                NdrSyntax::Ndr64,
                &[0, 0, 2, 0, 0, 0, 0, 0, 0xef, 0xbe, 0xad, 0xde],
            ),
        ];
        for (value, syntax, bytes) in cases {
            assert_eq!(to_bytes(value, syntax).unwrap(), bytes, "{syntax:?}");
            assert_eq!(&from_bytes::<NdrPtr<u32>>(bytes, syntax).unwrap(), value);
        }
    }

    /// A pointer read inline only is not null: reading it before its
    /// pointee would be a bug in the caller.
    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "before read_deferred")]
    fn pending_pointer_access_panics() {
        let data = [0, 0, 2, 0, 7, 0, 0, 0];
        let mut r = NdrReader::<format::Ndr20>::new(&data);
        let ptr = NdrPtr::<u32>::read_inline(&mut r).unwrap();
        let _ = ptr.is_some();
    }

    #[test]
    fn ndr20_referents_count_up_by_four() {
        let mut w = NdrWriter::<format::Ndr20>::new();
        w.write_referent(true).unwrap();
        w.write_referent(false).unwrap();
        w.write_referent(true).unwrap();
        assert_eq!(w.into_inner(), [0, 0, 2, 0, 0, 0, 0, 0, 4, 0, 2, 0]);
    }
}
