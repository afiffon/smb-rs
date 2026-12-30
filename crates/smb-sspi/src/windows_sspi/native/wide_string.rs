use sspi::ErrorKind;
use zeroize::Zeroizing;

use crate::{Error, Result};

/// A NUL-terminated UTF-16 string that is erased when dropped, since it may be a password.
pub(in crate::windows_sspi) struct WideString(Zeroizing<Vec<u16>>);

impl WideString {
    pub fn new(value: &str) -> Self {
        // Reserved up front, so that growing doesn't leave copies behind.
        let mut wide = Zeroizing::new(Vec::with_capacity(value.len() + 1));
        wide.extend(value.encode_utf16());
        wide.push(0);
        Self(wide)
    }

    /// Valid as long as `self`, and only for reading.
    pub(super) fn as_ptr(&self) -> *const u16 {
        self.0.as_ptr()
    }

    /// The pointer and length, without the terminator, for a structure that only reads it.
    pub(super) fn as_raw_parts(&self) -> Result<(*mut u16, u32)> {
        let len = u32::try_from(self.0.len() - 1)
            .map_err(|_| Error::sspi(ErrorKind::InvalidParameter, "A credential is too long"))?;
        Ok((self.as_ptr().cast_mut(), len))
    }
}
