use std::ffi::c_void;

use windows::Win32::Security::Authentication::Identity::FreeContextBuffer;

/// Memory that SSPI allocated, or null.
pub(super) struct SspiBuffer(*mut c_void);

impl SspiBuffer {
    /// # Safety
    ///
    /// `memory` must be null, or allocated by SSPI and not freed by anything else.
    pub(super) unsafe fn new<T>(memory: *mut T) -> Self {
        Self(memory.cast())
    }

    /// The content, or an empty slice if there is none.
    ///
    /// # Safety
    ///
    /// SSPI must have written `len` bytes there, unless it is null.
    pub(super) unsafe fn as_slice(&self, len: u32) -> &[u8] {
        if self.0.is_null() {
            return &[];
        }
        // SAFETY: the caller guarantees the length, and `self` keeps the memory.
        unsafe { std::slice::from_raw_parts(self.0.cast::<u8>().cast_const(), len as usize) }
    }
}

impl Drop for SspiBuffer {
    fn drop(&mut self) {
        if self.0.is_null() {
            return;
        }
        // SAFETY: allocated by SSPI, and freed once.
        if let Err(e) = unsafe { FreeContextBuffer(self.0) } {
            log::debug!("Failed to free an SSPI buffer: {e}");
        }
    }
}
