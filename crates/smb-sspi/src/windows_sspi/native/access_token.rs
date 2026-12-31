use windows::{
    Win32::{
        Foundation::{CloseHandle, ERROR_NO_TOKEN, HANDLE, LUID},
        Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_STATISTICS, TokenStatistics},
        System::Threading::{
            GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
        },
    },
    core::HRESULT,
};

use crate::{Error, Result};

/// An access token that is open for queries.
pub(in crate::windows_sspi) struct AccessToken(HANDLE);

impl AccessToken {
    /// The token of the client that the calling thread impersonates, or else the process's.
    pub fn current() -> Result<Self> {
        let mut token = HANDLE::default();
        // SAFETY: the pseudo-handle is always valid, and `token` outlives the call.
        match unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token) } {
            Err(e) if e.code() == HRESULT::from_win32(ERROR_NO_TOKEN.0) => {
                // SAFETY: as above.
                unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
                    .map_err(|e| Error::windows("OpenProcessToken", e))?;
            }
            result => result.map_err(|e| Error::windows("OpenThreadToken", e))?,
        }
        Ok(Self(token))
    }

    /// The LUID of its logon session.
    pub fn logon_session(&self) -> Result<u64> {
        let mut statistics = TOKEN_STATISTICS::default();
        let mut written = 0;
        // SAFETY: the token is open, and the buffer is the documented type of TokenStatistics,
        // with its size.
        unsafe {
            GetTokenInformation(
                self.0,
                TokenStatistics,
                Some((&raw mut statistics).cast()),
                size_of::<TOKEN_STATISTICS>() as u32,
                &mut written,
            )
        }
        .map_err(|e| Error::windows("GetTokenInformation", e))?;
        let LUID { LowPart, HighPart } = statistics.AuthenticationId;
        Ok((u64::from(HighPart as u32) << 32) | u64::from(LowPart))
    }
}

impl Drop for AccessToken {
    fn drop(&mut self) {
        // SAFETY: opened by `current`, and closed once.
        if let Err(e) = unsafe { CloseHandle(self.0) } {
            log::debug!("Failed to close an access token: {e}");
        }
    }
}
