use std::sync::{Arc, Mutex};

use smb::{FileStandardInformation, ReadAt};

use crate::{
    error::{Result, SmbError},
    runtime::{block_on, drop_in_runtime},
};

/// An open remote file. All methods may be called from several threads at once.
///
/// Call `close` to see close errors; a file that is only dropped is closed in
/// the background.
#[derive(uniffi::Object)]
pub struct File {
    // Taken by `close` and `Drop`. The lock is held only to clone the `Arc`,
    // so it does not serialize I/O.
    inner: Mutex<Option<Arc<smb::File>>>,
    max_read: usize,
    max_write: usize,
}

impl File {
    pub(crate) fn new(inner: smb::File, max_read: usize, max_write: usize) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(Some(Arc::new(inner))),
            max_read,
            max_write,
        })
    }

    fn slot(&self) -> std::sync::MutexGuard<'_, Option<Arc<smb::File>>> {
        // The lock guards only clone/take, which can't leave it half-changed.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Runs `f` with the open file, dropping our reference inside the runtime:
    /// it may be the last one if another thread closes the file meanwhile.
    fn with<R>(&self, f: impl FnOnce(&smb::File) -> Result<R>) -> Result<R> {
        let file = self
            .slot()
            .clone()
            .ok_or_else(|| SmbError::invalid("the file is closed"))?;
        let result = f(&file);
        drop_in_runtime(file);
        result
    }
}

#[uniffi::export]
impl File {
    /// Reads up to `length` bytes at `offset`. Shorter only at end of file.
    pub fn read_at(&self, offset: u64, length: u32) -> Result<Vec<u8>> {
        self.with(|file| {
            block_on(async {
                let mut data = vec![0; length as usize];
                let mut done = 0;
                while done < data.len() {
                    let end = data.len().min(done + self.max_read);
                    let position = offset
                        .checked_add(done as u64)
                        .ok_or_else(|| SmbError::invalid("offset + length is too large"))?;
                    let read = file.read_at(&mut data[done..end], position).await?;
                    if read == 0 {
                        break;
                    }
                    done += read;
                }
                data.truncate(done);
                Ok(data)
            })
        })
    }

    /// Writes all of `data` at `offset`.
    // `&[u8]` borrows the caller's buffer; `Vec<u8>` would be copied across.
    pub fn write_at(&self, offset: u64, data: &[u8]) -> Result<()> {
        self.with(|file| {
            block_on(async {
                let mut done = 0;
                while done < data.len() {
                    let end = data.len().min(done + self.max_write);
                    let position = offset
                        .checked_add(done as u64)
                        .ok_or_else(|| SmbError::invalid("offset + length is too large"))?;
                    // write_block, not write_at: it keeps the io::Error kind.
                    let written = file.write_block(&data[done..end], position, None).await?;
                    if written == 0 {
                        return Err(std::io::Error::from(std::io::ErrorKind::WriteZero).into());
                    }
                    done += written;
                }
                Ok(())
            })
        })
    }

    /// The current size, asked from the server.
    pub fn size(&self) -> Result<u64> {
        self.with(|file| {
            let info: FileStandardInformation = block_on(file.query_info())?;
            Ok(info.end_of_file)
        })
    }

    /// Asks the server to write cached data to disk.
    pub fn flush(&self) -> Result<()> {
        self.with(|file| Ok(block_on(file.flush())?))
    }

    /// Closes the file. Closing twice is fine.
    pub fn close(&self) -> Result<()> {
        let Some(file) = self.slot().take() else {
            return Ok(());
        };
        let result = block_on(file.close());
        drop_in_runtime(file);
        Ok(result?)
    }
}

impl Drop for File {
    fn drop(&mut self) {
        if let Some(file) = self.slot().take() {
            drop_in_runtime(file);
        }
    }
}
