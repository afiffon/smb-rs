use std::sync::{Arc, Mutex};

use smb::{FileStandardInformation, ReadAt};

use crate::{
    error::{Result, SmbError},
    runtime::{block_on, drop_in_runtime},
};

/// The operations, shared by the blocking [`File`] and the asyncio `AsyncFile`.
pub(crate) struct FileCore {
    file: smb::File,
    max_read: usize,
    max_write: usize,
}

impl FileCore {
    pub(crate) fn new(file: smb::File, max_read: usize, max_write: usize) -> Self {
        Self {
            file,
            max_read,
            max_write,
        }
    }

    pub(crate) async fn read_at(&self, offset: u64, length: u32) -> Result<Vec<u8>> {
        let mut data = vec![0; length as usize];
        let mut done = 0;
        while done < data.len() {
            let end = data.len().min(done + self.max_read);
            let read = self
                .file
                .read_at(&mut data[done..end], position(offset, done)?)
                .await?;
            if read == 0 {
                break;
            }
            done += read;
        }
        data.truncate(done);
        Ok(data)
    }

    pub(crate) async fn write_at(&self, offset: u64, data: &[u8]) -> Result<()> {
        let mut done = 0;
        while done < data.len() {
            let end = data.len().min(done + self.max_write);
            // write_block, not write_at: it keeps the io::Error kind.
            let written = self
                .file
                .write_block(&data[done..end], position(offset, done)?, None)
                .await?;
            if written == 0 {
                return Err(std::io::Error::from(std::io::ErrorKind::WriteZero).into());
            }
            done += written;
        }
        Ok(())
    }

    pub(crate) async fn size(&self) -> Result<u64> {
        let info: FileStandardInformation = self.file.query_info().await?;
        Ok(info.end_of_file)
    }

    pub(crate) async fn flush(&self) -> Result<()> {
        Ok(self.file.flush().await?)
    }

    pub(crate) async fn close(&self) -> Result<()> {
        Ok(self.file.close().await?)
    }
}

fn position(offset: u64, done: usize) -> Result<u64> {
    offset
        .checked_add(done as u64)
        .ok_or_else(|| SmbError::invalid("offset + length is too large"))
}

/// Holds an open file until `close` or drop, and drops it inside the runtime.
pub(crate) struct FileSlot(Mutex<Option<Arc<FileCore>>>);

impl FileSlot {
    pub(crate) fn new(core: FileCore) -> Self {
        Self(Mutex::new(Some(Arc::new(core))))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Arc<FileCore>>> {
        // The lock guards only clone/take, which can't leave it half-changed.
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The open file. Held only to clone the `Arc`, so I/O is not serialized.
    pub(crate) fn get(&self) -> Result<Arc<FileCore>> {
        self.lock()
            .clone()
            .ok_or_else(|| SmbError::invalid("the file is closed"))
    }

    /// Takes the file for closing; `None` if it is already closed.
    pub(crate) fn take(&self) -> Option<Arc<FileCore>> {
        self.lock().take()
    }
}

impl Drop for FileSlot {
    fn drop(&mut self) {
        drop_in_runtime(self.take());
    }
}

/// An open remote file. All methods may be called from several threads at once.
///
/// Call `close` to see close errors; a file that is only dropped is closed in
/// the background.
#[derive(uniffi::Object)]
pub struct File(FileSlot);

impl File {
    pub(crate) fn new(core: FileCore) -> Arc<Self> {
        Arc::new(Self(FileSlot::new(core)))
    }

    /// Runs `f` with the open file, dropping our reference inside the runtime:
    /// it may be the last one if another thread closes the file meanwhile.
    fn with<R>(&self, f: impl FnOnce(&FileCore) -> Result<R>) -> Result<R> {
        let core = self.0.get()?;
        let result = f(&core);
        drop_in_runtime(core);
        result
    }
}

#[uniffi::export]
impl File {
    /// Reads up to `length` bytes at `offset`. Shorter only at end of file.
    pub fn read_at(&self, offset: u64, length: u32) -> Result<Vec<u8>> {
        self.with(|core| block_on(core.read_at(offset, length)))
    }

    /// Writes all of `data` at `offset`.
    // `&[u8]` borrows the caller's buffer; `Vec<u8>` would be copied across.
    pub fn write_at(&self, offset: u64, data: &[u8]) -> Result<()> {
        self.with(|core| block_on(core.write_at(offset, data)))
    }

    /// The current size, asked from the server.
    pub fn size(&self) -> Result<u64> {
        self.with(|core| block_on(core.size()))
    }

    /// Asks the server to write cached data to disk.
    pub fn flush(&self) -> Result<()> {
        self.with(|core| block_on(core.flush()))
    }

    /// Closes the file. Closing twice is fine.
    pub fn close(&self) -> Result<()> {
        let Some(core) = self.0.take() else {
            return Ok(());
        };
        let result = block_on(core.close());
        drop_in_runtime(core);
        result
    }
}
