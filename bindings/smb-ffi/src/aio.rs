//! Async versions of `Client` and `File`, for Python's asyncio.
//!
//! Every operation runs as its own task (see [`run`]), so cancelling a call
//! stops the wait, not the operation: a cancelled write may still happen.

use std::sync::Arc;

use crate::{
    client::{ClientOptions, ClientSlot, DirEntry, FileStat, OpenMode},
    error::Result,
    file::{FileCore, FileSlot},
    runtime::run,
};

/// The async version of `Client`. Paths are UNC paths.
///
/// Cancelling a call stops waiting for it, but the operation still completes.
#[derive(uniffi::Object)]
pub struct AsyncClient(ClientSlot);

#[uniffi::export]
impl AsyncClient {
    #[uniffi::constructor]
    pub fn new(options: ClientOptions) -> Arc<Self> {
        Arc::new(Self(ClientSlot::new(options)))
    }

    /// Connects to the share in `path` with a user name and password.
    pub async fn connect_share(&self, path: String, user: String, password: String) -> Result<()> {
        let core = self.0.get().clone();
        run(async move { core.connect_share(path, user, password).await }).await
    }

    /// Lists the share names on a server.
    pub async fn list_shares(
        &self,
        server: String,
        user: String,
        password: String,
    ) -> Result<Vec<String>> {
        let core = self.0.get().clone();
        run(async move { core.list_shares(server, user, password).await }).await
    }

    /// Opens a file. The share must be connected.
    pub async fn open(&self, path: String, mode: OpenMode) -> Result<Arc<AsyncFile>> {
        let core = self.0.get().clone();
        run(async move { Ok(AsyncFile::new(core.open(path, mode).await?)) }).await
    }

    /// Lists a directory, without `.` and `..`.
    pub async fn list_dir(&self, path: String) -> Result<Vec<DirEntry>> {
        let core = self.0.get().clone();
        run(async move { core.list_dir(path).await }).await
    }

    pub async fn stat(&self, path: String) -> Result<FileStat> {
        let core = self.0.get().clone();
        run(async move { core.stat(path).await }).await
    }

    pub async fn create_dir(&self, path: String) -> Result<()> {
        let core = self.0.get().clone();
        run(async move { core.create_dir(path).await }).await
    }

    /// Deletes a file or an empty directory.
    pub async fn delete_path(&self, path: String) -> Result<()> {
        let core = self.0.get().clone();
        run(async move { core.delete_path(path).await }).await
    }

    /// Disconnects everything. Files opened from this client stop working.
    pub async fn close(&self) -> Result<()> {
        let core = self.0.get().clone();
        run(async move { core.close().await }).await
    }
}

/// The async version of `File`. Calls may overlap.
///
/// Cancelling a call stops waiting for it, but the operation still completes.
#[derive(uniffi::Object)]
pub struct AsyncFile(FileSlot);

impl AsyncFile {
    fn new(core: FileCore) -> Arc<Self> {
        Arc::new(Self(FileSlot::new(core)))
    }
}

#[uniffi::export]
impl AsyncFile {
    /// Reads up to `length` bytes at `offset`. Shorter only at end of file.
    pub async fn read_at(&self, offset: u64, length: u32) -> Result<Vec<u8>> {
        let core = self.0.get()?;
        run(async move { core.read_at(offset, length).await }).await
    }

    /// Writes all of `data` at `offset`. A cancelled write may still happen.
    // Owned: UniFFI can't borrow a foreign buffer in an async function.
    pub async fn write_at(&self, offset: u64, data: Vec<u8>) -> Result<()> {
        let core = self.0.get()?;
        run(async move { core.write_at(offset, &data).await }).await
    }

    /// The current size, asked from the server.
    pub async fn size(&self) -> Result<u64> {
        let core = self.0.get()?;
        run(async move { core.size().await }).await
    }

    /// Asks the server to write cached data to disk.
    pub async fn flush(&self) -> Result<()> {
        let core = self.0.get()?;
        run(async move { core.flush().await }).await
    }

    /// Closes the file. Closing twice is fine.
    pub async fn close(&self) -> Result<()> {
        let Some(core) = self.0.take() else {
            return Ok(());
        };
        run(async move { core.close().await }).await
    }
}
