use maybe_async::*;

/// This trait describes an object that can perform read operations at a specific offset,
/// optionally using a specific channel ID.
///
/// It has a single method, [`ReadAtChannel::read_at_channel`], which takes a mutable buffer,
/// an offset, and an optional channel ID, and returns the number of bytes read.
///
/// Every structure that implements this trait, also implements the [`ReadAt`] trait, being
/// a subset of it. The [`ReadAt::read_at`] method is equivalent to calling
/// [`ReadAtChannel::read_at_channel`] with `channel` set to `None`.
pub trait ReadAtChannel {
    #[cfg(feature = "async")]
    fn read_at_channel(
        &self,
        buf: &mut [u8],
        offset: u64,
        channel: Option<u32>,
    ) -> impl std::future::Future<Output = crate::Result<usize>> + std::marker::Send;
    #[cfg(not(feature = "async"))]
    fn read_at_channel(
        &self,
        buf: &mut [u8],
        offset: u64,
        channel: Option<u32>,
    ) -> crate::Result<usize>;
}

/// This trait describes an object that can perform read operations at a specific offset.
///
/// See [`ReadAtChannel`] for an extended version of this trait, that supports
/// specifying a channel ID for the read operation.
pub trait ReadAt {
    #[cfg(feature = "async")]
    fn read_at(
        &self,
        buf: &mut [u8],
        offset: u64,
    ) -> impl std::future::Future<Output = crate::Result<usize>> + std::marker::Send;
    #[cfg(not(feature = "async"))]
    fn read_at(&self, buf: &mut [u8], offset: u64) -> crate::Result<usize>;
}

impl<T: ReadAtChannel + ?Sized> ReadAt for T {
    #[cfg(feature = "async")]
    fn read_at(
        &self,
        buf: &mut [u8],
        offset: u64,
    ) -> impl std::future::Future<Output = crate::Result<usize>> + std::marker::Send {
        self.read_at_channel(buf, offset, None)
    }
    #[cfg(not(feature = "async"))]
    fn read_at(&self, buf: &mut [u8], offset: u64) -> crate::Result<usize> {
        self.read_at_channel(buf, offset, None)
    }
}

/// This trait describes an object that can perform write operations at a specific offset,
/// optionally using a specific channel ID.
///
/// It has a single method, [`WriteAtChannel::write_at_channel`], which takes a buffer,
/// an offset, and an optional channel ID, and returns the number of bytes written.
///
/// Every structure that implements this trait, also implements the [`WriteAt`] trait, being
/// a subset of it. The [`WriteAt::write_at`] method is equivalent to calling
/// [`WriteAtChannel::write_at_channel`] with `channel` set to `None`.
pub trait WriteAtChannel {
    #[cfg(feature = "async")]
    fn write_at_channel(
        &self,
        buf: &[u8],
        offset: u64,
        channel: Option<u32>,
    ) -> impl std::future::Future<Output = crate::Result<usize>> + std::marker::Send;

    #[cfg(not(feature = "async"))]
    fn write_at_channel(
        &self,
        buf: &[u8],
        offset: u64,
        channel: Option<u32>,
    ) -> crate::Result<usize>;
}

/// This trait describes an object that can perform write operations at a specific offset.
///
/// See [`WriteAtChannel`] for an extended version of this trait, that supports
/// specifying a channel ID for the write operation.
pub trait WriteAt {
    #[cfg(feature = "async")]
    fn write_at(
        &self,
        buf: &[u8],
        offset: u64,
    ) -> impl std::future::Future<Output = crate::Result<usize>> + std::marker::Send;

    #[cfg(not(feature = "async"))]
    fn write_at(&self, buf: &[u8], offset: u64) -> crate::Result<usize>;
}

impl<T: WriteAtChannel + ?Sized> WriteAt for T {
    #[cfg(feature = "async")]
    fn write_at(
        &self,
        buf: &[u8],
        offset: u64,
    ) -> impl std::future::Future<Output = crate::Result<usize>> + std::marker::Send {
        self.write_at_channel(buf, offset, None)
    }

    #[cfg(not(feature = "async"))]
    fn write_at(&self, buf: &[u8], offset: u64) -> crate::Result<usize> {
        self.write_at_channel(buf, offset, None)
    }
}

#[maybe_async(AFIT)]
#[allow(async_fn_in_trait)]
pub trait GetLen {
    async fn get_len(&self) -> crate::Result<u64>;
}

#[maybe_async(AFIT)]
#[allow(async_fn_in_trait)]
pub trait SetLen {
    async fn set_len(&self, len: u64) -> crate::Result<()>;
}

#[cfg(feature = "std-fs-impls")]
mod impls {
    use super::*;
    use crate::sync_helpers::*;

    #[cfg(not(feature = "async"))]
    use std::{
        fs::File,
        io::{Read, Seek, Write},
    };
    #[cfg(feature = "async")]
    use tokio::{
        fs::File,
        io::{AsyncRead, AsyncReadExt, AsyncSeek, AsyncSeekExt, AsyncWrite, AsyncWriteExt},
    };

    #[cfg(feature = "async")]
    pub trait ReadSeek: AsyncRead + AsyncSeek + Unpin {}
    #[cfg(not(feature = "async"))]
    pub trait ReadSeek: Read + Seek {}
    impl ReadSeek for File {}
    impl<F: ReadSeek + Send> ReadAtChannel for Mutex<F> {
        #[maybe_async]
        async fn read_at_channel(
            &self,
            buf: &mut [u8],
            offset: u64,
            _channel: Option<u32>,
        ) -> crate::Result<usize> {
            let mut reader = self
                .lock()
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            reader.seek(std::io::SeekFrom::Start(offset)).await?;
            Ok(reader.read(buf).await?)
        }
    }

    #[cfg(feature = "async")]
    pub trait WriteSeek: AsyncWrite + AsyncSeek + Unpin {}
    #[cfg(not(feature = "async"))]
    pub trait WriteSeek: Write + Seek {}
    impl WriteSeek for File {}
    impl<F: WriteSeek + Send> WriteAtChannel for Mutex<F> {
        #[maybe_async]
        async fn write_at_channel(
            &self,
            buf: &[u8],
            offset: u64,
            _channel: Option<u32>,
        ) -> crate::Result<usize> {
            let mut writer = self
                .lock()
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            writer.seek(std::io::SeekFrom::Start(offset)).await?;
            writer.write_all(buf).await?;
            writer.flush().await?;
            Ok(buf.len())
        }
    }

    impl GetLen for Mutex<File> {
        #[maybe_async]
        async fn get_len(&self) -> crate::Result<u64> {
            let file = self
                .lock()
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            Ok(file.metadata().await?.len())
        }
    }

    impl SetLen for Mutex<File> {
        #[maybe_async]
        async fn set_len(&self, len: u64) -> crate::Result<()> {
            let file = self
                .lock()
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            Ok(File::set_len(&file, len).await?)
        }
    }
}

#[cfg(feature = "std-fs-impls")]
pub use impls::*;

/// A local file for [`block_copy`] and the other copy functions, read and
/// written with positional I/O (`pread`/`pwrite` on Unix,
/// `seek_read`/`seek_write` on Windows).
///
/// Unlike the `Mutex<File>` implementations, concurrent copy jobs don't
/// wait on a lock or a seek, and nothing is buffered, so each write's result
/// is final. In `async` builds each call runs on tokio's blocking pool.
#[cfg(all(feature = "std-fs-impls", any(unix, windows)))]
#[derive(Debug, Clone)]
pub struct LocalFile(std::sync::Arc<std::fs::File>);

#[cfg(all(feature = "std-fs-impls", any(unix, windows)))]
mod local_file {
    use super::*;
    use std::fs::File;
    #[cfg(unix)]
    use std::os::unix::fs::FileExt;
    #[cfg(windows)]
    use std::os::windows::fs::FileExt;

    impl LocalFile {
        pub fn new(file: File) -> Self {
            Self(std::sync::Arc::new(file))
        }

        /// Runs `op` on the file: on tokio's blocking pool in `async` builds,
        /// in place otherwise.
        #[cfg(feature = "async")]
        async fn run<R: Send + 'static>(
            &self,
            op: impl FnOnce(&File) -> std::io::Result<R> + Send + 'static,
        ) -> crate::Result<R> {
            let file = self.0.clone();
            Ok(tokio::task::spawn_blocking(move || op(&file))
                .await
                .map_err(std::io::Error::other)??)
        }

        #[cfg(not(feature = "async"))]
        fn run<R>(&self, op: impl FnOnce(&File) -> std::io::Result<R>) -> crate::Result<R> {
            Ok(op(&self.0)?)
        }
    }

    impl From<File> for LocalFile {
        fn from(file: File) -> Self {
            Self::new(file)
        }
    }

    fn read_at(file: &File, buf: &mut [u8], offset: u64) -> std::io::Result<usize> {
        #[cfg(unix)]
        return file.read_at(buf, offset);
        #[cfg(windows)]
        return file.seek_read(buf, offset);
    }

    fn write_at(file: &File, buf: &[u8], offset: u64) -> std::io::Result<usize> {
        #[cfg(unix)]
        return file.write_at(buf, offset);
        #[cfg(windows)]
        return file.seek_write(buf, offset);
    }

    impl ReadAtChannel for LocalFile {
        #[cfg(feature = "async")]
        async fn read_at_channel(
            &self,
            buf: &mut [u8],
            offset: u64,
            _channel: Option<u32>,
        ) -> crate::Result<usize> {
            // The blocking pool needs an owned buffer.
            let len = buf.len();
            let (data, read) = self
                .run(move |file| {
                    let mut data = vec![0; len];
                    let read = read_at(file, &mut data, offset)?;
                    Ok((data, read))
                })
                .await?;
            buf[..read].copy_from_slice(&data[..read]);
            Ok(read)
        }

        #[cfg(not(feature = "async"))]
        fn read_at_channel(
            &self,
            buf: &mut [u8],
            offset: u64,
            _channel: Option<u32>,
        ) -> crate::Result<usize> {
            self.run(|file| read_at(file, buf, offset))
        }
    }

    impl WriteAtChannel for LocalFile {
        #[cfg(feature = "async")]
        async fn write_at_channel(
            &self,
            buf: &[u8],
            offset: u64,
            _channel: Option<u32>,
        ) -> crate::Result<usize> {
            // The blocking pool needs an owned buffer.
            let data = buf.to_vec();
            self.run(move |file| write_at(file, &data, offset)).await
        }

        #[cfg(not(feature = "async"))]
        fn write_at_channel(
            &self,
            buf: &[u8],
            offset: u64,
            _channel: Option<u32>,
        ) -> crate::Result<usize> {
            self.run(|file| write_at(file, buf, offset))
        }
    }

    impl GetLen for LocalFile {
        #[maybe_async]
        async fn get_len(&self) -> crate::Result<u64> {
            self.run(|file| Ok(file.metadata()?.len())).await
        }
    }

    impl SetLen for LocalFile {
        #[maybe_async]
        async fn set_len(&self, len: u64) -> crate::Result<()> {
            self.run(move |file| file.set_len(len)).await
        }
    }
}

/// Fills `buf` from `offset`, reading again after a short read.
///
/// A read of zero bytes before `buf` is full is an unexpected EOF, and a read
/// that reports more than it was asked for is [`crate::Error::InvalidReadCount`].
#[maybe_async]
async fn _read_exact_at<F: ReadAtChannel + ?Sized>(
    from: &F,
    buf: &mut [u8],
    offset: u64,
    channel: Option<u32>,
) -> crate::Result<()> {
    let mut done = 0;
    while done < buf.len() {
        let requested = buf.len() - done;
        let read = from
            .read_at_channel(&mut buf[done..], offset + done as u64, channel)
            .await?;
        if read > requested {
            return Err(crate::Error::InvalidReadCount { read, requested });
        }
        if read == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "Source reached EOF before the planned copy length",
            )
            .into());
        }
        done += read;
    }
    Ok(())
}

/// Writes all of `buf` at `offset`, writing again after a short write.
///
/// A write of zero bytes is an error, as in [`std::io::Write::write_all`], and a
/// write that reports more than it was given is [`crate::Error::InvalidWriteCount`].
#[maybe_async]
async fn _write_all_at<T: WriteAtChannel + ?Sized>(
    to: &T,
    buf: &[u8],
    offset: u64,
    channel: Option<u32>,
) -> crate::Result<()> {
    let mut done = 0;
    while done < buf.len() {
        let requested = buf.len() - done;
        let written = to
            .write_at_channel(&buf[done..], offset + done as u64, channel)
            .await?;
        if written > requested {
            return Err(crate::Error::InvalidWriteCount {
                written: u32::try_from(written).unwrap_or(u32::MAX),
                requested,
            });
        }
        if written == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "Destination wrote zero bytes",
            )
            .into());
        }
        done += written;
    }
    Ok(())
}

#[cfg(not(feature = "single_threaded"))]
mod copy {
    use super::*;

    use std::{
        collections::HashMap,
        sync::{Arc, atomic::AtomicU64},
    };

    #[derive(Debug)]
    pub struct CopyState {
        current_block: AtomicU64,

        last_block: u64,
        total_size: u64,

        max_chunk_size: u64,
        channel_jobs: HashMap<Option<u32>, usize>,
    }

    impl CopyState {
        /// Returns the total size of the file being copied (in bytes).
        pub fn total_size(&self) -> u64 {
            self.total_size
        }

        /// Returns the number of bytes copied so far.
        pub fn bytes_copied(&self) -> u64 {
            let current_block = self.current_block.load(std::sync::atomic::Ordering::SeqCst);
            if current_block > self.last_block {
                self.total_size
            } else {
                current_block * self.max_chunk_size
            }
        }

        /// Returns the progress of the copy operation as a value between 0.0 and 1.0.
        pub fn progress(&self) -> f64 {
            if self.total_size == 0 {
                1.0
            } else {
                self.bytes_copied() as f64 / self.total_size as f64
            }
        }

        /// Returns the number of parallel jobs being used for the copy operation.
        pub fn num_total_jobs(&self) -> usize {
            self.channel_jobs.values().sum()
        }
    }

    /// Generic block copy function.
    ///
    /// # Parameters
    /// - `from`: The source to read from. Must implement `ReadAtChannel` and `GetLen`.
    /// - `to`: The destination to write to. Must implement `WriteAtChannel` and `SetLen`.
    /// - `jobs`: The number of parallel jobs to use. If 0, a default value will be used.
    ///
    /// # Returns
    /// - `Ok(())` if the copy was successful.
    /// - `Err(crate::Error)` if an error occurred.
    ///
    /// # Notes
    /// - To report progress, use the [`prepare_parallel_copy`] function to get a `CopyState`, and then
    ///   use that to report progress while the copy is running.
    /// - This function performs operations against the default chanel of the connection.
    ///   To specify the number of jobs per channel, use the [`block_copy_channel`] function instead.
    #[maybe_async]
    pub async fn block_copy<
        F: ReadAtChannel + GetLen + Send + Sync + 'static,
        T: WriteAtChannel + SetLen + Send + Sync + 'static,
    >(
        from: F,
        to: T,
        jobs: usize,
    ) -> crate::Result<()> {
        let copy_state = prepare_parallel_copy(&from, &to, HashMap::from([(None, jobs)])).await?;

        log::debug!("Starting parallel copy: {copy_state:?}",);
        start_parallel_copy(from, to, Arc::new(copy_state)).await?;

        Ok(())
    }

    /// Generic block copy function with channel support.
    ///
    /// # Parameters
    /// - `from`: The source to read from. Must implement `ReadAtChannel` and `GetLen`.
    /// - `to`: The destination to write to. Must implement `WriteAtChannel` and `SetLen`.
    /// - `channel_jobs`: A map of channel IDs to the number of jobs to use for each channel.
    ///
    /// # Returns
    /// - `Ok(())` if the copy was successful.
    /// - `Err(crate::Error)` if an error occurred.
    ///
    /// # Notes
    /// - To report progress, use the [`prepare_parallel_copy`] function to get a `CopyState`, and then
    ///   use that to report progress while the copy is running.
    #[maybe_async]
    pub async fn block_copy_channel<
        F: ReadAtChannel + GetLen + Send + Sync + 'static,
        T: WriteAtChannel + SetLen + Send + Sync + 'static,
    >(
        from: F,
        to: T,
        channel_jobs: &HashMap<u32, usize>,
    ) -> crate::Result<()> {
        let channel_jobs = channel_jobs
            .iter()
            .map(|(&k, &v)| (Some(k), v))
            .collect::<HashMap<_, _>>();

        let copy_state = prepare_parallel_copy(&from, &to, channel_jobs).await?;

        log::debug!("Starting parallel copy: {copy_state:?}",);
        start_parallel_copy(from, to, Arc::new(copy_state)).await?;

        Ok(())
    }

    /// Returns a CopyState that can be used to start a parallel copy.
    ///
    /// pass the return value to start_parallel_copy to start the copy.
    ///
    /// this is mostly useful for cases that require an additional interaction with the
    /// state, beyond the copy workers themselves - for example, reporting progress.
    /// if you don't need that, just use the [`block_copy`] or [`block_copy_channel`] functions.
    ///
    /// # Parameters
    /// - `from`: The source to read from. Must implement `ReadAtChannel` and `GetLen`.
    /// - `to`: The destination to write to. Must implement `WriteAtChannel` and `SetLen`.
    /// - `channel_jobs`: A map of channel IDs to the number of jobs to use for each channel.
    ///   Use `None` as the key for the default channel. The total number of jobs will be the sum of all values in the map.
    ///   If the map is empty, a default value will be used. Setting both None and Some values is allowed, and the default channel
    ///   will use the total number of jobs specified for it. If any channel is specified with 0 jobs, it will use the default number of jobs.
    #[maybe_async]
    pub async fn prepare_parallel_copy<
        F: ReadAtChannel + GetLen + Send + Sync + 'static,
        T: WriteAtChannel + SetLen + Send + Sync + 'static,
    >(
        from: &F,
        to: &T,
        mut channel_jobs: HashMap<Option<u32>, usize>,
    ) -> crate::Result<CopyState> {
        const AUTO_JOB_INDICATOR: usize = 0;
        if channel_jobs.is_empty() {
            channel_jobs.insert(None, AUTO_JOB_INDICATOR); // default
        }

        const MAX_JOBS_PER_CHANNEL: usize = 128;
        const AUTO_JOBS: usize = 16;
        for (&channel, jobs) in channel_jobs.iter_mut() {
            if *jobs > MAX_JOBS_PER_CHANNEL {
                return Err(crate::Error::InvalidArgument(format!(
                    "Number of jobs for channel {channel:?} exceeds maximum allowed (128)"
                )));
            }

            if *jobs == AUTO_JOB_INDICATOR {
                log::debug!("No jobs specified for channel {channel:?}, using default: 16",);
                *jobs = AUTO_JOBS;
            }
        }

        const MAX_TOTAL_JOBS: usize = 512;
        if channel_jobs.values().sum::<usize>() > MAX_TOTAL_JOBS {
            return Err(crate::Error::InvalidArgument(format!(
                "Total number of jobs exceeds maximum allowed ({MAX_TOTAL_JOBS})"
            )));
        }

        const CHUNK_SIZE: u64 = 2u64.pow(16);

        let file_length = from.get_len().await?;
        to.set_len(file_length).await?;

        if file_length == 0 {
            log::debug!("Source file is empty, nothing to copy.");
            return Ok(CopyState {
                current_block: AtomicU64::new(0),
                last_block: 0,
                total_size: 0,
                max_chunk_size: CHUNK_SIZE,
                channel_jobs,
            });
        }

        Ok(CopyState {
            current_block: AtomicU64::new(0),
            last_block: file_length / CHUNK_SIZE,
            total_size: file_length,
            max_chunk_size: CHUNK_SIZE,
            channel_jobs,
        })
    }

    /// Starts a parallel copy using the provided [`CopyState`].
    ///
    /// See [`prepare_parallel_copy`] for more details.
    #[cfg(feature = "async")]
    pub async fn start_parallel_copy<
        F: ReadAtChannel + GetLen + Send + Sync + 'static,
        T: WriteAtChannel + SetLen + Send + Sync + 'static,
    >(
        from: F,
        to: T,
        state: Arc<CopyState>,
    ) -> crate::Result<()> {
        use tokio::task::JoinSet;

        to.set_len(from.get_len().await?).await?;

        let to = Arc::new(to);
        let from = Arc::new(from);

        let mut handles = JoinSet::new();
        for (&channel_id, &jobs) in state.channel_jobs.iter() {
            for task_id in 0..jobs {
                let from = from.clone();
                let to = to.clone();
                let state = state.clone();
                handles.spawn(async move {
                    block_copy_task(from, to, state, task_id, channel_id).await
                });
            }
        }

        // Check every task's result: a failed read or write must fail the copy.
        // Returning early drops the `JoinSet`, which aborts the remaining tasks.
        while let Some(result) = handles.join_next().await {
            result??;
        }
        Ok(())
    }

    /// Starts a parallel copy using the provided [`CopyState`].
    ///
    /// See [`prepare_parallel_copy`] for more details.
    #[cfg(feature = "multi_threaded")]
    pub fn start_parallel_copy<
        F: ReadAtChannel + GetLen + Send + Sync + 'static,
        T: WriteAtChannel + SetLen + Send + Sync + 'static,
    >(
        from: F,
        to: T,
        state: Arc<CopyState>,
    ) -> crate::Result<()> {
        let from = Arc::new(from);
        let to = Arc::new(to);

        let mut handles = Vec::new();
        for (&channel_id, &jobs) in state.channel_jobs.iter() {
            for task_id in 0..jobs {
                let from = from.clone();
                let to = to.clone();
                let state = state.clone();
                let handle = std::thread::spawn(move || {
                    block_copy_task(from.clone(), to, state, task_id, channel_id)
                });
                handles.push(handle);
            }
        }

        // Wait for every copy thread before returning, also when one failed or panicked.
        let results = crate::sync_helpers::join_all(
            crate::sync_helpers::ThreadGroupTag::CopyThreads,
            handles,
        )?;
        for result in results {
            result?;
        }

        Ok(())
    }

    #[maybe_async]
    async fn block_copy_task<
        F: ReadAtChannel + GetLen + Send + Sync,
        T: WriteAtChannel + SetLen + Send + Sync,
    >(
        from: Arc<F>,
        to: Arc<T>,
        state: Arc<CopyState>,
        task_id: usize,
        channel_id: Option<u32>,
    ) -> crate::Result<()> {
        log::debug!("Starting copy task {task_id} of channel {channel_id:?}",);

        let mut curr_chunk = vec![0u8; state.max_chunk_size as usize];

        loop {
            let current_block = state
                .current_block
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if current_block > state.last_block {
                break;
            }
            let chunk_size = if current_block == state.last_block {
                let last_block_leftover = state.total_size % state.max_chunk_size;
                if last_block_leftover == 0 {
                    break;
                }
                last_block_leftover
            } else {
                state.max_chunk_size
            } as usize;

            let offset = current_block * state.max_chunk_size;
            let chunk = &mut curr_chunk[..chunk_size];
            _read_exact_at(&*from, chunk, offset, channel_id).await?;
            _write_all_at(&*to, chunk, offset, channel_id).await?;
        }
        log::debug!("Copy task {task_id}@{channel_id:?} completed",);
        Ok(())
    }
}

#[cfg(feature = "single_threaded")]
mod copy {
    use super::*;

    /// Generic block copy function.
    pub fn block_copy<F: ReadAtChannel + GetLen, T: WriteAtChannel + SetLen>(
        from: F,
        to: T,
    ) -> crate::Result<()> {
        block_copy_progress(from, to, None)
    }

    /// Generic block copy function with progress callback.
    ///
    /// * `progress_callback` - A callback function that will be called with the number of bytes copied so far.
    ///
    /// # Note
    /// * A simpler method named [`block_copy`] is also available, which does not take a progress callback.
    pub fn block_copy_progress<F: ReadAtChannel + GetLen, T: WriteAtChannel + SetLen>(
        from: F,
        to: T,
        progress_callback: Option<&dyn Fn(u64)>,
    ) -> crate::Result<()> {
        block_copy_channel_progress(from, to, progress_callback, None)
    }

    /// Generic block copy function with progress callback and channel specification.
    ///
    /// * `channel` - The channel ID to use for the copy operation. If `None`, the default channel will be used.
    ///
    /// # Note
    /// * A simpler method named [`block_copy`] and [`block_copy_progress`] are also available,
    pub fn block_copy_channel_progress<F: ReadAtChannel + GetLen, T: WriteAtChannel + SetLen>(
        from: F,
        to: T,
        progress_callback: Option<&dyn Fn(u64)>,
        channel: Option<u32>,
    ) -> crate::Result<()> {
        let file_length = from.get_len()?;
        to.set_len(file_length)?;

        if file_length == 0 {
            log::debug!("Source file is empty, nothing to copy.");
            return Ok(());
        }

        let mut curr_chunk = vec![0u8; 2u64.pow(16) as usize];
        let mut offset = 0;

        while offset < file_length {
            let chunk_size = if offset + curr_chunk.len() as u64 > file_length {
                (file_length - offset) as usize
            } else {
                curr_chunk.len()
            };
            let chunk = &mut curr_chunk[..chunk_size];
            _read_exact_at(&from, chunk, offset, channel)?;
            _write_all_at(&to, chunk, offset, channel)?;
            offset += chunk_size as u64;
            if let Some(callback) = progress_callback {
                callback(offset);
            }
        }
        Ok(())
    }
}

pub use copy::*;

#[cfg(test)]
mod tests {
    // Not `super::*`: it brings in `maybe_async::test`, which clashes with `#[test]`.
    use super::{GetLen, ReadAtChannel, SetLen, WriteAtChannel, block_copy};
    use maybe_async::maybe_async;
    use std::sync::{Arc, Mutex};

    /// Two and a half chunks, so the copy has full chunks and a partial last one.
    const SOURCE_LEN: u64 = 5 * 2u64.pow(15);

    /// The source's content: each byte depends on its offset, so a gap or a
    /// shifted chunk shows in the copy.
    fn source_byte(offset: u64) -> u8 {
        (offset % 251) as u8
    }

    /// How a test source or sink misbehaves.
    #[derive(Clone, Copy, Default)]
    struct Faults {
        /// Report twice the buffer's length (breaks the trait's contract).
        over: bool,
        /// Handle at most half of the buffer per call (a legal short read or write).
        short: bool,
        /// Report zero bytes.
        zero: bool,
        /// Panic (source) or fail (sink) on every call.
        fail: bool,
    }

    impl Faults {
        /// The count a call on a `len`-byte buffer reports.
        fn count(&self, len: usize) -> usize {
            if self.over {
                len * 2
            } else if self.zero {
                0
            } else if self.short {
                len.div_ceil(2)
            } else {
                len
            }
        }
    }

    struct Source(Faults);

    impl ReadAtChannel for Source {
        #[maybe_async]
        async fn read_at_channel(
            &self,
            buf: &mut [u8],
            offset: u64,
            _channel: Option<u32>,
        ) -> crate::Result<usize> {
            assert!(!self.0.fail, "test source read panicked");
            let count = self.0.count(buf.len());
            let filled = count.min(buf.len());
            for (i, b) in buf[..filled].iter_mut().enumerate() {
                *b = source_byte(offset + i as u64);
            }
            Ok(count)
        }
    }

    impl GetLen for Source {
        #[maybe_async]
        async fn get_len(&self) -> crate::Result<u64> {
            Ok(SOURCE_LEN)
        }
    }

    /// A destination that keeps what it is given in `data`.
    struct Sink {
        faults: Faults,
        data: Arc<Mutex<Vec<u8>>>,
    }

    impl Sink {
        fn new(faults: Faults) -> Self {
            Self {
                faults,
                data: Default::default(),
            }
        }
    }

    impl WriteAtChannel for Sink {
        #[maybe_async]
        async fn write_at_channel(
            &self,
            buf: &[u8],
            offset: u64,
            _channel: Option<u32>,
        ) -> crate::Result<usize> {
            if self.faults.fail {
                return Err(crate::Error::InvalidState("test sink write failed".into()));
            }
            let count = self.faults.count(buf.len());
            let stored = count.min(buf.len());
            let offset = offset as usize;
            self.data.lock().unwrap()[offset..offset + stored].copy_from_slice(&buf[..stored]);
            Ok(count)
        }
    }

    impl SetLen for Sink {
        #[maybe_async]
        async fn set_len(&self, len: u64) -> crate::Result<()> {
            self.data.lock().unwrap().resize(len as usize, 0);
            Ok(())
        }
    }

    /// Copies a `Source` with `from` faults to a `Sink` with `to` faults, and
    /// returns the result with what the sink holds afterwards.
    #[maybe_async]
    async fn run_copy(from: Faults, to: Faults) -> (crate::Result<()>, Vec<u8>) {
        let sink = Sink::new(to);
        let data = sink.data.clone();
        #[cfg(not(feature = "single_threaded"))]
        let result = block_copy(Source(from), sink, 0).await;
        #[cfg(feature = "single_threaded")]
        let result = block_copy(Source(from), sink);
        let data = data.lock().unwrap().clone();
        (result, data)
    }

    fn expected_copy() -> Vec<u8> {
        (0..SOURCE_LEN).map(source_byte).collect()
    }

    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn test_block_copy_write_error_fails_copy() {
        let to = Faults {
            fail: true,
            ..Default::default()
        };
        let (result, _) = run_copy(Faults::default(), to).await;
        assert!(
            matches!(result, Err(crate::Error::InvalidState(ref m)) if m == "test sink write failed"),
            "expected the sink's write error, got {result:?}"
        );
    }

    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn test_block_copy_source_overread_is_error() {
        let from = Faults {
            over: true,
            ..Default::default()
        };
        let (result, _) = run_copy(from, Faults::default()).await;
        assert!(
            matches!(
                result,
                Err(crate::Error::InvalidReadCount { read, requested }) if read == 2 * requested
            ),
            "expected InvalidReadCount, got {result:?}"
        );
    }

    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn test_block_copy_sink_overwrite_is_error() {
        let to = Faults {
            over: true,
            ..Default::default()
        };
        let (result, _) = run_copy(Faults::default(), to).await;
        assert!(
            matches!(
                result,
                Err(crate::Error::InvalidWriteCount { written, requested })
                    if written as usize == 2 * requested
            ),
            "expected InvalidWriteCount, got {result:?}"
        );
    }

    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn test_block_copy_zero_write_is_error() {
        let to = Faults {
            zero: true,
            ..Default::default()
        };
        let (result, _) = run_copy(Faults::default(), to).await;
        assert!(
            matches!(result, Err(crate::Error::IoError(ref e)) if e.kind() == std::io::ErrorKind::WriteZero),
            "expected a WriteZero I/O error, got {result:?}"
        );
    }

    /// Short reads and short writes are legal: the copy retries until each
    /// chunk is complete, so the destination matches the source.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn test_block_copy_short_reads_and_writes() {
        let short = Faults {
            short: true,
            ..Default::default()
        };
        for (from, to) in [
            (Faults::default(), Faults::default()),
            (short, Faults::default()),
            (Faults::default(), short),
            (short, short),
        ] {
            let (result, data) = run_copy(from, to).await;
            result.unwrap();
            assert!(data == expected_copy(), "the copy differs from the source");
        }
    }

    /// Records the channel of every read and write it gets. Clones share
    /// the record, so the test keeps one while the copy owns another.
    #[derive(Clone, Default)]
    struct ChannelLog(Arc<Mutex<Vec<Option<u32>>>>);

    impl ReadAtChannel for ChannelLog {
        #[maybe_async]
        async fn read_at_channel(
            &self,
            buf: &mut [u8],
            _offset: u64,
            channel: Option<u32>,
        ) -> crate::Result<usize> {
            self.0.lock().unwrap().push(channel);
            Ok(buf.len())
        }
    }

    impl WriteAtChannel for ChannelLog {
        #[maybe_async]
        async fn write_at_channel(
            &self,
            buf: &[u8],
            _offset: u64,
            channel: Option<u32>,
        ) -> crate::Result<usize> {
            self.0.lock().unwrap().push(channel);
            Ok(buf.len())
        }
    }

    impl GetLen for ChannelLog {
        #[maybe_async]
        async fn get_len(&self) -> crate::Result<u64> {
            Ok(SOURCE_LEN)
        }
    }

    impl SetLen for ChannelLog {
        #[maybe_async]
        async fn set_len(&self, _len: u64) -> crate::Result<()> {
            Ok(())
        }
    }

    /// A copy over given channels reads and writes every block on one of
    /// them, never on the default channel (`None`).
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn test_block_copy_channel_uses_the_given_channels() {
        let reads = ChannelLog::default();
        let writes = ChannelLog::default();

        #[cfg(not(feature = "single_threaded"))]
        let channels = [3, 7];
        #[cfg(not(feature = "single_threaded"))]
        super::block_copy_channel(
            reads.clone(),
            writes.clone(),
            &std::collections::HashMap::from([(3, 2), (7, 2)]),
        )
        .await
        .unwrap();

        // `single_threaded` copies over one channel.
        #[cfg(feature = "single_threaded")]
        let channels = [7];
        #[cfg(feature = "single_threaded")]
        super::block_copy_channel_progress(reads.clone(), writes.clone(), None, Some(7)).unwrap();

        let blocks = SOURCE_LEN.div_ceil(2u64.pow(16)) as usize;
        for (what, log) in [("read", &reads), ("write", &writes)] {
            let log = log.0.lock().unwrap();
            assert_eq!(log.len(), blocks, "{what}s: {log:?}");
            assert!(
                log.iter().all(|c| c.is_some_and(|c| channels.contains(&c))),
                "every {what} must use one of the channels {channels:?}, got {log:?}"
            );
        }
    }

    /// A panic in a copy task or thread is an error, not a panic in the
    /// caller. `single_threaded` runs the copy on the caller's thread, so a
    /// panic there is the caller's own.
    #[cfg(not(feature = "single_threaded"))]
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn test_block_copy_worker_panic_is_error() {
        let from = Faults {
            fail: true,
            ..Default::default()
        };
        let (result, _) = run_copy(from, Faults::default()).await;
        #[cfg(feature = "async")]
        assert!(
            matches!(result, Err(crate::Error::JoinError(_))),
            "expected a join error, got {result:?}"
        );
        #[cfg(not(feature = "async"))]
        assert!(
            matches!(
                result,
                Err(crate::Error::JoinError {
                    threads: crate::sync_helpers::ThreadGroupTag::CopyThreads,
                    failed,
                    total,
                }) if failed >= 1 && failed <= total
            ),
            "expected a join error, got {result:?}"
        );
    }

    /// A copy between two `LocalFile`s is byte-exact, including the partial
    /// last chunk, and sizes the destination.
    #[cfg(all(feature = "std-fs-impls", any(unix, windows)))]
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn test_block_copy_local_file() {
        use super::LocalFile;
        let dir = std::env::temp_dir().join(format!("smb-local-file-copy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (src, dst) = (dir.join("src"), dir.join("dst"));
        std::fs::write(&src, expected_copy()).unwrap();
        let from = LocalFile::new(std::fs::File::open(&src).unwrap());
        let to = LocalFile::new(std::fs::File::create(&dst).unwrap());
        #[cfg(not(feature = "single_threaded"))]
        let result = block_copy(from, to, 0).await;
        #[cfg(feature = "single_threaded")]
        let result = block_copy(from, to);
        let copied = std::fs::read(&dst).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        result.unwrap();
        assert!(copied == expected_copy(), "copy differs from the source");
    }
}
