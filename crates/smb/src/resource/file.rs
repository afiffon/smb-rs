use super::file_util::*;
use super::*;
#[cfg(not(feature = "async"))]
use std::io::prelude::*;
use std::ops::{Deref, DerefMut};

/// An opened file on the server.
///
/// # [std::io] Support
/// The [File] struct also supports the [`std::io::Read`] and [`std::io::Write`] traits.
/// Note that both of these traits are blocking, and will block the current thread until the operation is complete.
/// Use [File::read_block] and [File::write_block] for non-blocking operations.
/// The [File] struct also implements the [`std::io::Seek`] trait.
/// This allows you to seek to a specific position in the file, combined with the [`std::io::Read`] and [`std::io::Write`] traits.
/// Using any of the implemented [std::io] traits mentioned above should have no effect on calling the other, non-blocking methods.
/// Since we would NOT like to call a tokio task from a blocking context, these traits are **NOT** implemented in the async context!
///
/// You may not directly create this struct. Instead, use the [Tree::create][crate::tree::Tree::create] method to gain
/// a proper handle against the server in the shape of a [Resource], that can be then converted to a [File].
pub struct File {
    handle: ResourceHandle,

    #[cfg(not(feature = "async"))]
    pos: u64,
    #[cfg(not(feature = "async"))]
    dirty: bool,

    end_of_file: u64,
}

#[maybe_async(AFIT)]
impl File {
    /// SMB3 POSIX append-to-EOF offset. Valid only for POSIX append-only opens.
    /// Other opens reject this offset with [`std::io::ErrorKind::InvalidInput`].
    #[cfg(feature = "posix")]
    pub const POSIX_WRITE_TO_END_OF_FILE: u64 = u64::MAX;

    pub fn new(handle: ResourceHandle, end_of_file: u64) -> Self {
        File {
            handle,
            end_of_file,
            #[cfg(not(feature = "async"))]
            pos: 0,
            #[cfg(not(feature = "async"))]
            dirty: false,
        }
    }

    /// Returns the access mask of the file,
    /// when the file was opened.
    pub fn access(&self) -> FileAccessMask {
        self.access
    }

    /// Read a block of data from an opened file.
    /// # Arguments
    /// * `buf` - The buffer to read the data into. A maximum of `buf.len()` bytes will be read.
    /// * `pos` - The offset in the file to read from.
    /// * `unbuffered` - Whether to try using unbuffered I/O (if supported by the server).
    /// # Returns
    /// The number of bytes read, up to `buf.len()`.
    /// # Errors
    /// The I/O error retains the original [`crate::Error`] in [`std::io::Error::get_ref`].
    /// Use [`ReadAt::read_at`] to receive the SMB error directly.
    pub async fn read_block(
        &self,
        buf: &mut [u8],
        pos: u64,
        channel: Option<u32>,
        unbuffered: bool,
    ) -> std::io::Result<usize> {
        Ok(self
            .read_block_inner(buf, pos, channel, unbuffered, false)
            .await?)
    }

    /// Reads once, up to the negotiated limit and credits reserved on the selected channel.
    /// A short read need not mean EOF. Advance only by the returned byte count.
    /// Dropping the future stops waiting but cannot undo a dispatched request.
    pub async fn read_block_adaptive(
        &self,
        buf: &mut [u8],
        pos: u64,
        channel: Option<u32>,
        unbuffered: bool,
    ) -> std::io::Result<usize> {
        Self::check_range(pos, buf.len())?;
        Ok(self
            .read_block_inner(buf, pos, channel, unbuffered, true)
            .await?)
    }

    fn check_range(pos: u64, length: usize) -> std::io::Result<()> {
        pos.checked_add(length as u64).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "File range overflows")
        })?;
        Ok(())
    }

    // Keep SMB errors intact until the std::io adapter boundary.
    async fn read_block_inner(
        &self,
        buf: &mut [u8],
        pos: u64,
        channel: Option<u32>,
        unbuffered: bool,
        adaptive: bool,
    ) -> crate::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        log::debug!(
            "Reading up to {} bytes at offset {} from {}",
            buf.len(),
            pos,
            self.handle.name()
        );

        let mut flags = ReadFlags::new();
        if self.handle.conn_info.config.compression
            && self.handle.conn_info.dialect.supports_compression()
        {
            flags.set_read_compressed(true);
        }

        if unbuffered && self.handle.conn_info.negotiation.dialect_rev >= Dialect::Smb0302 {
            flags.set_read_unbuffered(true);
        }

        let request = OutgoingMessage::new(
            ReadRequest {
                flags,
                length: if adaptive {
                    u32::try_from(buf.len()).unwrap_or(u32::MAX)
                } else {
                    buf.len() as u32
                },
                offset: pos,
                file_id: self.handle.file_id()?,
                minimum_count: 1,
            }
            .into(),
        )
        .with_channel_id(channel);

        let response = if adaptive {
            self.handle
                .handler
                .upstream
                .handler
                .adaptive_io(request, None)
                .await
        } else {
            self.handle
                .sendo_recvo(request, ReceiveOptions::default().with_allow_async(true))
                .await
                .map(|response| (response, buf.len()))
        };
        let (response, requested) = match response {
            Ok(response) => response,
            Err(Error::UnexpectedMessageStatus(Status::U32_END_OF_FILE))
            | Err(Error::ReceivedErrorMessage(Status::U32_END_OF_FILE, _)) => return Ok(0),
            Err(error) => return Err(error),
        };
        let content = response.message.content.to_read()?;
        let actual_read_length = content.buffer.len();
        log::debug!(
            "Read {} bytes from {}.",
            actual_read_length,
            self.handle.name()
        );

        Self::copy_read(buf, &content.buffer, requested)
    }

    fn copy_read(buf: &mut [u8], data: &[u8], requested: usize) -> crate::Result<usize> {
        if data.len() > requested {
            return Err(Error::InvalidReadCount {
                read: data.len(),
                requested,
            });
        }
        buf[..data.len()].copy_from_slice(data);
        Ok(data.len())
    }

    /// Write a block of data to an opened file.
    /// # Arguments
    /// * `buf` - The data to write.
    /// * `pos` - The offset in the file to write to. POSIX append-only opens require `File::POSIX_WRITE_TO_END_OF_FILE`.
    /// # Returns
    /// The number of bytes written.
    /// # Note
    /// this method copies the data from `buf` into an internal buffer,
    /// which is then sent to the server.
    /// If you want to avoid this copy, use [`File::write_block_zc`] instead.
    #[maybe_async]
    #[inline]
    pub async fn write_block(
        &self,
        buf: &[u8],
        pos: u64,
        channel: Option<u32>,
    ) -> std::io::Result<usize> {
        self.write_block_zc(buf.into(), pos, channel).await
    }

    /// Write a block of data to an opened file, without copying the data.
    /// # Arguments
    /// * `buf` - The data to write.
    /// * `pos` - The offset in the file to write to. POSIX append-only opens require `File::POSIX_WRITE_TO_END_OF_FILE`.
    /// # Returns
    /// The number of bytes written.
    ///
    /// In the `async` model, dropping this future doesn't tell whether the data was written: the
    /// server may still write it. See
    /// [Dropping a future](crate::docs::threading_models#dropping-a-future-async).
    pub async fn write_block_zc(
        &self,
        buf: Arc<[u8]>,
        pos: u64,
        channel: Option<u32>,
    ) -> std::io::Result<usize> {
        self.write_inner(&buf, pos, channel, Some(buf.clone()))
            .await
    }

    /// Writes a single prefix limited by the selected channel's negotiated maximum
    /// and reserved credits. Only the transmitted prefix is copied. A short write
    /// is returned as-is. No replay occurs, even when the outcome is uncertain.
    /// Dropping the future stops waiting but cannot undo a dispatched request.
    pub async fn write_block_adaptive(
        &self,
        buf: &[u8],
        pos: u64,
        channel: Option<u32>,
    ) -> std::io::Result<usize> {
        if pos != u64::MAX {
            Self::check_range(pos, buf.len())?;
        }
        self.write_inner(buf, pos, channel, None).await
    }

    async fn write_inner(
        &self,
        buf: &[u8],
        pos: u64,
        channel: Option<u32>,
        shared: Option<Arc<[u8]>>,
    ) -> std::io::Result<usize> {
        #[cfg(feature = "posix")]
        let posix_append = self
            .handle
            .posix_info
            .as_ref()
            .is_some_and(|info| info.append);
        #[cfg(not(feature = "posix"))]
        let posix_append = false;
        if pos == u64::MAX && !posix_append {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "File::POSIX_WRITE_TO_END_OF_FILE requires a POSIX append-only open",
            ));
        }
        #[cfg(feature = "posix")]
        if posix_append && pos != Self::POSIX_WRITE_TO_END_OF_FILE {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "This is a POSIX append-only open; offset {pos} is invalid. Writes require File::POSIX_WRITE_TO_END_OF_FILE ({})",
                    Self::POSIX_WRITE_TO_END_OF_FILE
                ),
            ));
        }

        if buf.is_empty() {
            return Ok(0);
        }

        if !self.access.file_write_data() && !posix_append {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "No write permission",
            ));
        }

        log::debug!(
            "Writing {} bytes at offset {} to {}",
            buf.len(),
            pos,
            self.handle.name()
        );

        // Arc is accepted to provide safety regarding the buffer's lifetime,
        // without forcing an actual copy of the data.
        let outgoing = OutgoingMessage::new(
            WriteRequest::new(
                pos,
                self.handle.file_id().map_err(std::io::Error::other)?,
                WriteFlags::new(),
                if shared.is_none() {
                    u32::try_from(buf.len()).unwrap_or(u32::MAX)
                } else {
                    buf.len() as u32
                },
            )
            .into(),
        )
        .with_channel_id(channel);

        let (response, requested) = if let Some(shared) = shared {
            self.handle
                .sendo_recvo(
                    outgoing.with_additional_data(shared),
                    ReceiveOptions::default().with_allow_async(true),
                )
                .await
                .map(|response| (response, buf.len()))
        } else {
            self.handle
                .handler
                .upstream
                .handler
                .adaptive_io(outgoing, Some(buf))
                .await
        }
        .map_err(|e| std::io::Error::other(e.to_string()))?;

        let content = response
            .message
            .content
            .to_write()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let actual_written_length = Self::checked_write_count(content.count, requested)?;
        log::debug!(
            "Wrote {} bytes to {}.",
            actual_written_length,
            self.handle.name()
        );
        Ok(actual_written_length)
    }

    fn checked_write_count(count: u32, requested: usize) -> std::io::Result<usize> {
        // MS-SMB2 2.2.22: `Count` is the number of bytes written, so it can't exceed the
        // `Length` that was sent. A smaller count is a partial write, which callers such as
        // `std::io::Write::write_all` retry; they also slice their buffer by the count, which
        // would panic if it were larger.
        if count as usize > requested {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                Error::InvalidWriteCount {
                    written: count,
                    requested,
                },
            ));
        }
        Ok(count as usize)
    }

    /// Sends a flush request to the server to flush the file.
    pub async fn flush(&self) -> std::io::Result<()> {
        let _response = self
            .handle
            .send_recvo(
                FlushRequest {
                    file_id: self.handle.file_id().map_err(std::io::Error::other)?,
                }
                .into(),
                ReceiveOptions::default().with_allow_async(true),
            )
            .await
            .map_err(|e| std::io::Error::other(e.to_string()))?;

        log::debug!("Flushed {}.", self.handle.name());
        Ok(())
    }

    /// Performs a server-side copy from another file on the same server.
    /// # Arguments
    /// * `from` - The file to copy from.
    /// # Notes
    /// * This copy must be performed against a file from the same share (tree) as this file.
    pub async fn srv_copy(&self, from: &File) -> crate::Result<()> {
        if !self.access.file_write_data() {
            return Err(Error::InvalidState(
                "No write permission on destination file".to_string(),
            ));
        }
        if !from.access.file_read_data() {
            return Err(Error::InvalidState(
                "No read permission on source file".to_string(),
            ));
        }

        // Even if we weren't testing it properly, the remote would have returned
        // [Status::ObjectNameNotFound] error for unmatching trees.
        if !self.same_tree(from) {
            return Err(Error::InvalidArgument(
                "Source and destination files must be opened from the same share (tree)"
                    .to_string(),
            ));
        }

        let other_end_of_file = from.get_len().await?;
        self.set_len(other_end_of_file).await?;

        let resume_key_response = from.fsctl(SrvRequestResumeKeyRequest(())).await?;
        let resume_key = resume_key_response.resume_key;

        let chunks = (0..other_end_of_file)
            .step_by(CHUNK_SIZE)
            .map(|start| {
                let len_left = other_end_of_file - start;
                SrvCopychunkItem {
                    source_offset: start,
                    target_offset: start,
                    length: std::cmp::min(CHUNK_SIZE as u32, len_left as u32),
                }
            })
            .collect::<Vec<_>>();

        const CHUNK_SIZE: usize = 1024 * 1024; // 1 MB
        let req = SrvCopychunkCopy {
            source_key: resume_key,
            chunks,
        };
        let copy_response = self.fsctl(req).await?;
        if copy_response.total_bytes_written as u64 != other_end_of_file {
            return Err(Error::InvalidArgument(format!(
                "Expected to write {} bytes, but wrote {} bytes",
                other_end_of_file, copy_response.total_bytes_written
            )));
        }
        Ok(())
    }
}

// Moves the position that the std::io Read and Write impls use. The other methods take an
// explicit offset and ignore it.
//
// Fails with `InvalidInput`, leaving the position, if the target is negative, does not fit
// in a `u64`, or is past `end_of_file`. `end_of_file` comes from the server, so it may be
// any `u64`.
#[cfg(not(feature = "async"))]
impl Seek for File {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        let next_pos = match pos {
            std::io::SeekFrom::Start(pos) => Some(pos),
            std::io::SeekFrom::End(pos) => self.end_of_file.checked_add_signed(pos),
            std::io::SeekFrom::Current(pos) => self.pos.checked_add_signed(pos),
        };
        match next_pos {
            Some(next_pos) if next_pos <= self.end_of_file => {
                self.pos = next_pos;
                Ok(self.pos)
            }
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "Invalid seek position: {pos:?} from position {} with end of file {}",
                    self.pos, self.end_of_file
                ),
            )),
        }
    }
}

#[cfg(not(feature = "async"))]
impl Read for File {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let read_length = File::read_block(self, buf, self.pos, None, false)?;
        self.pos += read_length as u64;
        Ok(read_length)
    }
}

#[cfg(not(feature = "async"))]
impl Write for File {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let pos = self.pos;
        #[cfg(feature = "posix")]
        let pos = if self
            .handle
            .posix_info
            .as_ref()
            .is_some_and(|info| info.append)
        {
            Self::POSIX_WRITE_TO_END_OF_FILE
        } else {
            pos
        };
        let written_length = File::write_block(self, buf, pos, None)?;
        self.pos += written_length as u64;
        self.dirty = true;
        Ok(written_length)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if !self.dirty {
            return Ok(());
        }
        File::flush(self)
    }
}

impl ReadAtChannel for File {
    #[maybe_async]
    async fn read_at_channel(
        &self,
        buf: &mut [u8],
        offset: u64,
        channel: Option<u32>,
    ) -> crate::Result<usize> {
        self.read_block_inner(buf, offset, channel, false, false)
            .await
    }
}

impl WriteAtChannel for File {
    #[maybe_async]
    async fn write_at_channel(
        &self,
        buf: &[u8],
        offset: u64,
        channel: Option<u32>,
    ) -> crate::Result<usize> {
        self.write_block(buf, offset, channel)
            .await
            .map_err(crate::Error::IoError)
    }
}

impl GetLen for File {
    #[maybe_async]
    async fn get_len(&self) -> crate::Result<u64> {
        Ok(self.end_of_file)
    }
}

impl SetLen for File {
    #[maybe_async]
    async fn set_len(&self, len: u64) -> crate::Result<()> {
        self.set_info(FileEndOfFileInformation { end_of_file: len })
            .await
    }
}

impl Deref for File {
    type Target = ResourceHandle;

    fn deref(&self) -> &Self::Target {
        &self.handle
    }
}

impl DerefMut for File {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.handle
    }
}

#[cfg(all(test, not(feature = "async")))]
mod tests {
    use super::File;
    use std::io::{ErrorKind, Seek, SeekFrom};

    /// `Seek` moves the position that `Read` and `Write` use, and a failed seek leaves it.
    #[test]
    fn seek_moves_the_position() {
        let mut file = File::new(crate::resource::tests::closed_handle_for_test("file"), 100);

        assert_eq!(file.seek(SeekFrom::Start(10)).unwrap(), 10);
        assert_eq!(file.stream_position().unwrap(), 10);
        assert_eq!(file.seek(SeekFrom::Current(5)).unwrap(), 15);
        assert_eq!(file.seek(SeekFrom::End(-1)).unwrap(), 99);

        let err = file.seek(SeekFrom::Current(-100)).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(file.stream_position().unwrap(), 99);
    }

    /// Seeks that are negative, overflow a `u64`, or pass the end of file fail with
    /// `InvalidInput` and leave the position.
    #[test]
    fn seek_rejects_overflow_and_negative() {
        let handle = || crate::resource::tests::closed_handle_for_test("file");

        let mut file = File::new(handle(), 100);
        file.seek(SeekFrom::Start(10)).unwrap();
        // Current(i64::MAX) from a non-zero position.
        let err = file.seek(SeekFrom::Current(i64::MAX)).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(file.stream_position().unwrap(), 10);
        // Past the end of file.
        let err = file.seek(SeekFrom::Start(101)).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(file.seek(SeekFrom::Current(-10)).unwrap(), 0);
        assert_eq!(file.seek(SeekFrom::End(-50)).unwrap(), 50);
        // Seeking before the start is an error.
        file.seek(SeekFrom::Start(5)).unwrap();
        let err = file.seek(SeekFrom::Current(-6)).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(file.stream_position().unwrap(), 5);

        // A server-reported end of file near u64::MAX.
        let mut file = File::new(handle(), u64::MAX);
        // End(1) does not fit in a u64.
        let err = file.seek(SeekFrom::End(1)).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(file.stream_position().unwrap(), 0);
        // An end of file of 2^63 or more must not wrap to a negative value.
        assert_eq!(file.seek(SeekFrom::End(-1)).unwrap(), u64::MAX - 1);
    }
}

#[cfg(test)]
mod adaptive_tests {
    use super::File;
    use crate::resource::tests::closed_handle_for_test;

    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn adaptive_empty_buffers_do_not_dispatch_and_invalid_offsets_fail() {
        let file = File::new(closed_handle_for_test("empty").await, 0);
        let actual = file
            .read_block_adaptive(&mut [], 0, None, false)
            .await
            .unwrap();
        assert_eq!(actual, 0);
        let actual = file.write_block_adaptive(&[], 0, None).await.unwrap();
        assert_eq!(actual, 0);
        let actual = file
            .read_block_adaptive(&mut [0; 2], u64::MAX - 1, None, false)
            .await
            .unwrap_err()
            .kind();
        assert_eq!(actual, std::io::ErrorKind::InvalidInput);
        let actual = file
            .write_block_adaptive(&[0; 2], u64::MAX - 1, None)
            .await
            .unwrap_err()
            .kind();
        assert_eq!(actual, std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn adaptive_counts_are_bounded_by_sent_length() {
        assert_eq!(File::checked_write_count(0, 4).unwrap(), 0);
        assert_eq!(File::checked_write_count(2, 4).unwrap(), 2);
        assert_eq!(
            File::checked_write_count(5, 4).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
        let mut buf = [0; 8];
        assert!(File::copy_read(&mut buf, &[1; 5], 4).is_err());
        assert_eq!(File::copy_read(&mut buf, &[1; 2], 4).unwrap(), 2);
        assert_eq!(buf, [1, 1, 0, 0, 0, 0, 0, 0]);
    }
}
