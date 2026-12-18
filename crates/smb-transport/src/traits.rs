//! The transport traits.
//!
//! Each method is written once, as an `async fn`. [`maybe_async`] turns it into a plain
//! `fn` under `is_sync`, and into an [`async_trait`](https://docs.rs/async-trait) method
//! otherwise, so the traits stay usable as `Box<dyn SmbTransport>`.

use binrw::{BinRead, BinWrite};
use std::{io::Cursor, net::SocketAddr};

use crate::{IoVec, SmbTcpMessageHeader, TransportError, error::Result};

/// The most a read allocates before any of the bytes it counts on have arrived: one page.
/// A length read from the wire can be anything up to its field's maximum, so buffers sized
/// by one start at this and grow as data comes in.
const PREALLOC_LIMIT: usize = 4096;

#[maybe_async::maybe_async]
pub trait SmbTransport: Send + SmbTransportRead + SmbTransportWrite {
    async fn connect(&mut self, server_name: &str, address: SocketAddr) -> Result<()>;

    fn default_port(&self) -> u16;

    /// Splits the transport into two separate transports:
    /// One for reading, and one for writing,
    /// given that the transport has both the reading and writing capabilities.
    fn split(self: Box<Self>) -> Result<(Box<dyn SmbTransportRead>, Box<dyn SmbTransportWrite>)>;

    /// Returns the local address of the transport.
    fn remote_address(&self) -> Result<SocketAddr>;

    /// Returns a handle that closes this connection from any thread or task, also after
    /// [`split`][SmbTransport::split]. Take it before splitting.
    ///
    /// A read or a write blocked on either half then ends, without the owner of that half
    /// doing anything. The connection workers use it to stop: in `multi_threaded` it is the
    /// only way to reach a thread blocked in the OS, and in `async` it closes the
    /// connection right away instead of when the cancelled loop gets to it.
    fn shutdown_handle(&self) -> Result<Box<dyn SmbTransportShutdown>>;
}

/// Closes a connection from any thread. See [`SmbTransport::shutdown_handle`].
pub trait SmbTransportShutdown: Send + Sync + std::fmt::Debug {
    /// Closes the connection in both directions, as [`SmbTransportWrite::shutdown`] does.
    /// A read or a write blocked on the connection then fails with
    /// [`TransportError::NotConnected`](crate::TransportError::NotConnected).
    /// A connection that is already closed is not an error. Never blocks.
    fn shutdown(&self) -> Result<()>;
}

#[maybe_async::maybe_async]
pub trait SmbTransportWrite: Send {
    async fn send_raw(&mut self, buf: &[u8]) -> Result<()>;

    async fn send(&mut self, data: &IoVec) -> Result<()> {
        // Transport Header. Its length field is 24 bits (MS-SMB2 2.1), so a larger message
        // can't be framed: writing its length would drop the high bits.
        let size = data.total_size();
        let stream_protocol_length = u32::try_from(size)
            .ok()
            .filter(|length| *length <= SmbTcpMessageHeader::MAX_LENGTH)
            .ok_or(TransportError::MessageTooLarge(size))?;
        let header = SmbTcpMessageHeader {
            stream_protocol_length,
        };
        let mut header_buf = Vec::with_capacity(SmbTcpMessageHeader::SIZE);
        header.write(&mut Cursor::new(&mut header_buf))?;
        self.send_raw(&header_buf).await?;

        for buf in data.iter() {
            self.send_raw(buf).await?;
        }

        Ok(())
    }

    /// Closes the connection in both directions. A read blocked on the other half of a
    /// [split][SmbTransport::split] transport then returns [`TransportError::NotConnected`].
    ///
    /// The connection workers call this when their send loop ends. For the `multi_threaded`
    /// worker it is also what wakes the receive thread on stop.
    /// A connection the peer already closed is not an error.
    ///
    /// [`TransportError::NotConnected`]: crate::TransportError::NotConnected
    async fn shutdown(&mut self) -> Result<()>;
}

#[maybe_async::maybe_async]
pub trait SmbTransportWriteExt: SmbTransportWrite {
    /// Use this method to send a SMB message to the server.
    /// This sends the message itself, adding the transport header.
    async fn send(&mut self, message: &[u8]) -> Result<()>;
}

#[maybe_async::maybe_async]
pub trait SmbTransportRead: Send {
    async fn receive_exact(&mut self, out_buf: &mut [u8]) -> Result<()>;

    async fn receive(&mut self) -> Result<Vec<u8>> {
        // Transport Header
        let mut header_data = [0; SmbTcpMessageHeader::SIZE];
        self.receive_exact(&mut header_data).await?;
        let header = SmbTcpMessageHeader::read(&mut Cursor::new(header_data))?;

        // Content - final response. The length comes from the wire, so the buffer grows as
        // bytes arrive instead of being allocated from the length up front: it starts at
        // `PREALLOC_LIMIT` and at most doubles per read.
        let length = header.stream_protocol_length as usize;
        let mut data = Vec::with_capacity(length.min(PREALLOC_LIMIT));
        while data.len() < length {
            let start = data.len();
            let end = length.min(start + start.max(PREALLOC_LIMIT));
            data.resize(end, 0);
            self.receive_exact(&mut data[start..]).await?;
        }

        log::trace!(
            "Received SMB message of {} bytes from server: {:?}",
            data.len(),
            data
        );

        Ok(data)
    }

    /// For synchronous implementations, sets the read timeout for the connection, as
    /// [`std::net::TcpStream::set_read_timeout`] does: `None` means reads block until data
    /// arrives, and `Some(Duration::ZERO)` is an error. A read that times out fails with
    /// [`TransportError::ReadTimeout`](crate::TransportError::ReadTimeout).
    #[cfg(not(feature = "async"))]
    fn set_read_timeout(&self, timeout: Option<std::time::Duration>) -> Result<()>;
}

#[maybe_async::maybe_async]
pub trait SmbTransportReadExt: SmbTransportRead {
    /// Use this method to receive a SMB message from the server.
    /// This returns the message itself, dropping the transport header.
    async fn receive(&mut self) -> Result<Vec<u8>>;
}

#[maybe_async::maybe_async]
impl SmbTransportReadExt for dyn SmbTransportRead + '_ {
    #[inline]
    async fn receive(&mut self) -> Result<Vec<u8>> {
        SmbTransportRead::receive(self).await
    }
}

#[maybe_async::maybe_async]
impl SmbTransportReadExt for dyn SmbTransport + '_ {
    #[inline]
    async fn receive(&mut self) -> Result<Vec<u8>> {
        SmbTransportRead::receive(self).await
    }
}

#[cfg(test)]
mod tests {
    use super::SmbTransportWrite;
    use crate::{IoVec, SmbTcpMessageHeader, TransportError, error::Result};
    use std::sync::Arc;

    /// Records the first bytes sent and how many were sent in all.
    #[derive(Default)]
    struct Recorder {
        head: Vec<u8>,
        sent: usize,
    }

    #[maybe_async::maybe_async]
    impl SmbTransportWrite for Recorder {
        async fn send_raw(&mut self, buf: &[u8]) -> Result<()> {
            let room = SmbTcpMessageHeader::SIZE.saturating_sub(self.head.len());
            self.head.extend_from_slice(&buf[..room.min(buf.len())]);
            self.sent += buf.len();
            Ok(())
        }

        async fn shutdown(&mut self) -> Result<()> {
            Ok(())
        }
    }

    /// A message of `size` bytes: one shared 64 KiB buffer repeated, plus the rest, so a
    /// 16 MiB message doesn't allocate 16 MiB.
    fn message_of(size: usize) -> IoVec {
        let chunk: Arc<[u8]> = Arc::from(vec![0xAB; 0x1_0000]);
        let mut message = IoVec::default();
        for _ in 0..size / chunk.len() {
            message.add_shared(chunk.clone());
        }
        message.add_owned(vec![0xAB; size % chunk.len()]);
        message
    }

    /// The largest length the 24-bit header holds is sent as is; one byte more is an
    /// error, and nothing is sent. Before, it was framed with its length truncated to 0.
    #[maybe_async::test(feature = "is_sync", async(not(feature = "is_sync"), tokio::test))]
    async fn send_rejects_a_message_the_header_cant_frame() {
        let max = SmbTcpMessageHeader::MAX_LENGTH as usize;

        let mut recorder = Recorder::default();
        recorder.send(&message_of(max)).await.unwrap();
        assert_eq!(recorder.head, [0x00, 0xFF, 0xFF, 0xFF]);
        assert_eq!(recorder.sent, SmbTcpMessageHeader::SIZE + max);

        let mut recorder = Recorder::default();
        let result = recorder.send(&message_of(max + 1)).await;
        assert!(
            matches!(result, Err(TransportError::MessageTooLarge(size)) if size == max + 1),
            "{result:?}"
        );
        assert_eq!(recorder.sent, 0);
    }
}
