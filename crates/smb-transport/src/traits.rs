//! The transport traits.
//!
//! Each method is written once, as an `async fn`. [`maybe_async`] turns it into a plain
//! `fn` under `is_sync`, and into an [`async_trait`](https://docs.rs/async-trait) method
//! otherwise, so the traits stay usable as `Box<dyn SmbTransport>`.

use binrw::{BinRead, BinWrite};
use std::{io::Cursor, net::SocketAddr};

use crate::{IoVec, SmbTcpMessageHeader, error::Result};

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
        // Transport Header
        let header = SmbTcpMessageHeader {
            stream_protocol_length: data.total_size() as u32,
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

    /// For synchronous implementations, sets the read timeout for the connection.
    /// This is useful when polling for messages. [`Duration::ZERO`][std::time::Duration::ZERO]
    /// means no timeout.
    #[cfg(not(feature = "async"))]
    fn set_read_timeout(&self, timeout: std::time::Duration) -> Result<()>;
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
