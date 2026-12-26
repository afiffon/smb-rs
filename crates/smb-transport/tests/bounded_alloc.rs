//! Allocations while receiving a frame whose length comes from the wire.
//!
//! The transport header's 24-bit length can claim up to 16 MiB. A receive must not
//! allocate that up front for a peer that sends a few bytes and stops. This is its own
//! test binary because it replaces the global allocator: it records the largest single
//! allocation each thread asks for.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::io::Write;
use std::net::{SocketAddr, TcpListener};
use std::time::Duration;

use smb_dtyp::binrw_util::helpers::PREALLOC_LIMIT;
use smb_transport::{SmbTransport, SmbTransportRead, TcpTransport, TransportError};

struct RecordLargest;

thread_local! {
    static LARGEST: Cell<usize> = const { Cell::new(0) };
}

fn record(size: usize) {
    // `try_with`: the slot is gone while the thread exits.
    let _ = LARGEST.try_with(|largest| largest.set(largest.get().max(size)));
}

unsafe impl GlobalAlloc for RecordLargest {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record(new_size);
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: RecordLargest = RecordLargest;

/// Starts a server that writes `bytes`, then closes the connection.
fn serve(bytes: Vec<u8>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket.write_all(&bytes).unwrap();
    });
    addr
}

/// A header claiming 16 MiB - 1 followed by 3 bytes and EOF: the receive fails with
/// `NotConnected`, having allocated `PREALLOC_LIMIT` at most. Runs on the test thread (in async,
/// on a current-thread runtime), so the thread-local record covers the whole receive.
#[maybe_async::test(feature = "is_sync", async(not(feature = "is_sync"), tokio::test))]
async fn a_bogus_frame_length_is_not_allocated_up_front() {
    let addr = serve(vec![0x00, 0xFF, 0xFF, 0xFF, 1, 2, 3]);
    let mut transport = TcpTransport::new(Duration::from_secs(5));
    transport.connect("localhost", addr).await.unwrap();

    LARGEST.with(|largest| largest.set(0));
    let result = SmbTransportRead::receive(&mut transport).await;
    let largest = LARGEST.with(Cell::get);

    assert!(
        matches!(result, Err(TransportError::NotConnected)),
        "{result:?}"
    );
    // `PREALLOC_LIMIT` for the buffer, plus room for the small allocations around it (the
    // error).
    assert!(
        largest <= PREALLOC_LIMIT + 1024,
        "largest allocation: {largest} bytes"
    );
}

/// A frame bigger than the first allocation arrives whole as the buffer grows.
#[maybe_async::test(feature = "is_sync", async(not(feature = "is_sync"), tokio::test))]
async fn a_large_frame_arrives_whole() {
    let size = 3 * PREALLOC_LIMIT + 5;
    let body = (0..size).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    let mut framed = vec![0x00];
    framed.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    framed.extend_from_slice(&body);
    let addr = serve(framed);
    let mut transport = TcpTransport::new(Duration::from_secs(5));
    transport.connect("localhost", addr).await.unwrap();

    let received = SmbTransportRead::receive(&mut transport).await.unwrap();
    assert_eq!(received, body);
}
