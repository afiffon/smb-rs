//! Checks that parsers given a length from the wire don't allocate it up
//! front (#215, #251).
//!
//! This binary installs a global allocator that records, per thread, the
//! largest single allocation requested. Each test resets the record, parses
//! a huge declared length over a few bytes of input, and checks that no
//! request went far past [`PREALLOC_LIMIT`]. Recording per thread keeps
//! tests that run in parallel from seeing each other's allocations.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::io::Cursor;

use binrw::{BinRead, Endian};
use smb_dtyp::binrw_util::prelude::*;

struct MaxRequestAllocator;

thread_local! {
    static MAX_REQUEST: Cell<usize> = const { Cell::new(0) };
}

fn record(size: usize) {
    // `try_with` fails only while the thread is being torn down.
    let _ = MAX_REQUEST.try_with(|max| max.set(max.get().max(size)));
}

// SAFETY: every method forwards to `System` unchanged; recording the size
// doesn't allocate (the thread local is a const-initialized `Cell<usize>`).
unsafe impl GlobalAlloc for MaxRequestAllocator {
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
static ALLOCATOR: MaxRequestAllocator = MaxRequestAllocator;

/// Runs `f` and returns the largest single allocation it requested.
fn max_request_during(f: impl FnOnce()) -> usize {
    MAX_REQUEST.with(|max| max.set(0));
    f();
    MAX_REQUEST.with(|max| max.get())
}

/// Room for the small allocations around the buffer, such as the error.
const SLACK: usize = 1024;

#[test]
fn read_bytes_exact_huge_length_allocates_little() {
    let max = max_request_during(|| {
        let mut reader = Cursor::new(b"abc".as_slice());
        let result = read_bytes_exact(&mut reader, Endian::Little, (u64::from(u32::MAX),));
        assert!(result.is_err());
    });
    assert!(
        max <= PREALLOC_LIMIT + SLACK,
        "largest allocation was {max} bytes"
    );
}

#[test]
fn read_bytes_exact_large_valid_input_still_reads() {
    // Past the preallocation, the buffer grows as the bytes arrive.
    let data = vec![0x5au8; PREALLOC_LIMIT * 4 + 3];
    let mut reader = Cursor::new(data.as_slice());
    let read = read_bytes_exact(&mut reader, Endian::Little, (data.len() as u64,)).unwrap();
    assert_eq!(read, data);
}

#[test]
fn sized_wide_string_huge_length_allocates_little() {
    let max = max_request_during(|| {
        let mut reader = Cursor::new(b"a\0b\0".as_slice());
        let result = SizedWideString::read_options(
            &mut reader,
            Endian::Little,
            BaseSizedStringReadArgs {
                size: SizedStringSize::bytes(u32::MAX - 1),
            },
        );
        assert!(result.is_err());
    });
    assert!(
        max <= PREALLOC_LIMIT + SLACK,
        "largest allocation was {max} bytes"
    );
}
