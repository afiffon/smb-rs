use binrw::{Endian, prelude::*};
use std::io::{Read, SeekFrom};

#[binrw::writer(writer, endian)]
pub fn write_u48(value: &u64) -> binrw::BinResult<()> {
    let (buf, range) = match endian {
        Endian::Little => (value.to_le_bytes(), 0..6),
        Endian::Big => (value.to_be_bytes(), 2..8),
    };
    writer.write_all(&buf[range]).map_err(Into::into)
}

#[binrw::parser(reader, endian)]
pub fn read_u48() -> binrw::BinResult<u64> {
    type ConvFn = fn([u8; 8]) -> u64;
    let mut buf = [0u8; 8];
    let (conv, out): (ConvFn, &mut [u8]) = match endian {
        Endian::Little => (u64::from_le_bytes, &mut buf[..6]),
        Endian::Big => (u64::from_be_bytes, &mut buf[2..]),
    };
    reader.read_exact(out)?;
    Ok(conv(buf))
}

/// Utility binrw parser function that reads an optional value of type `T`
/// if there is _ANY_ data left in the stream
/// (any data, not enough data - even for [`Option<u32>`] it's 1 byte in the stream).
#[binrw::parser(reader, endian)]
pub fn binread_if_has_data<T>() -> BinResult<Option<T>>
where
    for<'a> T: BinRead<Args<'a> = ()>,
{
    let current_pos = reader.stream_position()?;
    let stream_len = reader.seek(SeekFrom::End(0))?;
    reader.seek(SeekFrom::Start(current_pos))?;

    let data_left = stream_len - current_pos;
    if data_left > 0 {
        Ok(Some(T::read_options(reader, endian, ())?))
    } else {
        Ok(None)
    }
}

/// The most bytes a reader preallocates for a length read from the wire:
/// 1 MiB. Past that, buffers grow only as the data arrives.
///
/// This is the one limit for the whole workspace: smb-msg re-exports it, and
/// smb-transport's frame receive uses it too. It lives here because smb-dtyp
/// is the lowest crate all of them depend on.
///
/// A stopgap: one fixed limit for every length field, whatever the field.
/// Per-field or per-message bounds are tracked in
/// [#253](https://github.com/afiffon/smb-rs/issues/253).
pub const PREALLOC_LIMIT: usize = 1 << 20;

/// Reads exactly `n` bytes into a [`Vec<u8>`].
///
/// Use it instead of `#[br(count = n)]` on a `Vec<u8>` whose length comes
/// from the wire. binrw's `count` reserves all `n` bytes before it reads, so
/// a bogus `u32` length reserves up to 4 GiB before the read fails. That can
/// abort the process when the allocation is refused (for example on 32-bit
/// targets or under memory limits). This parser preallocates at most
/// [`PREALLOC_LIMIT`] bytes and grows the buffer only as the bytes arrive,
/// then fails if fewer than `n` were there.
///
/// ```ignore
/// #[br(parse_with = read_bytes_exact, args(u64::from(data_length)))]
/// pub data: Vec<u8>,
/// ```
#[binrw::parser(reader)]
pub fn read_bytes_exact(n: u64) -> BinResult<Vec<u8>> {
    let pos = reader.stream_position()?;
    let initial = usize::try_from(n).map_or(PREALLOC_LIMIT, |n| n.min(PREALLOC_LIMIT));
    let mut data = Vec::with_capacity(initial);
    let read = reader.take(n).read_to_end(&mut data)?;
    if read as u64 != n {
        return Err(binrw::Error::AssertFail {
            pos,
            message: format!("expected {n} bytes, but only {read} remain in the stream"),
        });
    }
    Ok(data)
}

/// Reads and drops the bytes from the current position up to the absolute
/// position `end`, for a structure whose size field is larger than its
/// contents. With `zero`, those bytes must all be zero.
///
/// Fails if the stream ends before `end`, or is already past it.
///
/// ```ignore
/// #[br(parse_with = read_padding_to, args(start + u64::from(size), true))]
/// _padding: (),
/// ```
#[binrw::parser(reader)]
pub fn read_padding_to(end: u64, zero: bool) -> BinResult<()> {
    let pos = reader.stream_position()?;
    let Some(len) = end.checked_sub(pos) else {
        return Err(binrw::Error::AssertFail {
            pos,
            message: format!("the structure ends at {end}, but its contents end at {pos}"),
        });
    };
    let mut padding =
        Vec::with_capacity(usize::try_from(len).map_or(PREALLOC_LIMIT, |n| n.min(PREALLOC_LIMIT)));
    let read = reader.take(len).read_to_end(&mut padding)?;
    if read as u64 != len {
        return Err(binrw::Error::AssertFail {
            pos,
            message: format!(
                "the structure ends at {end}, but the stream ends at {}",
                pos + read as u64
            ),
        });
    }
    if zero && let Some(i) = padding.iter().position(|&b| b != 0) {
        return Err(binrw::Error::AssertFail {
            pos: pos + i as u64,
            message: format!(
                "the {len} bytes between the contents and the end of the structure must be zero, found {:#04x}",
                padding[i]
            ),
        });
    }
    Ok(())
}

#[cfg(test)]
mod test {
    use std::io::Cursor;

    use super::*;

    #[binrw::binrw]
    #[derive(Debug, PartialEq, Eq)]
    struct TestReadU48 {
        pub arr0: [u8; 2],
        #[br(parse_with = super::read_u48)]
        #[bw(write_with = super::write_u48)]
        pub value: u64,
        pub arr1: [u8; 4],
    }

    const DATA_BYTES: &[u8] = &[
        0x01, 0x02, // arr0
        0x03, 0x04, 0x05, 0x06, 0x07, 0x08, // value
        0x09, 0x0A, 0x0B, 0x0C, // arr1
    ];

    const PARSED_LE: TestReadU48 = TestReadU48 {
        arr0: [0x01, 0x02],
        value: 0x080706050403,
        arr1: [0x09, 0x0A, 0x0B, 0x0C],
    };

    const PARSED_BE: TestReadU48 = TestReadU48 {
        arr0: [0x01, 0x02],
        value: 0x030405060708,
        arr1: [0x09, 0x0A, 0x0B, 0x0C],
    };

    #[test]
    fn test_read_u48() {
        // LE
        let mut reader = Cursor::new(DATA_BYTES);
        let parsed = TestReadU48::read_le(&mut reader).unwrap();
        assert_eq!(parsed, PARSED_LE);
        // BE
        reader.set_position(0);
        let parsed = TestReadU48::read_be(&mut reader).unwrap();
        assert_eq!(parsed, PARSED_BE);
    }

    #[test]
    fn test_write_u48() {
        let mut buf = Vec::new();
        PARSED_LE.write_le(&mut Cursor::new(&mut buf)).unwrap();
        assert_eq!(buf, DATA_BYTES);
        buf.clear();
        PARSED_BE.write_be(&mut Cursor::new(&mut buf)).unwrap();
        assert_eq!(buf, DATA_BYTES);
    }

    #[binrw::binread]
    #[derive(Debug, PartialEq, Eq)]
    struct TestReadBytesExact {
        #[br(temp)]
        length: u32,
        #[br(parse_with = super::read_bytes_exact, args(u64::from(length)))]
        pub data: Vec<u8>,
    }

    #[test]
    fn test_read_bytes_exact() {
        let mut reader = Cursor::new(b"\x03\x00\x00\x00abc".as_slice());
        let parsed = TestReadBytesExact::read_le(&mut reader).unwrap();
        assert_eq!(parsed.data, b"abc");

        // A length larger than the data fails with both counts, instead of
        // reserving the full length first.
        let mut reader = Cursor::new(b"\xff\xff\xff\xffabc".as_slice());
        let err = TestReadBytesExact::read_le(&mut reader).unwrap_err();
        let binrw::Error::AssertFail { pos, message } = err.root_cause() else {
            panic!("unexpected error: {err:?}");
        };
        assert_eq!(*pos, 4);
        assert_eq!(
            message,
            "expected 4294967295 bytes, but only 3 remain in the stream"
        );
    }

    #[binrw::binrw]
    #[derive(Debug, PartialEq, Eq)]
    struct TestBinReadIfHasData {
        #[br(parse_with = super::binread_if_has_data)]
        pub val1: Option<u8>,
    }

    #[test]
    fn test_if_has_data() {
        // with data
        let data_with = [0x42u8];
        let mut reader = Cursor::new(&data_with);
        let parsed = TestBinReadIfHasData::read_le(&mut reader).unwrap();
        assert_eq!(parsed, TestBinReadIfHasData { val1: Some(0x42) });
        // without data
        let data_without: [u8; 0] = [];
        let mut reader = Cursor::new(&data_without);
        let parsed = TestBinReadIfHasData::read_le(&mut reader).unwrap();
        assert_eq!(parsed, TestBinReadIfHasData { val1: None });
    }

    fn padding_to(bytes: &[u8], start: u64, end: u64, zero: bool) -> BinResult<u64> {
        let mut reader = Cursor::new(bytes);
        reader.set_position(start);
        read_padding_to(&mut reader, Endian::Little, (end, zero))?;
        Ok(reader.position())
    }

    #[test]
    fn read_padding_to_cases() {
        // Reads up to `end`.
        assert_eq!(padding_to(&[1, 0, 0, 2], 1, 3, true).unwrap(), 3);
        assert_eq!(padding_to(&[1, 0], 1, 1, true).unwrap(), 1);
        // Non-zero bytes fail only when they must be zero.
        assert!(padding_to(&[0, 5, 0], 0, 3, true).is_err());
        assert_eq!(padding_to(&[0, 5, 0], 0, 3, false).unwrap(), 3);
        // `end` past the stream, or before the position.
        assert!(padding_to(&[0, 0], 0, 3, false).is_err());
        assert!(padding_to(&[0, 0], 2, 1, false).is_err());
    }
}
