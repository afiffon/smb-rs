/// Hex octet to value
const fn _parse_hex(c: u8) -> Result<u8, &'static str> {
    let c = match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => return Err("Invalid hex character"),
    };
    Ok(c)
}

/// 2-octet hex string (e.g. "1f") to byte value
///
/// Returns an error if `b` has fewer than two bytes starting at `i`.
pub const fn parse_byte(b: &[u8], i: usize) -> Result<u8, &'static str> {
    if b.len() < 2 || i > b.len() - 2 {
        return Err("Hex byte out of range of the input");
    }
    let res = _parse_hex(b[i]);
    let lower_byte = match res {
        Ok(val) => val,
        Err(e) => return Err(e),
    };
    let res = _parse_hex(b[i + 1]);
    let upper_byte = match res {
        Ok(val) => val,
        Err(e) => return Err(e),
    };
    Ok((lower_byte << 4) | upper_byte)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_byte_out_of_range_is_err() {
        assert_eq!(parse_byte(b"1f", 0), Ok(0x1f));
        assert!(parse_byte(b"", 0).is_err());
        assert!(parse_byte(b"1", 0).is_err());
        assert!(parse_byte(b"1f", 1).is_err());
        assert!(parse_byte(b"1f", usize::MAX).is_err());
    }
}
