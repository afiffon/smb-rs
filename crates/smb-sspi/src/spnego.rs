//! The part of SPNEGO that SSPI leaves to its caller.

/// Whether `token` is a `NegTokenResp` with a `mechListMIC` that isn't empty, which NTLM needs
/// (RFC 4178 section 5; MS-SPNG 3.1.5.1 and Appendix A note 8).
///
/// SSPI verifies a MIC that is there, but completes without one: Windows always, and `sspi-rs` if
/// the server's challenge has no `supportedMech`.
///
/// Anything unexpected counts as no MIC, so that a token that SSPI reads in another way isn't
/// trusted: fields out of order, data after the end, or 128 bytes or more, which the last token
/// of NTLM never has.
pub(crate) fn has_mech_list_mic(token: &[u8]) -> bool {
    const NEG_TOKEN_RESP: u8 = 0xa1;
    const SEQUENCE: u8 = 0x30;
    const OCTET_STRING: u8 = 0x04;
    /// `negState`, `supportedMech` and `responseToken`. All the fields are optional.
    const FIELDS_BEFORE_MIC: [u8; 3] = [0xa0, 0xa1, 0xa2];
    const MECH_LIST_MIC: u8 = 0xa3;

    let mic = || {
        let mut fields = read_only(token, NEG_TOKEN_RESP).and_then(|t| read_only(t, SEQUENCE))?;
        for tag in FIELDS_BEFORE_MIC {
            if let Some((_, rest)) = read(fields, tag) {
                fields = rest;
            }
        }
        read_only(fields, MECH_LIST_MIC).and_then(|field| read_only(field, OCTET_STRING))
    };
    mic().is_some_and(|mic| !mic.is_empty())
}

/// Splits a DER value with this tag, and a length of one byte, from what follows it.
fn read(data: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    match data {
        [actual, len @ ..0x80, rest @ ..] if *actual == tag => {
            rest.split_at_checked(usize::from(*len))
        }
        _ => None,
    }
}

/// Like [`read`], if nothing follows the value.
fn read_only(data: &[u8], tag: u8) -> Option<&[u8]> {
    read(data, tag).and_then(|(value, rest)| rest.is_empty().then_some(value))
}

#[cfg(test)]
#[test]
fn mech_list_mic_is_found_only_where_it_belongs() {
    const STATE: &[u8] = &[0xa0, 0x03, 0x0a, 0x01, 0x00];
    const MECH: &[u8] = &[0xa1, 0x04, 0x06, 0x02, 0x2b, 0x06];
    const MIC: &[u8] = &[0xa3, 0x03, 0x04, 0x01, 0x55];
    const EMPTY_MIC: &[u8] = &[0xa3, 0x02, 0x04, 0x00];
    for (fields, expected) in [
        (vec![STATE, MIC], true),
        (vec![STATE, MECH, MIC], true),
        (vec![MIC], true),
        (vec![], false),
        (vec![STATE, MECH], false),
        (vec![STATE, EMPTY_MIC], false),
        (vec![MECH, STATE, MIC], false),
        (vec![STATE, MIC, MIC], false),
    ] {
        let fields = fields.concat();
        let len = fields.len() as u8;
        let mut token = [&[0xa1, len + 2, 0x30, len], &fields[..]].concat();
        assert_eq!(has_mech_list_mic(&token), expected, "{token:02x?}");
        token.push(0);
        assert!(!has_mech_list_mic(&token), "data after the end");
    }
    assert!(!has_mech_list_mic(&[]));
}
