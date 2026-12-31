use super::*;
use std::str::FromStr;

use binrw::prelude::*;
use smb_tests::*;

test_binrw! {
    SecurityDescriptor => owner_group:
    SecurityDescriptor {
        sbz1: 0,
        control: SecurityDescriptorControl::new().with_self_relative(true),
        owner_sid: Some(SID::from_str("S-1-5-21-782712087-4182988437-2163400469-1001").unwrap()),
        group_sid: Some(SID::from_str("S-1-5-21-782712087-4182988437-2163400469-1001").unwrap()),
        sacl: None,
        dacl: None,
    } => "0100008014000000300000000000000000000000010500000000000515000000173da72e955653f915dff280
    e9030000010500000000000515000000173da72e955653f915dff280e9030000"
}

/// A self-relative security descriptor with only a DACL of five ACEs.
const DACL_ONLY_SD: &str = "0100048400000000000000000000000014000000020090000500000000
    132400ff011f00010500000000000515000000173da72e955653f915dff280
    e903000000131800ff011f0001020000000000052000000020020000001314
    00ff011f0001010000000000051200000000131400a9001200010100000000
    00010000000000132400ff011f00010500000000000515000000173da72e95
    5653f915dff280ea030000";

test_binrw! {
    SecurityDescriptor => dacl_only_sd: SecurityDescriptor {
        sbz1: 0,
        control: SecurityDescriptorControl::new()
            .with_self_relative(true)
            .with_dacl_auto_inherited(true)
            .with_dacl_present(true),
        owner_sid: None,
        group_sid: None,
        sacl: None,
        dacl: ACL {
            acl_revision: AclRevision::Nt4,
            ace: vec![
                ACE {
                    ace_flags: AceFlags::new()
                        .with_inherited(true)
                        .with_container_inherit(true)
                        .with_object_inherit(true),
                    value: AceValue::AccessAllowed(AccessAce {
                        access_mask: AccessMask::from_bytes(0x1f01ffu32.to_le_bytes()),
                        sid: SID::from_str("S-1-5-21-782712087-4182988437-2163400469-1001")
                            .unwrap(),
                    }),
                },
                ACE {
                    ace_flags: AceFlags::new()
                        .with_inherited(true)
                        .with_container_inherit(true)
                        .with_object_inherit(true),
                    value: AceValue::AccessAllowed(AccessAce {
                        access_mask: AccessMask::from_bytes(0x1f01ffu32.to_le_bytes()),
                        sid: SID::from_str(SID::S_ADMINISTRATORS).unwrap(),
                    }),
                },
                ACE {
                    ace_flags: AceFlags::new()
                        .with_inherited(true)
                        .with_container_inherit(true)
                        .with_object_inherit(true),
                    value: AceValue::AccessAllowed(AccessAce {
                        access_mask: AccessMask::from_bytes(0x1f01ffu32.to_le_bytes()),
                        sid: SID::from_str(SID::S_LOCAL_SYSTEM).unwrap(),
                    }),
                },
                ACE {
                    ace_flags: AceFlags::new()
                        .with_inherited(true)
                        .with_container_inherit(true)
                        .with_object_inherit(true),
                    value: AceValue::AccessAllowed(AccessAce {
                        access_mask: AccessMask::from_bytes(0x1200a9u32.to_le_bytes()),
                        sid: SID::from_str(SID::S_EVERYONE).unwrap(),
                    }),
                },
                ACE {
                    ace_flags: AceFlags::new()
                        .with_inherited(true)
                        .with_container_inherit(true)
                        .with_object_inherit(true),
                    value: AceValue::AccessAllowed(AccessAce {
                        access_mask: AccessMask::from_bytes(0x1f01ffu32.to_le_bytes()),
                        sid: SID::from_str("S-1-5-21-782712087-4182988437-2163400469-1002")
                            .unwrap(),
                    }),
                },
            ],
        }
        .into(),
    } => DACL_ONLY_SD
}

/// MS-DTYP 2.4.4.1: AceSize includes the 4-byte ACE_HEADER, so a value below 4
/// is malformed. It must fail to parse instead of underflowing the body size.
#[test]
fn ace_size_smaller_than_header_is_error() {
    use binrw::io::Cursor;

    let mut bytes = hex_to_u8_array! {DACL_ONLY_SD};
    // The DACL starts after the 20-byte SD header, and its first ACE after
    // the 8-byte ACL header; AceSize is at offset 2 of the ACE (u16 LE).
    const FIRST_ACE_SIZE: usize = 20 + 8 + 2;
    assert_eq!(
        bytes[FIRST_ACE_SIZE..FIRST_ACE_SIZE + 2],
        0x24u16.to_le_bytes()
    );
    bytes[FIRST_ACE_SIZE..FIRST_ACE_SIZE + 2].copy_from_slice(&0u16.to_le_bytes());
    let err = SecurityDescriptor::read_le(&mut Cursor::new(&bytes)).unwrap_err();
    assert!(
        err.to_string().contains("AceSize 0"),
        "unexpected error: {err}"
    );
}

/// An ACCESS_ALLOWED_ACE for `S-1-<sid_auth>-<rid>`, with `slack` after the
/// SID and counted in AceSize.
fn access_allowed_ace(sid_auth: u8, rid: u32, mask: u32, slack: &[u8]) -> Vec<u8> {
    let mut v = vec![0u8, 0];
    v.extend(((4 + 4 + 12 + slack.len()) as u16).to_le_bytes());
    v.extend(mask.to_le_bytes());
    v.extend([1, 1, 0, 0, 0, 0, 0, sid_auth]);
    v.extend(rid.to_le_bytes());
    v.extend(slack);
    v
}

/// An ACL of `aces`, with `free_space` more bytes counted in AclSize.
fn acl_bytes(aces: &[Vec<u8>], free_space: &[u8]) -> Vec<u8> {
    let body: Vec<u8> = aces.concat();
    let mut v = vec![2u8, 0];
    v.extend(((8 + body.len() + free_space.len()) as u16).to_le_bytes());
    v.extend((aces.len() as u16).to_le_bytes());
    v.extend([0, 0]);
    v.extend(body);
    v.extend(free_space);
    v
}

fn read_acl(bytes: &[u8]) -> BinResult<ACL> {
    ACL::read_le(&mut binrw::io::Cursor::new(bytes))
}

/// MS-DTYP 2.4.4.1: the next ACE starts AceSize bytes after the last one.
/// Bytes left in an ACE after its value are not read as the next ACE, and
/// must be zero.
#[test]
fn ace_slack_is_not_read_as_next_ace() {
    let decoy = access_allowed_ace(5, 18, 0x0012_0089, &[]);
    let first = access_allowed_ace(5, 18, 0x0012_0089, &decoy);
    let everyone = access_allowed_ace(1, 0, 0x001F_01FF, &[]);
    let err = read_acl(&acl_bytes(&[first, everyone.clone()], &[])).unwrap_err();
    assert!(
        err.to_string().contains("must be zero"),
        "unexpected error: {err}"
    );

    // Zero slack is skipped, and the ACE after it is read.
    let first = access_allowed_ace(5, 18, 0x0012_0089, &[0; 4]);
    let acl = read_acl(&acl_bytes(&[first, everyone], &[])).unwrap();
    assert_eq!(acl.ace.len(), 2);
    assert_eq!(
        acl.ace[1].value.as_access_allowed().unwrap().sid,
        SID::from_str(SID::S_EVERYONE).unwrap()
    );
}

/// MS-DTYP 2.4.5: the ACEs lie within AclSize; free space after them is
/// skipped.
#[test]
fn aces_are_bounded_by_acl_size() {
    let everyone = access_allowed_ace(1, 0, 0x001F_01FF, &[]);
    let mut bytes = acl_bytes(&[everyone.clone(), everyone.clone()], &[]);
    // AclSize covers only the first ACE.
    bytes[2..4].copy_from_slice(&((8 + everyone.len()) as u16).to_le_bytes());
    assert!(read_acl(&bytes).is_err());

    let bytes = acl_bytes(&[everyone], &[0xff; 8]);
    let mut cursor = binrw::io::Cursor::new(&bytes);
    let acl = ACL::read_le(&mut cursor).unwrap();
    assert_eq!(acl.ace.len(), 1);
    assert_eq!(cursor.position(), bytes.len() as u64);
}

/// MS-DTYP 2.4.6: the parts are found by their offsets, in any order.
#[test]
fn sd_parts_are_read_by_offset() {
    let dacl = acl_bytes(&[access_allowed_ace(1, 0, 0x001F_01FF, &[])], &[]);
    let mut audit = access_allowed_ace(5, 18, 1, &[]);
    audit[0] = AceType::SystemAudit as u8;
    let sacl = acl_bytes(&[audit], &[]);
    let mut sd = vec![1u8, 0];
    let control = SecurityDescriptorControl::new()
        .with_self_relative(true)
        .with_sacl_present(true)
        .with_dacl_present(true);
    sd.extend(control.into_bytes());
    sd.extend([0; 8]); // no owner, no group
    sd.extend((20 + dacl.len() as u32).to_le_bytes()); // OffsetSacl
    sd.extend(20u32.to_le_bytes()); // OffsetDacl
    sd.extend(&dacl);
    sd.extend(&sacl);

    let parsed = SecurityDescriptor::read_le(&mut binrw::io::Cursor::new(&sd)).unwrap();
    assert_eq!(parsed.dacl, Some(read_acl(&dacl).unwrap()));
    assert_eq!(parsed.sacl, Some(read_acl(&sacl).unwrap()));
}

/// A SYSTEM_RESOURCE_ATTRIBUTE_ACE (MS-DTYP 2.4.4.15) is written back as it
/// was read: its CLAIM_SECURITY_ATTRIBUTE_RELATIVE_V1 (2.4.10.1) locates the
/// name and the values by offset.
#[test]
fn resource_attribute_ace_round_trips() {
    let mut claim = Vec::new();
    claim.extend(0x14u32.to_le_bytes()); // Name
    claim.extend(3u16.to_le_bytes()); // ValueType: string
    claim.extend([0, 0]); // Reserved
    claim.extend(0x0000_0002u32.to_le_bytes()); // Flags: case sensitive
    claim.extend(1u32.to_le_bytes()); // ValueCount
    claim.extend(0x18u32.to_le_bytes()); // Value[0]
    claim.extend([b'n', 0, 0, 0]); // "n"
    claim.extend([b'v', 0, 0, 0]); // "v"
    let mut ace = access_allowed_ace(1, 0, 0, &claim);
    ace[0] = AceType::SystemResourceAttribute as u8;

    let parsed = ACE::read_le(&mut binrw::io::Cursor::new(&ace)).unwrap();
    assert_eq!(parsed.ace_type(), AceType::SystemResourceAttribute);
    let mut written = binrw::io::Cursor::new(Vec::new());
    parsed.write_le(&mut written).unwrap();
    assert_eq!(written.into_inner(), ace);
}
