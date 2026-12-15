//! Tests of `#[derive(Ndr)]` through the public API: round trips in both
//! syntaxes, and exact bytes that pin the structure, union and parameter
//! layout rules. Parameter lists derive `NdrParams`.

use smb_rpc::ndr::*;

const SYNTAXES: [NdrSyntax; 2] = [NdrSyntax::Ndr20, NdrSyntax::Ndr64];

fn s(text: &str) -> NdrPtr<NdrString<u16>> {
    NdrPtr::from(text.parse::<NdrString<u16>>().unwrap())
}

fn round_trip<T: Ndr + PartialEq + std::fmt::Debug>(value: &T, syntax: NdrSyntax) -> Vec<u8> {
    let bytes = to_bytes(value, syntax).unwrap();
    assert_eq!(
        &from_bytes::<T>(&bytes, syntax).unwrap(),
        value,
        "{syntax:?}"
    );
    bytes
}

fn round_trip_params<T: NdrParams + PartialEq + std::fmt::Debug>(
    value: &T,
    syntax: NdrSyntax,
) -> Vec<u8> {
    let bytes = value.to_bytes(syntax).unwrap();
    assert_eq!(&T::from_bytes(&bytes, syntax).unwrap(), value, "{syntax:?}");
    bytes
}

/// Two strings around a plain field: both referents follow the structure.
#[derive(Ndr, Debug, PartialEq, Eq, Clone)]
struct TwoStrings {
    first: NdrPtr<NdrString<u16>>,
    value: u32,
    second: NdrPtr<NdrString<u16>>,
}

fn two_strings() -> TwoStrings {
    TwoStrings {
        first: s("a"),
        value: 7,
        second: s("b"),
    }
}

#[test]
fn struct_defers_both_strings() {
    let ndr20: &[u8] = &[
        0, 0, 2, 0, // first: referent
        7, 0, 0, 0, // value
        4, 0, 2, 0, // second: referent
        2, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, b'a', 0, 0, 0, // first
        2, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, b'b', 0, 0, 0, // second
    ];
    let ndr64: &[u8] = &[
        0, 0, 2, 0, 0, 0, 0, 0, // first: referent
        7, 0, 0, 0, 0, 0, 0, 0, // value, padding
        0, 0, 2, 0, 0, 0, 0, 0, // second: referent
        2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, // first
        b'a', 0, 0, 0, 0, 0, 0, 0, // first's characters, padding
        2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, // second
        b'b', 0, 0, 0,
    ];
    assert_eq!(round_trip(&two_strings(), NdrSyntax::Ndr20), ndr20);
    assert_eq!(round_trip(&two_strings(), NdrSyntax::Ndr64), ndr64);
}

#[test]
fn array_of_structs_round_trips() {
    let mut other = two_strings();
    other.first = NdrPtr::new(None);
    other.second = s("second");
    let array = NdrArray::from(vec![two_strings(), other]);
    for syntax in SYNTAXES {
        round_trip(&array, syntax);
    }
}

/// A tuple struct, to check unnamed fields.
#[derive(Ndr, Debug, PartialEq, Eq)]
struct Tuple(u16, NdrPtr<u32>);

#[test]
fn tuple_struct_round_trips() {
    for syntax in SYNTAXES {
        round_trip(&Tuple(3, NdrPtr::from(9)), syntax);
    }
}

const CASE_STRING: u32 = 2;

#[derive(Ndr, Debug, PartialEq, Eq)]
#[ndr(switch_type = u32)]
enum Union {
    #[ndr(case = 1)]
    Number(NdrPtr<u32>),
    #[ndr(case = CASE_STRING)]
    Text(NdrPtr<NdrString<u16>>),
}

#[test]
fn union_round_trips() {
    for syntax in SYNTAXES {
        round_trip(&Union::Number(NdrPtr::from(5)), syntax);
        round_trip(&Union::Number(NdrPtr::new(None)), syntax);
        round_trip(&Union::Text(s("text")), syntax);
    }
}

#[test]
fn union_arm_alignment() {
    let value = Union::Number(NdrPtr::from(5));
    assert_eq!(
        to_bytes(&value, NdrSyntax::Ndr20).unwrap(),
        [1, 0, 0, 0, 0, 0, 2, 0, 5, 0, 0, 0]
    );
    // NDR64 aligns the arm to the union's alignment, 8.
    assert_eq!(
        to_bytes(&value, NdrSyntax::Ndr64).unwrap(),
        [
            1, 0, 0, 0, 0, 0, 0, 0, // discriminant, padding
            0, 0, 2, 0, 0, 0, 0, 0, // referent
            5, 0, 0, 0
        ]
    );
}

#[derive(Ndr, Debug, PartialEq, Eq)]
#[ndr(switch_type = u32)]
enum SmallArms {
    #[ndr(case = 1)]
    A(u16),
    #[ndr(case = 2)]
    B(u16),
}

/// NDR64 aligns the arm to the arms' alignment (2), not the union's (4).
#[test]
fn union_arm_aligns_to_arms_only() {
    for syntax in SYNTAXES {
        assert_eq!(
            round_trip(&SmallArms::B(0x0102), syntax),
            [2, 0, 0, 0, 0x02, 0x01],
            "{syntax:?}"
        );
        round_trip(&SmallArms::A(7), syntax);
    }
}

#[derive(Ndr, Debug, PartialEq, Eq)]
#[ndr(switch_type = u32)]
enum WideArms {
    #[ndr(case = 1)]
    Small(u32),
    #[ndr(case = 2)]
    Large(u64),
}

#[derive(NdrParams, Debug, PartialEq, Eq)]
struct U32ThenUnion {
    a: u32,
    u: WideArms,
}

/// NDR20 aligns a union only to its tag and the arm sent (C706 14.3.1), not
/// to its largest arm. NDR64 aligns the union, and then the arm, to the
/// largest arm (MS-RPCE 2.2.5.3.4.4).
#[test]
fn union_start_aligns_to_arms_in_ndr64_only() {
    let value = U32ThenUnion {
        a: 3,
        u: WideArms::Small(7),
    };
    assert_eq!(
        round_trip_params(&value, NdrSyntax::Ndr20),
        [
            3, 0, 0, 0, // a
            1, 0, 0, 0, // discriminant
            7, 0, 0, 0, // Small
        ]
    );
    assert_eq!(
        round_trip_params(&value, NdrSyntax::Ndr64),
        [
            3, 0, 0, 0, 0, 0, 0, 0, // a, padding to the largest arm
            1, 0, 0, 0, 0, 0, 0, 0, // discriminant, padding to the largest arm
            7, 0, 0, 0, // Small
        ]
    );
    for syntax in SYNTAXES {
        round_trip_params(
            &U32ThenUnion {
                a: 3,
                u: WideArms::Large(0x0102_0304_0506_0708),
            },
            syntax,
        );
    }
}

/// A union whose alignment (8) is larger than the size of one of its arms.
#[derive(Ndr, Debug, PartialEq, Eq)]
#[ndr(switch_type = u32)]
enum ByteOrQuad {
    #[ndr(case = 1)]
    Small(u8),
    #[ndr(case = 2)]
    Large(u64),
}

/// The array decoder must not assume an element takes its alignment in
/// bytes: in NDR20 `ByteOrQuad` aligns to 8, but `Small` encodes in 5 bytes
/// (a 4-byte discriminant and the `u8`). A one-element array of it at the
/// end of the stub is 9 bytes, less than its count times 8.
#[test]
fn array_count_bound_allows_elements_smaller_than_their_alignment() {
    let array = NdrArray::from(vec![ByteOrQuad::Small(0xaa)]);
    assert_eq!(ByteOrQuad::ndr_align::<format::Ndr20>(), 8);
    assert_eq!(
        round_trip(&array, NdrSyntax::Ndr20),
        [
            1, 0, 0, 0, // count
            1, 0, 0, 0,    // discriminant
            0xaa, // Small
        ]
    );
}

#[test]
fn union_rejects_unknown_discriminant() {
    for syntax in SYNTAXES {
        let bytes = [3u8; 16];
        assert!(from_bytes::<Union>(&bytes, syntax).is_err());
    }
}

#[derive(NdrParams, Debug, PartialEq, Eq)]
struct Params {
    server: NdrPtr<NdrString<u16>>,
    level: u32,
    resume: NdrPtr<u32>,
}

#[test]
fn params_write_each_field_whole() {
    let value = Params {
        server: s("a"),
        level: 1,
        resume: NdrPtr::from(9),
    };
    let ndr20: &[u8] = &[
        0, 0, 2, 0, // server: referent
        2, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, b'a', 0, 0, 0, // server
        1, 0, 0, 0, // level
        4, 0, 2, 0, // resume: referent
        9, 0, 0, 0, // resume
    ];
    let ndr64: &[u8] = &[
        0, 0, 2, 0, 0, 0, 0, 0, // server: referent
        2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, // server
        b'a', 0, 0, 0, // server's characters
        1, 0, 0, 0, // level
        0, 0, 2, 0, 0, 0, 0, 0, // resume: referent
        9, 0, 0, 0, // resume
    ];
    assert_eq!(round_trip_params(&value, NdrSyntax::Ndr20), ndr20);
    assert_eq!(round_trip_params(&value, NdrSyntax::Ndr64), ndr64);
}

/// A generic struct with no bounds declared, as srvsvc's containers are.
#[derive(Ndr, Debug, PartialEq, Eq)]
struct Container<T> {
    entries_read: u32,
    buffer: NdrPtr<NdrArray<T>>,
}

#[test]
fn generic_struct_round_trips() {
    let value = Container {
        entries_read: 2,
        buffer: NdrPtr::from(NdrArray::from(vec![two_strings(), two_strings()])),
    };
    for syntax in SYNTAXES {
        round_trip(&value, syntax);
    }
    let empty = Container::<u32> {
        entries_read: 0,
        buffer: NdrPtr::new(None),
    };
    for syntax in SYNTAXES {
        round_trip(&empty, syntax);
    }
}

#[derive(Ndr, Debug, PartialEq, Eq)]
struct U32ThenPtr {
    value: u32,
    ptr: NdrPtr<u32>,
}

#[test]
fn struct_pads_inside_to_pointer_alignment() {
    let value = U32ThenPtr {
        value: 0x11,
        ptr: NdrPtr::new(None),
    };
    assert_eq!(
        round_trip(&value, NdrSyntax::Ndr64),
        [0x11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(
        round_trip(&value, NdrSyntax::Ndr20),
        [0x11, 0, 0, 0, 0, 0, 0, 0]
    );
}

#[derive(Ndr, Debug, PartialEq, Eq)]
struct PtrThenU32 {
    ptr: NdrPtr<u32>,
    value: u32,
}

#[test]
fn ndr64_pads_struct_end_to_its_alignment() {
    let item = |value| PtrThenU32 {
        ptr: NdrPtr::new(None),
        value,
    };
    let array = NdrArray::from(vec![item(0x11), item(0x22)]);
    assert_eq!(
        round_trip(&array, NdrSyntax::Ndr64),
        [
            2, 0, 0, 0, 0, 0, 0, 0, // count
            0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0, 0, 0, 0, 0, 0, 0, // 16-byte element
            0, 0, 0, 0, 0, 0, 0, 0, 0x22, 0, 0, 0, 0, 0, 0, 0, // 16-byte element
        ]
    );
    assert_eq!(
        round_trip(&array, NdrSyntax::Ndr20),
        [
            2, 0, 0, 0, // count
            0, 0, 0, 0, 0x11, 0, 0, 0, // 8-byte element
            0, 0, 0, 0, 0x22, 0, 0, 0, // 8-byte element
        ]
    );
}
