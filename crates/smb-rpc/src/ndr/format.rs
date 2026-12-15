//! The NDR transfer syntaxes as types: one [`NdrFormat`] implementation per
//! syntax, holding every rule in which the syntaxes differ.
//!
//! [`NdrWriter`](super::NdrWriter), [`NdrReader`](super::NdrReader) and the
//! [`Ndr`](super::Ndr) methods are generic over the format, so the encoding
//! code is written once and compiled once per syntax. The runtime choice of
//! syntax, made at bind time, is the [`NdrSyntax`] enum; `to_bytes` and
//! `from_bytes` turn it into one of these types.
//!
//! [C706]: https://pubs.opengroup.org/onlinepubs/9629399/chap14.htm

use binrw::{BinRead, BinWrite};

use super::NdrSyntax;

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::Ndr20 {}
    impl Sealed for super::Ndr64 {}
}

/// The encoding rules of one NDR transfer syntax.
///
/// Implemented by [`Ndr20`] and [`Ndr64`] only (the trait is sealed). Each
/// rule in which NDR20 ([C706] chapter 14) and NDR64 (MS-RPCE 2.2.5) differ
/// is an associated type, constant or function here, so the codec never
/// matches on the syntax.
///
/// The alignment rules return the alignment to pad to; 1 means no padding.
///
/// [C706]: https://pubs.opengroup.org/onlinepubs/9629399/chap14.htm
pub trait NdrFormat: sealed::Sealed + Sized + 'static {
    /// The runtime value of this syntax, as negotiated in a bind.
    const SYNTAX: NdrSyntax;

    /// The integer of a pointer referent ID and of a conformance, offset or
    /// actual count. It is aligned to its size.
    type Int: for<'a> BinRead<Args<'a> = ()>
        + for<'a> BinWrite<Args<'a> = ()>
        + TryFrom<u64>
        + From<u32>
        + Into<u64>;

    /// The size, and alignment, of [`NdrFormat::Int`].
    const INT_SIZE: usize = core::mem::size_of::<Self::Int>();

    /// What the referent ID of each non-null pointer adds to the next one.
    /// The first is `0x20000`. Neither number is a spec rule: C706 14.3.11.1
    /// only asks that referent IDs identify referents within a call. They
    /// are what Windows and Samba send.
    const REFERENT_STEP: u32;

    /// The alignment to pad a structure's end to, given the structure's
    /// alignment.
    fn struct_end_align(struct_align: usize) -> usize;

    /// The alignment of a union before its discriminant, given the largest
    /// alignment of its arms.
    fn union_start_align(arms_align: usize) -> usize;

    /// The alignment of a union's arm after the discriminant, given the
    /// largest alignment of its arms.
    fn union_arm_align(arms_align: usize) -> usize;
}

/// NDR 2.0 ([C706] chapter 14), as the type [`NdrSyntax::Ndr20`] selects.
///
/// [C706]: https://pubs.opengroup.org/onlinepubs/9629399/chap14.htm
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ndr20 {}

impl NdrFormat for Ndr20 {
    const SYNTAX: NdrSyntax = NdrSyntax::Ndr20;

    /// Referent IDs are 4 bytes (C706 14.3.2, 14.3.11.1, 14.3.12.1), and so
    /// are counts (C706 14.3.3, 14.3.4).
    type Int = u32;

    /// `0x20000`, `0x20004`, `0x20008`, ...
    const REFERENT_STEP: u32 = 4;

    /// No trailing padding: a structure is aligned to its largest field and
    /// ends where its last field ends (C706 14.3.6).
    fn struct_end_align(_struct_align: usize) -> usize {
        1
    }

    /// None: a union's alignment is that of its tag and of the arm actually
    /// sent (C706 14.3.1), and each aligns itself. The largest of the tag and
    /// all arms is only the union's alignment as a member of a containing
    /// structure.
    fn union_start_align(_arms_align: usize) -> usize {
        1
    }

    /// None: the arm aligns itself (C706 14.3.1).
    fn union_arm_align(_arms_align: usize) -> usize {
        1
    }
}

/// NDR64 (MS-RPCE 2.2.5), as the type [`NdrSyntax::Ndr64`] selects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ndr64 {}

impl NdrFormat for Ndr64 {
    const SYNTAX: NdrSyntax = NdrSyntax::Ndr64;

    /// Referent IDs are 8 bytes (MS-RPCE 2.2.5.3.5), and so are counts
    /// (MS-RPCE 2.2.5.3.2, 2.2.5.3.3).
    type Int = u64;

    /// `0x20000` for every pointer, as Windows sends: Windows 11's NDR64
    /// NetrShareEnum reply (srvsvc's `NDR64_ENUM_OUT` test vector, matched
    /// again by a live capture on 2026-12-14) uses `0x20000` for all of its
    /// pointers, while its NDR20 reply counts up by 4.
    const REFERENT_STEP: u32 = 0;

    /// A structure is padded to a multiple of its alignment (MS-RPCE
    /// 2.2.5.3.4.1).
    fn struct_end_align(struct_align: usize) -> usize {
        struct_align
    }

    /// A union is aligned to the largest alignment of its arms (MS-RPCE
    /// 2.2.5.3.4.4).
    fn union_start_align(arms_align: usize) -> usize {
        arms_align
    }

    /// The selected arm is aligned to the largest alignment of all arms
    /// (MS-RPCE 2.2.5.3.4.4).
    fn union_arm_align(arms_align: usize) -> usize {
        arms_align
    }
}
