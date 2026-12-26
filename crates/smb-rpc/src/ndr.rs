//! NDR encoding of DCE/RPC stub data.
//!
//! A type describes its NDR shape once, by implementing [`Ndr`] (usually with
//! `#[derive(Ndr)]`). The transfer syntax is not part of the type, so the
//! same value can be encoded as NDR 2.0 ([C706] chapter 14) or as NDR64
//! (MS-RPCE 2.2.5), depending on what the server accepted at bind time.
//!
//! Each syntax is a type that implements [`NdrFormat`]: [`format::Ndr20`]
//! and [`format::Ndr64`]. It holds the rules in which the syntaxes differ,
//! and [`NdrWriter`], [`NdrReader`] and the [`Ndr`] methods are generic over
//! it. The syntax chosen at bind time is a runtime [`NdrSyntax`]; [`to_bytes`]
//! and [`from_bytes`] take it and pick the matching type, once per call.
//!
//! ```
//! use smb_rpc::ndr::*;
//!
//! #[derive(Ndr, Debug, PartialEq, Eq)]
//! struct Example {
//!     name: NdrPtr<NdrString<u16>>,
//!     value: u32,
//! }
//!
//! let example = Example {
//!     name: NdrPtr::from("ab".parse::<NdrString<u16>>().unwrap()),
//!     value: 7,
//! };
//! for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
//!     let bytes = to_bytes(&example, syntax).unwrap();
//!     assert_eq!(from_bytes::<Example>(&bytes, syntax).unwrap(), example);
//! }
//! ```
//!
//! ## How a value is encoded
//!
//! NDR writes the referents of embedded pointers after the constructed type
//! that holds them ([C706] 14.3.12.3). [`Ndr`] models this with two phases:
//! [`Ndr::write_inline`] writes the fixed part of a value (plain fields and
//! pointer referent IDs), and [`Ndr::write_deferred`] writes the referents of
//! its pointers, each one inline part first, then its own deferred part.
//! Reading mirrors this with [`Ndr::read_inline`] and [`Ndr::read_deferred`].
//!
//! [C706]: https://pubs.opengroup.org/onlinepubs/9629399/chap14.htm

use std::io::{Cursor, Seek, SeekFrom, Write};
use std::marker::PhantomData;

use binrw::{BinRead, BinResult, BinWrite, Endian};
use smb_dtyp::make_guid;

use crate::pdu::DceRpcSyntaxId;

mod array;
pub mod format;
mod ptr;
mod string;

pub use array::*;
pub use format::NdrFormat;
use format::{Ndr20, Ndr64};
pub use ptr::*;
pub use string::*;

/// Derives [`Ndr`] for a structure or a union. See the `smb-rpc-derive`
/// crate for the attributes. The parameters of a call derive
/// [`NdrParams`](derive@NdrParams) instead.
///
/// The generated code names `::binrw`, so a crate that derives `Ndr` must
/// depend on `binrw` directly.
///
/// A structure must have at least one field, since NDR types are never
/// zero-sized:
///
/// ```compile_fail
/// use smb_rpc::ndr::Ndr;
/// #[derive(Ndr)]
/// struct Unit;
/// ```
///
/// ```compile_fail
/// use smb_rpc::ndr::Ndr;
/// #[derive(Ndr)]
/// struct EmptyNamed {}
/// ```
///
/// ```compile_fail
/// use smb_rpc::ndr::Ndr;
/// #[derive(Ndr)]
/// struct EmptyTuple();
/// ```
///
/// A conformant type ([`NdrString`], [`NdrArray`]) inline in a structure or
/// a union arm fails to compile when the type is encoded or decoded, since
/// C706 14.3.7 would move its count to the start of the structure (see
/// [`Ndr::CONFORMANT`]):
///
/// ```compile_fail,E0080
/// use smb_rpc::ndr::*;
/// #[derive(Ndr)]
/// struct Inline {
///     value: u32,
///     name: NdrString<u16>,
/// }
/// let value = Inline { value: 1, name: "a".parse().unwrap() };
/// to_bytes(&value, NdrSyntax::Ndr20).unwrap();
/// ```
///
/// ```compile_fail,E0080
/// use smb_rpc::ndr::*;
/// #[derive(Ndr)]
/// #[ndr(switch_type = u32)]
/// enum Inline {
///     #[ndr(case = 1)]
///     Values(NdrArray<u32>),
/// }
/// to_bytes(&Inline::Values(vec![1].into()), NdrSyntax::Ndr20).unwrap();
/// ```
///
/// The same types behind an [`NdrPtr`] compile:
///
/// ```
/// use smb_rpc::ndr::*;
/// #[derive(Ndr)]
/// struct Inline {
///     value: u32,
///     name: NdrPtr<NdrString<u16>>,
/// }
/// let value = Inline { value: 1, name: "a".parse::<NdrString<u16>>().unwrap().into() };
/// to_bytes(&value, NdrSyntax::Ndr20).unwrap();
///
/// #[derive(Ndr)]
/// #[ndr(switch_type = u32)]
/// enum Union {
///     #[ndr(case = 1)]
///     Values(NdrPtr<NdrArray<u32>>),
/// }
/// to_bytes(&Union::Values(NdrArray::from(vec![1]).into()), NdrSyntax::Ndr20).unwrap();
/// ```
///
/// Two union arms with the same literal case value are a compile error.
/// Integer literals are compared by value; cases that are not literals,
/// such as constants, are not checked:
///
/// ```compile_fail
/// use smb_rpc::ndr::*;
/// #[derive(Ndr)]
/// #[ndr(switch_type = u32)]
/// enum Duplicate {
///     #[ndr(case = 1)]
///     A(u32),
///     #[ndr(case = 0x1)]
///     B(u16),
/// }
/// ```
pub use smb_rpc_derive::Ndr;

/// Derives [`NdrParams`] for a struct whose fields are the parameters of
/// one direction of an RPC call, in IDL order. See the `smb-rpc-derive`
/// crate.
///
/// A parameter list is not an [`Ndr`] type, so it cannot be nested in one:
///
/// ```compile_fail,E0277
/// use smb_rpc::ndr::*;
/// #[derive(NdrParams)]
/// struct Params {
///     level: u32,
/// }
/// #[derive(Ndr)]
/// struct Outer {
///     params: Params,
/// }
/// ```
///
/// An empty list is a compile error, like an empty structure; a call with
/// no parameters in one direction uses `()`:
///
/// ```compile_fail
/// use smb_rpc::ndr::NdrParams;
/// #[derive(NdrParams)]
/// struct NoParams {}
/// ```
pub use smb_rpc_derive::NdrParams;

/// The NDR 2.0 transfer syntax (MS-RPCE 2.2.4.12).
pub const NDR20_SYNTAX_ID: DceRpcSyntaxId = DceRpcSyntaxId {
    uuid: make_guid!("8a885d04-1ceb-11c9-9fe8-08002b104860"),
    version: 2,
};

/// The NDR64 transfer syntax (MS-RPCE 2.2.5.1).
pub const NDR64_SYNTAX_ID: DceRpcSyntaxId = DceRpcSyntaxId {
    uuid: make_guid!("71710533-beba-4937-8319-b5dbef9ccc36"),
    version: 1,
};

/// An NDR transfer syntax, as a runtime value: the one a bind selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NdrSyntax {
    /// NDR 2.0, the DCE transfer syntax: 32-bit pointers and counts. Its
    /// rules are [`format::Ndr20`].
    Ndr20,
    /// NDR64: 64-bit pointers and counts. Its rules are [`format::Ndr64`].
    Ndr64,
}

impl NdrSyntax {
    /// The transfer syntax identifier offered in a bind.
    pub const fn syntax_id(self) -> DceRpcSyntaxId {
        match self {
            NdrSyntax::Ndr20 => NDR20_SYNTAX_ID,
            NdrSyntax::Ndr64 => NDR64_SYNTAX_ID,
        }
    }

    /// The syntax a transfer syntax identifier names, if it is an NDR one.
    pub fn from_syntax_id(id: &DceRpcSyntaxId) -> Option<Self> {
        NdrSyntaxes::PREFERENCE
            .into_iter()
            .find(|s| &s.syntax_id() == id)
    }
}

/// A non-empty set of NDR transfer syntaxes, such as the ones a client offers
/// in a bind.
///
/// Build one from [`NdrSyntaxes::NDR20`], [`NdrSyntaxes::NDR64`] and `|`, or
/// take [`NdrSyntaxes::all`], the default. There is no empty set, so a bind
/// always offers at least one NDR syntax.
///
/// ```
/// use smb_rpc::ndr::{NdrSyntax, NdrSyntaxes};
///
/// let both = NdrSyntaxes::NDR20 | NdrSyntaxes::NDR64;
/// assert_eq!(both, NdrSyntaxes::all());
/// assert_eq!(both.iter().collect::<Vec<_>>(), [NdrSyntax::Ndr64, NdrSyntax::Ndr20]);
/// assert!(!NdrSyntaxes::NDR20.contains(NdrSyntax::Ndr64));
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct NdrSyntaxes(u8);

impl NdrSyntaxes {
    /// NDR 2.0 only.
    pub const NDR20: Self = Self::of(NdrSyntax::Ndr20);
    /// NDR64 only.
    pub const NDR64: Self = Self::of(NdrSyntax::Ndr64);

    /// The syntaxes in preference order: NDR64 first, as Windows clients
    /// offer them.
    const PREFERENCE: [NdrSyntax; 2] = [NdrSyntax::Ndr64, NdrSyntax::Ndr20];

    const fn of(syntax: NdrSyntax) -> Self {
        Self(1 << syntax as u8)
    }

    /// Every NDR syntax: NDR20 and NDR64.
    pub const fn all() -> Self {
        Self(Self::NDR20.0 | Self::NDR64.0)
    }

    /// Whether `syntax` is in the set.
    pub const fn contains(self, syntax: NdrSyntax) -> bool {
        self.0 & Self::of(syntax).0 != 0
    }

    /// The syntaxes in the set, in preference order: NDR64 first.
    pub fn iter(self) -> impl Iterator<Item = NdrSyntax> {
        Self::PREFERENCE
            .into_iter()
            .filter(move |s| self.contains(*s))
    }
}

impl Default for NdrSyntaxes {
    fn default() -> Self {
        Self::all()
    }
}

impl From<NdrSyntax> for NdrSyntaxes {
    fn from(syntax: NdrSyntax) -> Self {
        Self::of(syntax)
    }
}

impl std::ops::BitOr for NdrSyntaxes {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl std::fmt::Debug for NdrSyntaxes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

/// The first referent ID that Windows and Samba use for a non-null pointer.
const FIRST_REFERENT_ID: u32 = 0x0002_0000;

/// The largest NDR alignment: NDR aligns primitives to their size, at most
/// 8 bytes ([C706] 14.2.2, MS-RPCE 2.2.5.3.4).
///
/// [C706]: https://pubs.opengroup.org/onlinepubs/9629399/chap14.htm
const MAX_ALIGN: usize = 8;

/// Checks an alignment given to [`NdrWriter::align`] or
/// [`NdrReader::align`]: a power of two up to [`MAX_ALIGN`]. Hand-written
/// impls pass their own values, so a bad one is an error, not a panic.
fn check_align(to: usize, pos: u64) -> BinResult<()> {
    if to.is_power_of_two() && to <= MAX_ALIGN {
        return Ok(());
    }
    Err(binrw::Error::AssertFail {
        pos,
        message: format!("NDR alignment {to} is not 1, 2, 4 or 8"),
    })
}

/// Writes NDR stub data in the transfer syntax `F`.
pub struct NdrWriter<F: NdrFormat> {
    cursor: Cursor<Vec<u8>>,
    /// The next referent ID.
    next_referent: u32,
    format: PhantomData<F>,
}

impl<F: NdrFormat> NdrWriter<F> {
    pub fn new() -> Self {
        Self {
            cursor: Cursor::new(Vec::new()),
            next_referent: FIRST_REFERENT_ID,
            format: PhantomData,
        }
    }

    pub fn into_inner(self) -> Vec<u8> {
        self.cursor.into_inner()
    }

    /// The position in the stub, from its start.
    pub fn position(&self) -> u64 {
        self.cursor.position()
    }

    /// Pads with zeros to a multiple of `to` from the start of the stub.
    /// `to` must be 1, 2, 4 or 8; anything else is an error.
    pub fn align(&mut self, to: usize) -> BinResult<()> {
        check_align(to, self.cursor.position())?;
        let pos = self.cursor.position() as usize;
        let pad = pos.next_multiple_of(to) - pos;
        self.cursor.write_all(&[0u8; MAX_ALIGN][..pad])?;
        Ok(())
    }

    /// Writes a value with `binrw`, little-endian, with no alignment.
    pub fn write<T>(&mut self, value: &T) -> BinResult<()>
    where
        T: for<'a> BinWrite<Args<'a> = ()>,
    {
        value.write_options(&mut self.cursor, Endian::Little, ())
    }

    /// Writes a conformance, offset or actual count as [`NdrFormat::Int`],
    /// aligned to its size. A count that does not fit is an error.
    pub fn write_count(&mut self, count: usize) -> BinResult<()> {
        self.align(F::INT_SIZE)?;
        let value = F::Int::try_from(count as u64).map_err(|_| binrw::Error::AssertFail {
            pos: self.cursor.position(),
            message: format!(
                "{:?} count {count} does not fit in {} bits",
                F::SYNTAX,
                F::INT_SIZE * 8
            ),
        })?;
        self.write(&value)
    }

    /// Writes the referent ID of a unique pointer: 0 for null. Non-null IDs
    /// start at `0x20000` and step by [`NdrFormat::REFERENT_STEP`].
    pub fn write_referent(&mut self, present: bool) -> BinResult<()> {
        self.align(F::INT_SIZE)?;
        let id = if present {
            // IDs don't wrap: a wrapped ID would reach 0, which reads back
            // as a null pointer. No real stub gets near the end, so stop
            // with an error there (giving up the last ID).
            let id = self.next_referent;
            self.next_referent =
                id.checked_add(F::REFERENT_STEP)
                    .ok_or_else(|| binrw::Error::AssertFail {
                        pos: self.cursor.position(),
                        message: "no NDR referent IDs left: all 32-bit IDs are used".into(),
                    })?;
            id
        } else {
            0
        };
        self.write(&F::Int::from(id))
    }

    /// Ends a structure of alignment `align`: pads to
    /// [`NdrFormat::struct_end_align`].
    pub fn end_struct(&mut self, align: usize) -> BinResult<()> {
        self.align(F::struct_end_align(align))
    }

    /// Aligns the start of a union, before its discriminant, to
    /// [`NdrFormat::union_start_align`]. `arms_align` is the largest
    /// alignment of the union's arms.
    pub fn union_start(&mut self, arms_align: usize) -> BinResult<()> {
        self.align(F::union_start_align(arms_align))
    }

    /// Aligns the arm of a union, after its discriminant, to
    /// [`NdrFormat::union_arm_align`].
    pub fn union_arm(&mut self, arms_align: usize) -> BinResult<()> {
        self.align(F::union_arm_align(arms_align))
    }
}

impl<F: NdrFormat> Default for NdrWriter<F> {
    fn default() -> Self {
        Self::new()
    }
}

/// Reads NDR stub data in the transfer syntax `F`.
pub struct NdrReader<'a, F: NdrFormat> {
    cursor: Cursor<&'a [u8]>,
    format: PhantomData<F>,
}

impl<'a, F: NdrFormat> NdrReader<'a, F> {
    pub fn new(data: &'a [u8]) -> Self {
        Self {
            cursor: Cursor::new(data),
            format: PhantomData,
        }
    }

    /// The position in the stub, from its start.
    pub fn position(&self) -> u64 {
        self.cursor.position()
    }

    /// Bytes left to read.
    pub fn remaining(&self) -> usize {
        let data = self.cursor.get_ref();
        data.len().saturating_sub(self.cursor.position() as usize)
    }

    /// Skips padding to a multiple of `to` from the start of the stub.
    /// `to` must be 1, 2, 4 or 8; anything else is an error.
    pub fn align(&mut self, to: usize) -> BinResult<()> {
        check_align(to, self.cursor.position())?;
        let pos = self.cursor.position() as usize;
        let pad = pos.next_multiple_of(to) - pos;
        if pad > self.remaining() {
            return Err(binrw::Error::Io(std::io::ErrorKind::UnexpectedEof.into()));
        }
        self.cursor.seek(SeekFrom::Current(pad as i64))?;
        Ok(())
    }

    /// Reads a value with `binrw`, little-endian, with no alignment.
    pub fn read<T>(&mut self) -> BinResult<T>
    where
        T: for<'b> BinRead<Args<'b> = ()>,
    {
        T::read_options(&mut self.cursor, Endian::Little, ())
    }

    /// Reads a conformance, offset or actual count.
    pub fn read_count(&mut self) -> BinResult<u64> {
        self.align(F::INT_SIZE)?;
        Ok(self.read::<F::Int>()?.into())
    }

    /// Reads a count of items that each take at least `min_item_size` bytes,
    /// and checks that that many items can fit in what is left of the stub,
    /// so a bad count cannot cause a huge allocation.
    ///
    /// `min_item_size` must be a lower bound on the encoded size of every
    /// item, or valid data is rejected. An item's alignment is not one: a
    /// union aligned to 8 may encode in 5 bytes. Use 1 when nothing better
    /// is known; no NDR type encodes to zero bytes.
    pub fn read_bounded_count(&mut self, min_item_size: usize) -> BinResult<usize> {
        let count = self.read_count()?;
        let pos = self.cursor.position();
        let fits = usize::try_from(count)
            .ok()
            .filter(|c| c.saturating_mul(min_item_size.max(1)) <= self.remaining());
        fits.ok_or_else(|| binrw::Error::AssertFail {
            pos,
            message: format!("NDR count {count} is larger than the remaining stub data"),
        })
    }

    /// Reads a pointer referent ID: 0 means null. Any other value is opaque.
    pub fn read_referent(&mut self) -> BinResult<u64> {
        self.read_count()
    }

    /// See [`NdrWriter::end_struct`].
    pub fn end_struct(&mut self, align: usize) -> BinResult<()> {
        self.align(F::struct_end_align(align))
    }

    /// See [`NdrWriter::union_start`].
    pub fn union_start(&mut self, arms_align: usize) -> BinResult<()> {
        self.align(F::union_start_align(arms_align))
    }

    /// See [`NdrWriter::union_arm`].
    pub fn union_arm(&mut self, arms_align: usize) -> BinResult<()> {
        self.align(F::union_arm_align(arms_align))
    }

    /// The error for a union discriminant that matches no arm.
    pub fn bad_discriminant(&self, discriminant: impl std::fmt::Debug) -> binrw::Error {
        binrw::Error::AssertFail {
            pos: self.cursor.position(),
            message: format!("NDR union discriminant {discriminant:?} matches no arm"),
        }
    }
}

/// A type with an NDR representation, in every transfer syntax.
///
/// Each method is generic over the transfer syntax `F`
/// ([`format::Ndr20`] or [`format::Ndr64`]), and aligns the stream itself. A value is written whole by
/// [`Ndr::write_inline`] followed by [`Ndr::write_deferred`]; see the module
/// documentation.
///
/// A hand-written implementation builds on the [`NdrWriter`] and
/// [`NdrReader`] helpers, which apply the rules of `F`:
///
/// ```
/// use binrw::BinResult;
/// use smb_rpc::ndr::*;
///
/// /// Two `u16`s, encoded as one `u32`.
/// #[derive(Debug, PartialEq)]
/// struct Pair(u16, u16);
///
/// impl Ndr for Pair {
///     fn ndr_align<F: NdrFormat>() -> usize {
///         4
///     }
///     fn write_inline<F: NdrFormat>(&self, w: &mut NdrWriter<F>) -> BinResult<()> {
///         w.align(4)?;
///         w.write(&self.0)?;
///         w.write(&self.1)
///     }
///     fn write_deferred<F: NdrFormat>(&self, _w: &mut NdrWriter<F>) -> BinResult<()> {
///         Ok(()) // no pointers
///     }
///     fn read_inline<F: NdrFormat>(r: &mut NdrReader<'_, F>) -> BinResult<Self> {
///         r.align(4)?;
///         Ok(Pair(r.read()?, r.read()?))
///     }
///     fn read_deferred<F: NdrFormat>(&mut self, _r: &mut NdrReader<'_, F>) -> BinResult<()> {
///         Ok(())
///     }
/// }
///
/// let bytes = to_bytes(&Pair(1, 2), NdrSyntax::Ndr64).unwrap();
/// assert_eq!(bytes, [1, 0, 2, 0]);
/// ```
pub trait Ndr: Sized {
    /// Whether the type is conformant: its encoding starts with a maximum
    /// count, as [`NdrArray`] and [`NdrString`] do.
    ///
    /// Inline in a structure or a union arm, C706 14.3.7 moves that count to
    /// the start of the enclosing structure, which this crate does not do.
    /// So `#[derive(Ndr)]` rejects a conformant field or arm at compile time,
    /// and [`NdrArray`] rejects conformant elements. Behind an [`NdrPtr`]
    /// the type is written whole, with its count in place, so that is where
    /// conformant types belong.
    const CONFORMANT: bool = false;

    /// The alignment of the type in `F`.
    fn ndr_align<F: NdrFormat>() -> usize;

    /// Writes the fixed part of the value: plain fields and pointer referent
    /// IDs.
    fn write_inline<F: NdrFormat>(&self, w: &mut NdrWriter<F>) -> BinResult<()>;

    /// Writes the referents of the pointers the value holds.
    ///
    /// Required, so that a hand-written impl holding pointers cannot forget
    /// it. A type with no pointers returns `Ok(())`.
    fn write_deferred<F: NdrFormat>(&self, w: &mut NdrWriter<F>) -> BinResult<()>;

    /// Reads the fixed part of the value. Pointers are left pending.
    fn read_inline<F: NdrFormat>(r: &mut NdrReader<'_, F>) -> BinResult<Self>;

    /// Reads the referents of the pointers left pending by
    /// [`Ndr::read_inline`].
    ///
    /// Required, like [`Ndr::write_deferred`]. A type with no pointers
    /// returns `Ok(())`.
    fn read_deferred<F: NdrFormat>(&mut self, r: &mut NdrReader<'_, F>) -> BinResult<()>;
}

/// The parameters of one direction of an RPC call: the stub data of a
/// request or of a response, usually derived with
/// [`#[derive(NdrParams)]`](derive@NdrParams).
///
/// Each parameter is a top-level NDR value, written whole (inline part,
/// then deferred part) before the next ([C706] 14.3.12.3 defers referents
/// only within a constructed type). There is no alignment or padding of the
/// list as a whole, so a list is not an [`Ndr`] type and cannot be nested
/// in one. A top-level parameter may be conformant ([`NdrString`],
/// [`NdrArray`]): its count is written in place.
///
/// `()` is the empty list, for a call with no parameters in one direction.
///
/// [C706]: https://pubs.opengroup.org/onlinepubs/9629399/chap14.htm
pub trait NdrParams: Sized {
    /// Writes every parameter, in order, each one whole.
    fn encode<F: NdrFormat>(&self, w: &mut NdrWriter<F>) -> BinResult<()>;

    /// Reads every parameter, in order, each one whole.
    fn decode<F: NdrFormat>(r: &mut NdrReader<'_, F>) -> BinResult<Self>;

    /// Encodes the parameters in `syntax`, as the stub data of a PDU.
    ///
    /// This, [`NdrParams::from_bytes`], [`to_bytes`] and [`from_bytes`] are
    /// where the runtime syntax becomes a [`NdrFormat`] type.
    fn to_bytes(&self, syntax: NdrSyntax) -> BinResult<Vec<u8>> {
        fn run<F: NdrFormat, P: NdrParams>(params: &P) -> BinResult<Vec<u8>> {
            let mut w = NdrWriter::<F>::new();
            params.encode(&mut w)?;
            Ok(w.into_inner())
        }
        match syntax {
            NdrSyntax::Ndr20 => run::<Ndr20, Self>(self),
            NdrSyntax::Ndr64 => run::<Ndr64, Self>(self),
        }
    }

    /// Decodes the parameters in `syntax` from the stub data of a PDU.
    /// Bytes after the last parameter are ignored.
    fn from_bytes(data: &[u8], syntax: NdrSyntax) -> BinResult<Self> {
        fn run<F: NdrFormat, P: NdrParams>(data: &[u8]) -> BinResult<P> {
            P::decode(&mut NdrReader::<F>::new(data))
        }
        match syntax {
            NdrSyntax::Ndr20 => run::<Ndr20, Self>(data),
            NdrSyntax::Ndr64 => run::<Ndr64, Self>(data),
        }
    }
}

impl NdrParams for () {
    fn encode<F: NdrFormat>(&self, _w: &mut NdrWriter<F>) -> BinResult<()> {
        Ok(())
    }

    fn decode<F: NdrFormat>(_r: &mut NdrReader<'_, F>) -> BinResult<Self> {
        Ok(())
    }
}

/// Encodes a value, inline and deferred parts, in `syntax`.
///
/// This and [`from_bytes`] are where the runtime syntax becomes a
/// [`NdrFormat`] type.
pub fn to_bytes<T: Ndr>(value: &T, syntax: NdrSyntax) -> BinResult<Vec<u8>> {
    match syntax {
        NdrSyntax::Ndr20 => encode::<Ndr20, T>(value),
        NdrSyntax::Ndr64 => encode::<Ndr64, T>(value),
    }
}

/// Decodes a value, inline and deferred parts, in `syntax`. Bytes after the
/// value are ignored.
pub fn from_bytes<T: Ndr>(data: &[u8], syntax: NdrSyntax) -> BinResult<T> {
    match syntax {
        NdrSyntax::Ndr20 => decode::<Ndr20, T>(data),
        NdrSyntax::Ndr64 => decode::<Ndr64, T>(data),
    }
}

fn encode<F: NdrFormat, T: Ndr>(value: &T) -> BinResult<Vec<u8>> {
    let mut w = NdrWriter::<F>::new();
    value.write_inline(&mut w)?;
    value.write_deferred(&mut w)?;
    Ok(w.into_inner())
}

fn decode<F: NdrFormat, T: Ndr>(data: &[u8]) -> BinResult<T> {
    let mut r = NdrReader::<F>::new(data);
    let mut value = T::read_inline(&mut r)?;
    value.read_deferred(&mut r)?;
    Ok(value)
}

/// Implements [`Ndr`] for types that `binrw` reads and writes with no
/// arguments and that have no pointers, such as bitfields and `repr` enums.
///
/// Each type is given with the primitive it is encoded as, and must encode
/// to exactly its size (checked with `debug_assert`). NDR aligns a
/// primitive to its size ([C706] 14.2.2), in both syntaxes, so the type
/// takes the alignment of that primitive:
///
/// ```ignore
/// impl_ndr_leaf!(ShareType => u32, ShareInfoLevel => u32);
/// ```
///
/// [C706]: https://pubs.opengroup.org/onlinepubs/9629399/chap14.htm
#[macro_export]
macro_rules! impl_ndr_leaf {
    ($($t:ty => $repr:ty),* $(,)?) => {$(
        impl $crate::ndr::Ndr for $t {
            fn ndr_align<__NdrF: $crate::ndr::NdrFormat>() -> usize {
                ::core::mem::size_of::<$repr>()
            }
            fn write_inline<__NdrF: $crate::ndr::NdrFormat>(
                &self,
                w: &mut $crate::ndr::NdrWriter<__NdrF>,
            ) -> ::binrw::BinResult<()> {
                w.align(::core::mem::size_of::<$repr>())?;
                let start = w.position();
                w.write(self)?;
                debug_assert_eq!(
                    w.position() - start,
                    ::core::mem::size_of::<$repr>() as u64,
                    "{} must encode as {}",
                    ::core::stringify!($t),
                    ::core::stringify!($repr),
                );
                Ok(())
            }
            fn write_deferred<__NdrF: $crate::ndr::NdrFormat>(
                &self,
                _w: &mut $crate::ndr::NdrWriter<__NdrF>,
            ) -> ::binrw::BinResult<()> {
                Ok(())
            }
            fn read_inline<__NdrF: $crate::ndr::NdrFormat>(
                r: &mut $crate::ndr::NdrReader<'_, __NdrF>,
            ) -> ::binrw::BinResult<Self> {
                r.align(::core::mem::size_of::<$repr>())?;
                r.read()
            }
            fn read_deferred<__NdrF: $crate::ndr::NdrFormat>(
                &mut self,
                _r: &mut $crate::ndr::NdrReader<'_, __NdrF>,
            ) -> ::binrw::BinResult<()> {
                Ok(())
            }
        }
    )*};
}

impl_ndr_leaf!(
    u8 => u8, i8 => i8,
    u16 => u16, i16 => i16,
    u32 => u32, i32 => i32,
    u64 => u64, i64 => i64,
);

#[cfg(test)]
mod tests {
    use super::*;

    fn primitives<F: NdrFormat>() -> Vec<u8> {
        let mut w = NdrWriter::<F>::new();
        1u8.write_inline(&mut w).unwrap();
        2u32.write_inline(&mut w).unwrap();
        3u16.write_inline(&mut w).unwrap();
        4u64.write_inline(&mut w).unwrap();
        w.into_inner()
    }

    #[test]
    fn primitives_align_to_their_size() {
        for bytes in [primitives::<Ndr20>(), primitives::<Ndr64>()] {
            assert_eq!(
                bytes,
                [
                    1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0
                ]
            );
        }
    }

    #[test]
    fn formats_match_their_syntax() {
        assert_eq!(Ndr20::SYNTAX, NdrSyntax::Ndr20);
        assert_eq!(Ndr64::SYNTAX, NdrSyntax::Ndr64);
    }

    #[test]
    fn invalid_alignments_are_errors() {
        for to in [0, 3, 16] {
            let mut w = NdrWriter::<Ndr64>::new();
            w.write(&1u8).unwrap();
            assert!(w.align(to).is_err(), "writer, {to}");
            let data = [0u8; 32];
            let mut r = NdrReader::<Ndr64>::new(&data);
            r.read::<u8>().unwrap();
            assert!(r.align(to).is_err(), "reader, {to}");
        }
    }

    #[test]
    fn ndr20_count_over_32_bits_is_rejected() {
        let mut w = NdrWriter::<Ndr20>::new();
        assert!(w.write_count(1 << 32).is_err());
    }

    #[test]
    fn ndr20_referent_ids_do_not_wrap() {
        let mut w = NdrWriter::<Ndr20>::new();
        w.next_referent = u32::MAX - 7;
        w.write_referent(true).unwrap();
        // The next ID, u32::MAX - 3, would leave no ID after it.
        assert!(w.write_referent(true).is_err());
        assert_eq!(w.into_inner(), (u32::MAX - 7).to_le_bytes());
    }

    #[test]
    fn syntax_ids_round_trip() {
        for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
            assert_eq!(NdrSyntax::from_syntax_id(&syntax.syntax_id()), Some(syntax));
        }
        assert_eq!(
            NdrSyntax::from_syntax_id(&crate::pdu::BIND_TIME_NEGOTIATION),
            None
        );
    }

    #[test]
    fn count_larger_than_stub_is_rejected() {
        let data = [0xff, 0xff, 0xff, 0x7f];
        let mut r = NdrReader::<Ndr20>::new(&data);
        assert!(r.read_bounded_count(2).is_err());
    }
}
