//! `#[derive(Ndr)]` and `#[derive(NdrParams)]` for the `smb-rpc` crate.
//!
//! Use them through `smb_rpc::ndr::Ndr` and `smb_rpc::ndr::NdrParams`, which
//! re-export each macro next to the trait of the same name. The generated code names `::smb_rpc` and `::binrw`
//! paths, so a crate that derives `Ndr` must depend on `smb-rpc` and on
//! `binrw` directly.
//!
//! `#[derive(Ndr)]` derives a structure or a union, chosen by the item.
//! `#[derive(NdrParams)]` derives the parameter list of a call.
//!
//! ## Structures
//!
//! A struct with named or tuple fields is an NDR structure ([C706] 14.3.6,
//! [MS-RPCE] 2.2.5.3.4.1). Its alignment is the largest alignment of its
//! fields (at least 1). It is written aligned, its fields' inline parts in
//! order, then, in NDR64 only, padding to its alignment. Its deferred part is
//! its fields' deferred parts, in order, so the referents of all embedded
//! pointers follow the whole structure.
//!
//! ```ignore
//! #[derive(Ndr)]
//! struct ShareInfo1 {
//!     netname: NdrPtr<NdrString<u16>>,
//!     share_type: u32,
//!     remark: NdrPtr<NdrString<u16>>,
//! }
//! ```
//!
//! A structure must have at least one field: a unit struct, `struct S {}` and
//! `struct S();` are compile errors. IDL has no empty structures, and an NDR
//! type is never zero-sized. The array decoder relies on this: it checks an
//! array's count against the bytes left, on the basis that every element
//! encodes to at least one byte.
//!
//! ## `#[derive(NdrParams)]`: the parameters of an RPC call
//!
//! `#[derive(NdrParams)]` on a struct implements `smb_rpc::ndr::NdrParams`,
//! not `Ndr`: each field is a separate top-level parameter, not a member of
//! a structure. Each field is written whole (inline part, then deferred
//! part) before the next, with no alignment or padding of the list. A list
//! is not an NDR type, so it cannot be a field of a structure or an arm of a
//! union. A field may be conformant (`NdrString`, `NdrArray`): a top-level
//! parameter keeps its count in place. The list must have at least one
//! field; a call with no parameters in one direction uses `()`.
//!
//! ```ignore
//! #[derive(NdrParams)]
//! struct NetrShareEnumRequest {
//!     server_name: NdrPtr<NdrString<u16>>,
//!     info_struct: ShareEnumStruct,
//!     prefered_maximum_length: u32,
//!     resume_handle: NdrPtr<u32>,
//! }
//! ```
//!
//! ## Enums: non-encapsulated unions
//!
//! An enum is a non-encapsulated union ([C706] 14.3.8, [MS-RPCE]
//! 2.2.5.3.4.2) whose discriminant is written inline before the arm.
//!
//! - `#[ndr(switch_type = T)]` on the enum (required) gives the type of the
//!   discriminant. `T` must implement `Ndr`, `PartialEq` and `Debug`.
//! - `#[ndr(case = EXPR)]` on each variant (required) gives the discriminant
//!   value of that arm. `EXPR` is any expression of type `T`, such as a
//!   literal or a constant. Cases are compared in order with `==`; a
//!   discriminant that matches no case is a read error. Two literal cases
//!   with the same value (integers compare by value, so `1` and `0x1`
//!   clash) are a compile error. Cases that are not literals, such as
//!   constants, are not checked for duplicates.
//! - Each variant has exactly one unnamed field: the arm.
//! - The enum has at least one variant.
//!
//! In NDR20 a union is aligned only by its discriminant and the arm sent,
//! each aligning itself ([C706] 14.3.1). In NDR64 the union is aligned, before
//! the discriminant, to the largest alignment of the arms, and the selected
//! arm is aligned to it again after the discriminant ([MS-RPCE] 2.2.5.3.4.4).
//! The union's `ndr_align`, used by a containing structure, is the largest of
//! the discriminant's and the arms' alignments.
//!
//! ```ignore
//! #[derive(Ndr)]
//! #[ndr(switch_type = u32)]
//! enum ShareEnumUnion {
//!     #[ndr(case = 0)]
//!     Level0(NdrPtr<ShareInfo0Container>),
//!     #[ndr(case = 1)]
//!     Level1(NdrPtr<ShareInfo1Container>),
//! }
//! ```
//!
//! ## The transfer syntax
//!
//! The generated methods are generic over the transfer syntax, as the `Ndr`
//! trait's are: `fn write_inline<F: NdrFormat>(&self, w: &mut NdrWriter<F>)`
//! and so on. The generic parameter is named `__NdrF`, so it cannot clash
//! with the type's own generics. Every NDR20/NDR64 difference comes from the
//! `NdrFormat` rules, through `end_struct`, `union_start` and `union_arm`.
//!
//! ## Other rules
//!
//! - A conformant field or arm (`NdrArray`, `NdrString`, anything whose
//!   `Ndr::CONFORMANT` is true) is a compile error when the type is encoded
//!   or decoded: inline, C706 14.3.7 would move its count to the start of
//!   the structure. Put it behind an `NdrPtr`. Parameter lists allow it.
//! - `#[ndr(...)]` is not allowed on fields.
//! - `Ndr` cannot be derived for a Rust `union`; use an enum.
//!
//! ## Generics
//!
//! Generic types are supported. The impl copies the type's generics and, for
//! a generic type only, adds a `FieldType: Ndr` bound for each field (or arm)
//! type. A non-generic type gets no added bounds: the impl body checks the
//! fields anyway, and a bound on a recursive type (one holding
//! `NdrPtr<Self>`) would not resolve, so recursive types work only because
//! of this.
//!
//! [C706]: https://pubs.opengroup.org/onlinepubs/9629399/chap14.htm
//! [MS-RPCE]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/b6090c2b-f44a-47a1-a13b-b82ade0137b2

// Layout: this file holds only the `#[proc_macro_derive]` entry points and
// the crate docs. Each derive has its own module tree (`ndr/` for
// `#[derive(Ndr)]`) with an `expand` function that turns a `DeriveInput`
// into the impl. Helpers that do not belong to one derive (generic bounds,
// field access) live in `common.rs`. A new derive gets a new module next to
// `ndr`, an entry point below, and a section in the crate docs.

use proc_macro::TokenStream;
use syn::{DeriveInput, parse_macro_input};

mod common;
mod ndr;

/// Derives `smb_rpc::ndr::Ndr` for a structure or a non-encapsulated union
/// (an enum with `#[ndr(switch_type = T)]` and `#[ndr(case = EXPR)]` on each
/// variant).
///
/// See the crate documentation for the encoding of each shape.
#[proc_macro_derive(Ndr, attributes(ndr))]
pub fn derive_ndr(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    ndr::expand(input)
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

/// Derives `smb_rpc::ndr::NdrParams` for a struct whose fields are the
/// parameters of one direction of an RPC call, in IDL order.
///
/// See the crate documentation for the encoding.
#[proc_macro_derive(NdrParams)]
pub fn derive_ndr_params(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    ndr::expand_params(input)
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}
