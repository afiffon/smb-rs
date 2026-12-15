//! `#[derive(Ndr)]`: chooses the shape from the item and its attributes,
//! then hands off to [`structs`] or [`unions`]. `#[derive(NdrParams)]`
//! goes to [`structs`] too.
//!
//! - [`attrs`]: parsing of `#[ndr(...)]`.
//! - [`structs`]: structures and parameter lists.
//! - [`unions`]: non-encapsulated unions (enums).
//!
//! The encoding of each shape is described in the crate docs.

use proc_macro2::TokenStream as TokenStream2;
use quote::quote;
use syn::{Data, DeriveInput, LitStr, Path, Result, Type, parse_quote};

mod attrs;
mod structs;
mod unions;

use attrs::{parse_type_attrs, reject_field_attrs};

/// The path of the `Ndr` trait, for the bounds added to generic types.
fn ndr_trait() -> Path {
    parse_quote!(::smb_rpc::ndr::Ndr)
}

/// A statement that fails to compile if `ty` is conformant (`Ndr::CONFORMANT`),
/// with `what` (such as "field `name` of `Type`") in the message.
///
/// A conformant type inline in a structure or a union would have its maximum
/// count moved to the start of the enclosing structure (C706 14.3.7), which
/// the codec does not do. The check is an inline `const` block in the
/// generated method, so it is evaluated per instantiation and also works for
/// generic fields.
fn assert_not_conformant(ty: &Type, what: &str) -> TokenStream2 {
    let message = LitStr::new(
        &format!(
            "{what} is a conformant type (NdrArray or NdrString), which is only \
             supported behind an NdrPtr or as a top-level parameter"
        ),
        proc_macro2::Span::call_site(),
    );
    quote! {
        const { ::core::assert!(!<#ty as ::smb_rpc::ndr::Ndr>::CONFORMANT, #message) };
    }
}

/// The prefix of the locals the generated code binds fields to.
const FIELD_LOCAL_PREFIX: &str = "__ndr_field_";

/// `#[derive(NdrParams)]`: a struct whose fields are the parameters of one
/// direction of an RPC call.
pub fn expand_params(input: DeriveInput) -> Result<TokenStream2> {
    match &input.data {
        Data::Struct(data) => {
            reject_field_attrs(&data.fields)?;
            structs::expand_params(&input, data)
        }
        _ => Err(syn::Error::new_spanned(
            &input.ident,
            "`NdrParams` can only be derived for a struct, one field per parameter",
        )),
    }
}

pub fn expand(input: DeriveInput) -> Result<TokenStream2> {
    let attrs = parse_type_attrs(&input.attrs)?;
    match &input.data {
        Data::Struct(data) => {
            if let Some(ty) = &attrs.switch_type {
                return Err(syn::Error::new_spanned(
                    ty,
                    "`switch_type` is for unions; derive `Ndr` on an enum to make a union",
                ));
            }
            reject_field_attrs(&data.fields)?;
            structs::expand_struct(&input, data)
        }
        Data::Enum(data) => {
            let Some(switch_type) = attrs.switch_type else {
                return Err(syn::Error::new_spanned(
                    &input.ident,
                    "an NDR union needs its discriminant type: add `#[ndr(switch_type = <type>)]` to the enum",
                ));
            };
            unions::expand_union(&input, data, &switch_type)
        }
        Data::Union(data) => Err(syn::Error::new_spanned(
            data.union_token,
            "`Ndr` cannot be derived for a Rust `union`; use an enum with `#[ndr(switch_type = <type>)]`",
        )),
    }
}
