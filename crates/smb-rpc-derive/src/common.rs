//! Helpers shared by every derive in this crate: generic bounds and access
//! to a struct's fields.

use proc_macro2::TokenStream as TokenStream2;
use quote::{format_ident, quote};
use syn::{Fields, Generics, Index, Path, Type, parse_quote};

/// Adds a `Ty: bound` predicate for each of `types` when the type is
/// generic.
///
/// Non-generic types get no bounds: the impl itself checks the fields, and
/// bounds on a recursive type (one that holds a pointer to `Self`) would not
/// resolve.
pub fn add_bounds<'a>(
    generics: &Generics,
    types: impl Iterator<Item = &'a Type>,
    bound: &Path,
) -> Generics {
    let mut generics = generics.clone();
    if generics.params.is_empty() {
        return generics;
    }
    let where_clause = generics.make_where_clause();
    for ty in types {
        where_clause.predicates.push(parse_quote!(#ty: #bound));
    }
    generics
}

/// One field of a struct: how to access it on `self`, a local name for it,
/// and its type.
pub struct FieldInfo<'a> {
    pub member: TokenStream2,
    pub local: syn::Ident,
    pub ty: &'a Type,
}

/// The fields of a struct, in order. Locals are named `{prefix}{name}` (or
/// `{prefix}{index}` for tuple fields), so they cannot clash with user code.
pub fn field_infos<'a>(fields: &'a Fields, prefix: &str) -> Vec<FieldInfo<'a>> {
    fields
        .iter()
        .enumerate()
        .map(|(i, f)| match &f.ident {
            Some(ident) => FieldInfo {
                member: quote!(#ident),
                local: format_ident!("{}{}", prefix, ident),
                ty: &f.ty,
            },
            None => {
                let index = Index::from(i);
                FieldInfo {
                    member: quote!(#index),
                    local: format_ident!("{}{}", prefix, i),
                    ty: &f.ty,
                }
            }
        })
        .collect()
}

/// Builds `Self { .. }` or `Self(..)` from the locals of [`field_infos`].
pub fn construct(fields: &Fields, infos: &[FieldInfo]) -> TokenStream2 {
    let locals = infos.iter().map(|f| &f.local);
    match fields {
        Fields::Named(_) => {
            let names = infos.iter().map(|f| &f.member);
            quote!(Self { #(#names: #locals),* })
        }
        Fields::Unnamed(_) => quote!(Self(#(#locals),*)),
        Fields::Unit => quote!(Self),
    }
}
