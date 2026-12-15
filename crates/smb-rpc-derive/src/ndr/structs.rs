//! Structures (`#[derive(Ndr)]`) and parameter lists
//! (`#[derive(NdrParams)]`).

use proc_macro2::TokenStream as TokenStream2;
use quote::quote;
use syn::{DataStruct, DeriveInput, Result};

use super::{FIELD_LOCAL_PREFIX, assert_not_conformant, ndr_trait};
use crate::common::{add_bounds, construct, field_infos};

/// An NDR structure: aligned, the fields' inline parts, then the NDR64
/// trailing pad; the deferred part is the fields' deferred parts. A
/// conformant field is a compile error (see [`assert_not_conformant`]).
pub fn expand_struct(input: &DeriveInput, data: &DataStruct) -> Result<TokenStream2> {
    reject_empty(input, data)?;
    let name = &input.ident;
    let infos = field_infos(&data.fields, FIELD_LOCAL_PREFIX);
    let generics = add_bounds(&input.generics, infos.iter().map(|f| f.ty), &ndr_trait());
    let (impl_generics, ty_generics, where_clause) = generics.split_for_impl();

    let tys: Vec<_> = infos.iter().map(|f| f.ty).collect();
    let members: Vec<_> = infos.iter().map(|f| &f.member).collect();
    let locals: Vec<_> = infos.iter().map(|f| &f.local).collect();
    let build = construct(&data.fields, &infos);
    let not_conformant: Vec<_> = infos
        .iter()
        .map(|f| {
            let member = f.member.to_string();
            assert_not_conformant(f.ty, &format!("field `{member}` of `{name}`"))
        })
        .collect();

    Ok(quote! {
        #[automatically_derived]
        impl #impl_generics ::smb_rpc::ndr::Ndr for #name #ty_generics #where_clause {
            fn ndr_align<__NdrF: ::smb_rpc::ndr::NdrFormat>() -> usize {
                1usize #(.max(<#tys as ::smb_rpc::ndr::Ndr>::ndr_align::<__NdrF>()))*
            }

            fn write_inline<__NdrF: ::smb_rpc::ndr::NdrFormat>(
                &self,
                w: &mut ::smb_rpc::ndr::NdrWriter<__NdrF>,
            ) -> ::binrw::BinResult<()> {
                #(#not_conformant)*
                let __ndr_align = <Self as ::smb_rpc::ndr::Ndr>::ndr_align::<__NdrF>();
                w.align(__ndr_align)?;
                #(::smb_rpc::ndr::Ndr::write_inline(&self.#members, w)?;)*
                w.end_struct(__ndr_align)
            }

            fn write_deferred<__NdrF: ::smb_rpc::ndr::NdrFormat>(
                &self,
                w: &mut ::smb_rpc::ndr::NdrWriter<__NdrF>,
            ) -> ::binrw::BinResult<()> {
                #(::smb_rpc::ndr::Ndr::write_deferred(&self.#members, w)?;)*
                Ok(())
            }

            fn read_inline<__NdrF: ::smb_rpc::ndr::NdrFormat>(
                r: &mut ::smb_rpc::ndr::NdrReader<'_, __NdrF>,
            ) -> ::binrw::BinResult<Self> {
                #(#not_conformant)*
                let __ndr_align = <Self as ::smb_rpc::ndr::Ndr>::ndr_align::<__NdrF>();
                r.align(__ndr_align)?;
                #(let #locals = <#tys as ::smb_rpc::ndr::Ndr>::read_inline(r)?;)*
                r.end_struct(__ndr_align)?;
                Ok(#build)
            }

            fn read_deferred<__NdrF: ::smb_rpc::ndr::NdrFormat>(
                &mut self,
                r: &mut ::smb_rpc::ndr::NdrReader<'_, __NdrF>,
            ) -> ::binrw::BinResult<()> {
                #(::smb_rpc::ndr::Ndr::read_deferred(&mut self.#members, r)?;)*
                Ok(())
            }
        }
    })
}

/// Rejects a structure or parameter list with no fields (unit, `{}` or
/// `()`).
///
/// IDL has no empty structures, and an NDR type is never zero-sized. The
/// array decoder relies on this: `NdrArray` checks an array's count against
/// the bytes left, on the basis that every element encodes to at least one
/// byte. An empty parameter list is `()`, which implements `NdrParams`.
fn reject_empty(input: &DeriveInput, data: &DataStruct) -> Result<()> {
    if data.fields.is_empty() {
        return Err(syn::Error::new_spanned(
            &input.ident,
            "an NDR structure or parameter list needs at least one field: IDL has no \
             empty structures, and NDR types are never zero-sized; use `()` for no parameters",
        ));
    }
    Ok(())
}

/// `#[derive(NdrParams)]`: a list of top-level call parameters, each field
/// whole (inline, then deferred) before the next, with no alignment or
/// padding of the list. Conformant fields are allowed: a top-level
/// conformant parameter keeps its count in place.
pub fn expand_params(input: &DeriveInput, data: &DataStruct) -> Result<TokenStream2> {
    reject_empty(input, data)?;
    let name = &input.ident;
    let infos = field_infos(&data.fields, FIELD_LOCAL_PREFIX);
    let generics = add_bounds(&input.generics, infos.iter().map(|f| f.ty), &ndr_trait());
    let (impl_generics, ty_generics, where_clause) = generics.split_for_impl();

    let tys: Vec<_> = infos.iter().map(|f| f.ty).collect();
    let members: Vec<_> = infos.iter().map(|f| &f.member).collect();
    let locals: Vec<_> = infos.iter().map(|f| &f.local).collect();
    let build = construct(&data.fields, &infos);

    Ok(quote! {
        #[automatically_derived]
        impl #impl_generics ::smb_rpc::ndr::NdrParams for #name #ty_generics #where_clause {
            fn encode<__NdrF: ::smb_rpc::ndr::NdrFormat>(
                &self,
                w: &mut ::smb_rpc::ndr::NdrWriter<__NdrF>,
            ) -> ::binrw::BinResult<()> {
                #(
                    ::smb_rpc::ndr::Ndr::write_inline(&self.#members, w)?;
                    ::smb_rpc::ndr::Ndr::write_deferred(&self.#members, w)?;
                )*
                Ok(())
            }

            fn decode<__NdrF: ::smb_rpc::ndr::NdrFormat>(
                r: &mut ::smb_rpc::ndr::NdrReader<'_, __NdrF>,
            ) -> ::binrw::BinResult<Self> {
                #(
                    let mut #locals = <#tys as ::smb_rpc::ndr::Ndr>::read_inline(r)?;
                    ::smb_rpc::ndr::Ndr::read_deferred(&mut #locals, r)?;
                )*
                Ok(#build)
            }
        }
    })
}
