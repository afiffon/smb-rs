//! Non-encapsulated unions: an enum whose discriminant is written inline
//! before the selected arm.

use proc_macro2::TokenStream as TokenStream2;
use quote::{ToTokens, quote};
use syn::{DataEnum, DeriveInput, Expr, Fields, Ident, Lit, Result, Type};

use super::attrs::{parse_case, reject_field_attrs};
use super::{assert_not_conformant, ndr_trait};
use crate::common::add_bounds;

/// One arm of the union: its variant, its type and its discriminant value.
struct Arm<'a> {
    ident: &'a Ident,
    ty: &'a Type,
    case: Expr,
}

fn arms<'a>(input: &DeriveInput, data: &'a DataEnum) -> Result<Vec<Arm<'a>>> {
    if data.variants.is_empty() {
        return Err(syn::Error::new_spanned(
            &input.ident,
            "an NDR union needs at least one variant",
        ));
    }
    data.variants
        .iter()
        .map(|variant| {
            let ty = match &variant.fields {
                Fields::Unnamed(f) if f.unnamed.len() == 1 => &f.unnamed[0].ty,
                _ => {
                    return Err(syn::Error::new_spanned(
                        variant,
                        "each NDR union variant must have exactly one unnamed field, such as `Arm(T)`",
                    ));
                }
            };
            reject_field_attrs(&variant.fields)?;
            let Some(case) = parse_case(&variant.attrs)? else {
                return Err(syn::Error::new_spanned(
                    &variant.ident,
                    "an NDR union variant needs its discriminant value: add `#[ndr(case = <expr>)]`",
                ));
            };
            Ok(Arm {
                ident: &variant.ident,
                ty,
                case,
            })
        })
        .collect::<Result<Vec<_>>>()
        .and_then(reject_duplicate_cases)
}

/// Rejects two arms with the same literal `case` value, such as `1` and
/// `0x1`: the second could never be read. Integer literals are compared by
/// value, other literals by their tokens. Cases that are not literals
/// (constants, negative numbers, other expressions) are not checked.
fn reject_duplicate_cases(arms: Vec<Arm<'_>>) -> Result<Vec<Arm<'_>>> {
    let mut seen: Vec<(String, &Ident)> = vec![];
    for arm in &arms {
        let Expr::Lit(lit) = &arm.case else {
            continue;
        };
        let key = match &lit.lit {
            Lit::Int(int) => match int.base10_parse::<u128>() {
                Ok(value) => value.to_string(),
                Err(_) => continue,
            },
            other => other.to_token_stream().to_string(),
        };
        if let Some((_, first)) = seen.iter().find(|(k, _)| *k == key) {
            return Err(syn::Error::new_spanned(
                &arm.case,
                format!("duplicate NDR union case: variant `{first}` already has this value"),
            ));
        }
        seen.push((key, arm.ident));
    }
    Ok(arms)
}

/// The alignment rules of a union, in one place.
///
/// Every alignment the generated code does for a union comes from here: the
/// union's own `ndr_align`, the alignment before the discriminant, and the
/// alignment of the arm after it. What each call does in NDR20 and in NDR64
/// is in `union_start_align` and `union_arm_align` of the `NdrFormat`
/// implementations (smb-rpc's `ndr/format.rs`), which `union_start` and
/// `union_arm` on `NdrWriter` and `NdrReader` apply.
///
/// - `ndr_align` is the largest of the discriminant's and the arms'
///   alignments: the union's alignment as a member of a containing
///   structure ([C706] 14.3.1).
/// - Before the discriminant: `union_start` with the largest alignment of
///   the arms alone (a no-op in NDR20; NDR64 aligns a union to its largest
///   arm, [MS-RPCE] 2.2.5.3.4.4). The discriminant then aligns itself.
/// - Before the arm: `union_arm` with the same alignment (a no-op in NDR20,
///   where the arm aligns itself; NDR64 aligns the arm to the largest arm).
struct UnionAlign<'a> {
    switch: &'a Type,
    arm_tys: Vec<&'a Type>,
}

impl UnionAlign<'_> {
    /// The body of `ndr_align::<__NdrF>()`.
    fn ndr_align(&self) -> TokenStream2 {
        let switch = self.switch;
        let arm_tys = &self.arm_tys;
        quote! {
            <#switch as ::smb_rpc::ndr::Ndr>::ndr_align::<__NdrF>()
                #(.max(<#arm_tys as ::smb_rpc::ndr::Ndr>::ndr_align::<__NdrF>()))*
        }
    }

    /// Statements that run before the discriminant on `stream` (an
    /// `NdrWriter` or `NdrReader`). They also bind `__ndr_arms_align`, which
    /// [`UnionAlign::before_arm`] uses.
    fn before_discriminant(&self, stream: &Ident) -> TokenStream2 {
        let arm_tys = &self.arm_tys;
        quote! {
            let __ndr_arms_align: usize =
                1usize #(.max(<#arm_tys as ::smb_rpc::ndr::Ndr>::ndr_align::<__NdrF>()))*;
            #stream.union_start(__ndr_arms_align)?;
        }
    }

    /// Statements that run after the discriminant, before the arm.
    fn before_arm(&self, stream: &Ident) -> TokenStream2 {
        quote! {
            #stream.union_arm(__ndr_arms_align)?;
        }
    }
}

pub fn expand_union(input: &DeriveInput, data: &DataEnum, switch: &Type) -> Result<TokenStream2> {
    let name = &input.ident;
    let arms = arms(input, data)?;
    let idents: Vec<_> = arms.iter().map(|a| a.ident).collect();
    let arm_tys: Vec<_> = arms.iter().map(|a| a.ty).collect();
    let cases: Vec<_> = arms.iter().map(|a| &a.case).collect();

    let generics = add_bounds(
        &input.generics,
        std::iter::once(switch).chain(arm_tys.iter().copied()),
        &ndr_trait(),
    );
    let (impl_generics, ty_generics, where_clause) = generics.split_for_impl();

    let align = UnionAlign {
        switch,
        arm_tys: arm_tys.clone(),
    };
    let ndr_align = align.ndr_align();
    let w = Ident::new("w", proc_macro2::Span::call_site());
    let r = Ident::new("r", proc_macro2::Span::call_site());
    let write_start = align.before_discriminant(&w);
    let write_arm = align.before_arm(&w);
    let read_start = align.before_discriminant(&r);
    let read_arm = align.before_arm(&r);
    let not_conformant: Vec<_> = arms
        .iter()
        .map(|a| assert_not_conformant(a.ty, &format!("arm `{}` of `{name}`", a.ident)))
        .collect();

    Ok(quote! {
        #[automatically_derived]
        impl #impl_generics ::smb_rpc::ndr::Ndr for #name #ty_generics #where_clause {
            fn ndr_align<__NdrF: ::smb_rpc::ndr::NdrFormat>() -> usize {
                #ndr_align
            }

            fn write_inline<__NdrF: ::smb_rpc::ndr::NdrFormat>(
                &self,
                w: &mut ::smb_rpc::ndr::NdrWriter<__NdrF>,
            ) -> ::binrw::BinResult<()> {
                #(#not_conformant)*
                #write_start
                match self {
                    #(
                        Self::#idents(__ndr_arm) => {
                            let __ndr_discriminant: #switch = #cases;
                            ::smb_rpc::ndr::Ndr::write_inline(&__ndr_discriminant, w)?;
                            #write_arm
                            ::smb_rpc::ndr::Ndr::write_inline(__ndr_arm, w)
                        }
                    )*
                }
            }

            fn write_deferred<__NdrF: ::smb_rpc::ndr::NdrFormat>(
                &self,
                w: &mut ::smb_rpc::ndr::NdrWriter<__NdrF>,
            ) -> ::binrw::BinResult<()> {
                match self {
                    #(Self::#idents(__ndr_arm) => ::smb_rpc::ndr::Ndr::write_deferred(__ndr_arm, w),)*
                }
            }

            fn read_inline<__NdrF: ::smb_rpc::ndr::NdrFormat>(
                r: &mut ::smb_rpc::ndr::NdrReader<'_, __NdrF>,
            ) -> ::binrw::BinResult<Self> {
                #(#not_conformant)*
                #read_start
                let __ndr_discriminant = <#switch as ::smb_rpc::ndr::Ndr>::read_inline(r)?;
                #read_arm
                #(
                    if __ndr_discriminant == (#cases) {
                        return Ok(Self::#idents(
                            <#arm_tys as ::smb_rpc::ndr::Ndr>::read_inline(r)?,
                        ));
                    }
                )*
                Err(r.bad_discriminant(__ndr_discriminant))
            }

            fn read_deferred<__NdrF: ::smb_rpc::ndr::NdrFormat>(
                &mut self,
                r: &mut ::smb_rpc::ndr::NdrReader<'_, __NdrF>,
            ) -> ::binrw::BinResult<()> {
                match self {
                    #(Self::#idents(__ndr_arm) => ::smb_rpc::ndr::Ndr::read_deferred(__ndr_arm, r),)*
                }
            }
        }
    })
}
