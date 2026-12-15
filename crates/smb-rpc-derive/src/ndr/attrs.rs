//! Parsing of the `#[ndr(...)]` attributes.

use syn::{Attribute, Expr, Fields, Result, Type};

/// The `#[ndr(...)]` attributes on the type itself.
#[derive(Default)]
pub struct TypeAttrs {
    /// `switch_type = T`: the discriminant type of a union.
    pub switch_type: Option<Type>,
}

pub fn parse_type_attrs(attrs: &[Attribute]) -> Result<TypeAttrs> {
    let mut out = TypeAttrs::default();
    for attr in attrs.iter().filter(|a| a.path().is_ident("ndr")) {
        attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("params") {
                Err(meta.error("`#[ndr(params)]` was replaced by `#[derive(NdrParams)]`"))
            } else if meta.path.is_ident("switch_type") {
                out.switch_type = Some(meta.value()?.parse()?);
                Ok(())
            } else if meta.path.is_ident("case") {
                Err(meta.error("`case` goes on an enum variant, not on the type"))
            } else {
                Err(meta.error("unknown `ndr` attribute; expected `switch_type = <type>`"))
            }
        })?;
    }
    Ok(out)
}

/// The `case = EXPR` of an enum variant.
pub fn parse_case(attrs: &[Attribute]) -> Result<Option<Expr>> {
    let mut case = None;
    for attr in attrs.iter().filter(|a| a.path().is_ident("ndr")) {
        attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("case") {
                case = Some(meta.value()?.parse()?);
                Ok(())
            } else {
                Err(meta.error("unknown `ndr` attribute on a variant; expected `case = <expr>`"))
            }
        })?;
    }
    Ok(case)
}

/// Rejects `#[ndr(...)]` on fields, which has no meaning.
pub fn reject_field_attrs(fields: &Fields) -> Result<()> {
    for field in fields {
        if let Some(attr) = field.attrs.iter().find(|a| a.path().is_ident("ndr")) {
            return Err(syn::Error::new_spanned(
                attr,
                "`ndr` attributes are not supported on fields",
            ));
        }
    }
    Ok(())
}
