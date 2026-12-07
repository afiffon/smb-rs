use proc_macro::TokenStream;

/// Defines a `bitfield_struct` bitfield with little-endian `binrw` I/O and equality derives.
///
/// Pass the backing unsigned integer type as the attribute argument and use
/// `#[bits(...)]` to specify field widths and options. The calling crate
/// needs both `bitfield-struct` and `binrw` as dependencies.
#[proc_macro_attribute]
pub fn mbitfield(attr: TokenStream, input: TokenStream) -> TokenStream {
    let repr = syn::parse_macro_input!(attr as syn::Ident);
    let mut input = syn::parse_macro_input!(input as syn::ItemStruct);
    for field in &mut input.fields {
        // macro_rules! wraps a captured type in invisible delimiters.
        // bitfield-struct needs the unwrapped type to recognize primitives.
        while let syn::Type::Group(group) = &field.ty {
            field.ty = (*group.elem).clone();
        }
        // bitfield-struct copies field attributes onto the generated accessors.
        field
            .attrs
            .push(syn::parse_quote!(#[allow(clippy::result_unit_err)]));
    }
    quote::quote! {
        #[::bitfield_struct::bitfield(#repr)]
        #[derive(::binrw::BinRead, ::binrw::BinWrite, PartialEq, Eq)]
        #[brw(little)]
        #input
    }
    .into()
}
