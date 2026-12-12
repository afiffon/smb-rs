//! NDR types specialized for the NDR64 transfer syntax.

pub use crate::ndr::{align, consts};
pub use align::*;
pub use consts::*;

pub mod arrays {
    /// Conformant array encoded with NDR64 alignment.
    pub type NdrArray<E> = crate::ndr::arrays::NdrArray<E>;
    pub type NdrArrayStructureElement<T> = crate::ndr::arrays::NdrArrayStructureElement<T>;
}
pub use arrays::*;

pub mod ptr {
    pub use crate::ndr::ptr::{
        NULL_PTR_REF_ID, NdrPtrReadMode, NdrPtrWriteStage, REF_ID_UNIQUE_DEFAULT,
    };
    pub type NdrPtr<T> = crate::ndr::ptr::NdrPtr<T>;
    pub use crate::ndr::ptr::NdrPtrWriteArgs;
}
pub use ptr::*;

pub mod string {
    pub type NdrString<E, const SIZE: u32 = 0> = crate::ndr::string::NdrString<E, SIZE>;
}
pub use string::*;
