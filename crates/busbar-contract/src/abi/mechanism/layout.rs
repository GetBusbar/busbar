// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE KIND LAYOUT FINGERPRINT: one number per kind ABI that moves whenever a

/// THE WORDS OF ONE STRUCT for a kind's `LAYOUT_SHAPES`: `layout_shape!(Type => field, …)` is
/// `&[size_of, align_of, offset_of!(Type, field), …]`, every word a `u64`, evaluated by the
/// compiler. A field left out of the list is a field the fingerprint does not see, so the list
/// names every field, in declaration order.
#[macro_export]
macro_rules! layout_shape {
    ($t:ty => $($field:ident),* $(,)?) => {
        &[
            ::core::mem::size_of::<$t>() as u64,
            ::core::mem::align_of::<$t>() as u64,
            $(::core::mem::offset_of!($t, $field) as u64,)*
        ]
    };
}
