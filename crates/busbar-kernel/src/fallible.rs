// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Fallible exact-size allocation for request-path modules: the one place a fresh `Vec` or `String`
//! is reserved with `try_reserve_exact`, so a caller receives an owned buffer of the size it asked
//! for (or the refusal) and does not build one itself.

use std::collections::TryReserveError;

/// An empty `Vec` with room for at least `capacity` elements, or the allocator's refusal.
pub(crate) fn vec_exact<T>(capacity: usize) -> Result<Vec<T>, TryReserveError> {
    let mut values = Vec::new();
    values.try_reserve_exact(capacity)?;
    Ok(values)
}

/// A copy of `text` in a `String` reserved for at least `text.len()` bytes, or the allocator's refusal.
pub(crate) fn string_exact(text: &str) -> Result<String, TryReserveError> {
    let mut owned = String::new();
    owned.try_reserve_exact(text.len())?;
    owned.push_str(text);
    Ok(owned)
}
