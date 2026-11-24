// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Legacy memory-ABI types, rendering and compatibility helpers for the retained Statement format.
//! The native plugin interface and its record-based protocol live in the `busbar-plugin-abi` crate.

#![deny(unsafe_op_in_unsafe_fn)]

/// `len` items at `p`, or none for a NULL `p` or a zero `len`: the one place the lists and strings
/// of the ABI are read as slices by their `unsafe` readers.
///
/// # Safety
///
/// A non-NULL `p` with a non-zero `len` names `len` initialised, aligned `T`s, alive and unwritten
/// for `'a`.
pub(crate) unsafe fn abi_slice<'a, T>(p: *const T, len: usize) -> &'a [T] {
    if p.is_null() || len == 0 {
        return &[];
    }
    // SAFETY: the caller's contract.
    unsafe { std::slice::from_raw_parts(p, len) }
}

pub mod host;
pub mod sdk;

pub mod auth;
pub mod export;
pub mod hook;
pub mod mechanism;
pub mod plane;
pub mod secret;
pub mod transport;
pub mod versions;

/// Kind-neutral immutable units and exact factual reports.
pub mod measurement;
