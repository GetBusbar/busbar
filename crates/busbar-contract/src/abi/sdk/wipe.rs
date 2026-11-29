// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Wiping byte buffers: the whole allocation is zeroed with volatile stores before it is freed.

use zeroize::Zeroize as _;

/// Wipe every byte of `bytes`' allocation, its whole capacity, and leave it empty: zeroize's own
/// `Zeroize for Vec<u8>` (volatile zero stores the compiler may not elide over the elements and the
/// spare capacity, then a fence). No `unsafe` of this crate's own (owner ruling, SDK-CRATE-DESIGN §10).
pub fn wipe_bytes(bytes: &mut Vec<u8>) {
    bytes.zeroize();
}
