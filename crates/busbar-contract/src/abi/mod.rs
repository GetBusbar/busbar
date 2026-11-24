// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What is left of the legacy memory-ABI folder: the byte wipes and the conditional record shapes
//! that carry live `unsafe` (unsafe.yaml interim rows), waiting on the zeroize design review
//! (UNSAFE-TRIAGE tasks 4 and 5). Everything else moved to its home or was deleted.

#![deny(unsafe_op_in_unsafe_fn)]

pub mod sdk;
