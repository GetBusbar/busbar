// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The byte wipes, the private wiping encoder buffer and the conditional record shapes.

#![allow(unsafe_op_in_unsafe_fn)]

pub mod plane;
pub(crate) mod secret_bytes;
pub mod wipe;
