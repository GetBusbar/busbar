// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The auth kind's ABI words: its auth points, outbound style flags, request fields and scope extension.
//! [`ABI_VERSION`] gives the current generation.

/// The auth points' old path: their definitions live in [`crate::route`]. This re-export goes
/// when `abi/` does.
pub use crate::route::{
    AuthPoint, AuthPoints, POINT_FRAME, POINT_HEAD, POINT_HEAD_BODY, POINT_PEER,
};

/// The auth ABI generation from the shared kind version table.
pub const ABI_VERSION: u32 = super::versions::AUTH.raw();

pub use super::mechanism::check::SPAN_ABSENT;
