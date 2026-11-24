// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The old path of core's field-block helpers: their definitions live in
//! [`crate::transport::fields`]. This re-export goes when `abi/` does.

pub use crate::transport::fields::{hop_by_hop, lines, HOP_BY_HOP, LINE_END, SEPARATOR};
