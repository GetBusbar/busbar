// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The old path of core's counted map: its definition lives in [`crate::work_count`]. This
//! re-export goes when `abi/` does.

pub use crate::work_count::Counted;
