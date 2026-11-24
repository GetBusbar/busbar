// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The old path of the metric recordings: their definitions live in
//! [`crate::test_support::metrics`]. This re-export goes when `abi/` does.

pub use crate::test_support::metrics::{RECORDING, SNAPSHOT};
