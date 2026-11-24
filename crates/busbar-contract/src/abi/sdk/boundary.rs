// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Every exported plugin slot runs under the same panic boundary.

use std::panic::{catch_unwind, AssertUnwindSafe};

/// Returns `Some` with the result of `f`, or `None` if a panic unwinds out of `f`.
pub fn caught<T>(f: impl FnOnce() -> T) -> Option<T> {
    catch_unwind(AssertUnwindSafe(f)).ok()
}
