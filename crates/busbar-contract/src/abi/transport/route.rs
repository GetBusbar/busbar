// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The old path of core's route matcher: its definitions live in [`crate::route`]. This re-export
//! goes when `abi/` does.

pub use crate::route::{
    field_holds, method_bit, path_matches, pattern_segments, Interner, RouteView, FIELD_PRESENT,
    FIELD_VALUE_PREFIX, METHOD_ANY, METHOD_CONNECT, METHOD_DELETE, METHOD_GET, METHOD_HEAD,
    METHOD_OPTIONS, METHOD_PATCH, METHOD_POST, METHOD_PUT, METHOD_TRACE, PATH_CONTAINS, PATH_EXACT,
    PATH_PATTERN, PATH_PREFIX, PATH_SUFFIX,
};
