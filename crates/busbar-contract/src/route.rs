// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Core's route vocabulary: a route's auth and method, the auth points, method and path-form numbers and the matchers.
//!
//! These names are core's own. The declared route (`Route`, `RouteAuth`, `RouteMethod`) and the
//! matcher (the `METHOD_*`/`PATH_*`/`FIELD_*` numbers, `RouteView`, `Interner` and the match
//! functions) are defined here, moved out of the old plugin interface folder `abi/`, whose
//! `abi::mechanism::route` and `abi::transport::route` paths only re-export them until `abi/` is
//! deleted. The auth points (`AuthPoint`, `AuthPoints`, `POINT_*`) are defined here too, moved
//! out of `abi/auth`, whose `abi::auth` path only re-exports them, and so are the route and
//! offered-points validators (`check_route_view`, `check_offered_points`), whose old path
//! `abi::transport::check` only re-exports them. Nothing here is part of the plugin interface.

mod check;
mod declared;
mod matcher;
mod points;

pub use check::{check_offered_points, check_route_view};
pub use declared::{Route, RouteAuth, RouteMethod};
pub use matcher::{
    field_holds, method_bit, path_matches, pattern_segments, Interner, RouteView, FIELD_PRESENT,
    FIELD_VALUE_PREFIX, METHOD_ANY, METHOD_CONNECT, METHOD_DELETE, METHOD_GET, METHOD_HEAD,
    METHOD_OPTIONS, METHOD_PATCH, METHOD_POST, METHOD_PUT, METHOD_TRACE, PATH_CONTAINS, PATH_EXACT,
    PATH_PATTERN, PATH_PREFIX, PATH_SUFFIX,
};
pub use points::{AuthPoint, AuthPoints, POINT_FRAME, POINT_HEAD, POINT_HEAD_BODY, POINT_PEER};

#[cfg(test)]
#[path = "tests/home_pins_tests.rs"]
mod tests;
