// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE DELEGATED CREDENTIAL'S DATA-PLANE SURFACE (A2, design section 5), beside `/auth/token`:
//! `POST /auth/delegate` mints a delegate of the caller, `GET /auth/delegate` lists the caller's
//! live delegates and `DELETE /auth/delegate/{id}` revokes one. Core names no plane here: scope
//! kinds and audiences are data.
//!
//! The path and every path under it are core's on every boot, whether `delegated_mint` is enabled
//! or not: a plane's data or upgrade route on one is refused when its routes are planned
//! (`plane_driver::port_routes`), and a plugin route on one is refused when plugin routes are
//! confined (`plugin_routes`). Either would otherwise answer a delegate request in core's place.

/// The delegate collection: `POST` mints, `GET` lists. `DELETE {AUTH_DELEGATE_PATH}/{id}` revokes.
pub(crate) const AUTH_DELEGATE_PATH: &str = "/auth/delegate";

/// Whether a route pattern claims the delegate surface: the collection itself, or any path under
/// it (a literal, a parameter or a catch-all segment after `/auth/delegate/`). A pattern that only
/// shares a prefix of the last segment (`/auth/delegates`) is another path, and a parameter beside
/// the `delegate` literal (`/auth/{name}`) is no claim on it (the router prefers the literal).
pub(crate) fn claims_delegate_path(pattern: &str) -> bool {
    pattern
        .strip_prefix(AUTH_DELEGATE_PATH)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}
