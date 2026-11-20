// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Off-path code of `crate::export_pump`: what a pump instance builds once, when its candidate is
//! prepared (the stream list its mask names, the routes its scopes mount), never per delivery.

use busbar_contract::route::{Route, RouteAuth, RouteMethod};
use busbar_plugin_abi::kinds::export::export as x;
use busbar_ports::export::ScopeInfo;

/// The streams of a D_STREAMS mask, ascending (`ExportStream::ALL` order).
#[must_use]
pub fn stream_ids(mask: u32) -> Vec<u8> {
    (0..x::STREAM_COUNT)
        .filter(|s| mask & (1 << s) != 0)
        .map(|s| s as u8)
        .collect()
}

/// The routes an instance's scopes mount: each scope's path, answering GET without auth.
pub(crate) fn routes(scopes: &[ScopeInfo]) -> Vec<Route> {
    scopes
        .iter()
        .map(|scope| Route {
            path: scope.path.to_string(),
            method: RouteMethod::Get,
            auth: RouteAuth::None,
        })
        .collect()
}

/// The paths an instance's scopes mount publicly.
pub(crate) fn public_routes(scopes: &[ScopeInfo]) -> Vec<String> {
    scopes.iter().map(|scope| scope.path.to_string()).collect()
}
