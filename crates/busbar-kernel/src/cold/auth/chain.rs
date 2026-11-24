// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The auth chain's cold paths: what a request spells only when it is refused.

/// The refusal door a refused request answers through, with the target it was refused on (owned:
/// the door renders it after the request is gone). Spelled only on a refusal.
#[cold]
#[inline(never)]
pub(crate) fn refusal_door(
    core_routes: &crate::core_routes::CoreRouteTable,
    path: &str,
    method: &axum::http::Method,
    target: &str,
) -> Option<crate::auth::RefusalDoor> {
    let refuse = core_routes.door_refusal(path, method)?;
    // Copied once, straight into the wiping holder: no plain copy of the target is made.
    Some((
        refuse.clone(),
        busbar_contract::secure::SecureString::from(target),
    ))
}

/// The admin 403 of a request whose scope does not reach `needed`, naming the verb it needed
/// when its path has one. Spelled only on that refusal.
#[cold]
#[inline(never)]
pub(crate) fn admin_forbidden(
    needed: busbar_contract::authz::Scope,
    verb: Option<&str>,
) -> axum::response::Response {
    crate::admin::gate::scope_insufficient_for(needed.as_str(), verb)
}

/// The audit line of the first rate-limited admin mutation in a window: its class and path.
#[cold]
#[inline(never)]
pub(crate) fn record_admin_rate_limited(class: &str, path: &str, actor: &str) {
    crate::audit_ring::AUDIT.record_by(
        "admin.rate_limited",
        &format!("{class}:{path}"),
        crate::audit_ring::OUTCOME_REJECTED,
        actor,
    );
}

/// `host` with its stated `port`: `host:port`, written once in the one buffer returned.
#[inline(never)]
pub(crate) fn authority_with_port(host: &str, port: u16) -> String {
    format!("{host}:{port}")
}
