// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE COLD MODULE (LINT-RULES LR-167): the cold code the kernel's request-path modules need,
//! called out of line: refusal text, spelled only when a request, a unit or a definition is
//! refused, and the first-sight paths that key a name once and then share it. Every fn is
//! `#[cold]` or `#[inline(never)]`; none holds a loop or sweeps request data (BP17). Each section
//! is named for the request-path module it serves.

// --- hooks::text_cut ---

/// `hooks::text_cut`: mark `field` cut for `plugin` (the first cut of that field, or of anything
/// from that plugin): its shared name, and whether this was the first such cut. A plugin's name is
/// keyed once, on its first cut text, and shared from then on.
#[cold]
pub(crate) fn text_cut_latch(
    plugin: &str,
    field: busbar_contract::hook_wire::reply::TextField,
) -> (std::sync::Arc<str>, bool) {
    use crate::hooks::text_cut::{bit, WARNED};
    let mut guard = WARNED.write().unwrap_or_else(|e| e.into_inner());
    let map = guard.get_or_insert_with(foldhash::HashMap::default);
    match map
        .get_key_value(plugin)
        .map(|(name, _)| std::sync::Arc::clone(name))
    {
        Some(name) => {
            let bits = map.entry(std::sync::Arc::clone(&name)).or_default();
            let first = *bits & bit(field) == 0;
            *bits |= bit(field);
            (name, first)
        }
        None => {
            let name: std::sync::Arc<str> = std::sync::Arc::from(plugin);
            map.insert(std::sync::Arc::clone(&name), bit(field));
            (name, true)
        }
    }
}

// Sections as submodules (cold/<section>.rs), so the slices that fill them do not collide.
pub(crate) mod auth;
pub(crate) mod export_pump;
pub(crate) mod far_end;
pub(crate) mod governance;
pub(crate) mod host;
pub(crate) mod inbound;
pub(crate) mod money;
pub(crate) mod plane_driver;
// --- plane_driver::far_end ---

/// `plane_driver::far_end`: whether `provider`'s credential refusal `err` is news worth a WARN
/// (its first refusal, or a cause other than its last), keeping each provider's last cause. Reached
/// only when a dial's credential is refused; a provider is keyed once, on its first refusal.
#[cold]
pub(crate) fn far_end_refusal_changed(
    provider: &str,
    err: busbar_contract::conn::ConnError,
) -> bool {
    static LAST: std::sync::OnceLock<
        std::sync::Mutex<foldhash::HashMap<String, busbar_contract::conn::ConnError>>,
    > = std::sync::OnceLock::new();
    let mut last = LAST
        .get_or_init(std::sync::Mutex::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match last.get_mut(provider) {
        Some(seen) if *seen == err => false,
        Some(seen) => {
            *seen = err;
            true
        }
        None => {
            last.insert(provider.to_owned(), err);
            true
        }
    }
}

// --- plane_driver (door, registry, serve, dispatch, slots, needs, route_tables, timing, authenticated_route) ---

/// `plane_driver::slots`: a plane's runtime slot key, `<plane_key>:runtime`, composed and leaked
/// once per plane key, on its first lookup; the caller interns it.
#[cold]
pub(crate) fn runtime_slot_key_first(plane_key: &str) -> &'static str {
    format!("{plane_key}:runtime").leak()
}

/// `plane_driver::route_tables`: a configured member set's queue-depth slot, keyed once, on its first
/// queued request.
#[cold]
pub(crate) fn first_queued_depth(
    queued: &mut foldhash::HashMap<String, u64>,
    pool: &str,
    depth: u64,
) {
    queued.insert(pool.to_owned(), depth);
}

// --- plane_driver ---

// --- plane_driver::port_hooks ---

/// `plane_driver::port_hooks`: a route-policy rejection counter's `status` label, spelled once per
/// decider and status, on that status's first rejection (the counter is kept from then on).
#[cold]
pub(crate) fn route_policy_status_label(status: u16) -> String {
    format!("{status}")
}

// --- plane_driver::money ---

/// `plane_driver::money::native_admission`: a refused selected startup transfer, as the text the
/// response confirmation reports.
#[cold]
pub(crate) fn selected_startup_refusal(error: &impl std::fmt::Debug) -> String {
    format!("selected startup terminal transfer refused: {error:?}")
}

// --- plane_driver::port_auth, plane_driver::port_serve ---

/// `plane_driver::port_auth::plain_refusal`: core's own rendering of a refusal (the status, its
/// text as `text/plain`, the end), spelled only when the plane cannot render it.
#[cold]
pub(crate) fn plain_refusal_items(
    refusal: &crate::refusal::ClientRefusal,
) -> Vec<crate::plane_driver::port_session::ToClient> {
    use crate::plane_driver::port_session::ToClient;
    vec![
        ToClient::Head {
            status: refusal.status,
            fields: vec![(
                b"content-type".to_vec(),
                b"text/plain; charset=utf-8".to_vec(),
            )],
        },
        ToClient::Body(refusal.text.as_bytes().to_vec()),
        ToClient::End,
    ]
}

/// `plane_driver::port_serve`: the `retry-after` field an exhausted session's refusal head gets.
#[cold]
pub(crate) fn retry_after_field(name: &[u8], wait: u32) -> (Vec<u8>, Vec<u8>) {
    (name.to_vec(), format!("{wait}").into_bytes())
}

// --- ingress ---

/// `ingress::ingress_error`: an ingress refusal in the wire format `proto` names, its envelope as the
/// JSON body and its wire format's fields on the head. Spelled only on that refusal.
#[cold]
#[inline(never)]
pub(crate) fn ingress_error(
    proto: &str,
    status: axum::http::StatusCode,
    kind: &str,
    message: &str,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let (envelope, fields) =
        crate::ingress::protocols::error_parts(proto, status.as_u16(), kind, message);
    let body = busbar_contract::json::to_vec(&envelope).unwrap_or_default();
    let mut resp = axum::response::Response::builder()
        .status(status)
        .header(
            axum::http::header::CONTENT_TYPE,
            busbar_contract::protocol::APPLICATION_JSON,
        )
        .body(axum::body::Body::from(body))
        .unwrap_or_else(|_| status.into_response());
    for (name, value) in fields {
        if let (Ok(n), Ok(v)) = (
            axum::http::HeaderName::from_bytes(name.as_bytes()),
            axum::http::HeaderValue::from_bytes(&value),
        ) {
            resp.headers_mut().insert(n, v);
        }
    }
    resp
}
