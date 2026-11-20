// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Extension,
};
use busbar_contract::json::{json, Value};

use crate::governance::{pool_allowed, GovCtx};
use busbar_kernel::store::now;

use crate::state::App;

pub async fn stats(
    crate::state::CurrentApp(app): crate::state::CurrentApp,
    Extension(gov): Extension<GovCtx>,
) -> Response {
    let t = now();

    let restricted = gov.key.as_ref().is_some_and(|k| k.allowed_scopes.is_some());

    let visible_pool = |name: &str| -> bool {
        match gov.key.as_ref() {
            Some(key) => pool_allowed(key, name),
            None => true,
        }
    };

    let view = app.engine_tables_view();
    let pools: std::collections::BTreeMap<&str, Vec<&str>> = view
        .pools()
        .into_iter()
        .filter(|(n, _)| visible_pool(n))
        .map(|(n, members)| {
            (
                n,
                members
                    .iter()
                    .map(|&idx| view.lane_view(idx).map(|l| l.model).unwrap_or(""))
                    .collect(),
            )
        })
        .collect();

    let lane_visible = |i: usize| -> bool {
        if !restricted {
            return true;
        }
        view.pools()
            .iter()
            .filter(|(n, _)| visible_pool(n))
            .any(|(_, members)| members.contains(&i))
    };

    let lanes: Vec<Value> = (0..view.lane_count())
        .filter(|&i| lane_visible(i))
        .map(|i| lane_body(app.store.snapshot(i, t), t))
        .collect();

    (
        [(
            axum::http::header::CONTENT_TYPE,
            busbar_contract::protocol::APPLICATION_JSON,
        )],
        json!({ "pools": pools, "lanes": lanes }).to_string(),
    )
        .into_response()
}

/// One lane's `/stats` record.
pub(crate) fn lane_body(snap: busbar_kernel::store::LaneSnapshot, t: u64) -> Value {
    let (availability, recovery_hint_ms) = match snap.availability {
        Ok(()) => ("available", Value::new()),
        Err(reason) => (
            reason.variant_name(),
            match reason.recovery_hint_ms(t) {
                Some(ms) => json!(ms),
                None => Value::new(),
            },
        ),
    };
    let breaker_state = match snap.breaker_state {
        busbar_kernel::store::BreakerState::Closed => "closed",
        busbar_kernel::store::BreakerState::Open { .. } => "open",
        busbar_kernel::store::BreakerState::HalfOpen => "half_open",
    };
    json!({
        "model": snap.member,
        "provider": snap.route,
        // An unbounded lane reports the semaphore's max permit count, a bounded lane its configured cap.
        "max_concurrent": snap.max_concurrent,
        "inflight": snap.inflight,
        "free_slots": snap.free_slots,
        // Bug 1 capacity signal: a saturated lane is now externally distinguishable from an
        // idle or unbounded one. `available` is the free permit count for a bounded lane, or
        // the string "unbounded" when `max_concurrent` is omitted; `at_capacity` is true iff
        // a bounded lane is at its limit (available == 0) and is therefore shedding/spilling.
        "available": match snap.available {
            Some(n) => json!(n),
            None => json!("unbounded"),
        },
        "at_capacity": snap.at_capacity,
        // Unified availability signal + independent breaker axis.
        "availability": availability,
        "recovery_hint_ms": recovery_hint_ms,
        "breaker_state": breaker_state,
        "ok": snap.ok,
        "err": snap.err,
        "client_fault": snap.client_fault,
        "usable": snap.usable,
        "dead": snap.dead,
        "dead_reason": snap.dead_reason,
        "cooldown_remaining_s": snap.cooldown_remaining_s,
        "streak": snap.streak,
        "budget": snap.budget,
    })
}

/// The grant kind of core's own pool table (`allowed_pools`, `governance::pool_allowed`): the kind
/// a catalog judges with where no seat declares a walk kind.
const CORE_POOL_KIND: &str = "pool";

/// `qualifier` is the door's card qualifier (`DoorFacts.plane`), not a plane key: the catalogue is
/// the plane it names ([`LaneQualifier::plane_key`](crate::plane_driver::dispatch::LaneQualifier::plane_key)).
#[must_use]
pub fn catalog_names(
    app: &App,
    gov: &GovCtx,
    qualifier: &crate::plane_driver::dispatch::LaneQualifier,
) -> Vec<String> {
    let plane = qualifier.plane_key();
    // Names from another plane must never be flattened into this plane's authority. The same
    // alias can exist under different scope kinds with different grants.
    if plane != crate::plane_driver::dispatch::fallback_key() {
        return crate::plane_driver::door::listed_for_plane(
            &app.plane_slots,
            gov.key.as_deref(),
            plane,
        )
        .map(str::to_string)
        .collect();
    }
    let view = app.engine_tables_view();
    let pools = view.pools();

    // A name is listed exactly when admission would approve the key's call of it (Approve, ONE
    // PATH step 3: `plane_grants::grant::approves`, deny by default, `["*"]` = every item), so
    // the catalog never shows a name its caller cannot call. No seat declares a walk kind for
    // core's own table, so core's pool kind judges it (`CORE_POOL_KIND`).
    let visible = |name: &str| -> bool {
        match gov.key.as_deref() {
            Some(key) => crate::plane_grants::grant::approves(key, Some(CORE_POOL_KIND), name),
            None => true,
        }
    };

    let mut names: Vec<&str> = pools
        .iter()
        .map(|(n, _)| *n)
        .filter(|n| visible(n))
        .collect();
    names.sort();

    // A model is listed only when the grant reaches it by its own name: a pool grant does not
    // make the members it routes callable by name.
    let mut models: Vec<&str> = view
        .model_indices()
        .into_iter()
        .map(|(m, _)| m)
        .filter(|m| visible(m))
        .collect();
    models.sort();
    names.extend(models);
    names.dedup();

    for name in
        crate::plane_driver::door::listed_for_plane(&app.plane_slots, gov.key.as_deref(), plane)
    {
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names.into_iter().map(str::to_string).collect()
}

/// Root-owned probe inputs, constructed with the completed durability service before serving.
pub struct ProbeState {
    journal: Option<std::sync::Arc<crate::persistence::journal::runtime::RuntimeJournal>>,
    stopping: std::sync::atomic::AtomicBool,
}

impl ProbeState {
    #[must_use]
    pub fn new(
        journal: Option<std::sync::Arc<crate::persistence::journal::runtime::RuntimeJournal>>,
    ) -> Self {
        Self {
            journal,
            stopping: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Readiness closes immediately; this does not stop listeners or acquire admission.
    pub fn begin_stopping(&self) {
        self.stopping
            .store(true, std::sync::atomic::Ordering::Release);
    }

    fn permits(&self, app: &App) -> bool {
        if self.stopping.load(std::sync::atomic::Ordering::Acquire) {
            return false;
        }
        if let Some(governance) = &app.governance {
            let gate = governance.admissions();
            if self.journal.is_none() || gate.is_closed() || gate.terminal() >= gate.cap() {
                return false;
            }
        }
        self.journal
            .as_ref()
            .is_none_or(|journal| journal.refuses_money().is_none())
    }
}

/// Process liveness is independent of downstream readiness and shutdown deregistration.
pub async fn livez() -> Response {
    (StatusCode::OK, "ok").into_response()
}

/// `/readyz` as every listener serves it: the process's probes come from the handle the root
/// bound them to, so a data listener's per-generation router answers from the same inputs as the
/// admin listener (an `Extension` a router carries still takes precedence).
pub async fn readyz_route(
    axum::extract::State(handle): axum::extract::State<std::sync::Arc<crate::state::AppHandle>>,
    current: crate::state::CurrentApp,
    probes: Option<axum::Extension<std::sync::Arc<ProbeState>>>,
) -> Response {
    let probes = probes.or_else(|| handle.probes().cloned().map(axum::Extension));
    readyz(current, probes).await
}

/// A side-effect-free snapshot of this process's current admission eligibility.
pub async fn readyz(
    crate::state::CurrentApp(app): crate::state::CurrentApp,
    probes: Option<axum::Extension<std::sync::Arc<ProbeState>>>,
) -> Response {
    let ready = probes.is_some_and(|axum::Extension(probes)| probes.permits(&app))
        && crate::plane_driver::registry::plane_decls()
            .iter()
            .filter(|decl| !decl.fallback && app.plane_configured(decl))
            .all(|decl| {
                app.plane_slot(decl.key)
                    .is_some_and(|slot| crate::plane_driver::door::opened(slot.as_ref()))
            })
        && seats_usable(&app, now()) != Some(false);
    if ready {
        (StatusCode::OK, "ok").into_response()
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "not ready").into_response()
    }
}

/// `/healthz` (docs/operations.md "Listeners and health checks"): judged from the live seats this
/// generation published, every plane alike. Where a seat walks a member, 200 while one member of
/// any seat is one its breaker does not suppress, else 503 "no usable lanes" (an upstream outage
/// the probes or traffic recorded). Where no seat walks a member, every configured plane must be
/// open. One clock reading per answer.
pub async fn healthz(crate::state::CurrentApp(app): crate::state::CurrentApp) -> Response {
    match seats_usable(&app, now()) {
        Some(true) => (StatusCode::OK, "ok").into_response(),
        Some(false) => (StatusCode::SERVICE_UNAVAILABLE, "no usable lanes").into_response(),
        None => match first_unopened_plane(&app) {
            Some(key) => (
                StatusCode::SERVICE_UNAVAILABLE,
                format!("plane '{key}' configured but not open"),
            )
                .into_response(),
            None => (StatusCode::OK, "ok").into_response(),
        },
    }
}

/// The lane health of every seat of `app` at `at`: `None` = no seat walks a member; else whether a
/// member of some seat is usable ([`crate::plane_driver::port_egress::PortUpstream::usable`]).
fn seats_usable(app: &App, at: u64) -> Option<bool> {
    let mut walked = false;
    for usable in app
        .port_seats
        .iter()
        .filter_map(|seat| seat.upstream.as_ref()?.usable(at))
    {
        if usable {
            return Some(true);
        }
        walked = true;
    }
    walked.then_some(false)
}

fn first_unopened_plane(app: &crate::state::App) -> Option<String> {
    crate::plane_driver::registry::plane_decls()
        .iter()
        .filter(|d| !d.fallback && app.plane_configured(d))
        .find(|d| {
            app.plane_slot(d.key)
                .is_some_and(|slot| !crate::plane_driver::door::opened(slot.as_ref()))
        })
        .map(|d| d.key.to_string())
}

#[cfg(test)]
#[path = "tests/endpoints_doc_tests.rs"]
mod endpoints_doc_tests;
