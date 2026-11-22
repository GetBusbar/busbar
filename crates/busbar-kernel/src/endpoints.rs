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

use crate::plane_driver::port_egress::LaneHealth;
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

    // A key granted every pool reaches a lane that sits in no pool as well.
    let reaches_every_pool = gov
        .key
        .as_ref()
        .is_some_and(|key| crate::plane_grants::grant::Grants::of(key).reaches_every("pool"));
    let lane_visible = |i: usize| -> bool {
        if !restricted || reaches_every_pool {
            return true;
        }
        view.pools()
            .iter()
            .filter(|(n, _)| visible_pool(n))
            .any(|(_, members)| members.contains(&i))
    };

    // Every seat's members folded once by lane: the breaker serving records into, read where a
    // seat walks the lane (one map lookup per lane, no scan of the seats per lane).
    let mut served = ServedLanes::default();
    for upstream in app
        .port_seats
        .iter()
        .filter_map(|seat| seat.upstream.as_ref())
    {
        upstream.lane_breakers(t, &mut |lane| served.fold(lane));
    }

    let lanes: Vec<Value> = (0..view.lane_count())
        .filter(|&i| lane_visible(i))
        .map(|i| {
            let mut snap = app.store.snapshot(i, t);
            if let Some(lane) = view.lane_view(i) {
                // The served path counts into the walk's breaker, not the Store's own cells.
                if let Some((ok, err)) = seats_lifetime(&app, lane.model) {
                    snap.ok = ok;
                    snap.err = err;
                }
                served.overlay((lane.model, lane.provider), &mut snap, t);
            }
            lane_body(snap, t)
        })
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

/// One configured lane as the serving seats' breakers hold it, folded over every seat and pool
/// that walks it ([`crate::plane_driver::port_egress::PortUpstream::lane_breakers`]).
#[derive(Default)]
struct ServedLane {
    /// A cell of the lane is one its breaker does not suppress (best case across cells).
    usable: bool,
    /// The longest cooldown any cell of the lane has left, in whole seconds.
    cooldown_remaining_s: u64,
    /// The reason a suppressed member's stated hard-down gave.
    reason: Option<String>,
}

/// The lanes the serving seats walk, keyed by the lane's configured (model, provider): built once
/// per `/stats` read.
#[derive(Default)]
struct ServedLanes<'s>(foldhash::HashMap<(&'s str, &'s str), ServedLane>);

impl<'s> ServedLanes<'s> {
    fn fold(&mut self, lane: crate::plane_driver::port_egress::LaneBreaker<'s>) {
        let held = self.0.entry((lane.model, lane.provider)).or_default();
        held.usable |= lane.suppressed_since.is_none();
        held.cooldown_remaining_s = held.cooldown_remaining_s.max(lane.cooldown_remaining_s);
        if held.reason.is_none() {
            held.reason = lane.reason;
        }
    }

    /// `snap`'s breaker reading replaced by the serving breaker's where a seat walks its lane
    /// (`lane`: its configured model and provider): a lane no seat walks keeps the lane store's.
    /// A lane is dead while no cell of it is usable and a hard-down stated why.
    fn overlay(
        &mut self,
        lane: (&'s str, &'s str),
        snap: &mut busbar_kernel::store::LaneSnapshot,
        t: u64,
    ) {
        let Some(lane) = self.0.remove(&lane) else {
            return;
        };
        let dead_reason = lane.reason.filter(|_| !lane.usable);
        snap.usable = lane.usable;
        snap.dead = dead_reason.is_some();
        snap.dead_reason = dead_reason.unwrap_or_default();
        snap.cooldown_remaining_s = lane.cooldown_remaining_s;
        snap.breaker_state = if lane.usable {
            busbar_kernel::store::BreakerState::Closed
        } else if lane.cooldown_remaining_s > 0 {
            busbar_kernel::store::BreakerState::Open {
                until: t.saturating_add(lane.cooldown_remaining_s),
            }
        } else {
            busbar_kernel::store::BreakerState::HalfOpen
        };
    }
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

/// The grant kind of core's own member set table (`allowed_pools`, `governance::pool_allowed`): the kind
/// a catalog judges with where no seat declares a walk kind.
pub const CORE_TABLE_KIND: &str = "pool";

/// `qualifier` is the door's rate card qualifier (`DoorFacts.plane`), not a plane key: the catalogue is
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
    // core's own table, so core's member set kind judges it (`CORE_TABLE_KIND`).
    let visible = |name: &str| -> bool {
        match gov.key.as_deref() {
            Some(key) => crate::plane_grants::grant::approves(key, Some(CORE_TABLE_KIND), name),
            None => true,
        }
    };

    let mut names: Vec<&str> = pools
        .iter()
        .map(|(n, _)| *n)
        .filter(|n| visible(n))
        .collect();
    names.sort();

    // A model is listed only when the grant reaches it by its own name: a member set grant does not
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

/// One reason this process is not ready: its catalogued BUSBAR code and the Unix ms its condition
/// began. `/readyz` is 200 exactly when [`crate::state::AppHandle::readiness`] names none;
/// `GET /info` states the list.
#[derive(Clone, Copy, Debug)]
pub struct NotReady {
    pub diagnostic: &'static crate::diagnostics::Diagnostic,
    pub since_ms: u64,
}

/// Root-owned probe inputs, constructed with the completed durability service before serving.
pub struct ProbeState {
    journal: Option<std::sync::Arc<crate::persistence::journal::runtime::RuntimeJournal>>,
    /// Unix ms these inputs were bound: when a condition fixed for their lifetime began.
    bound_ms: u64,
    /// Unix ms readiness closed for shutdown; 0 while serving.
    stopping_ms: std::sync::atomic::AtomicU64,
}

impl ProbeState {
    #[must_use]
    pub fn new(
        journal: Option<std::sync::Arc<crate::persistence::journal::runtime::RuntimeJournal>>,
    ) -> Self {
        Self {
            journal,
            bound_ms: crate::store::now_ms(),
            stopping_ms: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Readiness closes immediately; this does not stop listeners or acquire admission. The first
    /// call fixes the time the shutdown began.
    pub fn begin_stopping(&self) {
        let _first = self.stopping_ms.compare_exchange(
            0,
            crate::store::now_ms().max(1),
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        );
    }

    /// Every reason this process is not ready on `app`, from the inputs `/readyz` judges.
    #[must_use]
    pub fn readiness(&self, app: &App) -> Vec<NotReady> {
        let mut out = Vec::new();
        let stopping = self.stopping_ms.load(std::sync::atomic::Ordering::Acquire);
        if stopping != 0 {
            out.push(NotReady {
                diagnostic: &crate::diagnostics::READINESS_STOPPING,
                since_ms: stopping,
            });
        }
        if let Some(governance) = &app.governance {
            if self.journal.is_none() {
                out.push(NotReady {
                    diagnostic: &crate::diagnostics::READINESS_DURABILITY_ABSENT,
                    since_ms: self.bound_ms,
                });
            }
            if let Some(since_ms) = governance.admissions().paused_since_ms() {
                out.push(NotReady {
                    diagnostic: &crate::diagnostics::GOVERNED_ADMISSION_PAUSED,
                    since_ms,
                });
            }
        }
        if let Some(since_ms) = self
            .journal
            .as_ref()
            .and_then(|journal| journal.refuses_money_since_ms())
        {
            out.push(NotReady {
                diagnostic: &crate::diagnostics::READINESS_JOURNAL_REFUSES_MONEY,
                since_ms,
            });
        }
        if let Some((_, since_ms)) = first_unopened_plane(app) {
            out.push(NotReady {
                diagnostic: &crate::diagnostics::READINESS_PLANE_NOT_OPEN,
                since_ms,
            });
        }
        if let Some(LaneHealth::DownSince(since)) = seats_usable(app, crate::store::now()) {
            out.push(NotReady {
                diagnostic: &crate::diagnostics::READINESS_NO_USABLE_LANES,
                // A start the breaker does not know (restored suppressed) is no later than the
                // time these inputs were bound.
                since_ms: if since == 0 {
                    self.bound_ms
                } else {
                    since.saturating_mul(1000)
                },
            });
        }
        out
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

/// A side-effect-free snapshot of this process's current admission eligibility. Its plane part is
/// `/healthz`'s: a configured plane is unready only when its door slot did not open; a plane served
/// through its port seats alone has no door slot and is judged by its seats (NEEDS 893).
pub async fn readyz(
    crate::state::CurrentApp(app): crate::state::CurrentApp,
    probes: Option<axum::Extension<std::sync::Arc<ProbeState>>>,
) -> Response {
    let ready = probes.is_some_and(|axum::Extension(probes)| probes.readiness(&app).is_empty());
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
        Some(LaneHealth::Usable) => (StatusCode::OK, "ok").into_response(),
        Some(LaneHealth::DownSince(_)) => {
            (StatusCode::SERVICE_UNAVAILABLE, "no usable lanes").into_response()
        }
        None => match first_unopened_plane(&app) {
            Some((key, _)) => (
                StatusCode::SERVICE_UNAVAILABLE,
                format!("plane '{key}' configured but not open"),
            )
                .into_response(),
            None => (StatusCode::OK, "ok").into_response(),
        },
    }
}

/// The lane health of every seat of `app` at `at`: `None` = no seat walks a member; `Usable` = a
/// member of some seat is usable ([`crate::plane_driver::port_egress::PortUpstream::usable`]);
/// else down since the last of every seat's members went down.
fn seats_usable(app: &App, at: u64) -> Option<LaneHealth> {
    let mut down = None;
    for health in app
        .port_seats
        .iter()
        .filter_map(|seat| seat.upstream.as_ref()?.usable(at))
    {
        match health {
            LaneHealth::Usable => return Some(LaneHealth::Usable),
            LaneHealth::DownSince(since) => {
                down = Some(down.map_or(since, |last: u64| last.max(since)))
            }
        }
    }
    down.map(LaneHealth::DownSince)
}

/// The lifetime `(ok, err)` of the member named `model` over every seat of `app` that walks it:
/// `None` where no seat does.
fn seats_lifetime(app: &App, model: &str) -> Option<(u64, u64)> {
    app.port_seats
        .iter()
        .filter_map(|seat| seat.upstream.as_ref()?.lifetime(model))
        .reduce(|(ok, err), (o, e)| (ok + o, err + e))
}

/// The first configured plane whose door slot did not open, and the Unix ms its refusal began.
fn first_unopened_plane(app: &crate::state::App) -> Option<(&'static str, u64)> {
    crate::plane_driver::registry::plane_decls()
        .iter()
        .filter(|d| !d.fallback && app.plane_configured(d))
        .find_map(|d| {
            let slot = app.plane_slot(d.key)?;
            crate::plane_driver::door::refused_since_ms(slot.as_ref()).map(|since| (d.key, since))
        })
}

#[cfg(test)]
#[path = "tests/endpoints_doc_tests.rs"]
mod endpoints_doc_tests;
