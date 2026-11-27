// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Extension,
};
use busbar_contract::json::{json, Value};

use crate::governance::{set_allowed, GovCtx};
use busbar_kernel::store::now;

use crate::plane_driver::port_egress::LaneHealth;
use crate::state::App;

pub async fn stats(
    crate::state::CurrentApp(app): crate::state::CurrentApp,
    Extension(gov): Extension<GovCtx>,
) -> Response {
    let t = now();

    // Key access is deny by default (`plane_grants::grant`): a key that states no grant reaches
    // nothing, so every key is judged by its grant; only a call that carries no key (an open
    // `auth.chain: []`) sees the whole topology.
    let restricted = gov.key.is_some();

    let visible_set = |name: &str| -> bool {
        match gov.key.as_ref() {
            Some(key) => set_allowed(key, name),
            None => true,
        }
    };

    // The body's keys are the serving plane's declared words, not core's.
    let sets_key =
        crate::plane_driver::registry::words_of(crate::plane_driver::dispatch::fallback_key()).sets;
    let view = app.engine_tables_view();
    let sets: std::collections::BTreeMap<&str, Vec<&str>> = view
        .member_sets()
        .into_iter()
        .filter(|(n, _)| visible_set(n))
        .map(|(n, members)| {
            (
                n,
                members
                    .iter()
                    .map(|&idx| view.lane_view(idx).map(|l| l.member).unwrap_or(""))
                    .collect(),
            )
        })
        .collect();

    // A key granted every member set reaches a lane that sits in no set as well.
    let reaches_every_set = gov.key.as_ref().is_some_and(|key| {
        crate::plane_grants::grant::Grants::of(key).reaches_every(core_table_kind())
    });
    let lane_visible = |i: usize| -> bool {
        if !restricted || reaches_every_set {
            return true;
        }
        view.member_sets()
            .iter()
            .filter(|(n, _)| visible_set(n))
            .any(|(_, members)| members.contains(&i))
    };

    // Every seat's members folded once by lane: the breaker serving records into, read where a
    // seat walks the lane (one map lookup per lane, no scan of the seats per lane); a lane no
    // seat walks keeps the lane store's reading.
    let mut served = crate::served_lanes::ServedLanes::by_lane(&app, t);

    let lanes: Vec<Value> = (0..view.lane_count())
        .filter(|&i| lane_visible(i))
        .map(|i| {
            let mut snap = app.store.snapshot(i, t);
            // The lane as serving holds it (usable, dead and its reason, cooldown), where a seat
            // walks it (D228).
            if let Some(lane) = view.lane_view(i) {
                if let Some(served) = served.take(lane.member, lane.route) {
                    served.overlay(&mut snap, t);
                }
            }
            // The served path counts into the walk's breaker, not the Store's own cells: read
            // through the handle the root registered with the seats (D5008), by the lane's member.
            if let Some(reading) = app
                .breaker_readout
                .as_ref()
                .and_then(|readout| readout.lane(view.lane_view(i)?.member))
            {
                snap.ok = reading.ok;
                snap.err = reading.err;
                snap.breaker_state = reading.state;
            }
            lane_body(snap, t)
        })
        .collect();

    (
        [(
            axum::http::header::CONTENT_TYPE,
            busbar_contract::protocol::APPLICATION_JSON,
        )],
        // PLUGIN-FAULT-POLICY v3 N8: each plugin instance's breaker cell beside the upstream lanes.
        json!({
            (sets_key): sets,
            "lanes": lanes,
            "plugins": plugin_cells(&crate::breaker_readout::plugin_breakers(), !restricted),
        })
        .to_string(),
    )
        .into_response()
}

/// PLUGIN-FAULT-POLICY v3 N8: the plugin instances' breaker cells as `/stats` shows them, one record per instance
/// with the facts an upstream lane states of its breaker. `visible`: only a caller that sees the whole topology
/// (it carries no key) sees plugin instances; a key, whatever it grants, sees none.
pub(crate) fn plugin_cells(
    readings: &[crate::breaker_readout::PluginBreakerReading],
    visible: bool,
) -> Vec<Value> {
    if !visible {
        return Vec::new();
    }
    readings
        .iter()
        .map(|reading| {
            json!({
                "kind": reading.kind,
                "instance": reading.instance.as_str(),
                "state": reading.state_word(),
                "since": reading.since,
                "cooldown_until": reading.cooldown_until,
                "ok": reading.ok,
                "err": reading.err,
                "last_reason": reading.last_reason,
            })
        })
        .collect()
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
    let member_key =
        crate::plane_driver::registry::words_of(crate::plane_driver::dispatch::fallback_key())
            .member;
    let breaker_state = match snap.breaker_state {
        busbar_kernel::store::BreakerState::Closed => "closed",
        busbar_kernel::store::BreakerState::Open { .. } => "open",
        busbar_kernel::store::BreakerState::HalfOpen => "half_open",
    };
    json!({
        (member_key): snap.member,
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

/// The grant kind of core's own member set table (`governance::set_allowed`): the first kind the
/// fallback plane's grant grants ([`grant::fallback_grant_kinds`](crate::plane_grants::grant::fallback_grant_kinds)),
/// read from the declarations, never spelled here. The kind a catalog judges with where no seat
/// declares a walk kind; empty (judging nothing, so granting nothing) where no plane is loaded.
#[must_use]
pub fn core_table_kind() -> &'static str {
    crate::plane_grants::grant::fallback_grant_kinds()
        .and_then(|kinds| kinds.first().copied())
        .unwrap_or("")
}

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
    let sets = view.member_sets();

    // A name is listed exactly when admission would approve the key's call of it (Approve, ONE
    // PATH step 3: `plane_grants::grant::approves`, deny by default, `["*"]` = every item), so
    // the catalog never shows a name its caller cannot call. No seat declares a walk kind for
    // core's own table, so core's member set kind judges it ([`core_table_kind`]).
    let table_kind = core_table_kind();
    let visible = |name: &str| -> bool {
        match gov.key.as_deref() {
            Some(key) => crate::plane_grants::grant::approves(key, Some(table_kind), name),
            None => true,
        }
    };

    let mut names: Vec<&str> = sets
        .iter()
        .map(|(n, _)| *n)
        .filter(|n| visible(n))
        .collect();
    names.sort();

    // A member is listed only when the grant reaches it by its own name: a member set grant does not
    // make the members it routes callable by name.
    let mut members: Vec<&str> = view
        .member_indices()
        .into_iter()
        .map(|(m, _)| m)
        .filter(|m| visible(m))
        .collect();
    members.sort();
    names.extend(members);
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

    /// Whether a shutdown began: readiness closed and the process is draining (`/healthz` says so).
    #[must_use]
    pub fn stopping(&self) -> bool {
        self.stopping_ms.load(std::sync::atomic::Ordering::Acquire) != 0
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

/// `/healthz` as every listener serves it: a process that began its shutdown answers `503 draining`
/// (from the first operator signal, through `shutdown.deregister_delay` and the drain), so a balancer
/// that health-checks `/healthz` routes around it as one checking `/readyz` does; otherwise [`healthz`].
pub async fn healthz_route(
    axum::extract::State(handle): axum::extract::State<std::sync::Arc<crate::state::AppHandle>>,
    current: crate::state::CurrentApp,
    probes: Option<axum::Extension<std::sync::Arc<ProbeState>>>,
) -> Response {
    let probes = probes.map(|axum::Extension(probes)| probes);
    if probes
        .as_ref()
        .or_else(|| handle.probes())
        .is_some_and(|probes| probes.stopping())
    {
        return (StatusCode::SERVICE_UNAVAILABLE, "draining").into_response();
    }
    healthz(current).await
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
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/endpoints_doc_tests.rs"]
mod endpoints_doc_tests;
