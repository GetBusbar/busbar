// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use foldhash::HashMap;
use std::sync::OnceLock;

use crate::state::App;

/// The banked slots for one request family: `busbar_requests_total` (per outcome) and
/// `busbar_request_duration_seconds`, for a fixed `(ingress_protocol, member set)` pair ON THE PLANE THIS
/// BANK REGISTERS (see [`AppSlots::build`]).
#[derive(Clone, Copy)]
pub(crate) struct RequestFamily {
    pub(crate) requests: [CounterSlot; OUTCOMES.len()],
    pub(crate) duration: HistogramSlot,
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "TODO(lint-debt): read only by cfg(test) helpers")
    )]
    pub(crate) producer_duration: [HistogramSlot; OUTCOMES.len()],
}

/// The banked slots for one mounted plane and declared wire format, at the fixed unresolved member set label
/// mounted ingress observes: `busbar_plane_requests_total` (per outcome),
/// `busbar_plane_request_duration_seconds`, and the response-ready phase histogram.
#[derive(Clone, Copy)]
pub(crate) struct MountedFamily {
    pub(crate) requests: [CounterSlot; OUTCOMES.len()],
    pub(crate) duration: HistogramSlot,
    pub(crate) phase: [HistogramSlot; OUTCOMES.len()],
}

/// The banked slots for one `(member set label, lane)` pair on the upstream walk:
/// attempts, per-disposition failures, and breaker trips.
#[derive(Clone, Copy)]
pub(crate) struct LaneFamily {
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "TODO(lint-debt): read only by cfg(test) slot helpers"
        )
    )]
    pub(crate) attempts: CounterSlot,
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "TODO(lint-debt): read only by cfg(test) slot helpers"
        )
    )]
    pub(crate) failures: [CounterSlot; DISPOSITIONS.len()],
    pub(crate) trips: CounterSlot,
}

/// All hot-path metric slots for ONE `App` snapshot, resolved at config load (`App` construction)
/// so the request path never interns, allocates, or touches the recorder registry. Lookups are
/// read-only probes into maps owned by the (immutable) `App` — no shared-cache-line writes.
///
/// Every lookup method returns the slots for values in THIS generation's bounded label space; a
/// miss (custom protocol, label from a different generation, bare test `App`) falls back to the
/// exact macro emission the site used before the bank, so `/metrics` output is preserved always.
#[derive(Default)]
pub(crate) struct AppSlots {
    /// The plane this bank's request families belong to. The bank's inputs (lanes, member sets and
    /// members) are the FALLBACK plane's routing tables, so a request from any other plane must
    /// miss the bank and take a different emission path — it is carried as a field rather than
    /// assumed at the lookup so that guard is explicit. Note the banked `busbar_requests_total` /
    /// `busbar_request_duration_seconds` families carry NO `plane` label (they are the fallback
    /// plane's v1.5.4-identical series); the mounted planes emit their own `busbar_plane_*`
    /// families from `request_finished` instead.
    pub(crate) banked_plane: &'static str,
    /// member set label (ingress convention: member sets ∪ members ∪ "unresolved") → per-wire format request
    /// families, indexed by position in the banked plane's declared wire formats
    /// ([`declared_wire_formats`]).
    pub(crate) request: HashMap<Box<str>, Box<[RequestFamily]>>,
    /// engine member set label (member sets ∪ members, as the engine names them) → lane idx → family.
    pub(crate) lane: HashMap<Box<str>, HashMap<usize, LaneFamily>>,
    /// engine member set label → failover-reason slots, indexed by position in [`REASONS`].
    pub(crate) failover: HashMap<Box<str>, [CounterSlot; REASONS.len()]>,
    /// mounted plane key → families, indexed by position in that plane's declared wire formats.
    pub(crate) mounted: HashMap<&'static str, Box<[MountedFamily]>>,
    /// lane idx -> `busbar_lane_request_duration_seconds` slot. Keyed by the lane id alone, so the
    /// request path hashes no label; the member set, target, member and instance labels were attached when
    /// the slot was interned at build, from the lane table.
    pub(crate) lane_duration: Box<[HistogramSlot]>,
}

impl AppSlots {
    fn request_family(
        &self,
        plane: &str,
        ingress_protocol: &str,
        member_set: &str,
    ) -> Option<&RequestFamily> {
        if plane != self.banked_plane {
            return None;
        }
        let proto_idx = declared_wire_formats(self.banked_plane)
            .iter()
            .position(|p| *p == ingress_protocol)?;
        self.request.get(member_set).map(|fams| &fams[proto_idx])
    }

    fn mounted_family(
        &self,
        plane: &str,
        ingress_protocol: &str,
        member_set: &str,
    ) -> Option<&MountedFamily> {
        if member_set != MEMBER_SET_LABEL_UNRESOLVED {
            return None;
        }
        let proto_idx = declared_wire_formats(plane)
            .iter()
            .position(|p| *p == ingress_protocol)?;
        self.mounted.get(plane)?.get(proto_idx)
    }

    fn lane_family(&self, member_set_label: &str, lane_idx: usize) -> Option<&LaneFamily> {
        self.lane.get(member_set_label)?.get(&lane_idx)
    }
}

/// `telemetry.max_lane_series`: lanes beyond it fold into `target="other"`.
static MAX_LANE_SERIES: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(crate::config::limits::DEFAULT_TELEMETRY_MAX_LANE_SERIES);

static LANE_SERIES_DROPPED: AtomicU64 = AtomicU64::new(0);

pub fn set_max_lane_series(max: usize) {
    MAX_LANE_SERIES.store(max, Ordering::Relaxed);
}

pub(crate) fn max_lane_series() -> usize {
    MAX_LANE_SERIES.load(Ordering::Relaxed)
}

/// `dropped.lane_series`: lanes folded into `target="other"` since boot.
#[must_use]
pub fn lane_series_dropped() -> u64 {
    LANE_SERIES_DROPPED.load(Ordering::Relaxed)
}

pub(crate) fn count_lane_series_dropped(n: u64) {
    LANE_SERIES_DROPPED.fetch_add(n, Ordering::Relaxed);
}

/// `busbar_unit_refusals_total{reason,instance}`: `reason` is a closed unit reason, equal to the
/// unit record's `reason.code`.
pub fn unit_refusal_on(instance: &str, reason: &'static str) {
    if !bump_kept(
        crate::plane_driver::dispatch::fallback_key(),
        &UNBANKED_UNIT_REFUSALS,
        instance,
        reason,
    ) {
        crate::cold::host::telemetry_unit_refusal_first(instance, reason);
    }
}

pub(crate) fn request_finished(
    app: &App,
    plane: &str,
    ingress_protocol: &str,
    member_set: &str,
    outcome: &'static str,
    seconds: f64,
) {
    request_finished_in(
        &app.tslots,
        plane,
        ingress_protocol,
        member_set,
        outcome,
        seconds,
    );
}

/// One request the native data listener answered for plane `plane`, as the mounted ingress
/// middleware (`ingress::observe`) records a request it serves: the request counter by
/// outcome and the request duration distribution (`busbar_plane_requests_total` and
/// `busbar_plane_request_duration_seconds`; `busbar_requests_total` and
/// `busbar_request_duration_seconds` for the fallback plane). The native listener runs no axum
/// middleware, so without this call a served request recorded neither series.
pub fn native_request_finished(
    app: &App,
    plane: &str,
    ingress_protocol: &str,
    member_set: &str,
    status: u16,
    seconds: f64,
) {
    request_finished(
        app,
        plane,
        ingress_protocol,
        member_set,
        outcome_of(status),
        seconds,
    );
}

fn request_finished_in(
    slots: &AppSlots,
    plane: &str,
    ingress_protocol: &str,
    member_set: &str,
    outcome: &'static str,
    seconds: f64,
) {
    let outcome_idx = OUTCOMES.iter().position(|o| *o == outcome);
    if !crate::plane_driver::dispatch::is_fallback(plane) {
        let fam = slots.mounted_family(plane, ingress_protocol, member_set);
        if crate::snapshot::retaining() {
            record_phase_duration(fam.map(|fam| fam.phase), outcome, seconds);
        }
        match (fam, outcome_idx) {
            (Some(fam), Some(oi)) if fam.requests[oi].is_valid() => fam.requests[oi].incr(),
            _ => crate::snapshot::incr_plane_requests_total(
                plane,
                ingress_protocol,
                member_set,
                outcome,
            ),
        }
        match fam {
            Some(fam) if fam.duration.is_valid() => fam.duration.record(seconds),
            _ => crate::snapshot::record_plane_request_duration(
                plane,
                ingress_protocol,
                member_set,
                seconds,
            ),
        }
        return;
    }

    let fam = slots.request_family(plane, ingress_protocol, member_set);
    match (fam, outcome_idx) {
        (Some(fam), Some(oi)) if fam.requests[oi].is_valid() => fam.requests[oi].incr(),
        _ => crate::snapshot::incr_requests_total(ingress_protocol, member_set, outcome),
    }
    match fam {
        Some(fam) if fam.duration.is_valid() => fam.duration.record(seconds),
        _ => crate::snapshot::record_request_duration(ingress_protocol, member_set, seconds),
    }
}

#[cfg(test)]
fn fallback_request_finished_in(
    slots: &AppSlots,
    ingress_protocol: &str,
    member_set: &str,
    status: u16,
    seconds: f64,
) -> &'static str {
    let outcome = outcome_of(status);
    if crate::snapshot::retaining() {
        record_phase_duration(
            slots
                .request_family(
                    crate::plane_driver::dispatch::fallback_key(),
                    ingress_protocol,
                    member_set,
                )
                .map(|family| family.producer_duration),
            outcome,
            seconds,
        );
    }
    request_finished_in(
        slots,
        crate::plane_driver::dispatch::fallback_key(),
        ingress_protocol,
        member_set,
        outcome,
        seconds,
    );
    outcome
}

#[cfg(test)]
fn upstream_attempt_in(
    slots: &AppSlots,
    member_set_label: &str,
    lane_idx: usize,
    fallback: impl FnOnce(),
) {
    match slots.lane_family(member_set_label, lane_idx) {
        Some(fam) if fam.attempts.is_valid() => fam.attempts.incr(),
        _ => fallback(),
    }
}

#[cfg(test)]
fn upstream_failure_in(
    slots: &AppSlots,
    member_set_label: &str,
    lane_idx: usize,
    disposition: &'static str,
    fallback: impl FnOnce(),
) {
    let fam = slots.lane_family(member_set_label, lane_idx);
    let di = DISPOSITIONS.iter().position(|d| *d == disposition);
    match (fam, di) {
        (Some(fam), Some(di)) if fam.failures[di].is_valid() => fam.failures[di].incr(),
        _ => fallback(),
    }
}

pub fn breaker_trip(app: &App, member_set_label: &str, lane_idx: usize) {
    breaker_trip_in(&app.tslots, member_set_label, lane_idx, || {
        breaker_trip_on(
            crate::plane_driver::dispatch::fallback_key(),
            member_set_label,
            app.engine_tables_view()
                .lane_view(lane_idx)
                .map(|lane| lane.member)
                .unwrap_or(""),
        )
    });
}

fn breaker_trip_in(
    slots: &AppSlots,
    member_set_label: &str,
    lane_idx: usize,
    fallback: impl FnOnce(),
) {
    match slots.lane_family(member_set_label, lane_idx) {
        Some(fam) if fam.trips.is_valid() => fam.trips.incr(),
        _ => fallback(),
    }
}

pub fn failover(app: &App, member_set_label: &str, reason: &'static str) {
    failover_in(&app.tslots, member_set_label, reason);
}

fn failover_in(slots: &AppSlots, member_set_label: &str, reason: &'static str) {
    let slots = slots.failover.get(member_set_label);
    let ri = REASONS.iter().position(|r| *r == reason);
    match (slots, ri) {
        (Some(slots), Some(ri)) if slots[ri].is_valid() => slots[ri].incr(),
        _ => failover_on(
            crate::plane_driver::dispatch::fallback_key(),
            member_set_label,
            reason,
        ),
    }
}

/// A map keyed by one label value.
pub(crate) type LabelMap<V> = HashMap<Box<str>, V>;

/// Process-wide recorder state for the unbanked emissions, keyed by label value.
pub(crate) type Handles<V> = std::sync::LazyLock<RwLock<LabelMap<V>>>;

// The unbanked emissions (a label set outside this generation's bank, or a caller with no bank)
// keep the recorder handle each label set registered: a hit borrows the caller's labels and
// allocates nothing; the first sight of a label set registers it once, in the cold module. Only
// counters are kept: the recorder never deletes a counter, so a kept handle stays live (an idle
// gauge is deleted, so the member set-depth gauge keeps its retained recorder key instead).

/// `busbar_breaker_trips_total`: member set → lane → handle.
pub(crate) static UNBANKED_BREAKER_TRIPS: Handles<LabelMap<metrics::Counter>> =
    std::sync::LazyLock::new(RwLock::default);
/// `busbar_failovers_total`: member set → reason → handle.
pub(crate) static UNBANKED_FAILOVERS: Handles<HashMap<&'static str, metrics::Counter>> =
    std::sync::LazyLock::new(RwLock::default);
/// `busbar_upstream_attempts_total`: member set → lane → handle.
pub(crate) static UNBANKED_ATTEMPTS: Handles<LabelMap<metrics::Counter>> =
    std::sync::LazyLock::new(RwLock::default);
/// `busbar_upstream_failures_total`: member set → lane → disposition → handle.
pub(crate) static UNBANKED_FAILURES: Handles<LabelMap<HashMap<&'static str, metrics::Counter>>> =
    std::sync::LazyLock::new(RwLock::default);
/// `busbar_translations_total`: from → to → handle.
pub(crate) static UNBANKED_TRANSLATIONS: Handles<LabelMap<metrics::Counter>> =
    std::sync::LazyLock::new(RwLock::default);
/// `busbar_unit_refusals_total`: instance -> reason -> handle.
pub(crate) static UNBANKED_UNIT_REFUSALS: Handles<LabelMap<metrics::Counter>> =
    std::sync::LazyLock::new(RwLock::default);
/// Member set -> recorder key. The recorder may evict the gauge associated with this key.
pub(crate) static UNBANKED_MEMBER_SET_QUEUED: Handles<metrics::Key> =
    std::sync::LazyLock::new(RwLock::default);

/// Whether `plane`'s unbanked series are kept in the handle caches below. The caches key a series
/// by its label VALUES alone, so they serve the fallback plane (the plane whose member sets are
/// configured here); a series another plane serves carries that plane's own label KEYS and is
/// emitted through the recorder on every call instead of being kept.
pub(crate) fn keeps(plane: &str) -> bool {
    plane == crate::plane_driver::dispatch::fallback_key()
}

/// Bump the kept handle for `(a, b)` of `plane`; false when that label set has none yet (or the
/// plane's series are not kept).
fn bump_kept(plane: &str, cache: &Handles<LabelMap<metrics::Counter>>, a: &str, b: &str) -> bool {
    if !keeps(plane) {
        return false;
    }
    let held = cache.read().unwrap_or_else(|p| p.into_inner());
    match held.get(a).and_then(|inner| inner.get(b)) {
        Some(counter) => {
            counter.increment(1);
            true
        }
        None => false,
    }
}

pub fn breaker_trip_on(plane: &str, member_set_label: &str, lane_label: &str) {
    if !bump_kept(plane, &UNBANKED_BREAKER_TRIPS, member_set_label, lane_label) {
        crate::cold::host::telemetry_breaker_trip_first(plane, member_set_label, lane_label);
    }
}

pub fn failover_on(plane: &str, member_set_label: &str, reason: &'static str) {
    if keeps(plane) {
        let held = UNBANKED_FAILOVERS.read().unwrap_or_else(|p| p.into_inner());
        if let Some(counter) = held
            .get(member_set_label)
            .and_then(|reasons| reasons.get(reason))
        {
            counter.increment(1);
            return;
        }
    }
    crate::cold::host::telemetry_failover_first(plane, member_set_label, reason);
}

pub fn member_set_queued_on(plane: &str, member_set_label: &str, depth: i64) {
    let cached = if keeps(plane) {
        UNBANKED_MEMBER_SET_QUEUED
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(member_set_label)
            .cloned()
    } else {
        None
    };
    let key = cached.unwrap_or_else(|| {
        crate::cold::host::telemetry_member_set_queued_key(plane, member_set_label)
    });
    crate::cold::host::set_member_set_queued(&key, depth);
}

pub fn translation(from: &str, to: &str) {
    static SLOTS: OnceLock<Vec<(&'static str, &'static str, CounterSlot)>> = OnceLock::new();
    let table = SLOTS.get_or_init(crate::off_path::telemetry::translation_slots);
    match table
        .iter()
        .find(|(f, t, slot)| *f == from && *t == to && slot.is_valid())
    {
        Some((_, _, slot)) => slot.incr(),
        None => {
            if !bump_kept(
                crate::plane_driver::dispatch::fallback_key(),
                &UNBANKED_TRANSLATIONS,
                from,
                to,
            ) {
                crate::cold::host::telemetry_translation_first(from, to);
            }
        }
    }
}

// Internal observation stream: Source exports exact cumulative integer samples, not a summary.
pub(crate) const REQUEST_PHASE_DURATION: &str = "busbar_request_phase_duration_seconds";
pub(crate) const REQUEST_PHASE_DROPPED: &str = "busbar_request_phase_observations_dropped_total";
/// The word the fallback plane states for `slot` on core's series (D287, `D_METRIC_LABEL`;
/// `busbar_contract::plane::metric_labels` names the slots), or `None` when it states none: core
/// spells no word of its own, so a series that needs an unstated word is not emitted. Off the request
/// path: read where a slot is built.
pub(crate) fn metric_word(slot: &str) -> Option<&'static str> {
    let fallback = crate::plane_driver::dispatch::fallback_key();
    crate::plane_driver::registry::plane_decl_for(fallback)?
        .metric_labels
        .iter()
        .find(|(stated, _)| *stated == slot)
        .map(|(_, word)| *word)
}

/// The label names the fallback plane states for core's member set and member labels (D287,
/// `D_METRIC_LABEL`), read once where slots or a scrape's series are built. `None`: the plane states
/// no word for that slot and core emits no such label.
#[derive(Clone, Copy)]
pub(crate) struct MetricWords {
    pub(crate) member_set: Option<&'static str>,
    pub(crate) member: Option<&'static str>,
}

impl MetricWords {
    pub(crate) fn of_fallback() -> Self {
        Self::of_plane(crate::plane_driver::dispatch::fallback_key())
    }

    /// The label names plane `instance` states for core's member set and member labels: the same
    /// shape as [`Self::of_fallback`], read off any admitted plane's row. `None` for a slot the
    /// plane states no word for, or for an instance no row has.
    pub(crate) fn of_plane(instance: &str) -> Self {
        use busbar_contract::plane::metric_labels::{MEMBER_LABEL, MEMBER_SET_LABEL};
        let word = |slot: &str| -> Option<&'static str> {
            crate::plane_driver::registry::plane_decl_for(instance)?
                .metric_labels
                .iter()
                .find(|(stated, _)| *stated == slot)
                .map(|(_, word)| *word)
        };
        Self {
            member_set: word(MEMBER_SET_LABEL),
            member: word(MEMBER_LABEL),
        }
    }
}

/// One series' `(name, value)` pairs in core's order, each label whose name is `None` (a plane slot
/// the fallback plane states no word for) left out.
pub(crate) fn stated_pairs<'a, const N: usize>(
    pairs: [(Option<&'static str>, &'a str); N],
) -> Vec<(&'static str, &'a str)> {
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "at most N (the call site's compile-time label count) pairs per series, built where a series slot is registered, not per recorded value"
        )
    )]
    pairs
        .into_iter()
        .filter_map(|(name, value)| Some((name?, value)))
        .collect()
}

/// [`stated_pairs`] as recorder labels.
pub(crate) fn stated_labels<const N: usize>(
    pairs: [(Option<&'static str>, &str); N],
) -> Vec<metrics::Label> {
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "at most N (the call site's compile-time label count) owned recorder labels per series, built where a series is registered: slot construction, the cold refusal module and the snapshot scrape"
        )
    )]
    pairs
        .into_iter()
        .filter_map(|(name, value)| Some(metrics::Label::new(name?, value.to_owned())))
        .collect()
}

/// The phase name of the fallback plane's producer drive, as the plane states it.
pub(crate) fn producer_drive() -> Option<&'static str> {
    metric_word(busbar_contract::plane::metric_labels::PRODUCER_DRIVE)
}
pub(crate) const RESPONSE_READY: &str = "MountedResponseReady";

pub(crate) fn phase_duration_slot(
    plane: &str,
    phase: &str,
    protocol: &str,
    words: MetricWords,
    member_set: &str,
) -> [HistogramSlot; OUTCOMES.len()] {
    std::array::from_fn(|i| {
        histogram_slot(
            REQUEST_PHASE_DURATION,
            &stated_pairs([
                (Some("plane"), plane),
                (Some("phase"), phase),
                (words.member_set, member_set),
                (Some("ingress_protocol"), protocol),
                (Some("outcome"), OUTCOMES[i]),
            ]),
        )
    })
}

fn record_phase_duration(
    slots: Option<[HistogramSlot; OUTCOMES.len()]>,
    outcome: &str,
    seconds: f64,
) {
    let slot = slots.and_then(|slots| {
        OUTCOMES
            .iter()
            .position(|held| *held == outcome)
            .map(|i| slots[i])
    });
    match slot {
        Some(slot) if slot.is_valid() || slot.phase_refusal().is_some() => slot.record(seconds),
        Some(_) => {
            crate::snapshot::request_store::refused(4);
        }
        None => {
            crate::snapshot::request_store::refused(5);
        }
    }
}

pub(crate) fn declared_wire_formats(plane: &str) -> &'static [&'static str] {
    crate::plane_driver::registry::plane_decl_for(plane).map_or(&[], |d| (d.wire_format_names)(d))
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/telemetry_tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/telemetry_exited_banks_tests.rs"]
mod exited_banks_tests;

pub const UPSTREAM_ATTEMPTS_TOTAL: &str = "busbar_upstream_attempts_total";

pub const UPSTREAM_FAILURES_TOTAL: &str = "busbar_upstream_failures_total";

pub fn upstream_attempt_on(plane: &str, member_set_label: &str, lane_label: &str) {
    if !bump_kept(plane, &UNBANKED_ATTEMPTS, member_set_label, lane_label) {
        crate::cold::host::telemetry_upstream_attempt_first(plane, member_set_label, lane_label);
    }
}

pub fn plugin_label_refused() {
    metrics::counter!(crate::snapshot::PLUGIN_LABEL_REFUSED_TOTAL).increment(1);
}

pub fn upstream_failure_on(
    plane: &str,
    member_set_label: &str,
    lane_label: &str,
    disposition: &'static str,
) {
    if keeps(plane) {
        let held = UNBANKED_FAILURES.read().unwrap_or_else(|p| p.into_inner());
        if let Some(counter) = held
            .get(member_set_label)
            .and_then(|lanes| lanes.get(lane_label))
            .and_then(|dispositions| dispositions.get(disposition))
        {
            counter.increment(1);
            return;
        }
    }
    crate::cold::host::telemetry_upstream_failure_first(
        plane,
        member_set_label,
        lane_label,
        disposition,
    );
}

/// One upstream dial refused as not trusted (OWNER RULING 6): `busbar_upstream_untrusted_total` under the
/// member set (under plane `plane`'s member-set label word, as `busbar_failovers_total`), its lane and
/// the `trigger` (`pin_mismatch`, `name_mismatch`, `unknown_issuer`). Each is a possible interception, rare by nature,
/// so the series is resolved on each event and no handle is kept.
pub fn upstream_untrusted_on(
    plane: &str,
    member_set_label: &str,
    lane_label: &str,
    trigger: &'static str,
) {
    crate::cold::host::telemetry_upstream_untrusted(plane, member_set_label, lane_label, trigger);
}

pub fn outcome_of(status: u16) -> &'static str {
    match status {
        200..=299 => "ok",
        503 => "exhausted",
        400..=499 => "client_error",
        _ => "error",
    }
}

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

pub(crate) const COUNTER_CHUNK: usize = 1024;
const COUNTER_CHUNKS: usize = 64;
pub(crate) const HIST_CHUNK: usize = 256;
const HIST_CHUNKS: usize = 32;

/// Histogram slots a table holds (its interning cap).
const HIST_SLOTS: usize = HIST_CHUNK * HIST_CHUNKS;

pub const HIST_DRAIN_THRESHOLD: usize = 65_536;

/// Process-wide bytes of full histogram buffers held for the maintenance thread.
const HIST_PARK_BUDGET_BYTES: usize = 8 * 1024 * 1024;

/// Full buffers the park budget holds (16 at the default threshold).
const HIST_PARK_MAX_BUFFERS: usize =
    HIST_PARK_BUDGET_BYTES / (HIST_DRAIN_THRESHOLD * std::mem::size_of::<f64>());

/// Full buffers one slot may have parked at once; a further one replays on the request thread.
const HIST_PARK_PER_SLOT: usize = 2;

pub(crate) const KEY_SEP: char = '\u{1f}';

pub(crate) const OUTCOMES: [&str; 4] = ["ok", "exhausted", "client_error", "error"];

pub const MEMBER_SET_LABEL_UNRESOLVED: &str = "unresolved";

pub const DISPOSITION_TRANSIENT: &str =
    busbar_contract::upstream::Disposition::TransientUpstream.label();

pub(crate) const DISPOSITION_ATTEMPT_TIMEOUT: &str = "attempt_timeout";

pub(crate) const DISPOSITION_HARD_DOWN: &str =
    busbar_contract::upstream::Disposition::HardDown.label();

pub(crate) const DISPOSITIONS: [&str; 4] = [
    DISPOSITION_TRANSIENT,
    DISPOSITION_ATTEMPT_TIMEOUT,
    DISPOSITION_HARD_DOWN,
    busbar_contract::protocol::DISPOSITION_CONTEXT_LENGTH,
];

pub(crate) const REASONS: [&str; 6] = [
    DISPOSITION_TRANSIENT,
    DISPOSITION_ATTEMPT_TIMEOUT,
    DISPOSITION_HARD_DOWN,
    busbar_contract::protocol::DISPOSITION_CONTEXT_LENGTH,
    busbar_kernel_egress::upstream::ERR_NET_CONNECT,
    busbar_kernel_egress::upstream::ERR_NET_TIMEOUT,
];

/// A registered counter cell. `Copy` — the hot path holds and passes these by value. An INVALID
/// slot (registration hit the capacity cap) drops adds; the emit helpers check [`is_valid`] first
/// and fall back to the macro path so no observation is lost.
///
/// [`is_valid`]: CounterSlot::is_valid
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CounterSlot(u32);

/// A registered histogram slot (a per-thread raw-sample buffer, drained at scrape). Same validity
/// contract as [`CounterSlot`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HistogramSlot(u32);

impl CounterSlot {
    pub const INVALID: CounterSlot = CounterSlot(u32::MAX);

    pub fn is_valid(self) -> bool {
        self.0 != u32::MAX
    }

    pub fn add(self, n: u64) {
        if !self.is_valid() {
            return;
        }
        let idx = self.0 as usize;

        let _ = BANK.try_with(|bank| {
            let chunk = bank.counters[idx / COUNTER_CHUNK]
                .get_or_init(crate::cold::host::telemetry_new_counter_chunk);
            let cell = &chunk[idx % COUNTER_CHUNK];
            cell.store(
                cell.load(Ordering::Relaxed).wrapping_add(n),
                Ordering::Relaxed,
            );
        });
    }

    pub fn incr(self) {
        self.add(1);
    }
}

impl HistogramSlot {
    pub const INVALID: HistogramSlot = HistogramSlot(u32::MAX);

    pub fn is_valid(self) -> bool {
        (self.0 as usize) < HIST_SLOTS
    }

    pub fn record(self, value: f64) {
        if let Some(reason) = self.phase_refusal() {
            crate::snapshot::request_store::refused(reason);
            return;
        }
        // A request phase slot keeps the store's own gate (the effective telemetry policy), so a
        // phase observed before, or without, an installed recorder still reaches the store.
        let retaining = if crate::snapshot::request_store::is_phase_slot(self.0 as usize) {
            crate::snapshot::enabled()
        } else {
            crate::snapshot::retaining()
        };
        self.record_inner(value, retaining);
    }

    fn phase_refusal(self) -> Option<usize> {
        match self.0 {
            n if n == u32::MAX - 1 => Some(5),
            n if n == u32::MAX - 2 => Some(2),
            _ => None,
        }
    }

    pub fn record_inner(self, value: f64, retaining: bool) {
        if !self.is_valid() && self.phase_refusal().is_none() {
            return;
        }
        if !retaining {
            return;
        }
        if self.phase_refusal().is_some() {
            self.record(value);
            return;
        }
        // A request phase slot is an ordinary bank slot: the sample stays in this thread's own
        // buffer, and the flush folds it into the request store (the slot's handle) at scrape or
        // maintenance time, so recording takes no lock another core holds.
        let idx = self.0 as usize;
        let _ = BANK.try_with(|bank| {
            let chunk = bank.hists[idx / HIST_CHUNK]
                .get_or_init(crate::cold::host::telemetry_new_hist_chunk);
            let mut buf = chunk[idx % HIST_CHUNK]
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            buf.push(value);
            if buf.len() >= HIST_DRAIN_THRESHOLD {
                let samples = std::mem::take(&mut *buf);
                drop(buf);
                park_or_replay(self.0, samples);
            }
        });
    }
}

pub(crate) type HistChunk = Box<[Mutex<Vec<f64>>]>;

pub(crate) struct ThreadBank {
    pub(crate) counters: [OnceLock<Box<[AtomicU64]>>; COUNTER_CHUNKS],
    pub(crate) hists: [OnceLock<HistChunk>; HIST_CHUNKS],
}

pub(crate) struct LocalBank(pub(crate) Arc<ThreadBank>);

impl std::ops::Deref for LocalBank {
    type Target = ThreadBank;

    fn deref(&self) -> &ThreadBank {
        &self.0
    }
}

impl ThreadBank {
    fn new() -> Self {
        ThreadBank {
            counters: std::array::from_fn(|_| OnceLock::new()),
            hists: std::array::from_fn(|_| OnceLock::new()),
        }
    }
}

thread_local! {
    /// This thread's bank. Created on first emission; the registry keeps a second `Arc` so the
    /// aggregator can read a dead thread's final totals (counters are cumulative — dropping a dead
    /// thread's cells unread would make the exposed totals REGRESS, which a counter consumer rejects).
    ///
    /// A bank whose thread has exited is RELEASED at the next flush, not kept: its counters are
    /// folded into each slot's `retired` base and its histogram buffers drained, and then the
    /// registry lets go. Tokio reaps idle blocking threads and spawns fresh ones on the
    /// next burst, and banked emission is reachable from them (`translation`, via a cross-protocol
    /// body large enough to be offloaded) — a registry that only grew kept one bank per thread that
    /// ever emitted, for the process's life, and walked every one of them on every flush.
    static BANK: LocalBank = {
        let bank = Arc::new(ThreadBank::new());
        registry()
            .threads
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(bank_key(&bank), bank.clone());
        LocalBank(bank)
    };
}

pub(crate) struct SlotDesc<H> {
    pub(crate) name: &'static str,
    pub(crate) labels: Vec<(&'static str, String)>,

    pub(crate) handle: OnceLock<H>,

    pub(crate) flushed: AtomicU64,

    pub(crate) retired: AtomicU64,
}

pub(crate) struct SlotTable<H> {
    pub(crate) index: Mutex<HashMap<String, u32>>,
    pub(crate) descs: RwLock<Vec<Arc<SlotDesc<H>>>>,
}

impl<H> SlotTable<H> {
    fn new() -> Self {
        SlotTable {
            index: Mutex::new(HashMap::default()),
            descs: RwLock::new(Vec::new()),
        }
    }
}

pub(crate) struct Registry {
    pub(crate) counters: SlotTable<metrics::Counter>,
    pub(crate) hists: SlotTable<metrics::Histogram>,
    /// Every registered bank, keyed by its allocation address ([`bank_key`]).
    pub(crate) threads: Mutex<foldhash::HashMap<usize, Arc<ThreadBank>>>,
    /// Banks whose thread has exited while the recorder retains them: the next flush folds and
    /// releases exactly these, in O(exited), instead of scanning every registered bank.
    pub(crate) exited: Mutex<Vec<Arc<ThreadBank>>>,

    pub(crate) flush_lock: Mutex<()>,
}

pub(crate) fn bank_key(bank: &Arc<ThreadBank>) -> usize {
    Arc::as_ptr(bank) as usize
}

pub(crate) fn registry() -> &'static Registry {
    static REGISTRY: OnceLock<Registry> = OnceLock::new();
    REGISTRY.get_or_init(|| Registry {
        counters: SlotTable::new(),
        hists: SlotTable::new(),
        threads: Mutex::new(foldhash::HashMap::default()),
        exited: Mutex::new(Vec::new()),
        flush_lock: Mutex::new(()),
    })
}

pub fn counter_slot(name: &'static str, labels: &[(&'static str, &str)]) -> CounterSlot {
    match registry()
        .counters
        .intern(name, labels, COUNTER_CHUNK * COUNTER_CHUNKS)
    {
        Some(id) => CounterSlot(id),
        None => CounterSlot::INVALID,
    }
}

pub fn histogram_slot(name: &'static str, labels: &[(&'static str, &str)]) -> HistogramSlot {
    if name == REQUEST_PHASE_DURATION {
        return match crate::snapshot::request_store::intern_bank(labels) {
            Ok(id) => HistogramSlot(id),
            Err(5) => HistogramSlot(u32::MAX - 1),
            Err(2) => HistogramSlot(u32::MAX - 2),
            Err(_) => HistogramSlot::INVALID,
        };
    }
    match registry().hists.intern(name, labels, HIST_SLOTS) {
        Some(id) => HistogramSlot(id),
        None => HistogramSlot::INVALID,
    }
}

/// Full histogram buffers waiting for the maintenance thread's next flush.
pub(crate) struct Parked {
    /// The parked buffers, as `(slot, samples)`. Bounded by [`HIST_PARK_MAX_BUFFERS`] overall and
    /// [`HIST_PARK_PER_SLOT`] per slot.
    pub(crate) buffers: Vec<(u32, Vec<f64>)>,
    /// Per histogram slot, how many of `buffers` are its own; kept with every park and zeroed when
    /// the flush takes the buffers.
    pub(crate) per_slot: [u8; HIST_SLOTS],
}

pub(crate) static HIST_PARKED: Mutex<Parked> = Mutex::new(Parked {
    buffers: Vec::new(),
    per_slot: [0; HIST_SLOTS],
});

/// A full buffer leaves the request thread without touching the recorder: it is parked for the
/// maintenance thread's flush. Only when the slot already has its share parked, or the process-wide
/// park budget is spent, is it replayed inline, and that replay is counted.
fn park_or_replay(slot: u32, samples: Vec<f64>) {
    if !crate::snapshot::recorder_installed() {
        return;
    }
    let samples = {
        let mut parked = HIST_PARKED.lock().unwrap_or_else(|p| p.into_inner());
        let Parked { buffers, per_slot } = &mut *parked;
        if let Some(mine) = per_slot.get_mut(slot as usize) {
            if buffers.len() < HIST_PARK_MAX_BUFFERS && usize::from(*mine) < HIST_PARK_PER_SLOT {
                *mine += 1;
                buffers.push((slot, samples));
                return;
            }
        }
        samples
    };
    metrics::counter!(crate::snapshot::TELEMETRY_OVERFLOW_REPLAYS_TOTAL).increment(1);
    drain_hist_overflow(slot, samples);
}

fn drain_hist_overflow(slot: u32, samples: Vec<f64>) {
    if !crate::snapshot::recorder_installed() {
        return;
    }
    let desc = {
        let descs = registry()
            .hists
            .descs
            .read()
            .unwrap_or_else(|p| p.into_inner());
        match descs.get(slot as usize) {
            Some(d) => d.clone(),
            None => return,
        }
    };
    let handle = desc
        .handle
        .get_or_init(|| crate::off_path::telemetry::mint_histogram(&desc));
    #[cfg(test)]
    bank_internals::REQUEST_THREAD_RECORDS.with(|n| n.set(n.get() + samples.len() as u64));
    for s in samples {
        handle.record(s);
    }
}

#[cfg(any(test, feature = "test-support"))]
pub mod drain_serial {
    use std::cell::Cell;
    use std::sync::{Mutex, MutexGuard};

    static LOCK: Mutex<()> = Mutex::new(());
    thread_local! {
        /// 0 = this thread does not hold `LOCK`; 1 = it does (nesting is strictly re-entrant, so a
        /// boolean depth suffices).
        static HELD: Cell<bool> = const { Cell::new(false) };
    }

    pub struct Guard(Option<MutexGuard<'static, ()>>);

    impl Drop for Guard {
        fn drop(&mut self) {
            if self.0.is_some() {
                HELD.with(|h| h.set(false));
            }
        }
    }

    pub fn lock() -> Guard {
        if HELD.with(Cell::get) {
            return Guard(None);
        }
        let g = LOCK.lock().unwrap_or_else(|p| p.into_inner());
        HELD.with(|h| h.set(true));
        Guard(Some(g))
    }
}

pub fn flush_to_recorder() {
    crate::off_path::telemetry::flush_to_recorder();
}

#[cfg(test)]
pub(crate) fn this_threads_bank() -> std::sync::Weak<dyn std::any::Any + Send + Sync> {
    BANK.with(|bank| {
        let bank: Arc<dyn std::any::Any + Send + Sync> = bank.0.clone();
        Arc::downgrade(&bank)
    })
}

#[cfg(test)]
#[path = "tests/telemetry_bank_internals_tests.rs"]
pub mod bank_internals;
