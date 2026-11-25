// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::sync::OnceLock;

use crate::diagnostics::diag_warn;
use crate::state::App;

mod money;

pub mod catalogue;
mod source;
pub(crate) use source::output::series_labels;

pub(crate) use source::request_store;

pub use source::{boot_nonce, process_generation, RequestIdentity, RequestSnapshot};

#[cfg(test)]
pub use source::Source;

// The bank misses below (labels the bind-time `AppSlots` did not register: custom protocols, a
// member set from another generation, a bare test `App`) emit through the recorder uncached. The
// keyed handle cache they used before built a `format!` key per call and grew without bound; the
// registered series are banked in `telemetry::AppSlots`, so nothing on the request path needs it.

pub(crate) fn incr_requests_total(ingress_protocol: &str, member_set: &str, outcome: &'static str) {
    let words = crate::telemetry::MetricWords::of_fallback();
    metrics::counter!(
        REQUESTS_TOTAL,
        crate::telemetry::stated_labels([
            (Some("ingress_protocol"), ingress_protocol),
            (words.member_set, member_set),
            (Some("outcome"), outcome),
        ])
    )
    .increment(1);
}

pub(crate) fn incr_plane_requests_total(
    plane: &str,
    ingress_protocol: &str,
    member_set: &str,
    outcome: &'static str,
) {
    let words = crate::telemetry::MetricWords::of_plane(plane);
    metrics::counter!(
        PLANE_REQUESTS_TOTAL,
        crate::telemetry::stated_labels([
            (Some("plane"), plane),
            (Some("ingress_protocol"), ingress_protocol),
            (words.member_set, member_set),
            (Some("outcome"), outcome),
        ])
    )
    .increment(1);
}

pub(crate) fn record_request_duration(ingress_protocol: &str, member_set: &str, seconds: f64) {
    let words = crate::telemetry::MetricWords::of_fallback();
    metrics::histogram!(
        REQUEST_DURATION_SECONDS,
        crate::telemetry::stated_labels([
            (Some("ingress_protocol"), ingress_protocol),
            (words.member_set, member_set),
        ])
    )
    .record(seconds);
}

pub(crate) fn record_plane_request_duration(
    plane: &str,
    ingress_protocol: &str,
    member_set: &str,
    seconds: f64,
) {
    let words = crate::telemetry::MetricWords::of_plane(plane);
    metrics::histogram!(
        PLANE_REQUEST_DURATION_SECONDS,
        crate::telemetry::stated_labels([
            (Some("plane"), plane),
            (Some("ingress_protocol"), ingress_protocol),
            (words.member_set, member_set),
        ])
    )
    .record(seconds);
}

pub async fn refresh_scrape_gauges(app: &App) -> Result<(), &'static str> {
    let now = busbar_kernel::store::now();

    // Persistence outages must not suppress the independent in-memory lane gauges.
    let money_result = money::refresh_money_gauges(app, now).await;

    let mut snap_cache: std::collections::HashMap<usize, busbar_kernel::store::LaneSnapshot> =
        std::collections::HashMap::new();

    // The member set label is the word the fallback plane states (D287), read once per scrape.
    let words = crate::telemetry::MetricWords::of_fallback();
    let view = app.engine_tables_view();
    // The breaker serving records into, folded once per scrape by member-set cell: a lane a seat
    // walks is read there, a lane no seat walks from the lane store.
    let served = crate::served_lanes::ServedLanes::by_cell(app, now);
    for (set_name, member_idxs) in view.member_sets() {
        metrics::gauge!(
            MEMBER_SET_QUEUED,
            crate::telemetry::stated_labels([(words.member_set, set_name)])
        )
        .set(view.queued_depth(set_name) as f64);
        for lane_idx in member_idxs {
            let snap = snap_cache
                .entry(lane_idx)
                .or_insert_with(|| app.store.snapshot(lane_idx, now));

            let lane = view
                .lane_view(lane_idx)
                .expect("member set lane index is in range");
            let reading = match served.cell(set_name, lane.member, lane.route) {
                Some(breaker) => LaneReading::served(breaker, now),
                None => LaneReading::stored(app, set_name, lane_idx, now),
            };
            let lane_label = lane.member.to_string();
            let labels = crate::telemetry::stated_labels([
                (words.member_set, set_name),
                (Some("lane"), &lane_label),
            ]);
            metrics::gauge!(LANE_STATE, labels.clone()).set(reading.state);

            emit_lane_gauges(labels, snap, &reading);
        }
    }

    for (member, lane_idx) in view.member_indices() {
        let snap = snap_cache
            .entry(lane_idx)
            .or_insert_with(|| app.store.snapshot(lane_idx, now));
        let lane = view
            .lane_view(lane_idx)
            .expect("the routed lane index is in range");
        let reading = match served.lane(lane.member, lane.route) {
            Some(breaker) => LaneReading::served(breaker, now),
            None => LaneReading::stored(app, "", lane_idx, now),
        };
        let lane_label = lane.member.to_string();
        let labels = crate::telemetry::stated_labels([
            (words.member_set, member),
            (Some("lane"), &lane_label),
        ]);
        metrics::gauge!(LANE_STATE, labels.clone()).set(reading.state);

        emit_lane_gauges(labels, snap, &reading);
    }
    // PLUGIN-FAULT-POLICY v3 N8: each plugin instance's breaker, beside the upstream lanes'.
    emit_plugin_breakers(&crate::breaker_readout::plugin_breakers());
    money_result
}

/// One scrape's plugin breaker series: `busbar_plugin_breaker_state{kind,instance}` (0 closed, 1 probing,
/// 2 open, 3 stopped) and `busbar_plugin_breaker_trips_total{kind,instance}`.
pub(crate) fn emit_plugin_breakers(readings: &[crate::breaker_readout::PluginBreakerReading]) {
    for reading in readings {
        metrics::gauge!(
            PLUGIN_BREAKER_STATE,
            "kind" => reading.kind,
            "instance" => reading.instance.clone()
        )
        .set(f64::from(reading.state));
        metrics::counter!(
            PLUGIN_BREAKER_TRIPS_TOTAL,
            "kind" => reading.kind,
            "instance" => reading.instance.clone()
        )
        .absolute(reading.trips);
    }
}

/// One lane cell's breaker gauges: the state (0 closed, 1 half-open, 2 open), whether it is
/// available, and when it may recover (ms, 0 = no hint).
struct LaneReading {
    state: f64,
    available: bool,
    recovery_hint_ms: u64,
}

impl LaneReading {
    /// The cell as the breaker serving records into holds it.
    fn served(breaker: crate::served_lanes::ServedBreaker, now: u64) -> Self {
        Self {
            state: lane_state_value(breaker.state(now), breaker.cooldown_remaining_s, now),
            available: breaker.usable,
            recovery_hint_ms: if breaker.usable {
                0
            } else {
                breaker.cooldown_remaining_s.saturating_mul(1000)
            },
        }
    }

    /// The cell `set` (`""` = the lane's default cell) of a lane no seat walks, from the lane
    /// store.
    fn stored(app: &App, set: &str, lane_idx: usize, now: u64) -> Self {
        let avail = app.store.classify(set, lane_idx, now);
        Self {
            state: lane_state_value(
                app.store.breaker_state_snapshot_in(set, lane_idx),
                app.store.cooldown_remaining_in(set, lane_idx, now),
                now,
            ),
            available: avail.is_ok(),
            recovery_hint_ms: avail
                .as_ref()
                .err()
                .and_then(|u| u.recovery_hint_ms(now))
                .unwrap_or(0),
        }
    }
}

fn lane_state_value(
    state: busbar_kernel::store::BreakerState,
    cooldown_remaining: u64,
    now: u64,
) -> f64 {
    use busbar_kernel::store::BreakerState;
    match state {
        BreakerState::HalfOpen => 1.0,
        BreakerState::Open { until } if until > now => 2.0,
        _ if cooldown_remaining > 0 => 2.0,
        _ => 0.0,
    }
}

/// One lane's gauges under `labels` (its member set, under the fallback plane's word, and its lane).
fn emit_lane_gauges(
    labels: Vec<metrics::Label>,
    snap: &busbar_kernel::store::LaneSnapshot,
    reading: &LaneReading,
) {
    metrics::gauge!(LANE_AVAILABLE, labels.clone()).set(if reading.available { 1.0 } else { 0.0 });
    metrics::gauge!(LANE_RECOVERY_HINT_MS, labels.clone()).set(reading.recovery_hint_ms as f64);
    metrics::gauge!(LANE_INFLIGHT, labels.clone()).set(snap.inflight as f64);
    if let Some(available) = snap.available {
        metrics::gauge!(LANE_AVAILABLE_PERMITS, labels).set(available as f64);
    }
}

#[cfg(test)]
#[path = "../tests/metrics_tests.rs"]
mod tests;

pub const ROUTE_POLICY_SELECTIONS_TOTAL: &str = "busbar_route_policy_selections_total";

pub const ROUTE_POLICY_REJECTIONS_TOTAL: &str = "busbar_route_policy_rejections_total";

/// Shared with the plugin loader, which refuses and counts an over-cap projection.
pub use busbar_contract::plane::HOOK_PROJECT_OVER_CAP_TOTAL;

/// Shared with the plugin loader, which refuses and counts a plane answer stating a retired word (BUSBAR-7115/7116).
pub use busbar_contract::plane::PLANE_RETIRED_WORD_REFUSALS_TOTAL;

/// Calls made to a hook (every attempt, fallbacks included), by hook name and call point.
pub const HOOK_CALLS_TOTAL: &str = "busbar_hook_calls_total";

/// Hook calls that produced no answer, by hook name, call point and reason.
pub const HOOK_CALL_FAILURES_TOTAL: &str = "busbar_hook_call_failures_total";

/// How long a hook call took, in seconds, by hook name and call point.
pub const HOOK_CALL_DURATION_SECONDS: &str = "busbar_hook_call_duration_seconds";

pub const BILLING_TRUNCATED_TOTAL: &str = "busbar_billing_truncated_total";

/// Micros a live session or stream unit ran past an `on_exhaustion: finish` budget limit, by limit
/// id (`group:<name>@<window>[#<member set>]`, never a key): each checkpoint adds what it overshoots
/// beyond the last (SESSION-BUDGET-CUT).
pub const BUDGET_OVERSHOOT_MICROS_TOTAL: &str = "busbar_budget_overshoot_micros_total";

/// DX_OUTSTANDING channel messages with no ask open and no fallback to write them to, dropped.
pub const PLANE_CHANNEL_UNATTRIBUTED_TOTAL: &str = "busbar_plane_channel_unattributed_total";

/// Channel messages dropped because the receiving slot's queue was full.
pub const PLANE_CHANNEL_SLOT_FULL_TOTAL: &str = "busbar_plane_channel_slot_full_total";

/// Plane JUDGE lookups refused for being past a plane instance's lookup allowance (BUSBAR-7114; no labels).
pub const PLANE_JUDGE_RATE_LIMITED_TOTAL: &str = "busbar_plane_judge_rate_limited_total";

/// Deferred plane FORWARDs refused for naming another walk than the one their unit was admitted on
/// (`forward_walk_refused`, MCb; no labels): every refusal, the ones the instance's report window holds included.
pub const PLANE_FORWARD_WALK_REFUSED_TOTAL: &str = "busbar_plane_forward_walk_refused_total";

/// Messages refused before they were written because a line break inside would make them more than one framed
/// message: a plane channel write, or a line of busbar's own standard output.
pub const LINE_BREAK_REFUSED_TOTAL: &str = "busbar_line_break_refused_total";

/// Connections a root listener (`listen`, `admin_listen`, a plugin's inbound bind) accepted past its connection cap
/// and closed unanswered (PERF-3).
pub const LISTENER_CAP_REFUSALS_TOTAL: &str = "busbar_listener_cap_refusals_total";

/// Plugin inspections refused because the process opened its cap of distinct images for inspection (DES-443 r3).
pub const PLUGIN_INSPECT_CAP_REFUSALS_TOTAL: &str = "busbar_plugin_inspect_cap_refusals_total";

/// How long the one plugin inspection slot has been held, in seconds (0 when free; DES-443 r3).
pub const PLUGIN_INSPECT_SLOT_HELD_SECONDS: &str = "busbar_plugin_inspect_slot_held_seconds";

/// Usage or metering operations of a permanently retired writer that boot adoption held for an
/// operator instead of posting: the ledger receipt is absent and every ledger cell the operation
/// writes already holds a row (RESOLVE-EVIDENCE; no labels).
pub const RECOVERY_ADOPTION_HELD_TOTAL: &str = "busbar_recovery_adoption_held_total";

/// The usage or metering operations of permanently retired writers this node currently holds for an
/// operator: set at each recovery adoption pass, lowered when one is handed over (RESOLVE-EVIDENCE;
/// no labels).
pub const RECOVERY_ADOPTION_HELD_OPERATIONS: &str = "busbar_recovery_adoption_held_operations";

/// Request-log webhook deliveries shed under backpressure; a plane may carry it (DES-337).
pub const WEBHOOK_LOGS_DROPPED_TOTAL: &str = "busbar_webhook_logs_dropped_total";

/// Request-log file appends shed under backpressure; a plane may carry it (DES-337).
pub const FILE_LOGS_DROPPED_TOTAL: &str = "busbar_file_logs_dropped_total";

/// Terminal audit originals refused before native confirmation (no labels).
pub const AUDIT_STAGE_FAILURES_TOTAL: &str = "busbar_audit_stage_failures_total";

/// Rows the admin audit queue refused, by class (`operator`: a mutation refused before it acted;
/// `unit`, `engine`, `background`: a row its owner now holds). Never a loss (PERF-1-AUDIT C.4).
pub const AUDIT_QUEUE_REFUSALS_TOTAL: &str = "busbar_audit_queue_refusals_total";

/// Audit rows served to a reader after arriving behind its cursor, by `view` (`fleet` | `chain`)
/// (M6-audit-late-fork): an integrity event, never a skip.
pub const AUDIT_LATE_ROWS_SERVED_TOTAL: &str = "busbar_audit_late_rows_served_total";

/// Audit cursors refused, by `reason` (`bad_signature`: the tag did not verify under any key this node
/// holds); a presented cursor that is merely malformed is not counted here.
pub const AUDIT_CURSOR_REFUSED_TOTAL: &str = "busbar_audit_cursor_refused_total";
pub const EXPORT_DROPPED_TOTAL: &str = "busbar_export_dropped_total";
/// Export disk-lane faults by instance and fault (`open`, `append`, `retention`, `shift`, `rename`),
/// counted on every occurrence (`export::disk_faults`).
pub const EXPORT_DISK_FAULTS_TOTAL: &str = "busbar_export_disk_faults_total";
pub const EXPORT_CAPTURE_REFUSALS_TOTAL: &str = "busbar_export_capture_refusals_total";
pub const EXPORT_INTEGRITY_FAILURES_TOTAL: &str = "busbar_export_audit_integrity_failures_total";
pub const EXPORT_HELD_LINES: &str = "busbar_export_held_lines";

/// Finished governed units whose spend still awaits settlement in the store (the admission gate's
/// terminal backlog, SHUTDOWN-HANG F4a); `governance::drain::MAX_PENDING_CHECKPOINTS` caps it.
pub const UNIT_CHECKPOINTS_TERMINAL: &str = "busbar_unit_checkpoints_terminal";

/// Seconds since the oldest finished governed unit still awaiting settlement arrived, as of the last
/// settlement pass; 0 while the backlog is empty (SETTLE-THROUGHPUT).
pub const UNIT_CHECKPOINTS_TERMINAL_OLDEST_AGE_SECONDS: &str =
    "busbar_unit_checkpoints_terminal_oldest_age_seconds";

/// Governed admissions alive (an admission grant not yet released after its unit's terminal
/// checkpoint was staged; SHUTDOWN-HANG F4a).
pub const GOVERNED_ADMISSIONS_LIVE: &str = "busbar_governed_admissions_live";

/// Store slot-queue gauge; `state` is free, in_flight, in_doubt, resolved_uncollected or reconcile,
/// and the states add up to `pending_operations` (STORE-TRANSACTIONS §2.7).
pub const STORE_SLOTS: &str = "busbar_store_slots";

use busbar_contract::export_calls::Family;
use std::time::Duration;

use crate::diag_error;
use crate::diagnostics::{
    METRICS_MAINTENANCE_THREAD_SPAWN_FAILED, METRICS_RECORDER_INSTALL_FAILED,
};

static HANDLE: OnceLock<Option<&'static source::Source>> = OnceLock::new();

static SOURCE: OnceLock<source::Source> = OnceLock::new();

static ENABLED: OnceLock<bool> = OnceLock::new();

pub fn enabled() -> bool {
    ENABLED.get().copied().unwrap_or(false)
}

#[path = "../observe.rs"]
pub mod observe;

static EXPLICITLY_OFF: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The recorder retention a deployment runs with: the registry is ON by default (`telemetry.enabled`,
/// whatever the exports are), and an export recorder only raises the retention. An explicit
/// `enabled: false` leaves only what an export recorder itself asks for.
#[must_use]
pub fn retention_for(
    enabled: bool,
    retention_seconds: u64,
    export: Option<Duration>,
) -> Option<Duration> {
    if !enabled {
        return export;
    }
    let own = Duration::from_secs(retention_seconds.max(1));
    Some(export.map_or(own, |export| export.max(own)))
}

/// Configure the registry from the `telemetry:` block and the resolved export recorder.
pub fn configure_telemetry(telemetry: &crate::config::TelemetryCfg, export: Option<Duration>) {
    EXPLICITLY_OFF.store(!telemetry.enabled, std::sync::atomic::Ordering::Relaxed);
    crate::telemetry::set_max_lane_series(telemetry.max_lane_series);
    configure(retention_for(
        telemetry.enabled,
        telemetry.retention_seconds,
        export,
    ));
}

/// Whether the operator set `telemetry.enabled: false`: `/metrics` answers 503 `telemetry_disabled`.
#[must_use]
pub fn explicitly_off() -> bool {
    EXPLICITLY_OFF.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn configure(buffer: Option<Duration>) {
    // Complete off-path arena construction before a phase emitter can see effective retention.
    if buffer.is_some() {
        let _ = request_store::process();
    }
    let _ = ENABLED.set(buffer.is_some());
    if let Some(buffer) = buffer {
        std::thread::spawn(move || init_with(buffer));
    }
}

#[inline]
pub fn retaining() -> bool {
    retaining_from(HANDLE.get().map(Option::is_some), enabled)
}

pub fn retaining_from(handle_installed: Option<bool>, opted_in: impl FnOnce() -> bool) -> bool {
    match handle_installed {
        Some(installed) => installed,
        None => opted_in(),
    }
}

pub const REQUESTS_TOTAL: &str = "busbar_requests_total";

pub use crate::telemetry::{UPSTREAM_ATTEMPTS_TOTAL, UPSTREAM_FAILURES_TOTAL};
pub const BREAKER_TRIPS_TOTAL: &str = "busbar_breaker_trips_total";
/// PLUGIN-FAULT-POLICY v3 N8: a plugin instance's breaker state (scrape time).
pub const PLUGIN_BREAKER_STATE: &str = "busbar_plugin_breaker_state";
/// PLUGIN-FAULT-POLICY v3 N8: a plugin instance's breaker trips (scrape time, absolute).
pub const PLUGIN_BREAKER_TRIPS_TOTAL: &str = "busbar_plugin_breaker_trips_total";
pub const FAILOVERS_TOTAL: &str = "busbar_failovers_total";
/// Upstream dials refused as not trusted (a key moved from its pin, a certificate not naming the host or chaining to no root the destination trusts), by the member
/// set (the plane's member-set word), `lane` and `trigger`.
pub const UPSTREAM_UNTRUSTED_TOTAL: &str = "busbar_upstream_untrusted_total";
pub const REQUEST_DURATION_SECONDS: &str = "busbar_request_duration_seconds";
pub const TRANSLATIONS_TOTAL: &str = "busbar_translations_total";
/// Needs admitted under an instance's `insecure_transport.accept` (DES-359 r3 L2).
pub const INSECURE_TRANSPORT_ADMITTED_TOTAL: &str = "busbar_insecure_transport_admitted_total";

pub const PLANE_REQUESTS_TOTAL: &str = "busbar_plane_requests_total";
pub const PLANE_REQUEST_DURATION_SECONDS: &str = "busbar_plane_request_duration_seconds";

/// Per-lane request duration; labels the member set (under the plane's word), `target`, the member
/// (under the plane's word) and `instance`, attached at build from the lane table, never from the
/// request.
pub const LANE_REQUEST_DURATION_SECONDS: &str = "busbar_lane_request_duration_seconds";

/// Units that did not complete, by closed unit `reason` and `instance`.
pub const UNIT_REFUSALS_TOTAL: &str = "busbar_unit_refusals_total";

/// Build identity: a gauge fixed at 1, labelled `version` (ADMIN-API 1.6 section 12).
pub const BUILD_INFO: &str = "busbar_build_info";

pub const BILLING_TAP_DECODE_FAIL_TOTAL: &str = "busbar_billing_tap_decode_fail_total";

pub(crate) fn usage_tap_decode_fail_should_warn(protocol: &str, reason: &'static str) -> bool {
    metrics::counter!(
        BILLING_TAP_DECODE_FAIL_TOTAL,
        "protocol" => protocol.to_string(),
        "reason" => reason,
    )
    .increment(1);
    static SEEN: std::sync::LazyLock<std::sync::Mutex<std::collections::HashSet<String>>> =
        std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashSet::new()));
    let mut seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
    seen.insert(format!("{protocol}:{reason}"))
}

pub fn usage_tap_fault(protocol: &str, reason: &'static str) {
    if usage_tap_decode_fail_should_warn(protocol, reason) {
        crate::diagnostics::diag_warn!(
            crate::diagnostics::USAGE_TAP_DECODE_FAILED,
            protocol = protocol,
            reason = reason,
            "usage tap: a same-protocol 2xx body's usage could not be read; \
             billing follows the plane's usage policy"
        );
    } else {
        crate::diagnostics::diag_debug!(
            crate::diagnostics::USAGE_TAP_DECODE_FAILED,
            protocol = protocol,
            reason = reason,
            "usage tap: a same-protocol 2xx body's usage still could not be read; \
             billing follows the plane's usage policy"
        );
    }
}

pub const ADMISSION_DENIED_TOTAL: &str = "busbar_admission_denied_total";

/// BYOK-MODEL rule 8: Caller-source attempts refused before dialling because the caller presented no key on the
/// carrier (counted always; audited rate-limited).
pub const CALLER_CREDENTIAL_REFUSED_TOTAL: &str = "busbar_caller_credential_refused_total";

pub const METERING_PENDING_COALESCED_TOTAL: &str = "busbar_metering_pending_coalesced_total";

/// M10 SW-A4, BUSBAR-8034: money steps at a unit's end that answered an error (their money was not
/// carried; the step is retried), by `site`.
pub const MONEY_RESULTS_REFUSED_TOTAL: &str = "busbar_money_results_refused_total";

pub const PLUGIN_REQUEST_HEADERS_TRUNCATED_TOTAL: &str =
    "busbar_plugin_request_headers_truncated_total";

pub const PLUGIN_RESPONSE_HEADERS_REJECTED_TOTAL: &str =
    "busbar_plugin_response_headers_rejected_total";

pub const PLUGIN_LABEL_REFUSED_TOTAL: &str = "busbar_plugin_label_refused_total";

/// I_ISSUE_FOR_RESOURCE outcomes, by outcome and reason (`plane_driver::port_intents::record_issue`).
pub const CREDENTIAL_ISSUES_TOTAL: &str = "busbar_credential_issues_total";

pub const TELEMETRY_OVERFLOW_REPLAYS_TOTAL: &str = "busbar_telemetry_overflow_replays_total";

pub const KEY_SPEND_CENTS: &str = "busbar_key_spend_cents";

pub const KEY_UNITS_TOTAL: &str = "busbar_key_units_total";

pub const BUCKET_UNITS: &str = "busbar_bucket_units";

pub const BUCKET_SPEND_CENTS: &str = "busbar_bucket_spend_cents";

pub const BUCKET_BUDGET_REMAINING_CENTS: &str = "busbar_bucket_budget_remaining_cents";

pub const LANE_STATE: &str = "busbar_lane_state";

pub const LANE_AVAILABLE: &str = "busbar_lane_available";

pub const LANE_RECOVERY_HINT_MS: &str = "busbar_lane_recovery_hint_ms";

pub const LANE_INFLIGHT: &str = "busbar_lane_inflight";

pub const LANE_AVAILABLE_PERMITS: &str = "busbar_lane_available_permits";

/// The member-set queue-depth gauge: one kind-level family. Each series carries the member set label
/// under the word the plane that serves it states (a plane stating none: no such label).
pub const MEMBER_SET_QUEUED: &str = "busbar_member_set_queued";

pub fn init_with(buffer: Duration) {
    let bucket = buffer
        .checked_div(SUMMARY_BUCKETS.get())
        .unwrap_or(buffer)
        .max(Duration::from_millis(1));

    HANDLE.get_or_init(|| {
        let source =
            SOURCE.get_or_init(|| source::Source::new(bucket, SUMMARY_BUCKETS, GAUGE_IDLE_TIMEOUT));
        install(source, bucket)
    });
}

fn install(source: &'static source::Source, bucket: Duration) -> Option<&'static source::Source> {
    #[cfg(test)]
    if let Some((entered, release)) = INSTALL_TEST_GATE.get() {
        entered.wait();
        release.wait();
    }
    match metrics::set_global_recorder(source) {
        Ok(()) => {
            describe();

            metrics::counter!(BILLING_TRUNCATED_TOTAL).absolute(0);

            spawn_maintenance(source, bucket);
            Some(source)
        }
        Err(e) => {
            diag_error!(
                METRICS_RECORDER_INSTALL_FAILED,
                "the metrics recorder install failed; the metrics route will be empty: {e}"
            );
            None
        }
    }
}

#[cfg(test)]
static INSTALL_TEST_GATE: OnceLock<(std::sync::Barrier, std::sync::Barrier)> = OnceLock::new();

const SUMMARY_BUCKETS: std::num::NonZeroU32 = match std::num::NonZeroU32::new(3) {
    Some(n) => n,
    None => unreachable!(),
};

pub const GAUGE_IDLE_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);

/// Install the real recorder for a test-support caller with an explicit retention window.
/// Production uses [`init_with`] with the operator's configured `buffer_seconds`.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn init_for_test(buffer: Duration) {
    let _ = request_store::process();
    let _ = ENABLED.set(true);
    init_with(buffer);
}

pub fn drain_pending() {
    #[cfg(any(test, feature = "test-support"))]
    let _serial = crate::telemetry::drain_serial::lock();

    let Some(Some(source)) = HANDLE.get() else {
        return;
    };

    crate::telemetry::flush_to_recorder();

    source.drain();
}

fn spawn_maintenance(source: &source::Source, interval: Duration) {
    let spawned = std::thread::Builder::new()
        .name("busbar-metrics-drain".into())
        .spawn(move || loop {
            std::thread::sleep(interval);
            drain_pending();
        });
    if let Err(e) = spawned {
        source.enable_histogram_fallback();
        diag_warn!(
            METRICS_MAINTENANCE_THREAD_SPAWN_FAILED,
            error = %e,
            "could not spawn the metrics maintenance thread; recorder histograms now aggregate on \
             insertion, and other buffered observations drain on a /metrics scrape"
        );
    }
}

/// Help and unit for every catalogued family, from [`catalogue::HOST_METRICS`] (DES-337). A help
/// text reads the fallback plane's words (D287): the label word it states, else its noun.
fn describe() {
    let fallback = crate::plane_driver::dispatch::fallback_key();
    let labels = crate::telemetry::MetricWords::of_plane(fallback);
    let nouns = crate::plane_driver::registry::words_of(fallback);
    let set = labels.member_set.unwrap_or(nouns.set);
    let member = labels.member.unwrap_or(nouns.member);
    metrics::with_recorder(|recorder| {
        for d in catalogue::HOST_METRICS {
            let (name, help) = (d.name.into(), d.help_in(set, member).into());
            match d.kind {
                catalogue::Kind::Counter => recorder.describe_counter(name, d.unit, help),
                catalogue::Kind::Gauge => recorder.describe_gauge(name, d.unit, help),
                catalogue::Kind::Histogram => recorder.describe_histogram(name, d.unit, help),
            }
        }
    });
}

#[inline]
pub fn recorder_installed() -> bool {
    matches!(HANDLE.get(), Some(Some(_)))
}

pub fn snapshot() -> Option<Vec<Family>> {
    #[cfg(any(test, feature = "test-support"))]
    let _serial = crate::telemetry::drain_serial::lock();
    let Some(Some(source)) = HANDLE.get() else {
        request_store::unavailable();
        return None;
    };
    crate::telemetry::flush_to_recorder();
    source.snapshot()
}

/// Bounded request-phase telemetry for an authorized internal reader. Missing/failed recorder
/// initialization is unavailable, never an invented zero snapshot.
pub fn request_snapshot(limit: usize) -> Option<RequestSnapshot> {
    #[cfg(any(test, feature = "test-support"))]
    let _serial = crate::telemetry::drain_serial::lock();
    let Some(Some(source)) = HANDLE.get() else {
        request_store::unavailable();
        return None;
    };
    // Phase samples wait in each thread's bank until a flush folds them into the store.
    crate::telemetry::flush_to_recorder();
    source.request_snapshot(limit)
}

/// Covered projection/serialization storage is separate from recorder maintenance and workspace.
pub fn snapshot_budgeted(
    request: &crate::limits::process_admission::RequestLease,
) -> Result<Option<crate::limits::output::Captured<Vec<Family>>>, crate::limits::output::OutputError>
{
    #[cfg(any(test, feature = "test-support"))]
    let _serial = crate::telemetry::drain_serial::lock();
    let Some(Some(source)) = HANDLE.get() else {
        request_store::unavailable();
        return Ok(None);
    };
    crate::telemetry::flush_to_recorder();
    source.snapshot_budgeted(request)
}

/// The owned exact result keeps output credit after the recorder workspace becomes reusable.
/// This is an internal producer, not a new Admin endpoint or authorization grant.
pub fn request_snapshot_budgeted(
    limit: usize,
    request: &crate::limits::process_admission::RequestLease,
) -> Result<
    Option<crate::limits::output::Captured<RequestSnapshot>>,
    crate::limits::output::OutputError,
> {
    #[cfg(any(test, feature = "test-support"))]
    let _serial = crate::telemetry::drain_serial::lock();
    let Some(Some(source)) = HANDLE.get() else {
        request_store::unavailable();
        return Ok(None);
    };
    crate::telemetry::flush_to_recorder();
    source.request_snapshot_budgeted(limit, request)
}
