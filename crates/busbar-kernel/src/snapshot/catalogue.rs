// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE HOST METRIC CATALOGUE (DES-337, OBS-4): one declared row per `busbar_` family the host
//! emits or lets a plane carry on its behalf. Every consumer derives from it: [`super::describe`]
//! (help and unit), the plugin series reservation (`root::linked::host_series`), the plane-carried
//! list the metric-family guard enforces ([`plane_carried_series`]) and the metrics table in
//! docs/observability.md. A new family is one row here, next to its existing name constant.
//!
//! Core spells no plane's word here (D287, GENERIC-MEMBERS 3.4): a label key a plane states is
//! written as its `D_METRIC_LABEL` slot (`MEMBER_SET_LABEL`, `MEMBER_LABEL`) and read as the
//! serving plane's word by [`MetricDecl::label_keys_in`]; a help text writes `HELP_SET` /
//! `HELP_MEMBER` where an operator reads the plane's word, and [`MetricDecl::help_in`] puts the
//! word in.

use busbar_contract::plane::metric_labels::{MEMBER_LABEL as MEMBER, MEMBER_SET_LABEL as SET};
use metrics::Unit;

use super::source::request_store::{
    TELEMETRY_REQUEST_CAPTURE_REFUSALS_TOTAL, TELEMETRY_REQUEST_CELLS,
    TELEMETRY_REQUEST_RESERVED_BYTES,
};
use super::source::{
    REQUEST_BIN, REQUEST_CLIENT_ERRORS, REQUEST_COUNT, REQUEST_ERRORS, REQUEST_SUM,
};
use super::*;
use crate::auth::login_limits::{LOGIN_ATTEMPTS_TOTAL, LOGIN_THROTTLED_TOTAL};
use crate::hooks::taps::TAP_NOTIFICATIONS_DROPPED_TOTAL;
use crate::off_path::governance::persistence::prices::runtime::RATE_CARD_ALARMS_TOTAL;
use crate::telemetry::{REQUEST_PHASE_DROPPED, REQUEST_PHASE_DURATION};

/// A family's exposition type. No `Summary`: the host emits none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Counter,
    Gauge,
    Histogram,
}

impl Kind {
    /// The exposition type word.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Counter => "counter",
            Self::Gauge => "gauge",
            Self::Histogram => "histogram",
        }
    }
}

/// One host metric family.
#[derive(Clone, Copy, Debug)]
pub struct MetricDecl {
    /// The family name: the emitting module's own name constant.
    pub name: &'static str,
    pub kind: Kind,
    /// The fixed label keys every series of the family carries, in emission order. Mint labels on
    /// the key and key-bucket gauges are operator-chosen and not listed (their help says so). A key
    /// the serving plane states is its slot (`MEMBER_SET_LABEL`, `MEMBER_LABEL`): read the keys a
    /// series carries with [`Self::label_keys_in`].
    pub labels: &'static [&'static str],
    pub unit: Option<Unit>,
    /// The help text, with `HELP_SET` / `HELP_MEMBER` where the plane's word goes: read it
    /// with [`Self::help_in`].
    pub help: &'static str,
    /// A plane may emit this family on core's behalf, with exactly [`Self::labels`].
    pub plane_carried: bool,
}

/// Where a help text reads the plane's word for one member set.
const HELP_SET: &str = "{set}";
/// Where a help text reads the plane's word for one member.
const HELP_MEMBER: &str = "{member}";

impl MetricDecl {
    /// The label keys a series of this family carries for a plane stating `stated` (its
    /// `PlaneDeclaration::metric_labels` pairs), in emission order: a slot key
    /// (`MEMBER_SET_LABEL`, `MEMBER_LABEL`) is the word the plane states for it, left out when it
    /// states none, as the emitter leaves that label out (`telemetry::stated_pairs`).
    #[must_use]
    pub fn label_keys_in(&self, stated: &[(&str, &'static str)]) -> Vec<&'static str> {
        self.labels
            .iter()
            .filter_map(|&key| {
                if key == SET || key == MEMBER {
                    stated
                        .iter()
                        .find(|(slot, _)| *slot == key)
                        .map(|&(_, word)| word)
                } else {
                    Some(key)
                }
            })
            .collect()
    }

    /// The help text with `set` for `HELP_SET` and `member` for `HELP_MEMBER`: the words the
    /// serving plane states.
    #[must_use]
    pub fn help_in(&self, set: &str, member: &str) -> String {
        self.help
            .replace(HELP_SET, set)
            .replace(HELP_MEMBER, member)
    }
}

const fn row(
    name: &'static str,
    kind: Kind,
    labels: &'static [&'static str],
    unit: Option<Unit>,
    help: &'static str,
) -> MetricDecl {
    MetricDecl {
        name,
        kind,
        labels,
        unit,
        help,
        plane_carried: false,
    }
}

const fn carried(
    name: &'static str,
    labels: &'static [&'static str],
    help: &'static str,
) -> MetricDecl {
    MetricDecl {
        name,
        kind: Kind::Counter,
        labels,
        unit: None,
        help,
        plane_carried: true,
    }
}

use Kind::{Counter, Gauge, Histogram};

/// Every host metric family.
pub const HOST_METRICS: &[MetricDecl] = &[
    // Requests and routing.
    carried(
        REQUESTS_TOTAL,
        &["ingress_protocol", SET, "outcome"],
        "Total ingress requests, by ingress protocol, {set}, and outcome",
    ),
    row(
        PLANE_REQUESTS_TOTAL,
        Counter,
        &["plane", "ingress_protocol", SET, "outcome"],
        None,
        "Total mounted-plane requests, by plane, ingress protocol, {set}, and outcome",
    ),
    row(
        REQUEST_DURATION_SECONDS,
        Histogram,
        &["ingress_protocol", SET],
        Some(Unit::Seconds),
        "End-to-end request duration in seconds",
    ),
    row(
        PLANE_REQUEST_DURATION_SECONDS,
        Histogram,
        &["plane", "ingress_protocol", SET],
        Some(Unit::Seconds),
        "End-to-end mounted-plane request duration in seconds, by plane",
    ),
    row(
        LANE_REQUEST_DURATION_SECONDS,
        Histogram,
        &[SET, "target", MEMBER, "instance"],
        Some(Unit::Seconds),
        "Request duration in seconds by lane, labelled {set}, target, {member} and instance",
    ),
    carried(
        UPSTREAM_ATTEMPTS_TOTAL,
        &[SET, "lane"],
        "Upstream call attempts, by {set} and lane",
    ),
    carried(
        UPSTREAM_FAILURES_TOTAL,
        &[SET, "lane", "disposition"],
        "Upstream failures, by {set}, lane, and breaker disposition",
    ),
    carried(
        BREAKER_TRIPS_TOTAL,
        &[SET, "lane"],
        "Circuit-breaker trips, by {set} and lane",
    ),
    carried(
        FAILOVERS_TOTAL,
        &[SET, "reason"],
        "Failover events, by {set} and reason",
    ),
    row(
        UPSTREAM_UNTRUSTED_TOTAL,
        Counter,
        &[SET, "lane", "trigger"],
        None,
        "Upstream dials refused as not trusted (a possible interception: the far end's key moved from its pin, or its certificate does not name the host, or it chains to no root the destination trusts), by {set}, lane and trigger (pin_mismatch, name_mismatch, unknown_issuer); never counted as an outage",
    ),
    carried(
        ROUTE_POLICY_SELECTIONS_TOTAL,
        &["policy", SET],
        "Requests whose routing policy produced a ranked order, by policy name and {set}",
    ),
    carried(
        ROUTE_POLICY_REJECTIONS_TOTAL,
        &["policy", SET, "status"],
        "Requests deliberately rejected by the routing policy's reject verb, by policy name, {set}, and status",
    ),
    carried(
        TRANSLATIONS_TOTAL,
        &["from", "to"],
        "Cross-protocol translations, by source and target protocol",
    ),
    row(
        UNIT_REFUSALS_TOTAL,
        Counter,
        &["reason", "instance"],
        None,
        "Units that did not complete, by closed reason and plane instance",
    ),
    row(
        INSECURE_TRANSPORT_ADMITTED_TOTAL,
        Counter,
        &["kind", "instance", "accept"],
        None,
        "Needs (OPEN, STARTTLS, FETCH) admitted under an instance's insecure_transport acceptance, by kind, instance and accept; pooled reuse included, not TCP dials",
    ),
    row(
        EGRESS_PRIVATE_REACH_TOTAL,
        Counter,
        &["instance"],
        None,
        "Dials admitted under an instance's private_reach lift, by instance; a pooled reuse dials nothing and is not counted",
    ),
    row(
        ADMISSION_DENIED_TOTAL,
        Counter,
        &["gate"],
        None,
        "Work refused by a bounded admission gate, by gate",
    ),
    // Request phases.
    row(
        REQUEST_PHASE_DURATION,
        Histogram,
        &["plane", "phase", SET, "ingress_protocol", "outcome"],
        Some(Unit::Seconds),
        "Request phase duration observations, by plane, phase, {set}, ingress protocol and outcome; exported as the request phase count, sum, error and bin counters",
    ),
    row(
        REQUEST_PHASE_DROPPED,
        Counter,
        &["reason"],
        None,
        "Request phase observations the bounded request store could not record, by reason",
    ),
    row(
        REQUEST_COUNT,
        Counter,
        &["plane", "phase", SET, "ingress_protocol", "process_boot_nonce"],
        None,
        "Request phase observations, cumulative since the process booted",
    ),
    row(
        REQUEST_SUM,
        Counter,
        &["plane", "phase", SET, "ingress_protocol", "process_boot_nonce"],
        Some(Unit::Microseconds),
        "Sum of request phase durations in microseconds, cumulative since the process booted",
    ),
    row(
        REQUEST_ERRORS,
        Counter,
        &["plane", "phase", SET, "ingress_protocol", "process_boot_nonce"],
        None,
        "Request phase observations whose outcome was exhausted or error",
    ),
    row(
        REQUEST_CLIENT_ERRORS,
        Counter,
        &["plane", "phase", SET, "ingress_protocol", "process_boot_nonce"],
        None,
        "Request phase observations whose outcome was client_error",
    ),
    row(
        REQUEST_BIN,
        Counter,
        &[
            "plane",
            "phase",
            SET,
            "ingress_protocol",
            "process_boot_nonce",
            "upper_bound_ms",
        ],
        None,
        "Request phase observations per exclusive duration bin, by upper bound in milliseconds (+Inf for the last bin)",
    ),
    row(
        TELEMETRY_REQUEST_CAPTURE_REFUSALS_TOTAL,
        Counter,
        &["reason"],
        None,
        "Request telemetry captures refused, by reason",
    ),
    row(
        TELEMETRY_REQUEST_CELLS,
        Gauge,
        &["state"],
        None,
        "Request telemetry store cells, by state (reserved or observed)",
    ),
    row(
        TELEMETRY_REQUEST_RESERVED_BYTES,
        Gauge,
        &[],
        Some(Unit::Bytes),
        "Bytes reserved by the request telemetry store",
    ),
    row(
        TELEMETRY_OVERFLOW_REPLAYS_TOTAL,
        Counter,
        &[],
        None,
        "Full histogram buffers replayed into the recorder on the request thread because the slot already had two buffers parked or the 8 MiB park budget was spent",
    ),
    // Billing and metering.
    row(
        BUDGET_OVERSHOOT_MICROS_TOTAL,
        Counter,
        &["limit"],
        None,
        "Micros live sessions and streams ran past an on_exhaustion: finish budget limit, by limit id; each checkpoint adds what it overshoots beyond the last",
    ),
    row(
        BILLING_TRUNCATED_TOTAL,
        Counter,
        &[],
        None,
        "Units whose answer the plane said was truncated before their usage could be read (each is also a plane-usage-unread row, unread:truncated); the unit bills only the usage the plane stated, never an estimate",
    ),
    row(
        METERING_PENDING_COALESCED_TOTAL,
        Counter,
        &[],
        None,
        "Metering cells coalesced into a per-bucket overflow sentinel because the write-behind accumulator was at its cap (sustained store outage); totals preserved, per-key attribution collapsed",
    ),
    row(
        RUN_SPEND_UNPOSTED_TOTAL,
        Counter,
        &[],
        None,
        "Committed run-final cells this node's admission view did not take (no cell of the bucket held here, a cell already on a later window, or a count that does not fit); the spend is in the store, but this node's cap sees it only when it next installs the bucket",
    ),
    row(
        crate::governance::batch::run_riders::RUN_RIDER_UNKNOWN_TOTAL,
        Counter,
        &[],
        None,
        "Money rider ends told to the run book that named no run entry riding in it (never issued, or ended already); counted, nothing marked bound, billed or settled",
    ),
    row(
        MONEY_RESULTS_REFUSED_TOTAL,
        Counter,
        &["site"],
        None,
        "Money steps at a unit's end that answered an error, so their money was not carried and the step is retried (BUSBAR-8034), by site",
    ),
    row(
        RATE_CARD_ALARMS_TOTAL,
        Counter,
        &[],
        None,
        "Rate-card history alarms raised by the prices runtime",
    ),
    // Spend and budgets (scrape time).
    row(
        KEY_SPEND_CENTS,
        Gauge,
        &["key"],
        Some(Unit::Count),
        "Per-virtual-key accumulated all-time spend in cents (all-time attribution bucket), plus the key's mint labels (scrape-time)",
    ),
    row(
        KEY_UNITS_TOTAL,
        Gauge,
        &["key", "unit"],
        Some(Unit::Count),
        "Per-(virtual key, unit) accumulated all-time count of each unit of the one list the key consumed (all-time attribution bucket), plus the key's mint labels (scrape-time)",
    ),
    row(
        BUCKET_UNITS,
        Gauge,
        &["bucket", MEMBER, "unit"],
        None,
        "Per-(bucket, {member}, unit) count of each unit of the one list in the bucket's current budget window (key buckets add the key's mint labels, budget-group buckets add group and window; derived from the ledger at scrape time)",
    ),
    row(
        BUCKET_SPEND_CENTS,
        Gauge,
        &["bucket", "group", "window"],
        Some(Unit::Count),
        "Derived spend (abstract minor units) per budget-group bucket for its current window, recomputed from the token ledger x the current rate card at scrape time",
    ),
    row(
        BUCKET_BUDGET_REMAINING_CENTS,
        Gauge,
        &["bucket", "group", "window"],
        Some(Unit::Count),
        "Budget-group cap minus derived spend for the current window",
    ),
    // Lanes and member sets (scrape time).
    row(
        LANE_STATE,
        Gauge,
        &[SET, "lane"],
        Some(Unit::Count),
        "Per-({set},lane) circuit-breaker health: 0=healthy, 1=half-open, 2=tripped (scrape-time)",
    ),
    // Plugin instances (scrape time): the same breaker cell, one per instance.
    row(
        PLUGIN_BREAKER_STATE,
        Gauge,
        &["kind", "instance"],
        Some(Unit::Count),
        "Per-(kind,instance) plugin breaker state: 0=closed, 1=probing, 2=open, 3=stopped (scrape-time)",
    ),
    row(
        PLUGIN_BREAKER_TRIPS_TOTAL,
        Counter,
        &["kind", "instance"],
        None,
        "Plugin instance breaker trips (closed to open), by kind and instance (scrape-time)",
    ),
    row(
        LANE_AVAILABLE,
        Gauge,
        &[SET, "lane"],
        Some(Unit::Count),
        "Per-({set},lane) availability from the shared classify taxonomy: 1 = would admit, 0 = unavailable for any reason (breaker/capacity/dead/budget) (scrape-time)",
    ),
    row(
        LANE_RECOVERY_HINT_MS,
        Gauge,
        &[SET, "lane"],
        Some(Unit::Milliseconds),
        "Per-({set},lane) honest lower bound (ms) on when an unavailable lane could next serve; 0 when available or no self-recovery basis (scrape-time)",
    ),
    row(
        LANE_INFLIGHT,
        Gauge,
        &[SET, "lane"],
        Some(Unit::Count),
        "Per-({set},lane) in-flight requests (held concurrency permits) (scrape-time)",
    ),
    row(
        LANE_AVAILABLE_PERMITS,
        Gauge,
        &[SET, "lane"],
        Some(Unit::Count),
        "Per-({set},lane) available concurrency permits for a BOUNDED lane (scrape-time; unbounded lanes emit no sample)",
    ),
    row(
        MEMBER_SET_QUEUED,
        Gauge,
        &[SET],
        Some(Unit::Count),
        "Per-{set} requests currently parked in the on_exhausted queue bounded wait (scrape-time)",
    ),
    // Governance and durability.
    row(
        GOVERNED_ADMISSIONS_LIVE,
        Gauge,
        &[],
        Some(Unit::Count),
        "Governed admissions alive: released only after the unit's terminal checkpoint is staged (scrape-time)",
    ),
    row(
        STORE_SLOTS,
        Gauge,
        &["state"],
        None,
        "Store slot-queue entries by state (free, in_flight, in_doubt, resolved_uncollected, reconcile); the states add up to the pending operations",
    ),
    row(
        AUDIT_STAGE_FAILURES_TOTAL,
        Counter,
        &[],
        None,
        "Terminal audit originals refused before native confirmation",
    ),
    row(
        AUDIT_LATE_ROWS_SERVED_TOTAL,
        Counter,
        &["view"],
        None,
        "Audit rows that arrived behind a reader's cursor (a fork of a read seq, a row stamped below the cursor, a chain new to the reader) and were served on the reader's next page, by view: fleet or chain",
    ),
    row(
        AUDIT_CURSOR_REFUSED_TOTAL,
        Counter,
        &["reason"],
        None,
        "Audit feed cursors refused, by reason: bad_signature (the cursor's tag did not verify: edited, forged, or minted under a signing key this node does not hold)",
    ),
    row(
        AUDIT_QUEUE_REFUSALS_TOTAL,
        Counter,
        &["class"],
        None,
        "Admin audit rows the bounded queue refused, by class: an operator mutation refused before it acted, or a unit, engine or background row its owner holds; never a loss",
    ),
    // Export.
    row(
        EXPORT_DROPPED_TOTAL,
        Counter,
        &["instance", "reason"],
        None,
        "Terminally discarded export lines by instance and bounded reason",
    ),
    row(
        EXPORT_DISK_FAULTS_TOTAL,
        Counter,
        &["instance", "fault"],
        None,
        "Export disk-lane faults by instance and fault (open, append, retention, shift, rename)",
    ),
    row(
        crate::export::delivery::EXPORT_CUSTODY_TOTAL,
        Counter,
        &["instance", "stream", "level"],
        None,
        "Accepted export lines by instance, stream and checked custody level",
    ),
    row(
        EXPORT_CAPTURE_REFUSALS_TOTAL,
        Counter,
        &["instance", "reason"],
        None,
        "Export capture admission refusals by instance and bounded reason",
    ),
    row(
        EXPORT_INTEGRITY_FAILURES_TOTAL,
        Counter,
        &["instance"],
        None,
        "Export audit integrity failure occurrences by instance",
    ),
    row(
        EXPORT_HELD_LINES,
        Gauge,
        &["instance", "reason"],
        None,
        "Current retained export ciphertext lines with an unavailable key by instance",
    ),
    carried(
        WEBHOOK_LOGS_DROPPED_TOTAL,
        &[],
        "Request-log webhook deliveries shed because the bounded in-flight delivery cap was saturated",
    ),
    carried(
        FILE_LOGS_DROPPED_TOTAL,
        &[],
        "Request-log file appends shed because the sink's bounded in-flight append cap was saturated",
    ),
    // Plugins and hooks.
    carried(
        TAP_NOTIFICATIONS_DROPPED_TOTAL,
        &[],
        "Fire-and-forget tap notifications dropped because the in-flight cap was reached",
    ),
    row(
        HOOK_CALLS_TOTAL,
        Counter,
        &["hook", "point"],
        None,
        "Calls made to a hook, by hook name and call point (route, rewrite, notify); every attempt counts, fallbacks included",
    ),
    row(
        HOOK_CALL_FAILURES_TOTAL,
        Counter,
        &["hook", "point", "reason"],
        None,
        "Hook calls that produced no answer, by hook name, call point and reason (unconfirmed, unprojected, port)",
    ),
    row(
        HOOK_CALL_DURATION_SECONDS,
        Histogram,
        &["hook", "point"],
        Some(Unit::Seconds),
        "Hook call duration in seconds, by hook name and call point",
    ),
    row(
        HOOK_PROJECT_OVER_CAP_TOTAL,
        Counter,
        &["part"],
        None,
        "Request answers refused because the plane's projection passed a host cap, by part: conversation (a second document: a CONVERSATION beside another CONVERSATION or a CONTENT; its size is held by the request body limit), content (over 4 MiB, or a second document), fields (a declared key stated twice; at most 64 keys of at most 1,024 bytes), facts (a projection fact id stated twice)",
    ),
    row(
        HOOK_REWRITE_REFUSED_TOTAL,
        Counter,
        &[],
        None,
        "Hook REWRITEs refused before the plane because they were not one JSON object or named a top-level key the plane did not declare rewritable (BUSBAR-6021); each is the rewriting hook's failure",
    ),
    row(
        PLANE_RETIRED_WORD_REFUSALS_TOTAL,
        Counter,
        &[],
        None,
        "Plane answers refused because they stated a word the plugin interface retired (BUSBAR-7115) or opened work without a valid run lifetime (BUSBAR-7116); each is a plane fault and nothing in it takes effect",
    ),
    row(
        PLANE_CHANNEL_UNATTRIBUTED_TOTAL,
        Counter,
        &[],
        None,
        "Plane channel messages dropped because no ask was open and there was no fallback to write them to",
    ),
    row(
        PLANE_CHANNEL_SLOT_FULL_TOTAL,
        Counter,
        &[],
        None,
        "Plane channel messages dropped because the receiving slot's queue was full",
    ),
    row(
        PLANE_WATCH_REFUSED_TOTAL,
        Counter,
        &["reason"],
        None,
        "Plane channel holds refused because their member was past its line or resource hold quota, by reason",
    ),
    row(
        PLANE_JUDGE_RATE_LIMITED_TOTAL,
        Counter,
        &[],
        None,
        "Plane JUDGE lookups refused because a plane instance was past its lookup rate",
    ),
    row(
        PLANE_FORWARD_WALK_REFUSED_TOTAL,
        Counter,
        &[],
        None,
        "Plane FORWARDs refused because they named another walk than the one their unit was admitted on",
    ),
    row(
        LINE_BREAK_REFUSED_TOTAL,
        Counter,
        &[],
        None,
        "Messages refused before they were written because a line break inside would make them more than one framed message",
    ),
    row(
        LISTENER_CAP_REFUSALS_TOTAL,
        Counter,
        &[],
        None,
        "Connections a listener accepted past its connection cap and closed unanswered",
    ),
    row(
        PLUGIN_INSPECT_CAP_REFUSALS_TOTAL,
        Counter,
        &[],
        None,
        "Plugin inspections refused because the process opened its cap of distinct images for inspection",
    ),
    row(
        PLUGIN_INSPECT_SLOT_HELD_SECONDS,
        Gauge,
        &[],
        Some(Unit::Seconds),
        "How long the one plugin inspection slot has been held, in seconds (0 when free)",
    ),
    row(
        PLUGIN_REQUEST_HEADERS_TRUNCATED_TOTAL,
        Counter,
        &[],
        None,
        "Plugin route requests whose forwarded headers were truncated to the plugin cap",
    ),
    row(
        PLUGIN_RESPONSE_HEADERS_REJECTED_TOTAL,
        Counter,
        &[],
        None,
        "Plugin route responses whose headers the host rejected",
    ),
    row(
        PLUGIN_LABEL_REFUSED_TOTAL,
        Counter,
        &[],
        None,
        "Plugin-reported metric labels the host refused",
    ),
    row(
        CREDENTIAL_ISSUES_TOTAL,
        Counter,
        &["outcome", "reason"],
        None,
        "Credentials planes asked core to issue (I_ISSUE_FOR_RESOURCE), by outcome (issued, denied, not_trusted) and reason",
    ),
    // SA-16: a plain credential row a keyed node refused after its boot re-seal pass.
    row(
        CREDENTIAL_AT_REST_PLAIN_REFUSED_TOTAL,
        Counter,
        &[],
        None,
        "Recoverable credential rows stored in the clear (v1:plain) that a keyed node refused after its boot re-seal pass completed; never used to authenticate (BUSBAR-8039)",
    ),
    // Login.
    row(
        LOGIN_ATTEMPTS_TOTAL,
        Counter,
        &["method", "outcome"],
        None,
        "Credential submissions, by login method and outcome",
    ),
    row(
        LOGIN_THROTTLED_TOTAL,
        Counter,
        &["method", "limiter"],
        None,
        "Throttled credential submissions, by login method and limiter",
    ),
    // Build.
    row(
        BUILD_INFO,
        Gauge,
        &["version"],
        None,
        "Build identity: always 1, labelled with the running version",
    ),
    // CALLER-KEY rule 8: a Caller-source attempt refused for want of the caller's key.
    row(
        CALLER_CREDENTIAL_REFUSED_TOTAL,
        Counter,
        &["cause"],
        None,
        "Passthrough attempts refused for the caller's own upstream key, by cause: absent (no key on the carrier its passthrough member reads, refused before dialling) or refused (the key was not accepted by the upstream or the member's outbound auth)",
    ),
];

/// The families a plane stating `stated` (its `PlaneDeclaration::metric_labels` pairs) may carry
/// on core's behalf, as the metric-family guard takes them: each `plane_carried` row's name with
/// exactly its label keys under that plane's words ([`MetricDecl::label_keys_in`]). Off the
/// request path.
#[must_use]
pub fn plane_carried_series(
    stated: &[(&str, &'static str)],
) -> Vec<(&'static str, Vec<&'static str>)> {
    HOST_METRICS
        .iter()
        .filter(|d| d.plane_carried)
        .map(|d| (d.name, d.label_keys_in(stated)))
        .collect()
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "../tests/metric_catalogue_tests.rs"]
mod tests;
