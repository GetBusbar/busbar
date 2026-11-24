// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! DES-337: the host metric catalogue's golden (C1), the plane-carried derivation (C3b, C5) and
//! the describe loop.

use super::*;
use busbar_contract::plane::{check_metric_families, MetricFamily, PlaneDeclaration, COUNTER};

/// The words the default image's fallback plane states on core's series (the test fallback plane
/// states exactly busbar-plane-llm's).
const FALLBACK: &[(&str, &str)] = crate::test_hooks::metric_words::FALLBACK;

/// One golden line per family: `name kind [sorted,labels] unit plane_carried`, sorted by name, each
/// family's label keys under the [`FALLBACK`] words.
fn golden_lines() -> String {
    let mut rows: Vec<&MetricDecl> = HOST_METRICS.iter().collect();
    rows.sort_by_key(|d| d.name);
    let mut out = String::new();
    for d in rows {
        let mut labels = d.label_keys_in(FALLBACK);
        labels.sort();
        out.push_str(&format!(
            "{} {} [{}] {} {}\n",
            d.name,
            d.kind.as_str(),
            labels.join(","),
            d.unit.map_or("-", |u| u.as_str()),
            if d.plane_carried {
                "plane_carried"
            } else {
                "-"
            },
        ));
    }
    out
}

/// C1: the Console-facing shape of every host family (name, type, label keys, unit, plane
/// carriage), byte for byte. `help` is excluded on purpose: the docs table (C4) covers it, and the
/// Console signs names, types, labels and units only. A change here needs a `Test-Change` trailer
/// and the DES-3 Console sign-off.
#[test]
fn the_host_metric_catalogue_matches_its_golden() {
    assert_eq!(golden_lines(), GOLDEN);
}

const GOLDEN: &str = "\
busbar_admission_denied_total counter [gate] - -\n\
busbar_audit_queue_refusals_total counter [class] - -\n\
busbar_audit_stage_failures_total counter [] - -\n\
busbar_billing_tap_decode_fail_total counter [protocol,reason] - plane_carried\n\
busbar_billing_truncated_total counter [] - plane_carried\n\
busbar_breaker_trips_total counter [lane,pool] - plane_carried\n\
busbar_bucket_budget_remaining_cents gauge [bucket,group,window] count -\n\
busbar_bucket_spend_cents gauge [bucket,group,window] count -\n\
busbar_bucket_units gauge [bucket,model,unit] - -\n\
busbar_budget_overshoot_micros_total counter [limit] - -\n\
busbar_build_info gauge [version] - -\n\
busbar_caller_credential_refused_total counter [] - -\n\
busbar_credential_issues_total counter [outcome,reason] - -\n\
busbar_export_audit_integrity_failures_total counter [instance] - -\n\
busbar_export_capture_refusals_total counter [instance,reason] - -\n\
busbar_export_custody_total counter [instance,level,stream] - -\n\
busbar_export_dropped_total counter [instance,reason] - -\n\
busbar_export_held_lines gauge [instance,reason] - -\n\
busbar_failovers_total counter [pool,reason] - plane_carried\n\
busbar_file_logs_dropped_total counter [] - plane_carried\n\
busbar_governed_admissions_live gauge [] count -\n\
busbar_hook_call_duration_seconds histogram [hook,point] seconds -\n\
busbar_hook_call_failures_total counter [hook,point,reason] - -\n\
busbar_hook_calls_total counter [hook,point] - -\n\
busbar_hook_project_over_cap_total counter [part] - -\n\
busbar_insecure_transport_admitted_total counter [accept,instance,kind] - -\n\
busbar_key_spend_cents gauge [key] count -\n\
busbar_key_units_total gauge [key,unit] count -\n\
busbar_lane_available gauge [lane,pool] count -\n\
busbar_lane_available_permits gauge [lane,pool] count -\n\
busbar_lane_inflight gauge [lane,pool] count -\n\
busbar_lane_recovery_hint_ms gauge [lane,pool] milliseconds -\n\
busbar_lane_request_duration_seconds histogram [instance,model,pool,target] seconds -\n\
busbar_lane_state gauge [lane,pool] count -\n\
busbar_line_break_refused_total counter [] - -\n\
busbar_listener_cap_refusals_total counter [] - -\n\
busbar_login_attempts_total counter [method,outcome] - -\n\
busbar_login_throttled_total counter [limiter,method] - -\n\
busbar_member_set_queued gauge [pool] count -\n\
busbar_metering_pending_coalesced_total counter [] - -\n\
busbar_plane_channel_slot_full_total counter [] - -\n\
busbar_plane_channel_unattributed_total counter [] - -\n\
busbar_plane_request_duration_seconds histogram [ingress_protocol,plane,pool] seconds -\n\
busbar_plane_requests_total counter [ingress_protocol,outcome,plane,pool] - -\n\
busbar_plugin_inspect_cap_refusals_total counter [] - -\n\
busbar_plugin_inspect_slot_held_seconds gauge [] seconds -\n\
busbar_plugin_label_refused_total counter [] - -\n\
busbar_plugin_request_headers_truncated_total counter [] - -\n\
busbar_plugin_response_headers_rejected_total counter [] - -\n\
busbar_plugin_text_cut_total counter [field,plugin] - -\n\
busbar_rate_card_history_alarms_total counter [] - -\n\
busbar_recovery_adoption_held_operations gauge [] count -\n\
busbar_recovery_adoption_held_total counter [] - -\n\
busbar_request_duration_seconds histogram [ingress_protocol,pool] seconds -\n\
busbar_request_phase_client_errors_total counter [ingress_protocol,phase,plane,pool,process_boot_nonce] - -\n\
busbar_request_phase_duration_bin_total counter [ingress_protocol,phase,plane,pool,process_boot_nonce,upper_bound_ms] - -\n\
busbar_request_phase_duration_count_total counter [ingress_protocol,phase,plane,pool,process_boot_nonce] - -\n\
busbar_request_phase_duration_seconds histogram [ingress_protocol,outcome,phase,plane,pool] seconds -\n\
busbar_request_phase_duration_sum_us_total counter [ingress_protocol,phase,plane,pool,process_boot_nonce] microseconds -\n\
busbar_request_phase_errors_total counter [ingress_protocol,phase,plane,pool,process_boot_nonce] - -\n\
busbar_request_phase_observations_dropped_total counter [reason] - -\n\
busbar_requests_total counter [ingress_protocol,outcome,pool] - plane_carried\n\
busbar_route_policy_rejections_total counter [policy,pool,status] - plane_carried\n\
busbar_route_policy_selections_total counter [policy,pool] - plane_carried\n\
busbar_store_slots gauge [state] - -\n\
busbar_tap_notifications_dropped_total counter [] - plane_carried\n\
busbar_telemetry_overflow_replays_total counter [] - -\n\
busbar_telemetry_request_capture_refusals_total counter [reason] - -\n\
busbar_telemetry_request_cells gauge [state] - -\n\
busbar_telemetry_request_reserved_bytes gauge [] bytes -\n\
busbar_translations_total counter [from,to] - plane_carried\n\
busbar_unit_checkpoints_terminal gauge [] count -\n\
busbar_unit_checkpoints_terminal_oldest_age_seconds gauge [] seconds -\n\
busbar_unit_refusals_total counter [instance,reason] - -\n\
busbar_upstream_attempts_total counter [lane,pool] - plane_carried\n\
busbar_upstream_failures_total counter [disposition,lane,pool] - plane_carried\n\
busbar_upstream_untrusted_total counter [lane,pool,trigger] - -\n\
busbar_webhook_logs_dropped_total counter [] - plane_carried\n\
";

#[test]
fn every_catalogue_row_is_a_unique_reserved_name_with_unique_label_keys_and_help() {
    let mut seen = std::collections::BTreeSet::new();
    for d in HOST_METRICS {
        assert!(d.name.starts_with("busbar_"), "{}", d.name);
        assert!(seen.insert(d.name), "{} is declared twice", d.name);
        let keys = d.labels;
        assert!(
            !keys.iter().enumerate().any(|(i, k)| keys[..i].contains(k)),
            "{} repeats a label key: {keys:?}",
            d.name
        );
        assert!(!d.help.is_empty() && !d.help.contains('|'), "{}", d.name);
        assert!(
            !d.plane_carried || d.kind == Kind::Counter,
            "{}: a plane carries counters only",
            d.name
        );
    }
}

/// A declaration keyed `key` stating exactly `families`.
fn plane(key: &'static str, families: &'static [MetricFamily]) -> PlaneDeclaration {
    PlaneDeclaration {
        key,
        fallback: false,
        config_section: key,
        scope_kinds: &[],
        subject_noun: key,
        admin_noun: key,
        audit_kind: key,
        signing_domain: None,
        signing_kid_prefix: None,
        owned_config_sections: &[],
        billable_classes: &[],
        class_parents: &[],
        fee_units: &[],
        metric_families: families,
        record_kinds: &[],
        required_config_sections: &[],
        trust_keys: &[],
        caller_credential_refusal: None,
        metric_labels: &[],
        member_paths: &[],
        member_set_paths: &[],
        words: busbar_contract::member_set::MemberSetWords::CORE,
        want_keys: &[],
        served_op_classes: &[],
        record_attributes: &[],
    }
}

fn carries(name: &'static str, label_keys: &'static [&'static str]) -> Result<(), String> {
    let families: &'static [MetricFamily] = Box::leak(Box::new([MetricFamily {
        name,
        kind: COUNTER,
        label_keys,
    }]));
    let series = plane_carried_series(FALLBACK);
    let carried: Vec<(&str, &[&str])> = series.iter().map(|(n, l)| (*n, l.as_slice())).collect();
    check_metric_families(&[&plane("p", families)], &carried)
}

/// C5: the plane-carried list is derived from the catalogue. Every `plane_carried` row is
/// admitted with exactly its catalogue labels, and the carried names are the set the hand list
/// (`root::linked::PLANE_CARRIED_SERIES`) held before the derivation.
#[test]
fn the_plane_carried_series_are_the_catalogue_rows_with_their_labels() {
    let carried = plane_carried_series(FALLBACK);
    for d in HOST_METRICS.iter().filter(|d| d.plane_carried) {
        let keys: &'static [&'static str] = d.label_keys_in(FALLBACK).leak();
        assert!(carried.contains(&(d.name, keys.to_vec())), "{}", d.name);
        assert_eq!(carries(d.name, keys), Ok(()), "{}", d.name);
    }
    let mut names: Vec<&str> = carried.iter().map(|(n, _)| *n).collect();
    names.sort();
    assert_eq!(
        names,
        [
            "busbar_billing_tap_decode_fail_total",
            "busbar_billing_truncated_total",
            "busbar_breaker_trips_total",
            "busbar_failovers_total",
            "busbar_file_logs_dropped_total",
            "busbar_requests_total",
            "busbar_route_policy_rejections_total",
            "busbar_route_policy_selections_total",
            "busbar_tap_notifications_dropped_total",
            "busbar_translations_total",
            "busbar_upstream_attempts_total",
            "busbar_upstream_failures_total",
            "busbar_webhook_logs_dropped_total",
        ]
    );
}

/// C3b (guard, TST-1): a plane declaring a plane-carried family with a wrong label set is refused,
/// as it was under the hand list; so is a host family that is not plane-carried.
#[test]
fn a_plane_carried_family_with_a_wrong_label_set_is_refused() {
    let err = carries(REQUESTS_TOTAL, &["ingress_protocol", "pool"]).unwrap_err();
    assert!(
        err.contains(REQUESTS_TOTAL) && err.contains("exactly its label keys"),
        "{err}"
    );
    let err = carries(REQUESTS_TOTAL, &["pool", "ingress_protocol", "outcome"]).unwrap_err();
    assert!(err.contains("exactly its label keys"), "{err}");
    let err = carries(
        PLANE_REQUESTS_TOTAL,
        &["plane", "ingress_protocol", "pool", "outcome"],
    )
    .unwrap_err();
    assert!(err.contains(PLANE_REQUESTS_TOTAL), "{err}");
}

/// The per-key spend and token gauges read the all-time attribution bucket, not the current budget
/// window; their help text must say so.
#[test]
fn the_key_spend_and_token_help_says_all_time_not_budget_window() {
    for name in [KEY_SPEND_CENTS, KEY_UNITS_TOTAL] {
        let d = HOST_METRICS.iter().find(|d| d.name == name).expect(name);
        assert!(d.help.contains("all-time"), "{name}: {}", d.help);
        assert!(!d.help.contains("budget window"), "{name}: {}", d.help);
    }
}

/// GENERIC-MEMBERS 3.4: core names no plane's word in a row. A plane's label keys and help words
/// are the ones it states (the test plane's `convoy` / `truck`); a slot it states no word for is
/// left out, as the emitter leaves that label out.
#[test]
fn a_row_reads_the_label_keys_and_help_words_the_plane_states() {
    use busbar_contract::plane::metric_labels::{MEMBER_LABEL, MEMBER_SET_LABEL};
    let lane = HOST_METRICS
        .iter()
        .find(|d| d.name == LANE_REQUEST_DURATION_SECONDS)
        .expect("the lane duration row");
    let fleet: &[(&str, &'static str)] = &[(MEMBER_SET_LABEL, "convoy"), (MEMBER_LABEL, "truck")];
    assert_eq!(
        lane.label_keys_in(fleet),
        ["convoy", "target", "truck", "instance"]
    );
    assert_eq!(lane.label_keys_in(&[]), ["target", "instance"]);
    assert_eq!(
        lane.help_in("convoy", "truck"),
        "Request duration in seconds by lane, labelled convoy, target, truck and instance"
    );
    for d in HOST_METRICS {
        for word in ["pool", "model"] {
            assert!(!d.labels.contains(&word), "{}: {word}", d.name);
        }
    }
}

/// MET-04: a catalogued family is a promise that a production path records it. The 1.6 Store
/// journal has no quarantine: a damaged original fails the replay closed (`Error::Verification`,
/// then `IncompleteReplay`; `replay_checks_middle_records_and_requires_completion`) and nothing
/// moves a damaged remainder aside or counts it (the local `.wal` segments and quarantine files
/// are retired, docs/migration-1.6.md). `busbar_journal_quarantined_total` could therefore only
/// ever read 0, and its documented "incremented once per quarantine, at boot" was false: an alert
/// on it would stay silent through real journal damage. It is retired from the catalogue, its name
/// constant and both docs/observability.md tables, and stays out.
#[test]
fn the_never_recorded_journal_quarantine_family_is_neither_catalogued_nor_documented() {
    const RETIRED: &str = "busbar_journal_quarantined_total";
    assert!(
        HOST_METRICS.iter().all(|d| d.name != RETIRED),
        "{RETIRED} is catalogued but no production path records it"
    );
    let docs = include_str!("../../../../docs/observability.md");
    assert!(
        !docs.contains(RETIRED),
        "docs/observability.md documents {RETIRED}, which nothing records"
    );
}
