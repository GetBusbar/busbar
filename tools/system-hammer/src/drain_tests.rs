// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

fn healthy(plane: bool) -> Report {
    let traffic = |seconds: usize, per_second| Traffic {
        ok: seconds as u64 * per_second,
        errors: BTreeMap::new(),
        status_samples: BTreeMap::new(),
        windows_rps: vec![per_second; seconds],
        completed_rps: vec![per_second; seconds],
        body_total: seconds as u64 * per_second,
        body_miss: 0,
    };
    Report {
        pressure: false,
        continuous_rate: RATE,
        burst_concurrency: if plane { 32 } else { 128 },
        burst_done_s: 25.1,
        continuous: traffic(55, 100),
        burst: traffic(10, 1000),
        samples: (0..=END)
            .map(|second| {
                let committed = second * 100 + second.saturating_sub(STEADY).min(10) * 1000;
                Sample {
                    elapsed_s: second as f64,
                    snapshot: Snapshot {
                        durable: true,
                        committed,
                        committed_requests: committed,
                        staged: committed + 10,
                        intake: 0,
                        pending: 10,
                        pending_bytes: 8000,
                        plane: 1,
                        dropped: 0,
                        plane_committed: if plane { committed } else { 0 },
                        plane_intake: 0,
                        plane_queued: 1,
                        plane_in_flight: 0,
                        plane_active_drains: 0,
                        plane_writer_active: 0,
                        plane_store_active: 0,
                        batches: second + 1,
                        commit_errors: 0,
                    },
                }
            })
            .collect(),
        failures: Vec::new(),
        saturated: false,
        require_plane: plane,
    }
}

#[test]
fn drained_evidence_with_continuing_traffic_passes_both_workloads() {
    assert!(judge(&healthy(false)).is_empty());
    assert!(judge(&healthy(true)).is_empty());
}

#[test]
fn missing_or_late_snapshots_cannot_prove_recovery() {
    let mut report = healthy(false);
    report.samples.pop();
    assert!(!judge(&report).is_empty());
    let mut report = healthy(false);
    report.samples[20].elapsed_s += 3.0;
    assert!(!judge(&report).is_empty());
    assert!(serde_json::from_str::<Snapshot>(r#"{"durable":true,"committed":123}"#).is_err());
}

#[test]
fn success_responses_without_audit_progress_do_not_pass() {
    let mut report = healthy(true);
    for sample in &mut report.samples {
        sample.snapshot.plane_committed = 0;
    }
    assert!(judge(&report).iter().any(|e| e.contains("did not commit")));
    let mut report = healthy(false);
    for sample in &mut report.samples[30..=35] {
        sample.snapshot.committed = 12_500;
    }
    assert!(judge(&report).iter().any(|e| e.contains("did not commit")));
}

#[test]
fn live_traffic_and_small_queues_do_not_replace_the_burst_watermark() {
    let mut report = healthy(false);
    for sample in &mut report.samples[26..] {
        sample.snapshot.staged = 1_000_000;
    }
    assert!(judge(&report).iter().any(|e| e.contains("watermark")));
    let mut report = healthy(false);
    for sample in &mut report.samples[51..] {
        sample.snapshot.intake = 64;
    }
    assert!(judge(&report).iter().any(|e| e.contains("near zero")));
}

#[test]
fn no_traffic_drops_errors_or_refusals_are_accepted() {
    let mut report = healthy(false);
    report.continuous.windows_rps[40] = 0;
    assert!(!judge(&report).is_empty());
    for field in ["dropped", "commit_errors", "durable"] {
        let mut report = healthy(false);
        match field {
            "dropped" => report.samples[20].snapshot.dropped = 1,
            "commit_errors" => report.samples[20].snapshot.commit_errors = 1,
            _ => report.samples[20].snapshot.durable = false,
        }
        assert!(!judge(&report).is_empty());
    }
    let mut report = healthy(false);
    report.saturated = true;
    assert!(!judge(&report).is_empty());
    let mut report = healthy(false);
    report.burst.errors.insert("capacity 503".into(), 1);
    assert!(!judge(&report).is_empty());
}

#[test]
fn plane_stage_fields_are_required_nonnegative_and_strictly_typed() {
    let sample = healthy(true).samples.remove(0).snapshot;
    let value = serde_json::to_value(sample).expect("snapshot");
    for field in [
        "plane_intake",
        "plane_queued",
        "plane_in_flight",
        "plane_active_drains",
        "plane_writer_active",
        "plane_store_active",
    ] {
        let mut missing = value.clone();
        missing.as_object_mut().expect("object").remove(field);
        assert!(
            serde_json::from_value::<Snapshot>(missing).is_err(),
            "missing {field}"
        );
        for bad in [
            serde_json::json!(-1),
            serde_json::json!(true),
            serde_json::json!("0"),
        ] {
            let mut malformed = value.clone();
            malformed[field] = bad;
            assert!(
                serde_json::from_value::<Snapshot>(malformed).is_err(),
                "malformed {field}"
            );
        }
    }
}

#[test]
fn impossible_plane_writer_stage_cannot_pass() {
    let mut report = healthy(true);
    report.samples[5].snapshot.plane_writer_active = 2;
    assert!(!judge(&report).is_empty());
    let mut report = healthy(true);
    report.samples[5].snapshot.plane_store_active = 1;
    assert!(!judge(&report).is_empty());
}

fn pressure() -> Report {
    let mut report = healthy(false);
    report.pressure = true;
    report.burst_concurrency = CONNECTIONS;
    report.burst_done_s = 79.1;
    let duration = report.duration();
    for (traffic, seconds, rate) in [
        (&mut report.continuous, duration, 100),
        (&mut report.burst, PRESSURE_SECONDS, PRESSURE_RATE),
    ] {
        traffic.ok = seconds * rate;
        traffic.body_total = traffic.ok;
        traffic.windows_rps = vec![rate; seconds as usize];
        traffic.completed_rps = traffic.windows_rps.clone();
    }
    let base = report.samples[0].clone();
    report.samples = (0..=duration)
        .map(|second| {
            let mut sample = base.clone();
            sample.elapsed_s = second as f64;
            let snapshot = &mut sample.snapshot;
            let n =
                second * 100 + second.saturating_sub(STEADY).min(PRESSURE_SECONDS) * PRESSURE_RATE;
            snapshot.committed_requests = n;
            snapshot.committed = n + second;
            snapshot.staged = snapshot.committed + 10;
            snapshot.batches = 1 + n.div_ceil(1024) + second;
            sample
        })
        .collect();
    report
}

#[test]
fn pressure_requires_body_completions_and_acknowledged_requests_during_the_same_minute() {
    let mut report = pressure();
    assert!(judge(&report).is_empty());
    report.burst.completed_rps[40] = MIN_RPS - 1;
    report.burst.completed_rps[41] += PRESSURE_RATE - MIN_RPS + 1;
    assert!(!judge(&report).is_empty());
    let mut report = pressure();
    report.burst.completed_rps.clear();
    assert!(!judge(&report).is_empty());
    let mut report = pressure();
    for second in 15..=79 {
        // Control frames keep the WAL moving but request records catch up only later.
        report.samples[second].snapshot.committed_requests = second as u64 * 100;
    }
    assert!(!judge(&report).is_empty());
    let mut report = pressure();
    report.burst.errors.insert("capacity 503".into(), 1);
    assert!(!judge(&report).is_empty());
    let mut report = pressure();
    report.burst.body_total -= 1;
    assert!(!judge(&report).is_empty());
}
