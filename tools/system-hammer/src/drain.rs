// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! An uninterrupted offered stream, an uncapped concurrency burst or a fixed-rate pressure window, then catch-up
//! while the offered stream continues. Snapshots are read by a separate thread.

use crate::{capacity, driver, gateway};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, Instant};

const STEADY: u64 = 15;
const BURST_END: u64 = 25;
const END: u64 = 55;
// Offer two guard seconds on each side of the 60 fixed completion windows.
// They are still checked for errors, drops and complete request accounting.
const PRESSURE_SECONDS: u64 = 64;
const PRESSURE_RATE: u64 = 80_000;
const MIN_RPS: u64 = 75_000;
const CONNECTIONS: usize = 256;
fn duration(pressure: bool) -> u64 {
    if pressure {
        STEADY + PRESSURE_SECONDS + (END - BURST_END)
    } else {
        END
    }
}
const RATE: f64 = 100.0;
const NEAR_EMPTY: u64 = 32;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub durable: bool,
    pub committed: u64,
    pub committed_requests: u64,
    pub staged: u64,
    pub intake: u64,
    pub pending: u64,
    pub pending_bytes: u64,
    pub plane: u64,
    pub dropped: u64,
    pub plane_committed: u64,
    pub plane_intake: u64,
    pub plane_queued: u64,
    pub plane_in_flight: u64,
    pub plane_active_drains: u64,
    pub plane_writer_active: u64,
    pub plane_store_active: u64,
    pub batches: u64,
    pub commit_errors: u64,
}

impl Snapshot {
    fn queued(&self) -> u64 {
        self.intake
            .saturating_add(self.pending)
            .saturating_add(self.plane)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Sample {
    pub elapsed_s: f64,
    pub snapshot: Snapshot,
}

#[derive(Debug, Clone, Serialize)]
pub struct Traffic {
    pub ok: u64,
    pub errors: BTreeMap<String, u64>,
    pub status_samples: BTreeMap<u16, String>,
    pub windows_rps: Vec<u64>,
    pub completed_rps: Vec<u64>,
    pub body_total: u64,
    pub body_miss: u64,
}

impl From<driver::Outcome> for Traffic {
    fn from(out: driver::Outcome) -> Self {
        Self {
            ok: out.ok,
            errors: out.errors,
            status_samples: out.status_samples,
            windows_rps: out.windows,
            completed_rps: out.completed_windows,
            body_total: out.body_total,
            body_miss: out.body_miss,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub pressure: bool,
    pub continuous_rate: f64,
    pub burst_concurrency: usize,
    pub burst_done_s: f64,
    pub continuous: Traffic,
    pub burst: Traffic,
    pub samples: Vec<Sample>,
    pub failures: Vec<String>,
    pub saturated: bool,
    pub require_plane: bool,
}

impl Report {
    pub fn duration(&self) -> u64 {
        duration(self.pressure)
    }
}

pub struct Spec<'a> {
    pub pressure: bool,
    pub target: SocketAddr,
    pub admin: SocketAddr,
    pub bearer: &'a str,
    pub proto: driver::Proto,
    pub requests: Vec<driver::Req>,
    pub log: &'a Path,
    pub require_plane: bool,
}

fn snapshot(admin: SocketAddr, bearer: &str) -> Result<Snapshot, String> {
    let response = gateway::call(
        admin,
        "GET",
        "/api/v1/admin/audit/head?view=drain",
        &[("authorization".into(), format!("Bearer {bearer}"))],
        &[],
    )?;
    if capacity::refused(response.status, Some(&response.body)) {
        return Err("drain snapshot capacity 503".into());
    }
    if response.status != 200 {
        return Err(format!("drain snapshot returned {}", response.status));
    }
    serde_json::from_slice(&response.body).map_err(|_| "invalid drain snapshot".into())
}

pub fn run(rt: &tokio::runtime::Runtime, spec: Spec<'_>) -> Result<Report, String> {
    let first = snapshot(spec.admin, spec.bearer)?;
    let start = Instant::now() + Duration::from_millis(200);
    let (concurrency, shape, seconds) = if spec.pressure {
        (
            CONNECTIONS,
            driver::Shape::Open {
                rate: PRESSURE_RATE as f64,
                connections: CONNECTIONS,
            },
            PRESSURE_SECONDS,
        )
    } else {
        let concurrency = if spec.require_plane { 32 } else { 128 };
        (
            concurrency,
            driver::Shape::Closed { concurrency },
            BURST_END - STEADY,
        )
    };
    let end = duration(spec.pressure);
    let continuous = driver::Plan {
        addr: spec.target,
        proto: spec.proto,
        reqs: spec.requests.clone(),
        shape: driver::Shape::Open {
            rate: RATE,
            connections: 16,
        },
        start,
        warmup: Duration::ZERO,
        measure: Duration::from_secs(end),
        timeout: Duration::from_secs(10),
        h2_inflight: 1,
    };
    let burst = driver::Plan {
        shape,
        start: start + Duration::from_secs(STEADY),
        measure: Duration::from_secs(seconds),
        ..continuous.clone()
    };
    let admin = spec.admin;
    let bearer = spec.bearer.to_owned();
    let sampler = std::thread::Builder::new()
        .name("hammer-drain".into())
        .spawn(move || {
            let mut samples = vec![Sample {
                elapsed_s: 0.0,
                snapshot: first,
            }];
            let mut failures = Vec::new();
            for second in 1..=end {
                std::thread::sleep(
                    (start + Duration::from_secs(second)).saturating_duration_since(Instant::now()),
                );
                match snapshot(admin, &bearer) {
                    Ok(snapshot) => samples.push(Sample {
                        elapsed_s: start.elapsed().as_secs_f64(),
                        snapshot,
                    }),
                    Err(error) => {
                        failures.push(error);
                        break;
                    }
                }
            }
            (samples, failures)
        })
        .map_err(|e| format!("drain sampler: {e}"))?;
    let ((continuous, _), ((burst, _), burst_done_s)) = rt.block_on(async {
        tokio::join!(driver::run(continuous), async {
            let out = driver::run(burst).await;
            (out, start.elapsed().as_secs_f64())
        })
    });
    let (samples, failures) = sampler
        .join()
        .map_err(|_| "drain sampler panicked".to_owned())?;
    let full = capacity::saturated(&[&continuous.errors, &burst.errors], spec.log);
    let saturated = full.is_some() || failures.iter().any(|e| e.contains("capacity 503"));
    let mut report = Report {
        pressure: spec.pressure,
        continuous_rate: RATE,
        burst_concurrency: concurrency,
        burst_done_s,
        continuous: continuous.into(),
        burst: burst.into(),
        samples,
        failures,
        saturated,
        require_plane: spec.require_plane,
    };
    if let Some(why) = full {
        report.failures.push(why);
    }
    report.failures.extend(judge(&report));
    Ok(report)
}

fn judge(r: &Report) -> Vec<String> {
    let mut failures = Vec::new();
    let end = r.duration();
    let burst_end = end - (END - BURST_END);
    if r.saturated {
        failures.push("a gateway capacity refusal is never a drain success".into());
    }
    for (name, traffic) in [("continuous", &r.continuous), ("burst", &r.burst)] {
        if traffic.errors.values().any(|&n| n > 0)
            || traffic.body_miss > 0
            || traffic.body_total == 0
        {
            failures.push(format!(
                "{name} traffic failed or checked no response bodies"
            ));
        }
        let seconds = if name == "continuous" {
            end
        } else {
            burst_end - STEADY
        };
        if traffic.windows_rps.len() != seconds as usize || traffic.windows_rps.contains(&0) {
            failures.push(format!("{name} traffic stopped making progress"));
        }
    }
    if r.continuous.ok < 4_950 || r.burst.ok < 1_000 {
        failures.push("insufficient accepted traffic to prove drain under load".into());
    }
    if r.burst_done_s < burst_end as f64 || r.burst_done_s > burst_end as f64 + 2.0 {
        failures.push("burst requests did not complete within two seconds of the burst end".into());
    }
    if r.samples.len() != (end + 1) as usize {
        failures.push("missing audit drain samples".into());
        return failures;
    }
    for (second, sample) in r.samples.iter().enumerate() {
        let s = &sample.snapshot;
        if sample.elapsed_s < second as f64 || sample.elapsed_s > second as f64 + 1.5 {
            failures.push(format!("audit sample {second} was not observed on time"));
        }
        if !s.durable
            || s.dropped != 0
            || s.commit_errors != 0
            || s.plane_writer_active > 1
            || s.plane_store_active > s.plane_writer_active
        {
            failures.push(format!(
                "audit sample {second} lacks clean journal evidence"
            ));
        }
    }
    for pair in r.samples.windows(2) {
        let (a, b) = (&pair[0].snapshot, &pair[1].snapshot);
        if b.committed < a.committed
            || b.committed_requests < a.committed_requests
            || b.staged < a.staged
            || b.batches < a.batches
            || b.plane_committed < a.plane_committed
        {
            failures.push("audit progress counters regressed".into());
        }
    }
    for from in (0..end).step_by(5) {
        let to = (from + 5).min(end);
        let (a, b) = (
            &r.samples[from as usize].snapshot,
            &r.samples[to as usize].snapshot,
        );
        if b.committed <= a.committed
            || b.batches <= a.batches
            || (r.require_plane && b.plane_committed <= a.plane_committed)
        {
            failures.push(format!(
                "audit evidence did not commit during seconds {from}..{to}"
            ));
        }
    }
    if r.pressure {
        pressure_failures(r, &mut failures);
    }
    // Intake is Units and plane includes unused reservations: neither is added to
    // a journal-position watermark. staged includes frames taken by the writer.
    let burst_end = r
        .samples
        .iter()
        .find(|s| s.elapsed_s >= r.burst_done_s.max(burst_end as f64));
    let last = &r.samples[end as usize].snapshot;
    if let Some(sample) = burst_end {
        let watermark = sample.snapshot.staged.max(sample.snapshot.committed);
        if last.committed < watermark {
            failures.push("journal did not catch up to the end-of-burst staged watermark".into());
        }
    } else {
        failures.push("no end-of-burst watermark".into());
    }
    if r.samples
        .iter()
        .rev()
        .take(5)
        .any(|s| s.snapshot.queued() > NEAR_EMPTY)
    {
        failures.push("audit queues did not return near zero during continuing traffic".into());
    }
    failures
}

fn pressure_failures(r: &Report, failures: &mut Vec<String>) {
    // "windows_rps" is keyed by scheduled arrival. A client that completed
    // late can fill those buckets even when the writer was stalled.
    let accepted = PRESSURE_RATE * PRESSURE_SECONDS;
    if r.require_plane
        || r.burst_concurrency != CONNECTIONS
        || r.burst.ok != accepted
        || r.burst.body_total != accepted
        || r.continuous.ok != 100 * r.duration()
        || r.continuous.body_total != r.continuous.ok
        || r.burst.completed_rps.len() != PRESSURE_SECONDS as usize
        || r.burst.completed_rps[2..62].iter().any(|&n| n < MIN_RPS)
        || r.continuous.completed_rps.len() != r.duration() as usize
        || r.continuous.completed_rps.contains(&0)
    {
        failures
            .push("pressure needs 60 consecutive seconds of 75000 completed responses/s".into());
    }
    let commits = |i: usize| r.samples[i].snapshot.committed_requests;
    // Stamps and other journal metadata cannot replace successful requests.
    // Never count catch-up during recovery toward the measured minute.
    if commits(77).saturating_sub(commits(17)) < 60 * MIN_RPS
        || (17..77)
            .step_by(5)
            .any(|i| commits(i + 5).saturating_sub(commits(i)) < 5 * MIN_RPS)
        || commits(r.duration() as usize).saturating_sub(commits(0)) < accepted
    {
        failures.push("request journal commits did not sustain 75000/s".into());
    }
}

#[cfg(test)]
#[path = "drain_tests.rs"]
mod tests;
