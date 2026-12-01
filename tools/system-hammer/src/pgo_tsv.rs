// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! The PGO mixed run's load accounting (D9 / owner rule R9; busbar-release PGO-DESIGN v2 §3(2), §3(6)):
//! `--pgo-tsv <dir>` writes the two tables `busbar-release pgo-mix check` gates on, from the run's own results:
//!
//! - `plane-requests.tsv`: `<plane> TAB <answered requests>` over every ok case, by the plane its scenario drives. Every
//!   plane must hold at least 10% of the mix (PLANE_SHARE_MIN_PCT), so no plane is optimised at another's cost.
//! - `slot-runs.tsv`: `<plugin> TAB <scenarios>`, how many scenarios ran with each dynamic plugin loaded (`plugins:`)
//!   and every case ok. Every plugin must be the active slot in at least 2 (SLOT_RUNS_MIN).
//! - `skipped.tsv` and `boots.tsv` ([`write_runs`]): every scenario the run skipped and why, and each boot (scenario,
//!   plugin set, start in the run, spawn-to-ready time, outcome), so the PGO check can judge what the training covered.

use std::collections::BTreeMap;
use std::path::Path;

use crate::run::CaseResult;

/// The row of every scenario that drives no named plane: the request relay through the gateway.
pub const RELAY: &str = "relay";

/// The plane a scenario drives, from its name (core-boundary S2: the plane names are the scenarios' data, never this
/// code's words): a `plane-<name>` scenario drives the plane `<name>`, the admin API scenario none, every other
/// scenario the request relay ([`RELAY`]), whatever plugin it loads.
pub fn plane_of(scenario: &str) -> Option<&str> {
    match scenario.strip_prefix("plane-") {
        Some(plane) => Some(plane),
        None if scenario == "admin-ops" => None,
        None => Some(RELAY),
    }
}

/// Answered requests per plane over the ok cases.
pub fn plane_requests(results: &[CaseResult]) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    for r in results.iter().filter(|r| r.status == "ok") {
        if let Some(plane) = plane_of(&r.scenario) {
            *out.entry(plane.to_owned()).or_insert(0) += r.ok;
        }
    }
    out
}

/// Scenarios each plugin was loaded in, counting a scenario only when every one of its cases was ok.
pub fn slot_runs(ran: &[(Vec<String>, bool)]) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    for (plugins, ok) in ran {
        for p in plugins {
            let n = out.entry(p.clone()).or_insert(0);
            if *ok {
                *n += 1;
            }
        }
    }
    out
}

/// A `<name> TAB <count>` table, sorted by name.
pub fn render(counts: &BTreeMap<String, u64>) -> String {
    let mut s = String::new();
    for (k, v) in counts {
        s.push_str(k);
        s.push('\t');
        s.push_str(&v.to_string());
        s.push('\n');
    }
    s
}

/// Writes both tables into `dir`.
pub fn write(
    dir: &Path,
    results: &[CaseResult],
    ran: &[(Vec<String>, bool)],
) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for (name, table) in [
        ("plane-requests.tsv", render(&plane_requests(results))),
        ("slot-runs.tsv", render(&slot_runs(ran))),
    ] {
        let p = dir.join(name);
        std::fs::write(&p, table).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    Ok(())
}

/// One scenario the run started: its name, the dynamic plugins it loads (`plugins:`) and when it started, in
/// milliseconds since the run began. Its outcome and spawn-to-ready time are read from its results.
pub struct Boot {
    pub scenario: String,
    pub plugins: Vec<String>,
    pub start_ms: u64,
}

/// A note as one TSV cell: its first line, tabs as spaces, `-` when there is none.
fn cell(note: Option<&str>) -> String {
    match note.and_then(|n| n.lines().next()).map(str::trim) {
        Some(line) if !line.is_empty() => line.replace('\t', " "),
        _ => "-".to_owned(),
    }
}

/// `skipped.tsv`: `scenario TAB why`, one row per skipped scenario, after the header row.
pub fn skipped(results: &[CaseResult]) -> String {
    let mut s = String::from("scenario\twhy\n");
    for r in results.iter().filter(|r| r.status == "skipped") {
        s.push_str(&r.scenario);
        s.push('\t');
        s.push_str(&cell(r.note.as_deref()));
        s.push('\n');
    }
    s
}

/// `boots.tsv`: `scenario TAB plugins TAB start_ms TAB boot_ms TAB outcome TAB note`, one row per boot, after the
/// header row. A skipped scenario never booted (it is in skipped.tsv). `plugins` is the comma-joined plugin set
/// (`-`: none); `boot_ms` the spawn-to-ready time (`-`: not measured); `outcome` is `ok` (every case ok),
/// `failed` (booted, a case failed), `boot-failed` (the boot itself failed) or `not-run` (failed before boot or
/// before any case); `note` is the first note of a case that was not ok.
pub fn boots(results: &[CaseResult], boots: &[Boot]) -> String {
    let mut s = String::from("scenario\tplugins\tstart_ms\tboot_ms\toutcome\tnote\n");
    for b in boots {
        let rs: Vec<&CaseResult> = results
            .iter()
            .filter(|r| r.scenario == b.scenario)
            .collect();
        if rs.is_empty() || rs.iter().any(|r| r.status == "skipped") {
            continue;
        }
        let boot_ms = rs.iter().map(|r| r.boot_ms).find(|ms| *ms > 0.0);
        let first_bad = rs.iter().find(|r| r.status != "ok");
        let outcome = match (first_bad, boot_ms) {
            (None, _) => "ok",
            (Some(_), Some(_)) => "failed",
            (Some(r), None) if r.note.as_deref().is_some_and(|n| n.starts_with("boot:")) => {
                "boot-failed"
            }
            (Some(_), None) => "not-run",
        };
        let plugins = if b.plugins.is_empty() {
            "-".to_owned()
        } else {
            b.plugins.join(",")
        };
        let boot_ms = boot_ms.map_or_else(|| "-".to_owned(), |ms| format!("{ms:.0}"));
        let note = cell(first_bad.and_then(|r| r.note.as_deref()));
        let start_ms = b.start_ms.to_string();
        let row: [&str; 6] = [
            b.scenario.as_str(),
            plugins.as_str(),
            start_ms.as_str(),
            boot_ms.as_str(),
            outcome,
            note.as_str(),
        ];
        for (at, field) in row.into_iter().enumerate() {
            if at > 0 {
                s.push('\t');
            }
            s.push_str(field);
        }
        s.push('\n');
    }
    s
}

/// Writes skipped.tsv and boots.tsv into `dir`, beside the two tables of [`write`].
pub fn write_runs(dir: &Path, results: &[CaseResult], booted: &[Boot]) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for (name, table) in [
        ("skipped.tsv", skipped(results)),
        ("boots.tsv", boots(results, booted)),
    ] {
        let p = dir.join(name);
        std::fs::write(&p, table).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    Ok(())
}
