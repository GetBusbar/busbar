// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! The PGO mixed run's load accounting (D9 / owner rule R9; busbar-release PGO-DESIGN v2 §3(2), §3(6)):
//! `--pgo-tsv <dir>` writes the two tables `busbar-release pgo-mix check` gates on, from the run's own results:
//!
//! - `plane-requests.tsv`: `<plane> TAB <answered requests>` over every ok case, by the plane its scenario drives. Every
//!   plane must hold at least 10% of the mix (PLANE_SHARE_MIN_PCT), so no plane is optimised at another's cost.
//! - `slot-runs.tsv`: `<plugin> TAB <scenarios>`, how many scenarios ran with each dynamic plugin loaded (`plugins:`)
//!   and every case ok. Every plugin must be the active slot in at least 2 (SLOT_RUNS_MIN).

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
