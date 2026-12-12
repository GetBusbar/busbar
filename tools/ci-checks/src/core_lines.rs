// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `core-lines` job: a DOWN-ONLY ratchet on product code lines per shipped core crate
//! (CORE-SIZE-PLAN). Baseline: `ci/size/core-lines.tsv`.
//!
//! The counter is count2.sh's rule: only `*.rs` under `crates/<crate>/src`; no `tests/` (or
//! `target`, `benches`, `examples`) directory, no `tests.rs`, `*_tests.rs`, `*_test.rs`, `build.rs`;
//! no blank line and no line starting `//`; and each `#[cfg(test)]` ITEM is skipped (the attribute,
//! any attribute lines after it, then the brace-matched item, or up to a line ending in `;` when no
//! brace opens). A crate or the total above its baseline fails; below it prints a line to lower it.

use std::collections::BTreeMap;
use std::path::Path;

use super::{sorted_entries, Outcome};

/// Crates under `crates/` that are not shipped.
/// busbar-plugin-conformance (RUNNER) ships as a test runner, never in the engine binary.
const NOT_SHIPPED: [&str; 3] = [
    "busbar-plugin-test",
    "busbar-plugin-bench",
    "busbar-plugin-conformance",
];
const BASELINE: &str = "ci/size/core-lines.tsv";
const TOTAL: &str = "total";
const HOW: &str =
    "a ratchet only goes down: delete code or justify the line in pm/designs/CORE-SIZE-PLAN.md";

/// Product lines of one file's text.
pub(crate) fn count_lines(text: &str) -> usize {
    let mut counted = 0;
    let mut skipping = false;
    let mut depth: i64 = 0;
    let mut opened = false;
    for line in text.lines() {
        let head = line.trim_start();
        if !skipping && head.starts_with("#[cfg(test)]") {
            skipping = true;
            depth = 0;
            opened = false;
            continue;
        }
        if skipping {
            if head.starts_with("#[") {
                continue;
            }
            let code = line.split("//").next().unwrap_or("");
            let open = code.matches('{').count();
            let close = code.matches('}').count();
            depth += i64::try_from(open).unwrap_or(0) - i64::try_from(close).unwrap_or(0);
            if open > 0 {
                opened = true;
            }
            if (opened && depth <= 0) || (!opened && code.trim_end().ends_with(';')) {
                skipping = false;
            }
            continue;
        }
        if head.is_empty() || head.starts_with("//") {
            continue;
        }
        counted += 1;
    }
    counted
}

/// Whether a file, given by its `/`-separated path under a crate's `src`, is counted.
pub(crate) fn counted_path(rel: &str) -> bool {
    let mut parts: Vec<&str> = rel.split('/').collect();
    let Some(file) = parts.pop() else {
        return false;
    };
    if parts
        .iter()
        .any(|dir| matches!(*dir, "tests" | "target" | "benches" | "examples"))
    {
        return false;
    }
    file.ends_with(".rs")
        && file != "tests.rs"
        && file != "build.rs"
        && !file.ends_with("_tests.rs")
        && !file.ends_with("_test.rs")
}

/// The baseline rows, `<crate>\t<lines>`; `#` lines and blank lines are comments.
pub(crate) fn parse_baseline(text: &str) -> Result<BTreeMap<String, usize>, String> {
    let mut rows = BTreeMap::new();
    for line in text
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
    {
        let (name, lines) = line
            .split_once('\t')
            .ok_or_else(|| format!("{BASELINE}: row `{line}` is not `<crate>\\t<lines>`"))?;
        let lines = lines
            .trim()
            .parse::<usize>()
            .map_err(|error| format!("{BASELINE}: row `{line}`: {error}"))?;
        rows.insert(name.to_owned(), lines);
    }
    Ok(rows)
}

/// Findings (total above baseline, or a crate not in it) and warnings (a crate above or below its
/// informational row, a row whose crate is gone).
pub(crate) fn compare(
    baseline: &BTreeMap<String, usize>,
    now: &BTreeMap<String, usize>,
) -> (Vec<String>, Vec<String>) {
    let mut findings = Vec::new();
    let mut warnings = Vec::new();
    for (name, &lines) in now {
        match baseline.get(name) {
            None => findings.push(format!(
                "core-lines: `{name}` ({lines} lines) is not in {BASELINE}: a new core crate fails until it is justified in pm/designs/CORE-SIZE-PLAN.md and added"
            )),
            Some(&base) if name == TOTAL && lines > base => findings.push(format!(
                "core-lines: `{name}`: baseline {base}, now {lines} (+{}): {HOW}",
                lines - base
            )),
            Some(&base) if lines > base => warnings.push(format!(
                "`{name}` is above its informational row ({base} -> {lines}); only the total gates"
            )),
            Some(&base) if lines < base => {
                warnings.push(format!("lower {BASELINE} to {lines} (`{name}`, was {base})"));
            }
            Some(_) => {}
        }
    }
    for name in baseline.keys().filter(|name| !now.contains_key(*name)) {
        warnings.push(format!("drop row {name} from {BASELINE}"));
    }
    (findings, warnings)
}

fn count_dir(dir: &Path, rel: &str, total: &mut usize) -> Result<(), String> {
    for path in sorted_entries(dir)? {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let rel = if rel.is_empty() {
            name
        } else {
            format!("{rel}/{name}")
        };
        if path.is_dir() {
            if counted_path(&format!("{rel}/x.rs")) {
                count_dir(&path, &rel, total)?;
            }
        } else if counted_path(&rel) {
            let text = std::fs::read_to_string(&path)
                .map_err(|error| format!("{}: {error}", path.display()))?;
            *total += count_lines(&text);
        }
    }
    Ok(())
}

/// The per-crate counts of the tree, with a `total` row.
pub(crate) fn count_tree(root: &Path) -> Result<BTreeMap<String, usize>, String> {
    let mut counts = BTreeMap::new();
    let mut total = 0;
    for dir in sorted_entries(&root.join("crates"))? {
        let name = dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let src = dir.join("src");
        if NOT_SHIPPED.contains(&name.as_str())
            || !src.is_dir()
            || !dir.join("Cargo.toml").is_file()
        {
            continue;
        }
        let mut lines = 0;
        count_dir(&src, "", &mut lines)?;
        total += lines;
        counts.insert(name, lines);
    }
    counts.insert(TOTAL.to_owned(), total);
    Ok(counts)
}

pub(crate) fn core_lines(root: &Path) -> Outcome {
    let text = std::fs::read_to_string(root.join(BASELINE))
        .map_err(|error| format!("{BASELINE}: {error}"))?;
    let baseline = parse_baseline(&text)?;
    let now = count_tree(root)?;
    let (findings, warnings) = compare(&baseline, &now);
    for warning in &warnings {
        println!("core-lines: {warning}");
    }
    println!(
        "core-lines: total {} (baseline {})",
        now[TOTAL],
        baseline.get(TOTAL).copied().unwrap_or(0)
    );
    Ok(findings)
}
