// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `core-bytes` job: a DOWN-ONLY ratchet on the size in bytes of the core-only (no linked
//! plugins) release binary (CORE-SIZE-PLAN). Baseline: `ci/size/core-bytes.tsv`, rows
//! `<target-triple>\t<profile>\t<bytes>`.
//!
//! Usage: `core-bytes <binary> --target <triple> --profile <profile>`.

use std::path::Path;

use super::Outcome;

const BASELINE: &str = "ci/size/core-bytes.tsv";

/// The baseline rows `(target, profile, bytes)`; `#` lines and blank lines are comments.
pub(crate) fn parse_rows(text: &str) -> Result<Vec<(String, String, u64)>, String> {
    let mut rows = Vec::new();
    for line in text
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
    {
        let fields: Vec<&str> = line.split('\t').collect();
        let [target, profile, bytes] = fields[..] else {
            return Err(format!(
                "{BASELINE}: row `{line}` is not `<target>\\t<profile>\\t<bytes>`"
            ));
        };
        let bytes = bytes
            .trim()
            .parse::<u64>()
            .map_err(|error| format!("{BASELINE}: row `{line}`: {error}"))?;
        rows.push((target.to_owned(), profile.to_owned(), bytes));
    }
    Ok(rows)
}

/// `(findings, warnings)` for a measured size against the baseline text.
pub(crate) fn check(
    baseline: &str,
    target: &str,
    profile: &str,
    bytes: u64,
) -> Result<(Vec<String>, Vec<String>), String> {
    let rows = parse_rows(baseline)?;
    let Some((_, _, base)) = rows.iter().find(|row| row.0 == target && row.1 == profile) else {
        return Err(format!(
            "{BASELINE}: no row for target `{target}` profile `{profile}`"
        ));
    };
    let base = *base;
    let (mut findings, mut warnings) = (Vec::new(), Vec::new());
    if bytes > base {
        findings.push(format!(
            "core-bytes: {target} {profile}: baseline {base}, now {bytes} (+{}): a ratchet only goes down: delete code or justify the size in pm/designs/CORE-SIZE-PLAN.md",
            bytes - base
        ));
    } else if bytes < base {
        warnings.push(format!(
            "lower {BASELINE} to {bytes} ({target} {profile}, was {base})"
        ));
    }
    Ok((findings, warnings))
}

/// `core-bytes <binary> --target <triple> --profile <profile>`.
pub(crate) fn core_bytes(root: &Path, args: &[String]) -> Outcome {
    let usage = "usage: core-bytes <core-only-binary> --target <triple> --profile <profile>";
    let (mut binary, mut target, mut profile) = (None, None, None);
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--target" => target = iter.next(),
            "--profile" => profile = iter.next(),
            _ if binary.is_none() && !arg.starts_with("--") => binary = Some(arg),
            _ => return Err(format!("unexpected argument `{arg}`; {usage}")),
        }
    }
    let (Some(binary), Some(target), Some(profile)) = (binary, target, profile) else {
        return Err(usage.to_owned());
    };
    let bytes = std::fs::metadata(binary)
        .map_err(|error| format!("{binary}: {error}"))?
        .len();
    let text = std::fs::read_to_string(root.join(BASELINE))
        .map_err(|error| format!("{BASELINE}: {error}"))?;
    let (findings, warnings) = check(&text, target, profile, bytes)?;
    for warning in &warnings {
        println!("core-bytes: {warning}");
    }
    println!("core-bytes: {target} {profile}: {bytes} bytes");
    Ok(findings)
}
