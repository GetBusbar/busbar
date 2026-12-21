// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! rc3's architecture guards (pm/designs/RC3-DESIGN.md §3.3), run by busbar-ci's `cv3-guards` job as `corev3-arch`,
//! and `corev3-filter`, the root-suite rows `core-default-corev3` runs against the rc3 binary.
//!
//! `corev3-arch` fails on any of:
//! - **budget**: a crate in `ci/rc3/budgets.tsv` over its row, the crates' total over 60,500 (owner ruling C-43,
//!   adjusted 13 Dec 2026), or the rows themselves summing over 60,500. Counted as `core-lines` counts (`count_lines`),
//!   but stricter: `build.rs` counts, so no code hides in a generator;
//! - **abi-untouched**: on pre-cutover rc3 (`dist/corev3/Cargo.toml`), the diff from base touches
//!   none of `ABI_PATHS`; post-cutover on `dev`, `abi-frozen` holds `crates/busbar-plugin-sdk/abi.frozen`
//!   and its guarded paths frozen without an `Owner-Ruling`;
//! - **unsafe / allow**: an rc3 crate root without `#![forbid(unsafe_code)]`, or any `#[allow(`/`#![allow(`;
//! - **layering**: an rc3 crate depending on a busbar crate its row in `LAYERS` does not name;
//! - **host-side contract**: an rc3 crate naming one of `busbar-contract`'s HOST-SIDE modules (core code);
//! - **plugin rows**: dist/corev3's workspace pins and patches differing from dist/default's.

use std::path::Path;
use std::process::Command;

use super::core_lines::count_lines;
use super::{sorted_entries, Outcome};

const BUDGETS: &str = "ci/rc3/budgets.tsv";
const SCOREBOARD: &str = "ci/rc3/scoreboard.tsv";
/// The owner's ceiling for the whole core (Owner ruling 13 Dec: C-43 adjusted to 60,500 strictly for verified P0
/// security/defaults/correctness fixes; 1.5.5 migrator cut follows in MR 2).
pub(crate) const CEILING: usize = 60_500;

/// The ABI and everything above it that rc3 links unchanged.
const ABI_PATHS: &[&str] = &[
    "crates/busbar-plugin-sdk/",
    "crates/busbar-ffi/",
    "crates/busbar-crypto/",
    "crates/busbar-crypto-backend/",
    "crates/busbar-artifact-verifier/",
    "crates/busbar-seal/",
    "crates/busbar-contract/src/",
    "crates/busbar-contract/Cargo.toml",
    "unsafe.yaml",
    "pins/",
];

/// Each rc3 crate and the busbar crates it may depend on (RC3-DESIGN §1.1 layering).
const LAYERS: [(&str, &[&str]); 5] = [
    (
        "busbar-host",
        &[
            "busbar-plugin-sdk",
            "busbar-crypto",
            "busbar-artifact-verifier",
        ],
    ),
    ("busbar-config", &["busbar-host", "busbar-plugin-sdk"]),
    (
        "busbar-engine",
        &[
            "busbar-host",
            "busbar-config",
            "busbar-plugin-sdk",
            "busbar-crypto",
            "busbar-contract",
        ],
    ),
    (
        "busbar-admin",
        &[
            "busbar-host",
            "busbar-config",
            "busbar-engine",
            "busbar-plugin-sdk",
            "busbar-crypto",
        ],
    ),
    (
        "busbar",
        &[
            "busbar-host",
            "busbar-config",
            "busbar-engine",
            "busbar-admin",
            "busbar-crypto",
            "busbar-artifact-verifier",
        ],
    ),
];

/// busbar-contract's HOST-SIDE modules (its lib.rs header): core code, so rc3 may not use them.
const CONTRACT_HOST_SIDE: [&str; 6] = [
    "auth",
    "auth_calls",
    "conn",
    "host_records",
    "observation",
    "services",
];

/// `<crate>\t<lines>` rows; `#` and blank lines are comments.
pub(crate) fn parse_budgets(text: &str) -> Result<Vec<(String, usize)>, String> {
    let mut rows = Vec::new();
    for line in text
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
    {
        let (name, lines) = line
            .split_once('\t')
            .ok_or_else(|| format!("{BUDGETS}: row `{line}` is not `<crate>\\t<lines>`"))?;
        let lines = lines
            .trim()
            .parse::<usize>()
            .map_err(|e| format!("{BUDGETS}: row `{line}`: {e}"))?;
        rows.push((name.to_owned(), lines));
    }
    Ok(rows)
}

/// Every counted `.rs` file of a crate directory: `src/` and `build.rs`, never tests, benches or examples.
fn crate_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) -> Result<(), String> {
    for path in sorted_entries(dir)? {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if path.is_dir() {
            if !matches!(name.as_str(), "tests" | "target" | "benches" | "examples") {
                crate_files(&path, out)?;
            }
        } else if name.ends_with(".rs")
            && name != "tests.rs"
            && !name.ends_with("_tests.rs")
            && !name.ends_with("_test.rs")
        {
            out.push(path);
        }
    }
    Ok(())
}

/// A crate's counted lines (rc3's rule: `core-lines` plus `build.rs`).
pub(crate) fn crate_lines(dir: &Path) -> Result<usize, String> {
    let mut files = Vec::new();
    crate_files(dir, &mut files)?;
    let mut total = 0;
    for file in files {
        let text =
            std::fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
        total += count_lines(&text);
    }
    Ok(total)
}

fn budget(root: &Path, findings: &mut Vec<String>) -> Result<(), String> {
    let text =
        std::fs::read_to_string(root.join(BUDGETS)).map_err(|e| format!("{BUDGETS}: {e}"))?;
    let rows = parse_budgets(&text)?;
    let ceilings: usize = rows.iter().map(|(_, n)| n).sum();
    if ceilings > CEILING {
        findings.push(format!(
            "corev3-arch: {BUDGETS} rows sum to {ceilings}, over the {CEILING} ceiling: only the owner raises it"
        ));
    }
    let mut total = 0;
    for (name, ceiling) in &rows {
        let dir = root.join("crates").join(name);
        if !dir.is_dir() {
            findings.push(format!(
                "corev3-arch: `{name}` has a budget row but no crate"
            ));
            continue;
        }
        let lines = crate_lines(&dir)?;
        total += lines;
        println!("corev3-arch: {name} {lines}/{ceiling}");
        if lines > *ceiling {
            findings.push(format!(
                "corev3-arch: `{name}` is {lines} lines, over its budget of {ceiling} (+{})",
                lines - ceiling
            ));
        }
    }
    println!("corev3-arch: total {total}/{CEILING}");
    if total > CEILING {
        findings.push(format!(
            "corev3-arch: the rc3 core is {total} lines, over the {CEILING} ceiling"
        ));
    }
    Ok(())
}

/// The diff base: the merge request's (CI), else the merge base with origin/dev.
fn diff_base(root: &Path) -> Result<String, String> {
    if let Ok(base) = std::env::var("CI_MERGE_REQUEST_DIFF_BASE_SHA") {
        if !base.is_empty() {
            return Ok(base);
        }
    }
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["merge-base", "HEAD", "origin/dev"])
        .output()
        .map_err(|e| format!("git merge-base: {e}"))?;
    if out.status.success() {
        return Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned());
    }
    let parent = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "--verify", "HEAD~1"])
        .output()
        .map_err(|e| format!("git rev-parse HEAD~1: {e}"))?;
    if parent.status.success() {
        return Ok(String::from_utf8_lossy(&parent.stdout).trim().to_owned());
    }
    Err("abi-untouched: no diff base (CI_MERGE_REQUEST_DIFF_BASE_SHA unset, no origin/dev)".into())
}

fn has_commit(root: &Path, rev: &str) -> bool {
    Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["cat-file", "-e", &format!("{rev}^{{commit}}")])
        .output()
        .is_ok_and(|o| o.status.success())
}

fn is_shallow(root: &Path) -> bool {
    Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "--is-shallow-repository"])
        .output()
        .ok()
        .is_some_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "true")
}

fn abi_untouched(root: &Path, findings: &mut Vec<String>) -> Result<(), String> {
    let base = match diff_base(root) {
        Ok(b) => b,
        Err(err) => {
            if is_shallow(root) {
                return Ok(());
            }
            return Err(err);
        }
    };
    // A merged-result pipeline's HEAD also carries the target's newer commits: diff the MR head, not HEAD.
    let head = std::env::var("CI_MERGE_REQUEST_SOURCE_BRANCH_SHA")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "HEAD".into());
    if (!has_commit(root, &base) || !has_commit(root, &head)) && is_shallow(root) {
        return Ok(());
    }
    if !root.join("dist/corev3/Cargo.toml").exists() {
        findings.extend(super::abi_frozen::abi_frozen(root, &[base, head])?);
        return Ok(());
    }
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["diff", "--name-only", &base, &head, "--"])
        .output()
        .map_err(|e| format!("git diff: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git diff {base}..{head}: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    for path in String::from_utf8_lossy(&out.stdout).lines() {
        if ABI_PATHS.iter().any(|&p| path.starts_with(p)) {
            findings.push(format!(
                "corev3-arch: `{path}` changed: rc3 links the ABI and everything above it byte-identical"
            ));
        }
    }
    Ok(())
}

/// The `busbar-*` names a manifest's `[dependencies]`, `[dev-dependencies]` and `[build-dependencies]` list.
fn busbar_deps(manifest: &str) -> Vec<String> {
    let mut deps = Vec::new();
    let mut in_deps = false;
    for line in manifest.lines().map(str::trim) {
        if line.starts_with('[') {
            in_deps = line.ends_with("dependencies]");
            continue;
        }
        if let Some((name, _)) = line.split_once('=').filter(|_| in_deps) {
            let name = name.trim();
            if name.starts_with("busbar-") {
                deps.push(name.to_owned());
            }
        }
    }
    deps
}

fn sources(root: &Path, findings: &mut Vec<String>) -> Result<(), String> {
    for (name, allowed) in LAYERS {
        let dir = root.join("crates").join(name);
        if !dir.is_dir() {
            continue;
        }
        let manifest =
            std::fs::read_to_string(dir.join("Cargo.toml")).map_err(|e| format!("{name}: {e}"))?;
        for dep in busbar_deps(&manifest) {
            if !allowed.contains(&dep.as_str()) {
                findings.push(format!(
                    "corev3-arch: `{name}` may not depend on `{dep}` (RC3-DESIGN §1.1 layering)"
                ));
            }
        }
        let lib =
            std::fs::read_to_string(dir.join("src/lib.rs")).map_err(|e| format!("{name}: {e}"))?;
        if !lib.contains("#![forbid(unsafe_code)]") {
            findings.push(format!(
                "corev3-arch: `{name}` src/lib.rs lacks #![forbid(unsafe_code)]"
            ));
        }
        let mut files = Vec::new();
        crate_files(&dir, &mut files)?;
        let tests = dir.join("tests");
        if tests.is_dir() {
            crate_files_all(&tests, &mut files)?;
        }
        for file in files {
            let text =
                std::fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            let rel = file
                .strip_prefix(root)
                .unwrap_or(&file)
                .display()
                .to_string();
            for (n, line) in text.lines().enumerate() {
                let code = line.trim_start();
                if code.starts_with("#[allow(") || code.starts_with("#![allow(") {
                    findings.push(format!(
                        "corev3-arch: {rel}:{}: no #[allow] in the rc3 core",
                        n + 1
                    ));
                }
                for module in CONTRACT_HOST_SIDE {
                    if code.contains(&format!("busbar_contract::{module}::"))
                        || code.contains(&format!("busbar_contract::{module};"))
                    {
                        findings.push(format!(
                            "corev3-arch: {rel}:{}: busbar-contract's HOST-SIDE `{module}` is core code, not reused ABI",
                            n + 1
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Every `.rs` file under `dir`, tests included (for the source scans, not the count).
fn crate_files_all(dir: &Path, out: &mut Vec<std::path::PathBuf>) -> Result<(), String> {
    for path in sorted_entries(dir)? {
        if path.is_dir() {
            crate_files_all(&path, out)?;
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

/// The workspace pins and patches of a dist manifest: from `[workspace.dependencies]` up to its first profile.
fn plugin_rows(manifest: &str) -> Option<&str> {
    let start = manifest.find("\n[workspace.dependencies]")?;
    let end = manifest[start..]
        .find("\n[profile.")
        .map_or(manifest.len(), |e| start + e);
    Some(&manifest[start..end])
}

fn same_plugins(root: &Path, findings: &mut Vec<String>) -> Result<(), String> {
    let read = |p: &str| std::fs::read_to_string(root.join(p)).map_err(|e| format!("{p}: {e}"));
    let default = read("dist/default/Cargo.toml")?;
    let rc3_path = root.join("dist/corev3/Cargo.toml");
    if rc3_path.exists() {
        let rc3 = read("dist/corev3/Cargo.toml")?;
        if plugin_rows(&default).is_none() || plugin_rows(&default) != plugin_rows(&rc3) {
            findings.push(
                "corev3-arch: dist/corev3's [workspace.dependencies] and [patch] rows differ from dist/default's: rc3 links the same plugins".into(),
            );
        }
    } else if plugin_rows(&default).is_none() || !default.contains("[package.metadata.busbar.rc3]")
    {
        findings.push(
            "corev3-arch: dist/default/Cargo.toml must declare [package.metadata.busbar.rc3] and [workspace.dependencies]".into(),
        );
    }
    Ok(())
}

fn raw_alloc(root: &Path, findings: &mut Vec<String>) -> Result<(), String> {
    if !root.join("crates/busbar/src/main.rs").is_file()
        && !root.join("dist/default/src/main.rs").is_file()
    {
        return Ok(());
    }
    findings.extend(super::raw_alloc::raw_global_alloc(root)?);
    Ok(())
}

fn release_opt_level(root: &Path, findings: &mut Vec<String>) -> Result<(), String> {
    if !root.join("Cargo.toml").is_file() || !root.join("dist/default/Cargo.toml").is_file() {
        return Ok(());
    }
    findings.extend(super::release_opt_level::release_opt_level(root)?);
    Ok(())
}

/// Every guard runs; one that cannot run is a finding too, so no guard hides another's findings.
pub(crate) fn corev3_arch(root: &Path) -> Outcome {
    type Guard = fn(&Path, &mut Vec<String>) -> Result<(), String>;
    let mut findings = Vec::new();
    let guards: [Guard; 6] = [
        budget,
        sources,
        same_plugins,
        abi_untouched,
        raw_alloc,
        release_opt_level,
    ];
    for guard in guards {
        if let Err(error) = guard(root, &mut findings) {
            findings.push(format!("corev3-arch: {error}"));
        }
    }
    Ok(findings)
}

/// `corev3-filter [branch]`: prints the nextest filterset of the root-suite rows rc3 must pass so far: one term
/// per `<binary id>\t<test>\t<milestone>` row of `ci/rc3/scoreboard.tsv`, in file order (a test of `*` is the
/// whole binary). The branch is accepted and unused.
pub(crate) fn corev3_filter(root: &Path) -> Result<String, String> {
    let text =
        std::fs::read_to_string(root.join(SCOREBOARD)).map_err(|e| format!("{SCOREBOARD}: {e}"))?;
    let mut terms = Vec::new();
    for line in text
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
    {
        let mut cols = line.split('\t');
        let (Some(binary), Some(test)) = (cols.next(), cols.next()) else {
            return Err(format!(
                "{SCOREBOARD}: row `{line}` is not `<binary id>\\t<test>\\t<milestone>`"
            ));
        };
        // `*`: every test of the binaries the id (a nextest glob) matches: the full-suite measure.
        if test == "*" {
            terms.push(format!("(binary_id({binary}))"));
        } else {
            terms.push(format!("(binary_id({binary}) & (test(={test})))"));
        }
    }
    if terms.is_empty() {
        return Err(format!("{SCOREBOARD}: no rows"));
    }
    Ok(terms.join(" | "))
}
