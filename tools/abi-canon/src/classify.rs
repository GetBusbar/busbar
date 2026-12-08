// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE ABI LOCK's text gate (W-ABI-LOCK v2.1, rule R1): a change of the canonical contract text is classified
//! against a frozen base. A BASE section (`generic`, each kind) is the contract's major: a kind's BASE text is
//! byte-identical for the life of its major, and the generic text only grows, through its existing additive
//! axis, the core minor (`CORE_MINOR`, stamp.rs; released lines `pins/core.pin`). Anything else is a major,
//! which only the owner's `abi-major` approval admits. The `<kind>.added` sections (the revisions) are reported,
//! not judged, until the revision gate is switched on.

use std::path::Path;

use crate::render::Section;

/// What a change of the canonical text is: the enforced findings (each a major or a malformed change), and the
/// report lines (additive changes, and `.added` changes while their gate is in report mode).
#[derive(Debug, Default, PartialEq)]
pub struct Verdict {
    pub findings: Vec<String>,
    pub report: Vec<String>,
}

/// The generic section's core major and minor lines (stamp.rs `CORE`, `CORE_MINOR`, rendered by the generic block).
const CORE: &str = "#define BBC_GENERIC_CORE ";
const MINOR: &str = "#define BBC_GENERIC_CORE_MINOR ";

/// Classifies `head` against `base` (both: every section of the contract, by name).
pub fn classify(base: &[Section], head: &[Section]) -> Verdict {
    let mut verdict = Verdict::default();
    for b in base {
        let Some(h) = head.iter().find(|h| h.name == b.name) else {
            verdict.findings.push(format!(
                "{}: the section is gone (a major: needs the owner's abi-major approval)",
                b.name
            ));
            continue;
        };
        if b.text == h.text {
            continue;
        }
        if b.name.ends_with(".added") {
            added(b, h, &mut verdict);
        } else if b.name == "generic" {
            generic(b, h, &mut verdict);
        } else {
            verdict.findings.push(format!(
                "{}: a BASE section changed (a major: a kind grows only through its .added section, else the owner's \
                 abi-major approval)\n{}",
                b.name,
                crate::diff::diff(&b.text, &h.text)
            ));
        }
    }
    for h in head {
        if !base.iter().any(|b| b.name == h.name) {
            verdict.findings.push(format!(
                "{}: a new section (a new contract is a major: needs the owner's abi-major approval)",
                h.name
            ));
        }
    }
    verdict
}

/// The value of the `#define <prefix>((uint32_t)0x<hex>u)` line of `text`.
fn define(text: &str, prefix: &str) -> Option<u32> {
    let hex = text
        .lines()
        .find_map(|l| l.strip_prefix(prefix))?
        .trim()
        .strip_prefix("((uint32_t)0x")?
        .strip_suffix("u)")?;
    u32::from_str_radix(hex, 16).ok()
}

/// The lines of `text` that `base` has and `text` lacks (as a multiset), the minor line left out.
fn missing<'a>(base: &'a str, text: &str) -> Vec<&'a str> {
    let mut have: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for line in text.lines().filter(|l| !l.starts_with(MINOR)) {
        *have.entry(line).or_default() += 1;
    }
    let mut gone = Vec::new();
    for line in base.lines().filter(|l| !l.starts_with(MINOR)) {
        match have.get_mut(line) {
            Some(n) if *n > 0 => *n -= 1,
            _ => gone.push(line),
        }
    }
    gone
}

/// The generic section: every frozen line stays; it grows only with a higher core minor (core 2.N, released line
/// `pins/core.pin`).
fn generic(b: &Section, h: &Section, verdict: &mut Verdict) {
    let (Some(major), Some(bm), Some(hm)) = (
        define(&b.text, CORE),
        define(&b.text, MINOR),
        define(&h.text, MINOR),
    ) else {
        verdict.findings.push(format!(
            "generic: no readable {} / {} line (a major: needs the owner's abi-major approval)",
            CORE.trim_end(),
            MINOR.trim_end()
        ));
        return;
    };
    let gone = missing(&b.text, &h.text);
    if !gone.is_empty() {
        verdict.findings.push(format!(
            "generic: {} frozen line(s) removed or changed (a major: needs the owner's abi-major approval)\n{}",
            gone.len(),
            gone.iter().map(|l| format!("- {l}\n")).collect::<String>()
        ));
        return;
    }
    if hm < bm {
        verdict.findings.push(format!(
            "generic: the core minor moved down, {major}.{bm} to {major}.{hm} (a released line never goes away)"
        ));
        return;
    }
    let grown = h
        .text
        .lines()
        .count()
        .saturating_sub(b.text.lines().count());
    if grown > 0 && hm == bm {
        verdict.findings.push(format!(
            "generic: {grown} line(s) added at core {major}.{bm}: an addition to the generic contract is core \
             {major}.{} (raise CORE_MINOR in stamp.rs), never {major}.{bm} grown",
            bm + 1
        ));
        return;
    }
    verdict.report.push(format!(
        "generic: additive, generic {major}.{hm} over the frozen {major}.{bm} ({grown} line(s) added)"
    ));
}

/// A `.added` section (a kind's revisions): reported while the revision gate is in report mode.
fn added(b: &Section, h: &Section, verdict: &mut Verdict) {
    let gone = missing(&b.text, &h.text);
    let kept = b.text.lines().count().saturating_sub(gone.len());
    let grown = h.text.lines().count().saturating_sub(kept);
    if gone.is_empty() {
        verdict
            .report
            .push(format!("{}: additive, {grown} line(s) added", b.name));
    } else {
        verdict.report.push(format!(
            "{}: {} closed line(s) removed or changed (report mode; refused once the revision gate is on)\n{}",
            b.name,
            gone.len(),
            gone.iter().map(|l| format!("- {l}\n")).collect::<String>()
        ));
    }
}

/// The sections in a directory of section files (`<name>.h`, as `include/busbar/` and the frozen base hold them),
/// sorted by name.
pub fn sections_in_dir(dir: &Path) -> Result<Vec<Section>, String> {
    let mut out = Vec::new();
    let entries = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for entry in entries {
        let path = entry.map_err(|e| format!("{}: {e}", dir.display()))?.path();
        let Some(name) = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_suffix(".h"))
        else {
            continue;
        };
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        out.push(Section {
            name: name.to_owned(),
            text,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}
