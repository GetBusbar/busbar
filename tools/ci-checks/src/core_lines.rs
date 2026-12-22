// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `core-lines` job: a DOWN-ONLY ratchet on product code lines per shipped core crate
//! (CORE-SIZE-PLAN). Baseline: `ci/size/core-lines.tsv`.
//!
//! The counter is count2.sh's rule: only `*.rs` under `crates/<crate>/src`; no `tests/` (or
//! `target`, `benches`, `examples`) directory, no `tests.rs`, `*_tests.rs`, `*_test.rs`, `build.rs`;
//! no blank line and no line starting `//`; and each `#[cfg(test)]` ITEM is skipped (the attribute,
//! any attribute after it, then exactly that item, field, variant or statement: brackets are matched
//! outside comments and literals, and product code after it on its last line still counts that line).
//! A crate or the total above its baseline fails; below it prints a line to lower it.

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

const CFG_TEST: &str = "#[cfg(test)]";
/// The words that start an item or a `let`: a `,` never ends one (its `where` clause or generics may hold some).
const ITEM_WORDS: [&str; 15] = [
    "fn",
    "mod",
    "struct",
    "enum",
    "impl",
    "trait",
    "type",
    "const",
    "static",
    "use",
    "extern",
    "unsafe",
    "async",
    "let",
    "macro_rules",
];

/// Product lines of one file's text.
pub(crate) fn count_lines(text: &str) -> usize {
    let (mut counted, mut rest) = (0, text);
    while !rest.is_empty() {
        let end = rest.find('\n').map_or(rest.len(), |at| at + 1);
        let head = rest[..end].trim_start();
        if head.starts_with(CFG_TEST) {
            let item = &rest[end - head.len() + CFG_TEST.len()..];
            rest = &item[item_end(item)..];
            continue;
        }
        if !head.is_empty() && !head.starts_with("//") {
            counted += 1;
        }
        rest = &rest[end..];
    }
    counted
}

/// Where the item, field, variant, arm or statement `text` starts with ends: after its depth-0 `;`, its closing
/// brace, or (not an item) its depth-0 `,`; before the closer of what encloses it.
fn item_end(text: &str) -> usize {
    let (mut at, mut depth, mut angle, mut first) = (0, 0_usize, 0_usize, "");
    let in_word = |c: char| c.is_alphanumeric() || c == '_';
    while let Some(c) = text[at..].chars().next() {
        let rest = &text[at..];
        let opaque = opaque_len(rest);
        if opaque > 0 {
            at += opaque;
            continue;
        }
        if in_word(c) {
            let word = &rest[..rest.find(|c| !in_word(c)).unwrap_or(rest.len())];
            if depth == 0 && first.is_empty() && word != "pub" {
                first = word;
            }
            at += word.len();
            continue;
        }
        let before = &text[..at];
        at += c.len_utf8();
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' if depth == 0 => return before.len(),
            ')' | ']' | '}' => {
                depth -= 1;
                // A `let`, `use`, `static` or `type` runs to its `;`; any other brace may still be mid-expression.
                if c == '}' && depth == 0 && !matches!(first, "let" | "use" | "static" | "type") {
                    let tail = text[at..].trim_start_matches([' ', '\t']);
                    if tail.starts_with([';', ',']) {
                        return text.len() - tail.len() + 1;
                    }
                    let goes_on = tail.starts_with(['{', '.', '?', '-', '=', '|', '>'])
                        || tail.starts_with("else")
                        || tail.starts_with("if ");
                    if !goes_on {
                        return at;
                    }
                }
            }
            ';' if depth == 0 => return at,
            ',' if depth == 0 && angle == 0 && !ITEM_WORDS.contains(&first) => return at,
            // A generic list's `<` follows its name or `::`; a comparison's follows a space.
            '<' if depth == 0 && before.ends_with(|c| in_word(c) || c == ':') => angle += 1,
            '>' if depth == 0 && !before.ends_with(['-', '=']) => angle = angle.saturating_sub(1),
            _ => {}
        }
    }
    text.len()
}

/// The length of the comment, string or char literal `text` starts with, or 0 (a lifetime is none of them).
fn opaque_len(text: &str) -> usize {
    if text.starts_with("//") {
        return text.find('\n').unwrap_or(text.len());
    }
    if text.starts_with("/*") {
        let (mut at, mut depth) = (0, 0_usize);
        while let Some(c) = text[at..].chars().next() {
            if text[at..].starts_with("/*") {
                depth += 1;
                at += 2;
            } else if text[at..].starts_with("*/") {
                depth -= 1;
                at += 2;
                if depth == 0 {
                    return at;
                }
            } else {
                at += c.len_utf8();
            }
        }
        return text.len();
    }
    let body = text.trim_start_matches(['b', 'c', 'r']);
    let prefix = text.len() - body.len();
    let raw = text[..prefix].contains('r');
    let hashes = body.len() - body.trim_start_matches('#').len();
    if raw && body[hashes..].starts_with('"') {
        let (open, close) = (prefix + hashes + 1, format!("\"{}", "#".repeat(hashes)));
        return text[open..]
            .find(&close)
            .map_or(text.len(), |end| open + end + close.len());
    }
    if body.starts_with('"') {
        return prefix + quoted_len(body, '"');
    }
    let mut inner = body.chars().skip(1);
    let (first, second) = (inner.next(), inner.next());
    if body.starts_with('\'') && (first == Some('\\') || second == Some('\'')) {
        return prefix + quoted_len(body, '\'');
    }
    0
}

/// The length of the literal `text` starts with, through its unescaped closing `quote`.
fn quoted_len(text: &str, quote: char) -> usize {
    let mut escaped = false;
    for (at, c) in text.char_indices().skip(1) {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == quote {
            return at + 1;
        }
    }
    text.len()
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
