// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `record-op-source` (DES-264 §4.1): every `busbar.recordop1` receipt identity reaching a
//! receipt-writing entry point is a held class-M op minted by `RecordOps`, or the class-D op of
//! `principal_transition::operation`. The types carry the guarantee (`Op` is built only from a
//! `HeldOp` or a `DerivedOp`); this rule refuses the ways around them in production code:
//! - a `DerivedOp` or `Op::Derived` built anywhere but those two owners;
//! - a scoped request's `op` (field or assignment) built from raw bytes: `door::op_id()`, an
//!   `OpId(..)`/`OpId::from_parts`, an attempt id's `.operation`, or a digest slice.

use std::path::Path;

use super::{rel, rust_files, Outcome};

/// The only production files that may build a class-D identity.
const OWNERS: [&str; 2] = [
    "crates/busbar-kernel/src/persistence/record_ops.rs",
    "crates/busbar-kernel/src/off_path/governance/principal_transition.rs",
];

/// Constructions of a class-D identity.
const DERIVED: [&str; 2] = ["DerivedOp::principal_transition(", "Op::Derived("];

/// Raw byte sources an op must never be built from.
const RAW: [&str; 6] = [
    "door::op_id(",
    "OpId(",
    "OpId::from_parts(",
    "digest[",
    "next_id()",
    ".operation",
];

/// Markers of a file that hands a request to a receipt-writing entry point.
const ENTRY_POINTS: [&str; 4] = [
    "conditional_native",
    ".conditional(",
    "prepare_delete_exact",
    "scoped::",
];

/// Whether a repo-relative path is test code, which the rule does not cover.
fn test_path(path: &str) -> bool {
    path.contains("/tests/")
        || path.ends_with("_tests.rs")
        || path.ends_with("/tests.rs")
        || path.ends_with("/test_backend.rs")
        || path.contains("/store_kit")
}

fn ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// What follows the `:` of an `op` field, or the `=` of a `.op` assignment, when the `op` at `at` is one.
fn op_value(text: &str, at: usize) -> Option<&str> {
    let before = text[..at].chars().next_back();
    let after = text[at + "op".len()..].trim_start();
    let (value, not) = match before {
        Some('.') => (after.strip_prefix('=')?, '='),
        Some(c) if ident(c) => return None,
        _ => (after.strip_prefix(':')?, ':'),
    };
    (!value.starts_with(not)).then(|| initialiser(value))
}

/// `rest` up to the end of the expression it starts with: the first `,`, `;` or unopened closing bracket.
fn initialiser(rest: &str) -> &str {
    let mut depth = 0usize;
    for (at, c) in rest.char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' if depth > 0 => depth -= 1,
            ')' | ']' | '}' | ',' | ';' if depth == 0 => return &rest[..at],
            _ => {}
        }
    }
    rest
}

/// The raw byte source `value` names, if any, however it is wrapped over lines.
fn raw_source(value: &str) -> Option<&'static str> {
    let value: String = value.split_whitespace().collect();
    RAW.into_iter().find(|raw| {
        value.match_indices(*raw).any(|(at, _)| {
            // `.operation` is a whole name: `.operation_id` is another field.
            !raw.ends_with(ident) || !value[at + raw.len()..].starts_with(ident)
        })
    })
}

/// The findings for one production file's text.
pub(crate) fn findings(path: &str, text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let owner = OWNERS.contains(&path);
    // The raw-op rule covers files that reach a receipt entry point (other `op` fields, such as
    // a logical1 debt row's, are not receipt identities).
    let reaches = ENTRY_POINTS.iter().any(|entry| text.contains(entry));
    for (index, line) in text.lines().enumerate() {
        let code = line.trim_start();
        if code.starts_with("//") {
            continue;
        }
        if !owner {
            for site in DERIVED {
                if code.contains(site) {
                    out.push(format!(
                        "{path}:{}: `{site}` outside principal_transition::operation (DES-264 §4.1)",
                        index + 1
                    ));
                }
            }
        }
    }
    if !reaches {
        return out;
    }
    // The same text with its comment lines blanked: an op's value may span lines.
    let code: Vec<&str> = text
        .lines()
        .map(|line| {
            if line.trim_start().starts_with("//") {
                ""
            } else {
                line
            }
        })
        .collect();
    let code = code.join("\n");
    for (at, _) in code.match_indices("op") {
        if let Some(raw) = op_value(&code, at).and_then(raw_source) {
            out.push(format!(
                "{path}:{}: a receipt op built from raw bytes (`{raw}`); mint it with CoreStore::record_op (DES-264 §4.1)",
                code[..at].matches('\n').count() + 1
            ));
        }
    }
    out
}

pub(crate) fn record_op_source(root: &Path) -> Outcome {
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files)?;
    let mut out = Vec::new();
    for file in files {
        let path = rel(root, &file);
        if test_path(&path) {
            continue;
        }
        let text = std::fs::read_to_string(&file).map_err(|e| format!("{path}: {e}"))?;
        out.extend(findings(&path, &text));
    }
    Ok(out)
}
