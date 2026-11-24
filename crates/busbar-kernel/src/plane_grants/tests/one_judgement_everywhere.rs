// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ONE JUDGEMENT AT APPROVE, EVERY PLANE (ARCH-DECISIONS 7; GRANT-SCOPE rule 7): every place core
//! asks whether a key reaches an item answers exactly what [`Grants::permits`] answers for that
//! key and item. Deny by default: a list is those items, `["*"]` alone is every item of its kind,
//! `[]` or absent is none, a key with no `allowed_` member reaches nothing, and an admin
//! credential holds no data-plane grant. The kind `yaks` is a stub root term's: core names none.
//! The pool kind is judged too, because core's own pool table asks it by name.

use std::path::{Path, PathBuf};

use busbar_contract::records::{AdminGrant, ScopeRef, VirtualKey};

use super::grant::{approves, entitles, Grants, ALL_ITEMS};
use crate::trust::validate::{validate_visibility, Grant};

/// A stub plane's root term, used as its scope kind.
const YAKS: &str = "yaks";
/// Another stub plane's kind: a grant of it is no grant of `yaks`.
const ZEDS: &str = "zeds";
/// The kind core's own member set table is granted under in these tests: the stub fallback
/// plane's (root term `pools`, granted as `allowed_pools`).
const POOL: &str = "pool";

const NOW: u64 = 1_800_000_000;

/// The items every row is asked about: one the listed key names, one nobody names.
const ITEMS: [&str; 2] = ["a", "b"];

fn scope(kind: &str, value: &str) -> ScopeRef {
    ScopeRef {
        kind: kind.to_owned(),
        value: value.to_owned(),
    }
}

fn key(allowed_scopes: Option<Vec<ScopeRef>>) -> VirtualKey {
    VirtualKey {
        id: "vk_table".to_owned(),
        enabled: true,
        allowed_scopes,
        ..VirtualKey::default()
    }
}

/// The table, for `kind`: each row's label, its key, and what it must reach of `a` and `b`.
fn table(kind: &str) -> Vec<(&'static str, VirtualKey, [bool; 2])> {
    let mut admin = key(Some(vec![scope(kind, "a")]));
    admin.admin = Some(AdminGrant {
        scope: "full".to_owned(),
        verbs: Vec::new(),
    });
    vec![
        ("no allowed_ member at all", key(None), [false, false]),
        (
            "the kind listed",
            key(Some(vec![scope(kind, "a")])),
            [true, false],
        ),
        (
            "the kind's wildcard",
            key(Some(vec![scope(kind, ALL_ITEMS)])),
            [true, true],
        ),
        ("an empty list", key(Some(Vec::new())), [false, false]),
        (
            "another kind only",
            key(Some(vec![scope(ZEDS, "a"), scope(ZEDS, ALL_ITEMS)])),
            [false, false],
        ),
        (
            "a malformed list (the wildcard beside a name)",
            key(Some(vec![scope(kind, ALL_ITEMS), scope(kind, "a")])),
            [false, false],
        ),
        ("an admin key", admin, [false, false]),
    ]
}

/// For every row of the table and every item, the ENTITLE answer, the admission walk's and the
/// catalog filter's judgement and the trust check each equal `permits`, and `permits` is the rule.
#[test]
fn every_judge_answers_as_permits_for_a_plane_kind() {
    for (row, key, want) in table(YAKS) {
        for (item, want) in ITEMS.into_iter().zip(want) {
            let permits = Grants::of(&key).permits(YAKS, item);
            assert_eq!(permits, want, "{row}: permits {YAKS}:{item}");
            assert_eq!(
                entitles(&key, &format!("{YAKS}:{item}"), |kind| kind == YAKS),
                permits,
                "{row}: ENTITLE {YAKS}:{item}"
            );
            assert_eq!(
                approves(&key, Some(YAKS), item),
                permits,
                "{row}: the walk and the catalog filter, {YAKS}:{item}"
            );
            assert_eq!(
                validate_visibility(
                    Some(&key),
                    NOW,
                    &[Grant::Scope {
                        kind: YAKS,
                        name: item,
                    }],
                )
                .is_ok(),
                permits,
                "{row}: the trust check, {YAKS}:{item}"
            );
        }
    }
}

/// The same table over core's own pool kind: the pool check governance answers equals `permits`.
#[test]
fn the_pool_check_answers_as_permits() {
    // Core's table is the plane's whose root term is `pools` and kind is `pool`.
    crate::test_hooks::member_sets::declare_grant("pools", &[POOL]);
    for (row, key, want) in table(POOL) {
        for (item, want) in ITEMS.into_iter().zip(want) {
            let permits = Grants::of(&key).permits(POOL, item);
            assert_eq!(permits, want, "{row}: permits {POOL}:{item}");
            assert_eq!(
                crate::governance::set_allowed(&key, item),
                permits,
                "{row}: governance's pool check, {POOL}:{item}"
            );
            assert_eq!(
                validate_visibility(
                    Some(&key),
                    NOW,
                    &[Grant::Scope {
                        kind: POOL,
                        name: item,
                    }],
                )
                .is_ok(),
                permits,
                "{row}: the trust check, {POOL}:{item}"
            );
        }
    }
}

/// The raw lookup's name, assembled so this file holds no call of the form it scans for.
const RAW_CALL: &str = concat!(".scope_", "allowed(");

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        .map(|entry| entry.expect("directory entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// A test source: under a `tests` directory, or a `tests.rs` / `*_tests.rs` file.
fn is_test_source(path: &Path) -> bool {
    path.components().any(|part| part.as_os_str() == "tests")
        || path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name == "tests.rs" || name.ends_with("_tests.rs"))
}

/// The source with every `//` comment removed, line structure kept.
fn strip_line_comments(source: &str) -> String {
    source
        .lines()
        .map(|line| line.find("//").map_or(line, |at| &line[..at]))
        .collect::<Vec<_>>()
        .join("\n")
}

/// How many arguments the call whose argument list opens at `open` (just past its `(`) takes.
/// The raw lookup takes two (`kind, value`); a selection's own check takes one key.
fn argument_count(source: &str, open: usize) -> usize {
    let (mut depth, mut commas, mut any) = (0usize, 0usize, false);
    for c in source[open..].chars() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' if depth == 0 => break,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => commas += 1,
            c if !c.is_whitespace() => any = true,
            _ => {}
        }
    }
    if any {
        commas + 1
    } else {
        0
    }
}

/// No production source in `crates/` asks the raw lookup `VirtualKey::scope_allowed(kind, value)`
/// outside the contract that defines it and the one judgement that is built over the same list.
#[test]
fn no_site_asks_the_raw_lookup() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the crates directory")
        .to_path_buf();
    let mut files = Vec::new();
    rust_files(&crates, &mut files);
    assert!(!files.is_empty(), "no sources under {}", crates.display());
    let contract = crates.join("busbar-contract");
    let judgement = crates.join("busbar-kernel/src/plane_grants/grant.rs");
    let mut violations = Vec::new();
    for file in &files {
        let relative = file.strip_prefix(&crates).unwrap_or(file);
        if file.starts_with(&contract)
            || *file == judgement
            || relative
                .components()
                .any(|part| part.as_os_str() == "target")
            || is_test_source(relative)
        {
            continue;
        }
        let raw = std::fs::read_to_string(file)
            .unwrap_or_else(|e| panic!("read {}: {e}", file.display()));
        let source = strip_line_comments(&raw);
        let mut from = 0;
        while let Some(at) = source[from..].find(RAW_CALL) {
            let open = from + at + RAW_CALL.len();
            if argument_count(&source, open) == 2 {
                let line = source[..open].lines().count();
                violations.push(format!("{}:{line}", relative.display()));
            }
            from = open;
        }
    }
    assert!(
        violations.is_empty(),
        "these sites judge a grant by the raw lookup instead of Grants::permits: {violations:?}"
    );
}
