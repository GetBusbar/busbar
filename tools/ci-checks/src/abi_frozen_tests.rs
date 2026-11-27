// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `abi-frozen`: a change to the frozen interface pin, or to any path that guards it, needs the owner's ruling
//! in the commit.

use std::path::{Path, PathBuf};
use std::process::Command;

use super::abi_frozen::{
    abi_frozen, findings, is_ruling, Changed, Commit, Objects, FROZEN, GUARDED,
};

fn blob(sha: &str) -> Option<String> {
    Some(sha.to_owned())
}

/// The guarded objects of one revision with `frozen` at `crates/busbar-plugin-sdk/abi.frozen` and every other path absent.
fn only_frozen(frozen: Option<String>) -> Objects {
    let mut objects = vec![None; GUARDED.len()];
    objects[0] = frozen;
    objects
}

/// Whether `commit` changes the frozen pin.
fn changes_frozen(commit: &Commit) -> bool {
    commit.changed().contains(&FROZEN)
}

#[test]
fn a_commit_changes_the_frozen_pin_only_when_it_differs_from_every_parent() {
    let plain = |frozen, parent| Commit {
        id: "c".into(),
        guarded: only_frozen(frozen),
        parents: vec![only_frozen(parent)],
    };
    assert!(changes_frozen(&plain(blob("b"), blob("a"))), "an edit");
    assert!(changes_frozen(&plain(blob("a"), None)), "an addition");
    assert!(changes_frozen(&plain(None, blob("a"))), "a deletion");
    assert!(!changes_frozen(&plain(blob("a"), blob("a"))), "untouched");
    let root = Commit {
        id: "r".into(),
        guarded: only_frozen(blob("a")),
        parents: Vec::new(),
    };
    assert!(
        changes_frozen(&root),
        "a root commit that has the file adds it"
    );
    let merge = |frozen, ours, theirs| Commit {
        id: "m".into(),
        guarded: only_frozen(frozen),
        parents: vec![only_frozen(ours), only_frozen(theirs)],
    };
    assert!(
        !changes_frozen(&merge(blob("b"), blob("a"), blob("b"))),
        "a merge carrying a side's change in: the side's commit is judged"
    );
    assert!(
        changes_frozen(&merge(blob("c"), blob("a"), blob("b"))),
        "a merge resolving it to what neither side had"
    );
}

/// Z1: a guarded path other than the frozen file is judged only once the interface is frozen (the frozen file
/// is in the commit or a parent); before the freeze the move edits it freely.
#[test]
fn a_guarded_path_is_judged_only_once_the_interface_is_frozen() {
    let kind_rs = GUARDED
        .iter()
        .position(|path| *path == "crates/busbar-plugin-sdk/src/kind.rs")
        .expect("kind.rs is guarded");
    let with = |frozen: Option<String>, kind: &str| {
        let mut objects = only_frozen(frozen);
        objects[kind_rs] = blob(kind);
        objects
    };
    let before = Commit {
        id: "b".into(),
        guarded: with(None, "k2"),
        parents: vec![with(None, "k1")],
    };
    assert!(before.changed().is_empty(), "before the freeze");
    let after = Commit {
        id: "a".into(),
        guarded: with(blob("f"), "k2"),
        parents: vec![with(blob("f"), "k1")],
    };
    assert_eq!(after.changed(), [GUARDED[kind_rs]], "after the freeze");
    let unfreezing = Commit {
        id: "u".into(),
        guarded: with(None, "k2"),
        parents: vec![with(blob("f"), "k1")],
    };
    assert_eq!(
        unfreezing.changed(),
        [FROZEN, GUARDED[kind_rs]],
        "deleting the frozen file is judged with everything it carries"
    );
}

/// Every guarded file is a path of this repository (a rename would leave the guard on nothing); `pins` is
/// the released-lines directory the first qa promotion writes.
#[test]
fn every_guarded_file_is_in_this_tree() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for path in GUARDED {
        if path == "pins" {
            continue;
        }
        assert!(root.join(path).is_file(), "{path} is not in the tree");
    }
    assert_eq!(GUARDED[0], FROZEN, "the frozen file is the freeze marker");
}

#[test]
fn a_change_without_an_owner_ruling_is_a_finding_and_one_with_it_is_not() {
    let change = |id: &str, rulings: Vec<String>| Changed {
        id: id.to_owned(),
        paths: vec![FROZEN],
        rulings,
    };
    let changed = [
        change("aaa", Vec::new()),
        change("bbb", vec!["ONE-INTERFACE-MOVE-THEN-FREEZE".to_owned()]),
        change("ccc", vec![String::new()]),
        change("ddd", vec!["two words".to_owned()]),
    ];
    let found = findings(&changed);
    assert_eq!(found.len(), 3, "{found:?}");
    assert!(
        found[0].starts_with("aaa: changes crates/busbar-plugin-sdk/abi.frozen"),
        "{found:?}"
    );
    assert!(found[1].starts_with("ccc: "), "{found:?}");
    assert!(found[2].starts_with("ddd: "), "{found:?}");
    assert!(is_ruling("INTERFACE-MOVE"));
    assert!(!is_ruling(""));
    assert!(!is_ruling("a b"));
}

/// A scratch repository under the system temp directory, removed first if a previous run left it.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("busbar-abi-frozen-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("crates/busbar-plugin-sdk")).expect("scratch tree");
    git(&dir, &["init", "-q"]);
    dir
}

fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=ci", "-c", "user.email=ci@example.invalid"])
        .args(["-c", "commit.gpgsign=false"])
        .args(args)
        .output()
        .expect("git runs");
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("UTF-8")
}

fn commit(dir: &Path, frozen: Option<&str>, other: &str, message: &str) -> String {
    if let Some(text) = frozen {
        std::fs::write(dir.join("crates/busbar-plugin-sdk/abi.frozen"), text)
            .expect("write the pin");
    }
    std::fs::write(dir.join("other.txt"), other).expect("write a file");
    git(dir, &["add", "-A"]);
    git(dir, &["commit", "-q", "-m", message]);
    git(dir, &["rev-parse", "HEAD"]).trim().to_owned()
}

#[test]
fn the_range_check_names_the_commit_that_moved_the_pin_without_a_ruling() {
    let dir = scratch("range");
    let base = commit(
        &dir,
        Some("pin 1\n"),
        "0",
        "the move\n\nOwner-Ruling: ONE-MOVE",
    );
    let unrelated = commit(&dir, None, "1", "an unrelated change");
    let silent = commit(&dir, Some("pin 2\n"), "2", "moves the pin silently");
    let ruled = commit(
        &dir,
        Some("pin 3\n"),
        "3",
        "an interface change\n\nOwner-Ruling: ABI-CHANGE-7",
    );
    let found = abi_frozen(&dir, &[base.clone(), ruled.clone()]).expect("the check runs");
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].starts_with(&silent), "{found:?}");
    assert!(!found
        .iter()
        .any(|f| f.starts_with(&unrelated) || f.starts_with(&ruled)));
    let all_zero = "0".repeat(40);
    let from_root = abi_frozen(&dir, &[all_zero, ruled]).expect("a new ref judges all");
    assert_eq!(
        from_root.len(),
        1,
        "the root commit carries its ruling: {from_root:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Writes `text` at `path` under `dir`, creating its directories.
fn put(dir: &Path, path: &str, text: &str) {
    let file = dir.join(path);
    std::fs::create_dir_all(file.parent().expect("a parent")).expect("the directories");
    std::fs::write(file, text).expect("write a guarded file");
}

/// Z1 (designer 2A-move 15:52): after the freeze, a commit that changes (edits or deletes) any GUARDED path
/// without an `Owner-Ruling` trailer is a finding naming the path; the same change with the trailer is not.
/// `guard` is the rule's entry, `file` the file written under it.
fn a_trailerless_change_to_a_guarded_path_is_a_finding(guard: &str, file: &str) {
    let dir = scratch(&format!("guard-{}", file.replace(['/', '.'], "-")));
    put(&dir, file, "before\n");
    let frozen = commit(
        &dir,
        Some("pin 1\n"),
        "0",
        "the freeze\n\nOwner-Ruling: ONE-MOVE",
    );
    put(&dir, file, "after\n");
    let edited = commit(&dir, None, "1", "edits a guarded file silently");
    let found = abi_frozen(&dir, &[frozen, edited.clone()]).expect("the check runs");
    assert_eq!(
        found.len(),
        1,
        "{file}: a trailer-less edit is a finding: {found:?}"
    );
    assert!(
        found[0].starts_with(&edited) && found[0].contains(guard),
        "{file}: {found:?}"
    );
    std::fs::remove_file(dir.join(file)).expect("delete the guarded file");
    let deleted = commit(&dir, None, "2", "deletes a guarded file silently");
    let found = abi_frozen(&dir, &[edited, deleted.clone()]).expect("the check runs");
    assert_eq!(
        found.len(),
        1,
        "{file}: a trailer-less deletion is a finding: {found:?}"
    );
    assert!(
        found[0].starts_with(&deleted) && found[0].contains(guard),
        "{file}: {found:?}"
    );
    put(&dir, file, "ruled\n");
    let ruled = commit(
        &dir,
        None,
        "3",
        "an interface change\n\nOwner-Ruling: ABI-CHANGE-7",
    );
    let found = abi_frozen(&dir, &[deleted, ruled]).expect("the check runs");
    assert!(found.is_empty(), "{file}: a ruled change passes: {found:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// One test per guarded path (Z1): the pin and the frozen file, the freeze and pin tests, the fingerprint
/// code, the C header asserts, this rule and its tests, and the released lines (`pins/`).
macro_rules! guarded {
    ($($test:ident: $guard:literal, $file:literal;)*) => {
        $(
            #[test]
            fn $test() {
                a_trailerless_change_to_a_guarded_path_is_a_finding($guard, $file);
            }
        )*
    };
}

guarded! {
    guards_the_frozen_file: "crates/busbar-plugin-sdk/abi.frozen", "crates/busbar-plugin-sdk/abi.frozen";
    guards_the_pin: "crates/busbar-plugin-sdk/abi.pin", "crates/busbar-plugin-sdk/abi.pin";
    guards_the_freeze_test: "crates/busbar-plugin-sdk/tests/abi_frozen.rs", "crates/busbar-plugin-sdk/tests/abi_frozen.rs";
    guards_the_mechanism_pin_test: "crates/busbar-plugin-sdk/tests/fingerprint.rs", "crates/busbar-plugin-sdk/tests/fingerprint.rs";
    guards_the_kind_pin_test: "crates/busbar-plugin-sdk/tests/kind_fingerprints.rs", "crates/busbar-plugin-sdk/tests/kind_fingerprints.rs";
    guards_the_additions_pin_test: "crates/busbar-plugin-sdk/tests/kind_additions.rs", "crates/busbar-plugin-sdk/tests/kind_additions.rs";
    guards_the_fingerprint_function: "crates/busbar-plugin-sdk/src/fp.rs", "crates/busbar-plugin-sdk/src/fp.rs";
    guards_the_kind_macro: "crates/busbar-plugin-sdk/src/kind.rs", "crates/busbar-plugin-sdk/src/kind.rs";
    guards_the_versions_and_floors: "crates/busbar-plugin-sdk/src/versions.rs", "crates/busbar-plugin-sdk/src/versions.rs";
    guards_the_c_header_asserts: "crates/busbar-plugin-sdk/tests/c_header/asserts.rs", "crates/busbar-plugin-sdk/tests/c_header/asserts.rs";
    guards_the_rule: "tools/ci-checks/src/abi_frozen.rs", "tools/ci-checks/src/abi_frozen.rs";
    guards_the_rules_tests: "tools/ci-checks/src/abi_frozen_tests.rs", "tools/ci-checks/src/abi_frozen_tests.rs";
    guards_the_released_lines: "pins", "pins/core.pin";
}

/// Z1a (designer 2A-move 19:02): main.rs is not guarded whole (every unrelated check's wiring would need an
/// owner ruling); this test, in the guarded tests file, holds the abi-frozen arm in place instead: the module,
/// the argument-check name and the dispatch line, each on a line of its own and not commented out.
#[test]
fn main_rs_is_not_guarded_and_the_abi_frozen_arm_is_wired_in_it() {
    assert!(
        !GUARDED.contains(&"tools/ci-checks/src/main.rs"),
        "main.rs is off the guarded list; its abi-frozen arm is held by this test"
    );
    assert!(
        crate::ARG_CHECKS.contains(&"abi-frozen"),
        "abi-frozen is an argument check"
    );
    let main = include_str!("main.rs");
    for wired in [
        "mod abi_frozen;",
        "\"abi-frozen\" => abi_frozen::abi_frozen(&root, rest),",
    ] {
        assert!(
            main.lines().any(|line| line.trim() == wired),
            "main.rs wires abi-frozen: `{wired}` is not a line of it"
        );
    }
}
