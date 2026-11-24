// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `abi-frozen`: a change to the frozen interface pin needs the owner's ruling in the commit.

use std::path::{Path, PathBuf};
use std::process::Command;

use super::abi_frozen::{abi_frozen, findings, is_ruling, Commit};

fn blob(sha: &str) -> Option<String> {
    Some(sha.to_owned())
}

#[test]
fn a_commit_changes_the_frozen_pin_only_when_it_differs_from_every_parent() {
    let plain = |frozen, parent| Commit {
        id: "c".into(),
        frozen,
        parents: vec![parent],
    };
    assert!(plain(blob("b"), blob("a")).changes_frozen(), "an edit");
    assert!(plain(blob("a"), None).changes_frozen(), "an addition");
    assert!(plain(None, blob("a")).changes_frozen(), "a deletion");
    assert!(!plain(blob("a"), blob("a")).changes_frozen(), "untouched");
    let root = Commit {
        id: "r".into(),
        frozen: blob("a"),
        parents: Vec::new(),
    };
    assert!(
        root.changes_frozen(),
        "a root commit that has the file adds it"
    );
    let merge = |frozen, ours, theirs| Commit {
        id: "m".into(),
        frozen,
        parents: vec![ours, theirs],
    };
    assert!(
        !merge(blob("b"), blob("a"), blob("b")).changes_frozen(),
        "a merge carrying a side's change in: the side's commit is judged"
    );
    assert!(
        merge(blob("c"), blob("a"), blob("b")).changes_frozen(),
        "a merge resolving it to what neither side had"
    );
}

#[test]
fn a_change_without_an_owner_ruling_is_a_finding_and_one_with_it_is_not() {
    let changed = [
        ("aaa".to_owned(), Vec::new()),
        (
            "bbb".to_owned(),
            vec!["ONE-INTERFACE-MOVE-THEN-FREEZE".to_owned()],
        ),
        ("ccc".to_owned(), vec![String::new()]),
        ("ddd".to_owned(), vec!["two words".to_owned()]),
    ];
    let found = findings(&changed);
    assert_eq!(found.len(), 3, "{found:?}");
    assert!(
        found[0].starts_with("aaa: changes ci/abi.frozen"),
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
    std::fs::create_dir_all(dir.join("ci")).expect("scratch tree");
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
        std::fs::write(dir.join("ci/abi.frozen"), text).expect("write the pin");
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
