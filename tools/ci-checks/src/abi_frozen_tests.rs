// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `abi-frozen`: a change to the frozen interface pin, or to any path that guards it, needs the owner's ruling
//! in the commit.

use std::path::{Path, PathBuf};
use std::process::Command;

use super::abi_frozen::{is_ruling, Changed, Commit, Objects, FROZEN, GUARDED};
// One `use` per name the fix adds: red-proof (new-api) reads the first name of each unresolved import, so every test
// names one of them at RED.
use super::abi_frozen::abi_frozen_in;
use super::abi_frozen::admits;
use super::abi_frozen::admitted_commits;
use super::abi_frozen::admitted_findings;
use super::abi_frozen::statement_ok;
use super::abi_frozen::verify_ruling;
use super::abi_frozen::ADMITS;
use super::abi_frozen::GRANDFATHERED;
use super::abi_frozen::RULINGS;
use super::abi_frozen::RULING_HEADER;
use super::abi_frozen::TRUST;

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
        if path == RULINGS {
            assert!(root.join(path).is_dir(), "{path} is not in the tree");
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
    let admit = |id: &str| id == "ONE-INTERFACE-MOVE-THEN-FREEZE";
    let found = admitted_findings(&changed, &admit);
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
    assert!(
        !is_ruling("../x"),
        "an id names a registry file: no path separators"
    );
}

/// The guard's hole (owner, 2 Dec): any printable token used to pass as a ruling. A ruling the owner did not sign is
/// now a finding, whatever it says; only the two grandfathered ids pass unsigned.
#[test]
fn an_unsigned_ruling_is_a_finding_and_only_the_two_grandfathered_ids_pass_unsigned() {
    let change = Changed {
        id: "eee".to_owned(),
        paths: vec![FROZEN],
        rulings: vec!["ANY-PRINTABLE-TOKEN".to_owned()],
    };
    let unsigned = |_: &str| false;
    assert_eq!(admitted_findings(&[change], &unsigned).len(), 1);
    assert_eq!(
        GRANDFATHERED,
        ["OWNER-D_NEED-2026-12-02", "OWNER-ABI-RESTORE-2026-12-02"]
    );
    assert_eq!(RULINGS, "owner-rulings");
    assert_eq!(TRUST, "release/allowed_signers");
    assert!(GUARDED.contains(&RULINGS) && GUARDED.contains(&TRUST));
}

/// A scratch repository under the system temp directory, removed first if a previous run left it.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("busbar-abi-frozen-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("crates/busbar-plugin-sdk")).expect("scratch tree");
    git(&dir, &["init", "-q"]);
    // The owner's trust file and his signed rulings ONE-MOVE and ABI-CHANGE-7 (a plain test key: `abi_frozen_in(.., true)`),
    // committed with the first commit; the key itself stays outside the tree.
    let key = keygen(&dir, "owner");
    trust(&dir, &[&key]);
    for id in ["ONE-MOVE", "ABI-CHANGE-7"] {
        sign_ruling(
            &dir,
            &key,
            id,
            "the owner rules this interface change",
            "busbar-release",
        );
    }
    dir
}

/// A plain ed25519 key pair `<dir>.keys/<name>` (outside the scratch tree); its private key path.
fn keygen(dir: &Path, name: &str) -> PathBuf {
    let keys = dir.with_extension("keys");
    std::fs::create_dir_all(&keys).expect("key dir");
    let key = keys.join(name);
    let _ = std::fs::remove_file(&key);
    let _ = std::fs::remove_file(key.with_extension("pub"));
    let status = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", name, "-f"])
        .arg(&key)
        .status()
        .expect("ssh-keygen runs");
    assert!(status.success(), "ssh-keygen -t ed25519");
    key
}

/// Writes release/allowed_signers naming each key for principal and namespace busbar-release.
fn trust(dir: &Path, keys: &[&Path]) {
    let mut lines = String::new();
    for key in keys {
        let public =
            std::fs::read_to_string(format!("{}.pub", key.display())).expect("the public key");
        lines.push_str(&format!(
            "busbar-release namespaces=\"busbar-release\" {}",
            public.trim_end()
        ));
        lines.push('\n');
    }
    put(dir, TRUST, &lines);
}

/// The statement of ruling `id`.
fn statement(id: &str, words: &str) -> String {
    format!("{RULING_HEADER}\nid: {id}\n\n{words}\n")
}

/// Writes owner-rulings/<id>.ruling and signs it with `key` in `namespace` (owner-rulings/<id>.ruling.sig).
fn sign_ruling(dir: &Path, key: &Path, id: &str, words: &str, namespace: &str) {
    let path = format!("{RULINGS}/{id}.ruling");
    put(dir, &path, &statement(id, words));
    let _ = std::fs::remove_file(dir.join(format!("{path}.sig")));
    let status = Command::new("ssh-keygen")
        .args(["-q", "-Y", "sign", "-n", namespace, "-f"])
        .arg(key)
        .arg(dir.join(&path))
        .status()
        .expect("ssh-keygen runs");
    assert!(status.success(), "ssh-keygen -Y sign");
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
    let found = abi_frozen_in(&dir, &[base.clone(), ruled.clone()], true).expect("the check runs");
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].starts_with(&silent), "{found:?}");
    assert!(!found
        .iter()
        .any(|f| f.starts_with(&unrelated) || f.starts_with(&ruled)));
    let all_zero = "0".repeat(40);
    let from_root = abi_frozen_in(&dir, &[all_zero, ruled], true).expect("a new ref judges all");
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
    let found = abi_frozen_in(&dir, &[frozen, edited.clone()], true).expect("the check runs");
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
    let found = abi_frozen_in(&dir, &[edited, deleted.clone()], true).expect("the check runs");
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
    let found = abi_frozen_in(&dir, &[deleted, ruled], true).expect("the check runs");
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
    guards_the_ruling_registry: "owner-rulings", "owner-rulings/NOTE.txt";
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

/// The owner's signature over one ruling: admitted only for his key, his namespace, the exact statement under its
/// own header and id, and (outside tests) a hardware key.
#[test]
fn a_ruling_verifies_only_as_the_owner_signed_it() {
    let dir = scratch("verify");
    let owner = keygen(&dir, "owner");
    let other = keygen(&dir, "other");
    trust(&dir, &[&owner]);
    let trusted = std::fs::read(dir.join(TRUST)).expect("trust");
    let work = dir.with_extension("work");
    std::fs::create_dir_all(&work).expect("work dir");
    let read = |id: &str| {
        (
            std::fs::read(dir.join(format!("{RULINGS}/{id}.ruling"))).expect("statement"),
            std::fs::read(dir.join(format!("{RULINGS}/{id}.ruling.sig"))).expect("signature"),
        )
    };
    sign_ruling(&dir, &owner, "GOOD-1", "a ruled change", "busbar-release");
    let (good, good_sig) = read("GOOD-1");
    assert_eq!(
        verify_ruling("GOOD-1", &good, &good_sig, &trusted, &work, true),
        Ok(())
    );
    assert!(
        verify_ruling("GOOD-1", &good, &good_sig, &trusted, &work, false).is_err(),
        "a plain key is refused outside tests: the owner's key is a hardware key"
    );
    assert!(
        verify_ruling("OTHER-ID", &good, &good_sig, &trusted, &work, true).is_err(),
        "a statement names one id; another trailer cannot borrow it"
    );
    let mut edited = good.clone();
    edited.extend_from_slice(b"and something added later\n");
    assert!(
        verify_ruling("GOOD-1", &edited, &good_sig, &trusted, &work, true).is_err(),
        "an edited statement"
    );
    sign_ruling(&dir, &other, "BAD-KEY", "not the owner", "busbar-release");
    let (bad, bad_sig) = read("BAD-KEY");
    assert!(
        verify_ruling("BAD-KEY", &bad, &bad_sig, &trusted, &work, true).is_err(),
        "a key outside the trust file"
    );
    sign_ruling(&dir, &owner, "BAD-NS", "the git namespace", "git");
    let (ns, ns_sig) = read("BAD-NS");
    assert!(
        verify_ruling("BAD-NS", &ns, &ns_sig, &trusted, &work, true).is_err(),
        "another namespace"
    );
    put(
        &dir,
        &format!("{RULINGS}/NO-HEADER.ruling"),
        "id: NO-HEADER\n\nno header\n",
    );
    let headerless =
        std::fs::read(dir.join(format!("{RULINGS}/NO-HEADER.ruling"))).expect("statement");
    assert!(
        verify_ruling("NO-HEADER", &headerless, &good_sig, &trusted, &work, true).is_err(),
        "a statement without its header"
    );
    assert!(statement_ok("X-1", &statement("X-1", "words")));
    assert!(
        !statement_ok("X-1", &statement("X-1", " ")),
        "a ruling says something"
    );
    let _ = std::fs::remove_dir_all(&work);
    let _ = std::fs::remove_dir_all(dir.with_extension("keys"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A range is judged by the trust file from before it: a push that swaps in its own key and signs its own
/// ruling is a finding; an unsigned ruling in the trailer is a finding; the grandfathered ids pass unsigned.
#[test]
fn the_range_is_judged_by_the_trust_file_before_it() {
    let dir = scratch("trust");
    let base = commit(
        &dir,
        Some("pin 1\n"),
        "0",
        "the freeze\n\nOwner-Ruling: ONE-MOVE",
    );
    let attacker = keygen(&dir, "attacker");
    trust(&dir, &[&attacker]);
    sign_ruling(
        &dir,
        &attacker,
        "SELF-RULED",
        "an agent rules for itself",
        "busbar-release",
    );
    let swapped = commit(
        &dir,
        Some("pin 2\n"),
        "1",
        "moves the pin\n\nOwner-Ruling: SELF-RULED",
    );
    let found =
        abi_frozen_in(&dir, &[base.clone(), swapped.clone()], true).expect("the check runs");
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].starts_with(&swapped), "{found:?}");
    let unsigned = commit(
        &dir,
        Some("pin 3\n"),
        "2",
        "moves the pin\n\nOwner-Ruling: UNSIGNED-9",
    );
    let found =
        abi_frozen_in(&dir, &[swapped.clone(), unsigned.clone()], true).expect("the check runs");
    assert!(found.iter().any(|f| f.starts_with(&unsigned)), "{found:?}");
    let old = commit(
        &dir,
        Some("pin 4\n"),
        "3",
        "restores the pin\n\nOwner-Ruling: OWNER-ABI-RESTORE-2026-12-02",
    );
    let found = abi_frozen_in(&dir, &[unsigned, old], true).expect("the check runs");
    assert!(
        found.is_empty(),
        "a grandfathered ruling passes unsigned: {found:?}"
    );
    let _ = std::fs::remove_dir_all(dir.with_extension("keys"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Owner ruling OWNER-ABI-HARDEN-2026-12-02: a commit already merged without a trailer is admitted only by a ruling
/// whose words name its full id on an `admits: ` line; a short, long, upper-case or indented id names nothing.
#[test]
fn an_admits_line_names_one_full_commit_id() {
    let full = "311d027b75422238af9384c59a6fcea0b56bf1be";
    let words = format!(
        "{ADMITS}{full}\n{ADMITS}311d027b75\n{ADMITS}{}\n  {ADMITS}{}\nthe owner admits {full} in passing\n",
        full.to_uppercase(),
        "a".repeat(41)
    );
    assert_eq!(ADMITS, "admits: ");
    assert_eq!(admits(&statement("ADMIT-1", &words)), vec![full.to_owned()]);
    assert!(admits(&statement("ADMIT-2", "no admission here")).is_empty());
}

/// Only a ruling the owner signed admits a commit: a grandfathered id (admitted unsigned as a trailer) admits
/// nothing, and neither does a ruling whose signature does not verify.
#[test]
fn a_trailerless_commit_is_admitted_only_by_a_signed_registered_ruling() {
    let sha = |c: char| c.to_string().repeat(40);
    let rulings = vec![
        (
            "SIGNED-1".to_owned(),
            statement("SIGNED-1", &format!("{ADMITS}{}", sha('a'))),
        ),
        (
            "UNSIGNED-2".to_owned(),
            statement("UNSIGNED-2", &format!("{ADMITS}{}", sha('b'))),
        ),
        (
            GRANDFATHERED[0].to_owned(),
            statement(GRANDFATHERED[0], &format!("{ADMITS}{}", sha('c'))),
        ),
        (
            "SIGNED-3".to_owned(),
            statement("OTHER-ID", &format!("{ADMITS}{}", sha('d'))),
        ),
    ];
    let signed = |id: &str| id.starts_with("SIGNED-") || GRANDFATHERED.contains(&id);
    assert_eq!(admitted_commits(&rulings, &signed), vec![sha('a')]);
}

/// End to end: a commit that moved the pin with no trailer stays a finding until a ruling the owner signed (trust
/// at the range's base) names its full id; a ruling signed with another key, or naming another id, admits nothing.
#[test]
fn a_signed_admits_ruling_clears_a_merged_trailerless_commit() {
    let dir = scratch("admits");
    let base = commit(
        &dir,
        Some("pin 1\n"),
        "0",
        "the freeze\n\nOwner-Ruling: ONE-MOVE",
    );
    let silent = commit(&dir, Some("pin 2\n"), "1", "moves the pin silently");
    let owner = dir.with_extension("keys").join("owner");
    let attacker = keygen(&dir, "attacker");
    let words = format!("{ADMITS}{silent}\nthe owner admits this commit");
    sign_ruling(&dir, &attacker, "ADMIT-FORGED", &words, "busbar-release");
    let forged = commit(
        &dir,
        None,
        "2",
        "registers a ruling\n\nOwner-Ruling: ADMIT-FORGED",
    );
    let found = abi_frozen_in(&dir, &[base.clone(), forged.clone()], true).expect("the check runs");
    assert!(found.iter().any(|f| f.starts_with(&silent)), "{found:?}");
    let other = format!(
        "{ADMITS}{}\nthe owner admits another commit",
        "f".repeat(40)
    );
    sign_ruling(&dir, &owner, "ADMIT-OTHER", &other, "busbar-release");
    let wrong = commit(
        &dir,
        None,
        "3",
        "registers a ruling\n\nOwner-Ruling: ADMIT-OTHER",
    );
    let found = abi_frozen_in(&dir, &[base.clone(), wrong.clone()], true).expect("the check runs");
    assert!(found.iter().any(|f| f.starts_with(&silent)), "{found:?}");
    sign_ruling(&dir, &owner, "ADMIT-1", &words, "busbar-release");
    let ruled = commit(
        &dir,
        None,
        "4",
        "registers the ruling\n\nOwner-Ruling: ADMIT-1",
    );
    let found = abi_frozen_in(&dir, &[base, ruled.clone()], true).expect("the check runs");
    assert!(!found.iter().any(|f| f.starts_with(&silent)), "{found:?}");
    assert_eq!(admits(&statement("ADMIT-1", &words)), vec![silent]);
    let _ = std::fs::remove_dir_all(dir.with_extension("keys"));
    let _ = std::fs::remove_dir_all(&dir);
}
