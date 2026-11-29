// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `abi-frozen <from> <to>` (INTERFACE-MOVE freeze; designer 2A: on the dev pipeline AND on the green-tag
//! move): after the one interface move the plugin interface is frozen at `crates/busbar-plugin-sdk/abi.frozen` (the crate test
//! `busbar-plugin-sdk/tests/abi_frozen.rs` keeps `crates/busbar-plugin-sdk/abi.pin` byte-equal to it). A commit in the pushed range
//! `<from>..<to>` that changes any [`GUARDED`] path is a finding unless its message carries an
//! `Owner-Ruling: <inbox id>` trailer naming the owner's ruling for that change. The guarded paths are the
//! frozen file, the pin, the tests that compare them to the code, the fingerprint code, versions.rs (the
//! revision floors and second numbers the pin states: Z1b), the C header asserts, this rule and its tests (a
//! test there holds the abi-frozen arm in main.rs, which is not guarded whole: Z1a),
//! and the released lines under `pins/` (designer 2A-move Z1: a rule that guarded only the frozen file let one
//! push delete the test that compares it, and pass).
//!
//! "Changes" is judged against every parent: a commit whose blob at the path (its tree, for a directory)
//! differs from each of its parents' (a plain commit that edits or deletes it, a root commit that adds it, a
//! merge that resolves it to something neither side had); a merge that only carries a side's change in is not
//! one, the side's own commit is judged. A commit is judged once the interface is frozen: `crates/busbar-plugin-sdk/abi.frozen`
//! exists in it or in one of its parents (the commit that adds the frozen file is judged; the history before
//! it is not). A `<from>` of all zeros (a new ref) judges every commit reachable from `<to>`.

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::Outcome;

/// The frozen interface pin.
pub(crate) const FROZEN: &str = "crates/busbar-plugin-sdk/abi.frozen";
/// Every path a commit may change only with the owner's ruling, the frozen file first. A directory entry
/// (`pins`) is judged by its tree: any file added, edited or deleted under it.
pub(crate) const GUARDED: [&str; 13] = [
    FROZEN,
    "crates/busbar-plugin-sdk/abi.pin",
    "crates/busbar-plugin-sdk/tests/abi_frozen.rs",
    "crates/busbar-plugin-sdk/tests/fingerprint.rs",
    "crates/busbar-plugin-sdk/tests/kind_fingerprints.rs",
    "crates/busbar-plugin-sdk/tests/kind_additions.rs",
    "crates/busbar-plugin-sdk/src/fp.rs",
    "crates/busbar-plugin-sdk/src/kind.rs",
    "crates/busbar-plugin-sdk/src/versions.rs",
    "crates/busbar-plugin-sdk/tests/c_header/asserts.rs",
    "tools/ci-checks/src/abi_frozen.rs",
    "tools/ci-checks/src/abi_frozen_tests.rs",
    "pins",
];
/// The trailer that carries the owner's ruling.
pub(crate) const TRAILER: &str = "Owner-Ruling";
/// `git show` format: the commit's `Owner-Ruling` trailer values, separated by 0x1e.
const TRAILER_FORMAT: &str = "--format=%(trailers:key=Owner-Ruling,valueonly,separator=%x1e)";

/// The object of each [`GUARDED`] path in one revision, in that order (`None`: absent there).
pub(crate) type Objects = Vec<Option<String>>;

/// One commit of the range: its id, the guarded objects of it and of each parent.
pub(crate) struct Commit {
    pub(crate) id: String,
    pub(crate) guarded: Objects,
    pub(crate) parents: Vec<Objects>,
}

impl Commit {
    /// Whether this commit itself changes the object at `GUARDED[at]`: it differs from every parent (a root
    /// commit that has it changes it).
    fn changes(&self, at: usize) -> bool {
        let here = self.guarded.get(at).cloned().flatten();
        if self.parents.is_empty() {
            return here.is_some();
        }
        self.parents
            .iter()
            .all(|parent| parent.get(at).cloned().flatten() != here)
    }

    /// Whether the interface is frozen at this commit: `crates/busbar-plugin-sdk/abi.frozen` is in it or in a parent.
    fn frozen(&self) -> bool {
        let has = |objects: &Objects| objects.first().is_some_and(Option::is_some);
        has(&self.guarded) || self.parents.iter().any(has)
    }

    /// The guarded paths this commit changes, in [`GUARDED`] order; none before the freeze.
    pub(crate) fn changed(&self) -> Vec<&'static str> {
        if !self.frozen() {
            return Vec::new();
        }
        (0..GUARDED.len())
            .filter(|&at| self.changes(at))
            .map(|at| GUARDED[at])
            .collect()
    }
}

/// One commit that changes guarded paths: its id, the paths, and its `Owner-Ruling` trailer values.
pub(crate) struct Changed {
    pub(crate) id: String,
    pub(crate) paths: Vec<&'static str>,
    pub(crate) rulings: Vec<String>,
}

/// Whether `value` is an inbox id: one non-empty token of printable ASCII, no whitespace.
pub(crate) fn is_ruling(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_graphic())
}

/// The findings for the commits that change guarded paths without a ruling.
pub(crate) fn findings(changed: &[Changed]) -> Vec<String> {
    changed
        .iter()
        .filter(|change| !change.rulings.iter().any(|value| is_ruling(value.trim())))
        .map(|change| {
            format!(
                "{}: changes {} (the frozen plugin interface or its guard) without an `{TRAILER}: <inbox id>` \
                 trailer; an interface change needs the owner's ruling named in the commit",
                change.id,
                change.paths.join(", ")
            )
        })
        .collect()
}

pub(crate) fn abi_frozen(root: &Path, args: &[String]) -> Outcome {
    let [from, to] = args else {
        return Err("usage: abi-frozen <from> <to> (the pushed range)".into());
    };
    let range = if from.bytes().all(|b| b == b'0') {
        to.clone()
    } else {
        format!("{from}..{to}")
    };
    let listed = git(root, &["rev-list", "--parents", &range], None)?;
    let mut commits: Vec<(String, Vec<String>)> = Vec::new();
    for line in listed.lines() {
        let mut ids = line.split(' ').map(str::to_owned);
        let Some(id) = ids.next() else { continue };
        commits.push((id, ids.collect()));
    }
    if commits.is_empty() {
        return Ok(Vec::new());
    }
    // One `cat-file --batch-check` for every commit and parent and every guarded path: `<rev>:<path>` is its
    // blob (a file), its tree (a directory), or missing.
    let mut asks = String::new();
    for (id, parents) in &commits {
        for rev in std::iter::once(id).chain(parents) {
            for path in GUARDED {
                asks.push_str(&format!("{rev}:{path}\n"));
            }
        }
    }
    let answers = git(root, &["cat-file", "--batch-check"], Some(&asks))?;
    let mut objects = answers.lines().map(|line| {
        let mut words = line.split(' ');
        match (words.next(), words.next()) {
            (Some(sha), Some("blob" | "tree")) => Some(sha.to_owned()),
            _ => None,
        }
    });
    let mut next = || -> Result<Objects, String> {
        let mut one = Vec::with_capacity(GUARDED.len());
        for _ in GUARDED {
            one.push(
                objects
                    .next()
                    .ok_or("git cat-file answered fewer lines than asked")?,
            );
        }
        Ok(one)
    };
    let mut changed = Vec::new();
    for (id, parents) in commits {
        let guarded = next()?;
        let mut parent_objects = Vec::with_capacity(parents.len());
        for _ in &parents {
            parent_objects.push(next()?);
        }
        let commit = Commit {
            id,
            guarded,
            parents: parent_objects,
        };
        let paths = commit.changed();
        if !paths.is_empty() {
            let rulings = git(root, &["show", "-s", TRAILER_FORMAT, &commit.id], None)?;
            let rulings = rulings
                .trim_end_matches('\n')
                .split('\u{1e}')
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .collect();
            changed.push(Changed {
                id: commit.id,
                paths,
                rulings,
            });
        }
    }
    Ok(findings(&changed))
}

/// `git -C <root> <args>`, with `input` on its stdin; its stdout, or the error that stopped it.
fn git(root: &Path, args: &[&str], input: Option<&str>) -> Result<String, String> {
    let mut command = Command::new("git");
    command.arg("-C").arg(root).args(args);
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    command.stdin(if input.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    let mut child = command
        .spawn()
        .map_err(|error| format!("git {}: {error}", args.join(" ")))?;
    // The input is written from its own thread while the output is read here, so neither pipe can fill and
    // stall the other (cat-file answers each line as it reads it).
    let writer = match input {
        Some(input) => {
            let mut stdin = child.stdin.take().ok_or("git: no stdin")?;
            let input = input.to_owned();
            Some(std::thread::spawn(move || {
                stdin.write_all(input.as_bytes())
            }))
        }
        None => None,
    };
    let output = child
        .wait_with_output()
        .map_err(|error| format!("git {}: {error}", args.join(" ")))?;
    if let Some(writer) = writer {
        writer
            .join()
            .map_err(|_| format!("git {}: the input writer panicked", args.join(" ")))?
            .map_err(|error| format!("git {}: {error}", args.join(" ")))?;
    }
    if !output.status.success() {
        return Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    String::from_utf8(output.stdout)
        .map_err(|_| format!("git {}: output is not UTF-8", args.join(" ")))
}
