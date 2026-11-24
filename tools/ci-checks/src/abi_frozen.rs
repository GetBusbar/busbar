// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `abi-frozen <from> <to>` (INTERFACE-MOVE freeze; designer 2A: on the dev pipeline AND on the green-tag
//! move): after the one interface move the plugin interface is frozen at `ci/abi.frozen` (the crate test
//! `busbar-plugin-abi/tests/abi_frozen.rs` keeps `ci/abi.pin` byte-equal to it). A commit in the pushed range
//! `<from>..<to>` that changes `ci/abi.frozen` is a finding unless its message carries an
//! `Owner-Ruling: <inbox id>` trailer naming the owner's ruling for that interface change. "Changes" is judged
//! against every parent: a commit whose `ci/abi.frozen` differs from each of its parents' (a plain commit that
//! edits it, a root commit that adds it, a merge that resolves it to something neither side had); a merge that
//! only carries a side's change in is not one, the side's own commit is judged. A `<from>` of all zeros (a
//! new ref) judges every commit reachable from `<to>`.

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::Outcome;

/// The frozen interface pin.
pub(crate) const FROZEN: &str = "ci/abi.frozen";
/// The trailer that carries the owner's ruling.
pub(crate) const TRAILER: &str = "Owner-Ruling";
/// `git show` format: the commit's `Owner-Ruling` trailer values, separated by 0x1e.
const TRAILER_FORMAT: &str = "--format=%(trailers:key=Owner-Ruling,valueonly,separator=%x1e)";

/// One commit of the range: its id, its parents, and the `ci/abi.frozen` blob of it and of each parent
/// (`None`: the file is absent there).
pub(crate) struct Commit {
    pub(crate) id: String,
    pub(crate) frozen: Option<String>,
    pub(crate) parents: Vec<Option<String>>,
}

impl Commit {
    /// Whether this commit itself changes the frozen pin: it differs from every parent (a root commit that has
    /// the file changes it).
    pub(crate) fn changes_frozen(&self) -> bool {
        if self.parents.is_empty() {
            return self.frozen.is_some();
        }
        self.parents.iter().all(|parent| *parent != self.frozen)
    }
}

/// Whether `value` is an inbox id: one non-empty token of printable ASCII, no whitespace.
pub(crate) fn is_ruling(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_graphic())
}

/// The findings for the commits that change the frozen pin, each with its `Owner-Ruling` trailer values.
pub(crate) fn findings(changed: &[(String, Vec<String>)]) -> Vec<String> {
    changed
        .iter()
        .filter(|(_, rulings)| !rulings.iter().any(|value| is_ruling(value.trim())))
        .map(|(id, _)| {
            format!(
                "{id}: changes {FROZEN} (the frozen plugin interface) without an `{TRAILER}: <inbox id>` trailer; \
                 an interface change needs the owner's ruling named in the commit"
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
    // One `cat-file --batch-check` for every commit and parent: `<rev>:ci/abi.frozen` is its blob or missing.
    let mut asks = String::new();
    for (id, parents) in &commits {
        for rev in std::iter::once(id).chain(parents) {
            asks.push_str(&format!("{rev}:{FROZEN}\n"));
        }
    }
    let answers = git(root, &["cat-file", "--batch-check"], Some(&asks))?;
    let mut blobs = answers.lines().map(|line| {
        let mut words = line.split(' ');
        match (words.next(), words.next()) {
            (Some(sha), Some("blob")) => Some(sha.to_owned()),
            _ => None,
        }
    });
    let mut changed = Vec::new();
    for (id, parents) in commits {
        let frozen = blobs
            .next()
            .ok_or("git cat-file answered fewer lines than asked")?;
        let mut parent_blobs = Vec::with_capacity(parents.len());
        for _ in &parents {
            parent_blobs.push(
                blobs
                    .next()
                    .ok_or("git cat-file answered fewer lines than asked")?,
            );
        }
        let commit = Commit {
            id,
            frozen,
            parents: parent_blobs,
        };
        if commit.changes_frozen() {
            let rulings = git(root, &["show", "-s", TRAILER_FORMAT, &commit.id], None)?;
            let rulings = rulings
                .trim_end_matches('\n')
                .split('\u{1e}')
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .collect();
            changed.push((commit.id, rulings));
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
