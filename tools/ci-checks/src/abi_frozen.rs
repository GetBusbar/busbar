// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `abi-frozen <from> <to>` (INTERFACE-MOVE freeze; designer 2A: on the dev pipeline AND on the green-tag
//! move): after the one interface move the plugin interface is frozen at `crates/busbar-plugin-sdk/abi.frozen` (the crate test
//! `busbar-plugin-sdk/tests/abi_frozen.rs` keeps `crates/busbar-plugin-sdk/abi.pin` byte-equal to it). A commit in the pushed range
//! `<from>..<to>` that changes any [`GUARDED`] path is a finding unless its message carries an
//! `Owner-Ruling: <inbox id>` trailer naming the owner's ruling for that change. A commit already merged without one is
//! admitted only by a ruling the owner signed whose words name its full id on an `admits: <id>` line (owner ruling
//! OWNER-ABI-HARDEN-2026-12-02). The guarded paths are the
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
pub(crate) const GUARDED: [&str; 15] = [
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
    RULINGS,
    TRUST,
];
/// The owner-signed ruling registry: `<id>.ruling` (the statement) and `<id>.ruling.sig` (its signature) per ruling.
pub(crate) const RULINGS: &str = "owner-rulings";
/// The owner's trust file (OpenSSH allowed signers); read at the range's base, never at the commits it judges.
pub(crate) const TRUST: &str = "release/allowed_signers";
/// The first line of a ruling statement: its own header, so no other signed busbar-release file stands in for it.
pub(crate) const RULING_HEADER: &str = "busbar-owner-ruling v1";
/// The sshsig namespace and principal of the owner's signature (release/allowed_signers).
pub(crate) const NAMESPACE: &str = "busbar-release";
/// Rulings admitted unsigned (owner, 2 Dec 2026): given before the registry existed, pinned here by id and never extended.
pub(crate) const GRANDFATHERED: [&str; 2] =
    ["OWNER-D_NEED-2026-12-02", "OWNER-ABI-RESTORE-2026-12-02"];
/// The line of a ruling's words that admits one commit merged without a trailer, by its full id (owner ruling
/// OWNER-ABI-HARDEN-2026-12-02).
pub(crate) const ADMITS: &str = "admits: ";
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

/// Whether `value` is an inbox id: one non-empty token of ASCII letters, digits, `.`, `_` and `-` (it names a
/// file of the registry).
pub(crate) fn is_ruling(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The statement a ruling `id` signs: its header, its id, a blank line, then the owner's words.
pub(crate) fn statement_ok(id: &str, statement: &str) -> bool {
    statement
        .strip_prefix(&format!("{RULING_HEADER}\nid: {id}\n\n"))
        .is_some_and(|words| !words.trim().is_empty())
}

/// Checks the owner's signature over one ruling statement: `id` is a ruling id, the statement names it under
/// [`RULING_HEADER`], and `ssh-keygen -Y verify` admits the signature for principal and namespace
/// [`NAMESPACE`] against `trust`. Unless `plain` (tests only), the key must be a hardware (`-SK`) key.
/// `scratch` is an empty directory of the caller's.
pub(crate) fn verify_ruling(
    id: &str,
    statement: &[u8],
    signature: &[u8],
    trust: &[u8],
    scratch: &Path,
    plain: bool,
) -> Result<(), String> {
    if !is_ruling(id) {
        return Err(format!("{id:?} is not a ruling id"));
    }
    let text =
        std::str::from_utf8(statement).map_err(|_| format!("{id}: the statement is not UTF-8"))?;
    if !statement_ok(id, text) {
        return Err(format!(
            "{id}: the statement does not start `{RULING_HEADER}`, `id: {id}` and a blank line, or says nothing"
        ));
    }
    let write = |name: &str, bytes: &[u8]| {
        let path = scratch.join(name);
        std::fs::write(&path, bytes).map_err(|error| format!("{}: {error}", path.display()))?;
        Ok::<_, String>(path)
    };
    let trust = write("allowed_signers", trust)?;
    let sig = write("ruling.sig", signature)?;
    let mut child = Command::new("ssh-keygen")
        .args(["-Y", "verify", "-f"])
        .arg(&trust)
        .args(["-I", NAMESPACE, "-n", NAMESPACE, "-s"])
        .arg(&sig)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("ssh-keygen: {error}"))?;
    child
        .stdin
        .take()
        .ok_or("ssh-keygen: no stdin")?
        .write_all(statement)
        .map_err(|error| format!("ssh-keygen: {error}"))?;
    let output = child
        .wait_with_output()
        .map_err(|error| format!("ssh-keygen: {error}"))?;
    let said = String::from_utf8_lossy(&output.stdout);
    if !output.status.success() {
        return Err(format!(
            "{id}: the owner's signature does not verify ({})",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    if !plain && !said.contains("-SK key") {
        return Err(format!(
            "{id}: signed by a key that is not a hardware (-SK) key"
        ));
    }
    Ok(())
}

/// Whether ruling `id` is admitted: grandfathered, or registered at `rulings_rev` (`<RULINGS>/<id>.ruling` and its
/// `.sig`) with a signature that verifies against the trust file at `trust_rev`.
fn admitted(root: &Path, trust_rev: &str, rulings_rev: &str, id: &str, plain: bool) -> bool {
    if GRANDFATHERED.contains(&id) {
        return true;
    }
    if !is_ruling(id) {
        return false;
    }
    let show =
        |rev: &str, path: &str| git_bytes(root, &["cat-file", "blob", &format!("{rev}:{path}")]);
    let (Ok(trust), Ok(statement), Ok(signature)) = (
        show(trust_rev, TRUST),
        show(rulings_rev, &format!("{RULINGS}/{id}.ruling")),
        show(rulings_rev, &format!("{RULINGS}/{id}.ruling.sig")),
    ) else {
        return false;
    };
    let scratch =
        std::env::temp_dir().join(format!("busbar-abi-ruling-{}-{id}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch);
    if std::fs::create_dir_all(&scratch).is_err() {
        return false;
    }
    let verdict = verify_ruling(id, &statement, &signature, &trust, &scratch, plain);
    let _ = std::fs::remove_dir_all(&scratch);
    verdict.is_ok()
}

/// The commit ids a ruling statement admits: each line `admits: <id>` whose id is exactly 40 lower-case hex digits.
pub(crate) fn admits(statement: &str) -> Vec<String> {
    statement
        .lines()
        .filter_map(|line| line.strip_prefix(ADMITS))
        .filter(|id| id.len() == 40 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .map(str::to_owned)
        .collect()
}

/// The commits the registry admits without a trailer: the [`admits`] ids of each registered ruling (`(id, statement)`)
/// whose statement names its own id and that `signed` verifies. A grandfathered id admits nothing: an admission
/// always needs the owner's signature.
pub(crate) fn admitted_commits(
    rulings: &[(String, String)],
    signed: &dyn Fn(&str) -> bool,
) -> Vec<String> {
    rulings
        .iter()
        .filter(|(id, statement)| {
            !GRANDFATHERED.contains(&id.as_str()) && statement_ok(id, statement) && signed(id)
        })
        .flat_map(|(_, statement)| admits(statement))
        .collect()
}

/// The findings for the commits that change guarded paths without an admitted ruling.
pub(crate) fn admitted_findings(changed: &[Changed], admit: &dyn Fn(&str) -> bool) -> Vec<String> {
    changed
        .iter()
        .filter(|change| !change.rulings.iter().any(|value| admit(value.trim())))
        .map(|change| {
            format!(
                "{}: changes {} (the frozen plugin interface or its guard) without an `{TRAILER}: <id>` trailer \
                 naming a ruling the owner signed ({RULINGS}/<id>.ruling + .sig, verified against {TRUST} at the \
                 range's base) or a grandfathered one; an interface change needs the owner's signed ruling",
                change.id,
                change.paths.join(", ")
            )
        })
        .collect()
}

pub(crate) fn abi_frozen(root: &Path, args: &[String]) -> Outcome {
    abi_frozen_in(root, args, false)
}

/// [`abi_frozen`], with `plain` admitting a plain (non-hardware) signing key: tests only.
pub(crate) fn abi_frozen_in(root: &Path, args: &[String], plain: bool) -> Outcome {
    let [from, to] = args else {
        return Err("usage: abi-frozen <from> <to> (the pushed range)".into());
    };
    let new_ref = from.bytes().all(|b| b == b'0');
    let range = if new_ref {
        to.clone()
    } else {
        format!("{from}..{to}")
    };
    // The trust file comes from before the push (a push that swaps it judges itself by the old one); a new ref has
    // no before, so its own tip is read.
    let trust_rev = if new_ref { to.as_str() } else { from.as_str() };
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
    let admit = |id: &str| admitted(root, trust_rev, to, id, plain);
    if !changed.is_empty() {
        // A commit merged without a trailer is admitted only when a ruling registered at `to` and signed (trust at
        // the range's base) names its full id on an `admits:` line.
        let prefix = format!("{RULINGS}/");
        let listed = git(root, &["ls-tree", "--name-only", to, &prefix], None)?;
        let mut rulings = Vec::new();
        for name in listed.lines() {
            let Some(id) = name
                .strip_prefix(&prefix)
                .and_then(|file| file.strip_suffix(".ruling"))
            else {
                continue;
            };
            let statement = git(root, &["cat-file", "blob", &format!("{to}:{name}")], None)?;
            rulings.push((id.to_owned(), statement));
        }
        let cleared = admitted_commits(&rulings, &admit);
        changed.retain(|change| !cleared.contains(&change.id));
    }
    Ok(admitted_findings(&changed, &admit))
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

/// `git -C <root> <args>`: its stdout bytes, or the error that stopped it.
fn git_bytes(root: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|error| format!("git {}: {error}", args.join(" ")))?;
    if !output.status.success() {
        return Err(format!("git {} failed", args.join(" ")));
    }
    Ok(output.stdout)
}
