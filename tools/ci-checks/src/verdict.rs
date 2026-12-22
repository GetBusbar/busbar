// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `verdict <junit-dir>[,<junit-dir>...] <job>...`: the ONE verdict of a CI pipeline (busbar-ci
//! `templates/engine.yml`). It judges the JUnit reports the test partitions left in the
//! `<junit-dir>`s against [`KNOWN`], the known-failures ratchet (the tooling repo's old
//! `ci/scripts/ratchet.sh`, as code). It is red when:
//! - a partition left no report. A `parallel: n` job's partitions are named `<job>-<i>-<n>` by
//!   GitLab. A partition runs nextest with its own profile `ci-<job>-<i>-<n>` (`.config/nextest.toml`),
//!   so its report is nextest's own `<store>/ci-<job>-<i>-<n>/junit.xml`, read where nextest wrote
//!   it: a junit dir is a nextest store (`target/nextest`; dist/default has its own), and CI copies
//!   nothing. A flat `<job>-<i>-<n>-*.xml` in a junit dir is read too. Every `<job>` needs a report for each i in 1..=n,
//!   n read from the names themselves, so the count is written once (the job's `parallel:`). A
//!   report that holds no test case counts as no report. Not run is not pass;
//! - a test outside the list fails (new: fix it or revert what broke it; never list it);
//! - a listed test passes (fixed: remove it, the list only shrinks) or did not run (absent from
//!   every report, or skipped);
//! - a commit after [`BASE`] adds an id to the list (its git history: the list only shrinks);
//! - strict (a push to main, a final tag `vX.Y.Z`): the list is not empty, or any test fails.
//!
//! An rc tag is judged as dev and qa are (its signed waiver is the release programs' to check). A
//! `job:` line is never counted (named in the log). The perf-cap tests of [`PERF`] run in their own
//! non-gating job and are not judged at all. The failing ids are written to [`FAILING`].

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::Outcome;

/// The known-failures list: one failing test id (`<binary_id>::<test>`) per line, `#` comments.
pub(crate) const KNOWN: &str = "ci/known-failures.txt";
/// The perf-cap tests: `binary_id TAB test TAB source` per line (perf_cap_tests_tests.rs).
pub(crate) const PERF: &str = "ci/perf-cap-tests.txt";
/// Where the failing ids of this pipeline are written (a CI artifact the lander reads).
pub(crate) const FAILING: &str = "ci-reports/failing-ids.txt";
/// The history floor: the shrink-only rule judges every commit after it. It was the engine's first
/// exact list (872184a6, "exact list from run 38189 (123)"); it is now e642ef54, the commit that
/// dropped the row cd912b1f re-added, so that settled add no longer reds every verdict. A history
/// without it starts where the list was created.
pub(crate) const BASE: &str = "e642ef540d689067c32ec71f8f0445e4168e3150";
const USAGE: &str = "usage: busbar-ci-checks verdict <junit-dir>[,<junit-dir>...] <job>...";
/// The profile prefix of a partition's own nextest profile: `ci-<job>-<i>-<n>`.
const PROFILE: &str = "ci-";
/// The report nextest writes in each profile's store directory (`[profile.ci.junit] path`).
const STORE_REPORT: &str = "junit.xml";

/// Per job, the partitions that left a report: index -> the count its name states.
pub(crate) type Partitions = BTreeMap<String, BTreeMap<u32, u32>>;

/// How strictly a pipeline is judged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    /// dev, qa and an rc tag: the list may hold failing tests, and only shrinks.
    Ratchet,
    /// main and a final tag: the list is empty and every test passes.
    Strict,
}

impl Mode {
    /// The mode of a pipeline from GitLab's `CI_COMMIT_BRANCH` and `CI_COMMIT_TAG` (empty when unset).
    pub(crate) fn of(branch: &str, tag: &str) -> Mode {
        let strict = if tag.is_empty() {
            branch == "main"
        } else {
            !tag.contains("-rc.")
        };
        if strict {
            Mode::Strict
        } else {
            Mode::Ratchet
        }
    }
}

/// One test case's end in one report.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Status {
    Skip,
    Pass,
    Fail,
}

/// The CLI form: the mode from the environment, the tree and the reports under the current directory.
pub(crate) fn verdict(args: &[String]) -> Outcome {
    let Some((junit, jobs)) = args.split_first() else {
        return Err(USAGE.to_owned());
    };
    let env = |key: &str| std::env::var(key).unwrap_or_default();
    let mode = Mode::of(&env("CI_COMMIT_BRANCH"), &env("CI_COMMIT_TAG"));
    let dirs: Vec<&Path> = junit
        .split(',')
        .filter(|d| !d.is_empty())
        .map(Path::new)
        .collect();
    judge_in(Path::new("."), &dirs, jobs, mode)
}

/// The findings that make the verdict red, over the reports of one or more junit dirs (nextest stores) at
/// once; an error when a report or the list's history cannot be read.
pub(crate) fn judge_in(root: &Path, junit: &[&Path], jobs: &[String], mode: Mode) -> Outcome {
    if jobs.is_empty() || junit.is_empty() {
        return Err(USAGE.to_owned());
    }
    let mut red = Vec::new();
    let (status, partitions) = reports(junit, jobs)?;
    red.extend(missing(jobs, &partitions));

    let perf = perf_ids(&read_optional(&root.join(PERF))?);
    let (job_lines, listed): (Vec<String>, Vec<String>) = ids(&read_optional(&root.join(KNOWN))?)
        .into_iter()
        .partition(|id| id.starts_with("job:"));
    let list: BTreeSet<String> = listed.into_iter().filter(|id| !perf.contains(id)).collect();
    let judged = || status.iter().filter(|(id, _)| !perf.contains(*id));
    let failing: BTreeSet<&String> = judged()
        .filter(|(_, s)| **s == Status::Fail)
        .map(|(id, _)| id)
        .collect();
    let ran: BTreeSet<&String> = judged()
        .filter(|(_, s)| **s != Status::Skip)
        .map(|(id, _)| id)
        .collect();

    let out = root.join(FAILING);
    if let Some(dir) = out.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let text: String = failing.iter().map(|id| format!("{id}\n")).collect();
    std::fs::write(&out, text).map_err(|e| format!("{}: {e}", out.display()))?;

    let new: Vec<&&String> = failing.iter().filter(|id| !list.contains(**id)).collect();
    let fixed: Vec<&String> = list
        .iter()
        .filter(|id| ran.contains(id) && !failing.contains(id))
        .collect();
    let not_run: Vec<&String> = list.iter().filter(|id| !ran.contains(id)).collect();
    println!(
        "verdict ({mode:?}): {} test(s) ran, failing {} (list {}): new {}, fixed {}, not run {}; perf caps not judged {}",
        ran.len(),
        failing.len(),
        list.len(),
        new.len(),
        fixed.len(),
        not_run.len(),
        perf.len()
    );
    for line in &job_lines {
        println!("verdict: {KNOWN}: `{line}` is not a test id and is never counted: remove it");
    }

    match mode {
        Mode::Strict => {
            if !list.is_empty() {
                red.push(format!(
                    "strict: {KNOWN} must be empty here (it lists {}); a final release has no waiver",
                    list.len()
                ));
            }
            red.extend(failing.iter().map(|id| format!("strict: {id} fails")));
        }
        Mode::Ratchet => {
            red.extend(new.iter().map(|id| {
                format!("NEW failure (not in {KNOWN}): {id}: fix it or revert what broke it; never list it")
            }));
            red.extend(fixed.iter().map(|id| {
                format!(
                    "{id} is listed in {KNOWN} and passes now: remove it (the list only shrinks)"
                )
            }));
            red.extend(not_run.iter().map(|id| {
                format!("{id} is listed in {KNOWN} and did NOT RUN (absent from every report, or skipped): not run is not pass, nor fixed")
            }));
            red.extend(history(root, KNOWN, BASE)?);
        }
    }
    Ok(red)
}

/// Every test case of the reports of `jobs` in `junit` (failed in one report = failed; ran in one =
/// ran), and per job the partitions that reported (index -> count).
fn reports(
    junit: &[&Path],
    jobs: &[String],
) -> Result<(BTreeMap<String, Status>, Partitions), String> {
    let mut status: BTreeMap<String, Status> = BTreeMap::new();
    let mut partitions = Partitions::new();
    let mut files = Vec::new();
    for dir in junit {
        files.extend(report_files(dir)?);
    }
    files.sort();
    for (stem, file) in files {
        let Some((job, index, count)) = partition(&stem, jobs) else {
            continue;
        };
        let text =
            std::fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
        let found = cases(&text).map_err(|e| format!("{}: {e}", file.display()))?;
        if found.is_empty() {
            continue; // an empty report is no report
        }
        partitions.entry(job).or_default().insert(index, count);
        for (id, s) in found {
            let slot = status.entry(id).or_insert(s);
            *slot = (*slot).max(s);
        }
    }
    Ok((status, partitions))
}

/// The reports of one junit dir, each with the partition stem its name states: a profile's
/// `ci-<stem>/junit.xml` (a nextest store) or a flat `<stem>.xml`. A missing dir holds none.
fn report_files(junit: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let Ok(dir) = std::fs::read_dir(junit) else {
        return Ok(Vec::new()); // no report at all: every partition is missing
    };
    let mut out = Vec::new();
    for entry in dir {
        let path = entry
            .map_err(|e| format!("{}: {e}", junit.display()))?
            .path();
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_owned();
        if path.is_dir() {
            let report = path.join(STORE_REPORT);
            if let (Some(stem), true) = (name.strip_prefix(PROFILE), report.is_file()) {
                out.push((stem.to_owned(), report));
            }
        } else if let Some(stem) = name.strip_suffix(".xml") {
            out.push((stem.to_owned(), path));
        }
    }
    Ok(out)
}

/// The partitions with no report: every job needs i = 1..=n, all its reports naming the same n.
pub(crate) fn missing(jobs: &[String], partitions: &Partitions) -> Vec<String> {
    let mut red = Vec::new();
    for job in jobs {
        let Some(seen) = partitions.get(job) else {
            red.push(format!(
                "{job}: no partition left a report (never started, no archive, runner lost or cancelled): not run is not pass"
            ));
            continue;
        };
        let counts: BTreeSet<u32> = seen.values().copied().collect();
        if counts.len() > 1 {
            red.push(format!(
                "{job}: its reports name different partition counts {counts:?}"
            ));
        }
        let count = counts.into_iter().max().unwrap_or(0);
        for index in (1..=count).filter(|i| !seen.contains_key(i)) {
            red.push(format!(
                "{job} {index}/{count}: no report (never started, no archive, runner lost or cancelled): not run is not pass"
            ));
        }
    }
    red
}

/// Which partition a report is: `<job>-<i>-<n>[-anything]` for one of `jobs`, 1 <= i <= n.
pub(crate) fn partition(stem: &str, jobs: &[String]) -> Option<(String, u32, u32)> {
    jobs.iter().find_map(|job| {
        let rest = stem.strip_prefix(job.as_str())?.strip_prefix('-')?;
        let mut parts = rest.splitn(3, '-');
        let index: u32 = parts.next()?.parse().ok()?;
        let count: u32 = parts.next()?.parse().ok()?;
        (1..=count)
            .contains(&index)
            .then(|| (job.clone(), index, count))
    })
}

/// The test cases of one JUnit report, `<classname>::<name>` each: failed when the case holds a
/// `<failure>` or `<error>`, skipped when it holds `<skipped>`, else passed. (nextest's
/// `<flakyFailure>` and `<rerunFailure>` are not failures; nothing is retried in CI anyway.)
pub(crate) fn cases(xml: &str) -> Result<Vec<(String, Status)>, String> {
    if !xml.contains("<testsuite") {
        return Err("not a JUnit report (no <testsuite>)".to_owned());
    }
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(at) = find_element(rest, "testcase") {
        let tail = &rest[at + "<testcase".len()..];
        let end = tail.find('>').ok_or("a <testcase> tag is not closed")?;
        let tag = &tail[..end];
        let name = attribute(tag, "name").ok_or("a <testcase> has no name")?;
        let class = attribute(tag, "classname").unwrap_or_default();
        let after = &tail[end + 1..];
        let (body, next) = if tag.ends_with('/') {
            ("", after)
        } else {
            let close = after
                .find("</testcase>")
                .ok_or_else(|| format!("<testcase name=\"{name}\"> is not closed"))?;
            (&after[..close], &after[close + "</testcase>".len()..])
        };
        let status =
            if find_element(body, "failure").is_some() || find_element(body, "error").is_some() {
                Status::Fail
            } else if find_element(body, "skipped").is_some() {
                Status::Skip
            } else {
                Status::Pass
            };
        out.push((format!("{class}::{name}"), status));
        rest = next;
    }
    let close = if find_element(xml, "testsuites").is_some() {
        "</testsuites>"
    } else {
        "</testsuite>"
    };
    if !out.is_empty() && !xml.trim_end().ends_with(close) {
        return Err("the report is cut off (its root element is not closed)".to_owned());
    }
    Ok(out)
}

/// The byte offset of the first `<name` start tag in `text` (followed by a space, `>` or `/`).
fn find_element(text: &str, name: &str) -> Option<usize> {
    let open = format!("<{name}");
    text.match_indices(&open).map(|(i, _)| i).find(|i| {
        text[i + open.len()..].starts_with(|c: char| c.is_whitespace() || c == '>' || c == '/')
    })
}

/// The value of attribute `key` in a start tag's text, XML entities resolved.
fn attribute(tag: &str, key: &str) -> Option<String> {
    let pattern = format!("{key}=\"");
    tag.match_indices(&pattern)
        .map(|(i, _)| i)
        .find(|i| *i > 0 && tag[..*i].ends_with(char::is_whitespace))
        .and_then(|i| {
            let value = &tag[i + pattern.len()..];
            value.find('"').map(|end| unescape(&value[..end]))
        })
}

fn unescape(value: &str) -> String {
    value
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// The ids of a list: each line trimmed; blank and `#` lines skipped; sorted, unique.
pub(crate) fn ids(text: &str) -> Vec<String> {
    let set: BTreeSet<String> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_owned)
        .collect();
    set.into_iter().collect()
}

/// The perf-cap ids as the reports name them, `<binary_id>::<test>`.
pub(crate) fn perf_ids(text: &str) -> BTreeSet<String> {
    text.lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| {
            let mut fields = l.split('\t');
            match (fields.next(), fields.next()) {
                (Some(binary), Some(test)) if !binary.is_empty() && !test.is_empty() => {
                    Some(format!("{binary}::{test}"))
                }
                _ => None,
            }
        })
        .collect()
}

fn read_optional(path: &Path) -> Result<String, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Every commit after `base` (or after the list's creation, when HEAD does not descend from `base`)
/// that adds an id to `list`, judged against its first parent: the list may only shrink.
pub(crate) fn history(root: &Path, list: &str, base: &str) -> Outcome {
    if !root.join(list).exists() {
        return Ok(Vec::new());
    }
    // A shallow clone's oldest commit seems to create the list, so an id added there would pass. An empty
    // list exempts no test, so there is nothing its history has to vouch for.
    if git(root, &["rev-parse", "--is-shallow-repository"])?.trim() == "true" {
        if ids(&read_optional(&root.join(list))?).is_empty() {
            return Ok(Vec::new());
        }
        return Err(format!(
            "the clone is shallow, so the history of {list} is unknown; the job needs GIT_DEPTH 0"
        ));
    }
    let first = if git(root, &["merge-base", "--is-ancestor", base, "HEAD"]).is_ok() {
        base.to_owned()
    } else {
        let created = git(root, &["log", "--diff-filter=A", "--format=%H", "--", list])?;
        created
            .lines()
            .last()
            .ok_or_else(|| format!("{list} has no commit that created it (a shallow clone?)"))?
            .to_owned()
    };
    let range = format!("{first}..HEAD");
    // Full history: the default walk drops a merge that takes the list whole from its second parent.
    let commits = git(
        root,
        &[
            "log",
            "--full-history",
            "--reverse",
            "--format=%H",
            &range,
            "--",
            list,
        ],
    )?;
    let mut red = Vec::new();
    for commit in commits.lines() {
        let parent = format!("{commit}^1");
        let diff = git(root, &["diff", &parent, commit, "--", list])?;
        let added: Vec<&str> = diff
            .lines()
            .filter_map(|l| l.strip_prefix('+'))
            .filter(|l| !l.starts_with('+'))
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect();
        if !added.is_empty() {
            red.push(format!(
                "commit {commit} adds to {list} (it may only shrink): {}",
                added.join(" ")
            ));
        }
    }
    Ok(red)
}

fn git(root: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .map_err(|e| format!("git {}: {e}", args.join(" ")))?;
    if !out.status.success() {
        return Err(format!(
            "git {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}
