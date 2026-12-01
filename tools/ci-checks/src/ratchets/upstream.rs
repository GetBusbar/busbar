// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `fork-pins`, the upstream half (forks rule, 30 Nov: no fork outlives its upstream merge). Every
//! `[patch.crates-io]` row of a tracked manifest that takes a crate from a git fork or an in-tree
//! `third_party/` copy names, in the comment block above it, where its change went upstream:
//!
//! ```toml
//! # upstream: <the pull request URL, PR_HOST/<owner>/<repo>/pull/<n>>  (one line per pull request)
//! # release: 0.11.0                                           (optional: the release that will carry it)
//! # upstream: pending <why: what is prepared, who files it>   (no pull request yet)
//! ```
//!
//! A row with neither is a finding. Then each cited pull request is asked of its forge, and the crate of
//! crates.io:
//!
//! - closed without a merge: a finding (re-propose it or rework the row);
//! - every cited one merged and no `# release:` line: a finding (name the release to wait for, or move);
//! - every cited one merged and crates.io's newest version reaches `# release:`: a finding (the change is
//!   released: drop the row and take the crate);
//! - otherwise (one still open, the release not out yet, or part of the change still `pending`): clean.
//!
//! The decision is [`judge`], a pure function of the row and the answers; [`ask_forge`] and
//! [`ask_crates_io`] fetch the answers with curl.

use std::process::Command;

/// Where every cited pull request lives: the URL prefix a `# upstream:` line names (a URL literal, whose host
/// is the forge's name, not core's).
const PR_HOST: &str = "https://github.com/";
/// The forge's pulls API, asked for each cited pull request's state.
const PULLS_API: &str = "https://api.github.com/repos";

/// A pull request's state as its forge reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PrState {
    Open,
    Merged,
    ClosedUnmerged,
}

/// One fork row of a manifest's `[patch.crates-io]`, with what its comment block cites.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ForkRow {
    pub(crate) manifest: String,
    pub(crate) name: String,
    /// The `git` URL, or the `path` of an in-tree copy.
    pub(crate) source: String,
    pub(crate) prs: Vec<String>,
    pub(crate) pending: Option<String>,
    pub(crate) release: Option<String>,
}

/// The comment lines' citations: (pull request URLs, pending reason, release).
fn citations(block: &[String]) -> (Vec<String>, Option<String>, Option<String>) {
    let mut prs = Vec::new();
    let mut pending = None;
    let mut release = None;
    for line in block {
        let text = line.trim_start_matches('#').trim();
        let rest = text
            .strip_prefix("upstream PR:")
            .or_else(|| text.strip_prefix("upstream:"));
        if let Some(rest) = rest {
            let rest = rest.trim();
            if let Some(why) = rest.strip_prefix("pending") {
                pending = Some(why.trim().to_owned());
            } else if let Some(url) = rest.split_whitespace().next() {
                if pr_parts(url).is_some() {
                    prs.push(url.to_owned());
                }
            }
        } else if let Some(rest) = text.strip_prefix("release:") {
            release = rest.split_whitespace().next().map(str::to_owned);
        }
    }
    (prs, pending, release)
}

/// The `(owner, repo, number)` of a pull request URL, [`PR_HOST`]`<owner>/<repo>/pull/<n>`.
pub(crate) fn pr_parts(url: &str) -> Option<(&str, &str, u64)> {
    let rest = url.strip_prefix(PR_HOST)?;
    let mut parts = rest.trim_end_matches('/').split('/');
    let owner = parts.next()?;
    let repo = parts.next()?;
    if parts.next()? != "pull" {
        return None;
    }
    let number = parts.next()?.parse().ok()?;
    if parts.next().is_some() || owner.is_empty() || repo.is_empty() {
        return None;
    }
    Some((owner, repo, number))
}

/// The value of `key = "<value>"` inside one inline-table row.
fn field<'a>(row: &'a str, key: &str) -> Option<&'a str> {
    let at = row.find(&format!("{key} = \""))?;
    let rest = &row[at + key.len() + 4..];
    rest.split('"').next()
}

/// Every fork row of `manifest`'s `[patch.crates-io]`: a `git` source, or a `path` under `third_party/`.
/// A row takes the comment block above it; rows directly under one block share it.
pub(crate) fn fork_rows(manifest: &str, path: &str) -> Vec<ForkRow> {
    let mut rows = Vec::new();
    let mut in_patch = false;
    let mut block: Vec<String> = Vec::new();
    let mut last_was_comment = false;
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_patch = line == "[patch.crates-io]";
            block.clear();
            last_was_comment = false;
            continue;
        }
        if line.is_empty() {
            block.clear();
            last_was_comment = false;
            continue;
        }
        if line.starts_with('#') {
            if !last_was_comment {
                block.clear();
            }
            block.push(line.to_owned());
            last_was_comment = true;
            continue;
        }
        last_was_comment = false;
        if !in_patch {
            continue;
        }
        let Some((name, spec)) = line.split_once('=') else {
            continue;
        };
        let source = match (field(spec, "git"), field(spec, "path")) {
            (Some(git), _) => git,
            (None, Some(path)) if path.contains("third_party/") => path,
            _ => continue,
        };
        let (prs, pending, release) = citations(&block);
        rows.push(ForkRow {
            manifest: path.to_owned(),
            name: name.trim().to_owned(),
            source: source.to_owned(),
            prs,
            pending,
            release,
        });
    }
    rows
}

/// `a >= b` over dotted numeric versions (a pre-release suffix of a part counts as below its number).
pub(crate) fn version_reaches(a: &str, b: &str) -> bool {
    let parse = |v: &str| -> Vec<(u64, bool)> {
        v.split('.')
            .map(|part| {
                let digits: String = part.chars().take_while(char::is_ascii_digit).collect();
                (digits.parse().unwrap_or(0), digits.len() == part.len())
            })
            .collect()
    };
    let (a, b) = (parse(a), parse(b));
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or((0, true));
        let y = b.get(i).copied().unwrap_or((0, true));
        if x != y {
            return x.0 > y.0 || (x.0 == y.0 && x.1);
        }
    }
    true
}

/// The rows' citation findings: every fork row cites a pull request or says why none exists yet.
pub(crate) fn citation_findings(rows: &[ForkRow]) -> Vec<String> {
    rows.iter()
        .filter(|row| row.prs.is_empty() && row.pending.is_none())
        .map(|row| {
            format!(
                "{}: {} ({}) cites no upstream pull request: put `# upstream: <pull request URL>` (or `# upstream: pending <why>`) in the comment block above the row",
                row.manifest, row.name, row.source
            )
        })
        .collect()
}

/// The decision for one row, given each cited pull request's state and crates.io's newest version.
pub(crate) fn judge(
    row: &ForkRow,
    states: &[(String, PrState)],
    newest: Option<&str>,
) -> Option<String> {
    let at = format!("{}: {} ({})", row.manifest, row.name, row.source);
    if let Some((url, _)) = states.iter().find(|(_, s)| *s == PrState::ClosedUnmerged) {
        return Some(format!(
            "{at}: {url} was closed without a merge: re-propose the change or rework the row"
        ));
    }
    // Work still to propose (`pending`) keeps the row whatever the cited ones did; it is printed each night.
    if row.pending.is_some() || states.is_empty() || states.iter().any(|(_, s)| *s == PrState::Open)
    {
        return None;
    }
    match (&row.release, newest) {
        (None, _) => Some(format!(
            "{at}: every cited pull request is merged upstream; name the release that carries it (`# release: <version>`) or take the crate"
        )),
        (Some(release), Some(newest)) if version_reaches(newest, release) => Some(format!(
            "{at}: merged upstream and released (crates.io {newest} >= {release}): drop the row and take the crate"
        )),
        _ => None,
    }
}

fn curl(url: &str) -> Result<String, String> {
    let output = Command::new("curl")
        .args([
            "-fsS",
            "-m",
            "60",
            "-H",
            "User-Agent: busbar-fork-pins",
            "-H",
            "Accept: application/json",
            url,
        ])
        .output()
        .map_err(|error| format!("curl {url}: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "curl {url}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// The first `"key": <value>` of a JSON text, as its raw value text (a string's contents unquoted).
pub(crate) fn json_scalar<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let at = json.find(&format!("\"{key}\""))?;
    let rest = json[at + key.len() + 2..]
        .trim_start()
        .strip_prefix(':')?
        .trim_start();
    if let Some(string) = rest.strip_prefix('"') {
        return string.split('"').next();
    }
    let end = rest
        .find(|c: char| c == ',' || c == '}' || c.is_whitespace())
        .unwrap_or(rest.len());
    Some(&rest[..end])
}

/// A pull request's state, from the forge's pulls API answer ([`PULLS_API`]).
pub(crate) fn pr_state(json: &str) -> Option<PrState> {
    let merged = json_scalar(json, "merged_at")?;
    if merged != "null" {
        return Some(PrState::Merged);
    }
    match json_scalar(json, "state")? {
        "open" => Some(PrState::Open),
        "closed" => Some(PrState::ClosedUnmerged),
        _ => None,
    }
}

pub(crate) fn ask_forge(url: &str) -> Result<PrState, String> {
    let (owner, repo, number) =
        pr_parts(url).ok_or_else(|| format!("{url}: not a pull request URL"))?;
    let answer = curl(&format!("{PULLS_API}/{owner}/{repo}/pulls/{number}"))?;
    pr_state(&answer).ok_or_else(|| format!("{url}: no state in the forge's answer"))
}

pub(crate) fn ask_crates_io(name: &str) -> Result<Option<String>, String> {
    let answer = curl(&format!("https://crates.io/api/v1/crates/{name}"))?;
    Ok(json_scalar(&answer, "max_stable_version")
        .or_else(|| json_scalar(&answer, "max_version"))
        .filter(|v| *v != "null")
        .map(str::to_owned))
}

/// Every row's findings, citations first, then the upstream answers (fetched once per URL and crate).
pub(crate) fn upstream_findings(rows: &[ForkRow]) -> Result<Vec<String>, String> {
    let mut findings = citation_findings(rows);
    let mut prs: std::collections::BTreeMap<String, PrState> = Default::default();
    let mut newest: std::collections::BTreeMap<String, Option<String>> = Default::default();
    for row in rows {
        let mut states = Vec::new();
        for url in &row.prs {
            if !prs.contains_key(url) {
                prs.insert(url.clone(), ask_forge(url)?);
            }
            states.push((url.clone(), prs[url]));
        }
        if row.release.is_some() && !newest.contains_key(&row.name) {
            newest.insert(row.name.clone(), ask_crates_io(&row.name)?);
        }
        let version = newest.get(&row.name).and_then(Option::as_deref);
        if let Some(finding) = judge(row, &states, version) {
            findings.push(finding);
        }
        if let Some(why) = &row.pending {
            println!(
                "fork-pins: {} {} pending upstream: {why}",
                row.manifest, row.name
            );
        }
    }
    Ok(findings)
}
