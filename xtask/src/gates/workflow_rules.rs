//! THE WORKFLOW-RULES GATE. The rules that outlived the release workflows.
//!
//! This gate was `release-order`: "nothing may be tagged until it has been verified from the
//! consumer side", enforced over the SHAPE OF busbar's own release workflows (`release.yml`,
//! `release-stage.yml`, `docker.yml`, `verify-deploy.yml`). Those workflows are deleted: busbar has
//! one pipeline workflow, `promote.yml`, and the release engine lives in busbar-release. The rules
//! that were ABOUT those files (the staged-verification graph, the draft flag, the red-branch gate,
//! the first gate's run list) went with them, rows and code together.
//!
//! Five rules were never about one file. They are bans over EVERY workflow and composite action
//! that remains (`promote.yml` and the reusable `plugin-*.yml` workflows the plugin repos call),
//! and each has a specific observed failure behind it:
//!
//! * **R1 — no workflow is triggered by a version tag.** A tag is the OUTPUT of a verified release,
//!   never its trigger.
//! * **R11 — no workflow pushes a commit to a release branch.** `qa` and `main` move only by a
//!   fast-forward of a green sha.
//! * **R14 — every third-party action runs from a commit sha** with its tag as a trailing comment,
//!   because an action that can be force-moved under a name we already trust runs with our tokens.
//! * **R15 — every attestation verify names the workflow that signed**, not just the repository.
//! * **R16 — the engine runs from a commit, never a branch or a tag.** Every checkout of
//!   busbar-release names a full 40-hex sha, either in the file or through an env var the job
//!   shape-checks as 40 hex before the checkout (the org variable `vars.ENGINE_REF`, OWNER
//!   2026-10-10: the engine pin lives outside this repo), and every job that downloads the engine
//!   binary runs it only after `sha256sum -c` against `ENGINE_SHA256`.
//! * **R17 — no job hard-codes a vendor runner label.** Every job asks the runner gateway for a
//!   logical size and `vars.RUNNERS` names the label, so a workflow never spells a vendor.
//! * **R18 — a step that downloads the release artifact from its own run runs only where the job
//!   that builds it runs.** `slsa-build` was merge-group-only while the predev->dev pull request's
//!   shards (its rung runs the oracle and conformance) downloaded `slsa-artifact-<sha>` from their
//!   own run: the artifact could never exist there, and #740 failed every run at that download.
//! * **R19 — no job that runs candidate code holds the R2 cache write keys.** The hop judges the
//!   candidate's build scripts, tests and xtask in-process, and every process of a job can read
//!   another's environment: the shards held `secrets.R2_CACHE_ACCESS_KEY_ID` /
//!   `secrets.R2_CACHE_SECRET_ACCESS_KEY` until busbar-release 069f032, which refuses to start a
//!   hop that holds them. They belong to `cache-publish` alone, a job that runs no candidate code.
//!
//! **The parser stays deliberately small, and here that is a correctness argument rather than a
//! dependency one.** The rules are assertions about what a human WROTE (a trailing `# tag` comment
//! on a pin; a `v*` trigger in either of YAML's two sequence spellings), and a general YAML parser
//! normalises exactly that away. This crate also carries no regex dependency, so every pattern is
//! spelled out as explicit scanning, each with its own unit test.
//!
//! **The structural mutations are the selftest.** Each mutation is a real regression written the
//! way it would actually arrive, applied to an overlay of a real workflow, and the gate must go RED
//! naming that rule. A mutation that CHANGES NOTHING is itself a failure: the anchor it edits has
//! moved and the rule is no longer being proven.

use std::collections::BTreeSet;

use crate::ctx::{Ctx, Overlay, WalkSpec};
use crate::gates::{prove_green, prove_red, Gate, Report};
use crate::ledger::{Row, Verdict};

const WORKFLOWS: &str = ".github/workflows";
/// Composite-action manifests. R14 (below) reads `uses:` out of these too, not just workflows: a
/// composite action's `runs.steps` has exactly the same `uses:` shape and the same third-party-code
/// exposure, and a repo that grows one is a repo where "every `uses:` in the tree is a sha" would
/// otherwise quietly stop being true the day the first `action.yml` lands.
// qa-names: .github/actions -- xtask/src/gates/workflow_rules.rs -- no composite action exists today; the scan root is kept so the day one lands R14 already reads it, and the selftest plants one by overlay to prove that
const ACTIONS_DIR: &str = ".github/actions";

/// The floor under the workflow discovery. A scan that finds nothing satisfies every ban, and a
/// tree with fewer workflows than this has lost its subject, not been cleaned: `promote.yml` plus
/// the four reusable `plugin-*.yml` workflows.
const MIN_WORKFLOWS: usize = 5;

/// The rule ids, which are also the ledger row ids.
const RULES: &[&str] = &["R1", "R11", "R14", "R15", "R16", "R17", "R18", "R19"];

/// The release artifact's name prefix: `promote.yml`'s `slsa-build` uploads `slsa-artifact-<sha>`,
/// and the steps that read the release binary download it by that name (R18).
const RELEASE_ARTIFACT: &str = "slsa-artifact-";
/// R16's subject: the release engine's repository, and the name prefix of its CI binary on the
/// `dev-bin` release.
const ENGINE_REPO: &str = "example-private/busbar-release";
const ENGINE_ASSET: &str = "busbar-release-ci-";
/// The shape test R16 requires of a variable engine pin, and the bytes check of the binary.
const SHA40_TEST: &str = "=~ ^[0-9a-f]{40}$";
const SHA256_CHECK: &str = "sha256sum -c";
const SHA256_VAR: &str = "ENGINE_SHA256";
/// The pinned judge's binary on the `dev-bin` release, and the digest its job checks it against
/// (`sha256_linux_x86_64=` of testing/shadow-oracle/oracle-rust.pin).
const ORACLE_ASSET: &str = "busbar-oracle-linux-x86_64-";
const ORACLE_SHA256_VAR: &str = "ORACLE_SHA256";

// -------------------------------------------------------------------------------------------
// THE SMALL PARSER
// -------------------------------------------------------------------------------------------

/// Blank out comment lines. Every rule here is about CODE; these workflows are heavily commented
/// and a rule that matched its own prose would be unfixable without deleting the explanation.
pub fn strip_comments(text: &str) -> String {
    text.lines()
        .map(|l| {
            if l.trim_start().starts_with('#') {
                ""
            } else {
                l
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The text of a top-level `name:` block — its header line plus every indented line under it.
pub fn top_level_block(text: &str, name: &str) -> String {
    let header = format!("{name}:");
    let mut out: Vec<&str> = Vec::new();
    let mut grab = false;
    for line in text.lines() {
        if line.starts_with(&header) {
            grab = true;
            out.push(line);
            continue;
        }
        if grab {
            if line.trim().is_empty() || line.starts_with(' ') || line.starts_with('\t') {
                out.push(line);
            } else {
                break;
            }
        }
    }
    out.join("\n")
}

/// The action reference of a `uses:` line and its trailing tag comment, in either of YAML's two
/// spellings of a step:
///
/// * block: `^\s*(?:-\s+)?uses:\s*(\S+)\s*(#.*)?$`;
/// * flow: `- { uses: <ref>, with: { ... } } # <tag>` — a step written as ONE mapping on one line,
///   the compact spelling a workflow that is only a bootstrap is written in. The comment is what
///   follows the closing brace.
///
/// A rule that read only the block spelling could be switched off by reformatting the step, and a
/// rule a formatting choice can switch off is not a rule.
fn parse_uses(line: &str) -> Option<(String, Option<String>)> {
    let t = line.trim_start();
    let t = t.strip_prefix("- ").map(str::trim_start).unwrap_or(t);
    if t.starts_with('{') {
        return parse_uses_flow(t);
    }
    let rest = t.strip_prefix("uses:")?;
    let rest = rest.trim_start();
    let (reference, tail) = match rest.find(char::is_whitespace) {
        Some(i) => (&rest[..i], rest[i..].trim()),
        None => (rest, ""),
    };
    if reference.is_empty() {
        return None;
    }
    let comment = if tail.starts_with('#') {
        Some(tail.to_string())
    } else if tail.is_empty() {
        None
    } else {
        // Trailing content that is not a comment is not the shape this rule reads.
        return None;
    };
    Some((reference.to_string(), comment))
}

/// The flow-mapping half of [`parse_uses`]: `{ ..., uses: <ref>, ... } # <tag>`.
fn parse_uses_flow(t: &str) -> Option<(String, Option<String>)> {
    let mut from = 0usize;
    let value = loop {
        let at = from + t[from..].find("uses:")?;
        from = at + "uses:".len();
        let before = t[..at].trim_end();
        if before.ends_with('{') || before.ends_with(',') {
            let rest = t[from..].trim_start();
            let end = rest
                .find(|c: char| c.is_whitespace() || c == ',' || c == '}')
                .unwrap_or(rest.len());
            break &rest[..end];
        }
    };
    if value.is_empty() {
        return None;
    }
    let tail = t.rfind('}').map(|i| t[i + 1..].trim()).unwrap_or("");
    let comment = if tail.starts_with('#') {
        Some(tail.to_string())
    } else if tail.is_empty() {
        None
    } else {
        return None;
    };
    Some((value.to_string(), comment))
}

fn is_sha40(s: &str) -> bool {
    s.len() == 40
        && s.chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
}

/// A shell STATEMENT, not a mention. These workflows quote the user-facing command in prose and in
/// error strings; only an invocation at the head of a statement (optionally behind `if`/`!`) is a
/// real check whose flags matter.
fn is_attestation_verify_statement(line: &str) -> bool {
    let mut t = line.trim_start_matches([' ', '\t']);
    if let Some(r) = t.strip_prefix("if ") {
        t = r.trim_start_matches([' ', '\t']);
    }
    if let Some(r) = t.strip_prefix('!') {
        t = r.trim_start_matches([' ', '\t']);
    }
    let Some(rest) = t.strip_prefix("gh attestation verify") else {
        return false;
    };
    rest.is_empty() || rest.starts_with(|c: char| !c.is_alphanumeric() && c != '_')
}

/// `--signer-workflow[= \t]+["']?([^\s"';&|)]+)`. The value stops at shell punctuation: a flag
/// followed by the shell's statement separator is not a workflow path ending in a semicolon.
fn signer_value(cmd: &str) -> Option<String> {
    let i = cmd.find("--signer-workflow")?;
    let rest = &cmd[i + "--signer-workflow".len()..];
    let rest = rest.trim_start_matches(['=', ' ', '\t']);
    let rest = rest.trim_start_matches(['"', '\'']);
    let end = rest
        .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ';' | '&' | '|' | ')'))
        .unwrap_or(rest.len());
    let v = &rest[..end];
    if v.is_empty() {
        None
    } else {
        Some(v.to_string())
    }
}

/// `\bkey\s*:\s*` at the head of a trimmed line, returning what follows.
fn after_key<'a>(trimmed: &'a str, key: &str) -> Option<&'a str> {
    let rest = trimmed.strip_prefix(key)?;
    let rest = rest.trim_start();
    rest.strip_prefix(':')
}

/// A `v*` tag trigger, in BOTH of YAML's sequence spellings.
///
/// The original test saw only the block form. The flow form (`tags: ["v*"]`) is ordinary,
/// idiomatic YAML that the runner treats identically, and it is what a maintainer writes when
/// compressing a trigger block — so the root rule of this whole design could be reinstated in the
/// shorter of two spellings with the lint staying green. A rule a formatting choice can switch off
/// is not a rule.
fn has_v_star_tag_trigger(on_block: &str) -> bool {
    for line in on_block.lines() {
        let t = line.trim_start();
        if let Some(rest) = t.strip_prefix('-') {
            let r = rest.trim_start().trim_start_matches(['"', '\'']);
            if r.starts_with("v*") {
                return true;
            }
        }
        if let Some(rest) = after_key(t, "tags") {
            let r = rest.trim_start();
            let r = r.strip_prefix('[').unwrap_or(r);
            let r = r.trim_start().trim_start_matches(['"', '\'']);
            if r.starts_with("v*") {
                return true;
            }
        }
    }
    false
}

/// Every `git push` command line in a workflow.
fn git_push_lines(text: &str) -> Vec<String> {
    text.lines()
        .filter(|l| contains_git_push(l))
        .map(|l| l.trim().to_string())
        .collect()
}

/// `\bgit\s+(?:-C\s+\S+\s+)?push\b`.
fn contains_git_push(line: &str) -> bool {
    let mut from = 0usize;
    while let Some(rel) = line[from..].find("git ") {
        let i = from + rel;
        let before_ok = i == 0 || {
            let c = line.as_bytes()[i - 1] as char;
            !c.is_alphanumeric() && c != '_' && c != '-'
        };
        from = i + 4;
        if !before_ok {
            continue;
        }
        let mut rest = line[i + 4..].trim_start();
        if let Some(r) = rest.strip_prefix("-C ") {
            let r = r.trim_start();
            let cut = r.find(char::is_whitespace).unwrap_or(r.len());
            rest = r[cut..].trim_start();
        }
        if rest
            .strip_prefix("push")
            .map(|t| t.is_empty() || t.starts_with(|c: char| !c.is_alphanumeric() && c != '_'))
            .unwrap_or(false)
        {
            return true;
        }
    }
    false
}

/// THE DESTINATION IS WHAT MATTERS, AND THE SOURCE SIDE IS NOT ALWAYS `HEAD`.
///
/// This only ever looked for `HEAD:<dst>`, so `git push origin main:main` — the exact form the
/// promote script documents, and the one a workflow copies when it wants to fast-forward a release
/// branch — matched neither that test nor the bare-branch one below. A push straight to a protected
/// branch from a workflow was therefore invisible in its most likely spelling. Read the whole
/// refspec instead: `[+]<src>:<dst>`, any src.
fn refspec_destination(cmd: &str) -> Option<String> {
    let bytes = cmd.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let c = bytes[i] as char;
        if !(c.is_whitespace() || c == '"' || c == '\'') {
            i += 1;
            continue;
        }
        let mut j = i + 1;
        if j < bytes.len() && bytes[j] == b'+' {
            j += 1;
        }
        let src_start = j;
        while j < bytes.len() {
            let c = bytes[j] as char;
            if c.is_whitespace() || c == '"' || c == '\'' || c == ':' {
                break;
            }
            j += 1;
        }
        if j >= bytes.len() || bytes[j] != b':' || j == src_start {
            i += 1;
            continue;
        }
        let mut k = j + 1;
        let dst_start = k;
        while k < bytes.len() {
            let c = bytes[k] as char;
            if c.is_whitespace() || c == '"' || c == '\'' {
                break;
            }
            k += 1;
        }
        if k == dst_start {
            i += 1;
            continue;
        }
        let dst = &cmd[dst_start..k];
        let dst = dst.strip_prefix("refs/heads/").unwrap_or(dst);
        return Some(dst.to_string());
    }
    None
}

/// A BARE `git push origin main` with no refspec. The word-boundary guard keeps this from firing on
/// `main:main`, which the refspec test above owns, and on a branch merely named `main-docs`.
fn pushes_bare_release_branch(cmd: &str) -> bool {
    let Some(i) = cmd.find("origin ") else {
        return false;
    };
    let rest = cmd[i + "origin ".len()..].trim_start();
    let rest = rest.trim_start_matches(['"', '\'', '+']);
    let rest = rest.strip_prefix("refs/heads/").unwrap_or(rest);
    for branch in ["main", "qa"] {
        if let Some(tail) = rest.strip_prefix(branch) {
            let ok = tail.is_empty()
                || !tail.starts_with(|c: char| {
                    c.is_alphanumeric() || c == '_' || c == ':' || c == '/' || c == '-'
                });
            if ok {
                return true;
            }
        }
    }
    false
}

/// A line that opens a YAML key at exactly `indent` spaces: not a comment, not a sequence item,
/// not deeper.
fn opens_key_at(line: &str, indent: usize) -> bool {
    let b = line.as_bytes();
    b.len() > indent
        && b[..indent].iter().all(|c| *c == b' ')
        && !matches!(b[indent], b' ' | b'\t' | b'#' | b'-')
}

/// An `if:` condition as written, without its `${{ }}` wrapper or the double quotes around the
/// whole of it (a single quote that ends the condition, `== 'true'`, is the condition's own).
fn bare_condition(raw: &str) -> String {
    let c = raw.trim();
    let c = c
        .strip_prefix('"')
        .and_then(|r| r.strip_suffix('"'))
        .unwrap_or(c)
        .trim();
    let c = c.strip_prefix("${{").unwrap_or(c);
    let c = c.strip_suffix("}}").unwrap_or(c);
    c.trim().to_string()
}

/// A job's own `if:` (the line opening `if:` at four spaces), bare. `None`: the job is
/// unconditional.
fn job_condition(lines: &[&str]) -> Option<String> {
    lines
        .iter()
        .find(|l| opens_key_at(l, 4) && l.trim_start().starts_with("if:"))
        .map(|l| bare_condition(&l.trim_start()["if:".len()..]))
}

/// A job's steps: each step's lines, its item line first. The items sit at the indent of the first
/// `- ` line under `steps:`; deeper lines (a `run: |` body, a block `with:`) belong to the step.
fn steps_of<'a>(lines: &[&'a str]) -> Vec<Vec<&'a str>> {
    let mut out: Vec<Vec<&'a str>> = Vec::new();
    let Some(start) = lines
        .iter()
        .position(|l| opens_key_at(l, 4) && l.trim_end() == "    steps:")
    else {
        return out;
    };
    let mut indent: Option<usize> = None;
    for line in &lines[start + 1..] {
        if opens_key_at(line, 4) {
            break;
        }
        let lead = line.len() - line.trim_start().len();
        let item = line.trim_start().starts_with("- ");
        if item && indent.is_none() {
            indent = Some(lead);
        }
        if item && Some(lead) == indent {
            out.push(vec![*line]);
        } else if let Some(step) = out.last_mut() {
            step.push(*line);
        }
    }
    out
}

/// A step's own `if:`, bare, in either spelling: `- if: X` or an `if:` line of the step (block),
/// or `- { if: X, uses: ... }` (flow). `None`: the step is unconditional.
fn step_condition(step: &[&str]) -> Option<String> {
    let first = step.first()?.trim_start().strip_prefix("- ")?.trim_start();
    if let Some(flow) = first.strip_prefix('{') {
        let flow = flow.trim_start();
        let rest = match flow.strip_prefix("if:") {
            Some(r) => r,
            None => &flow[flow.find(", if:")? + ", if:".len()..],
        };
        let end = [
            ", uses:",
            ", run:",
            ", with:",
            ", id:",
            ", name:",
            ", env:",
            ", working-directory:",
            ", continue-on-error:",
        ]
        .iter()
        .filter_map(|k| rest.find(k))
        .min()
        .unwrap_or(rest.len());
        return Some(bare_condition(&rest[..end]));
    }
    if let Some(rest) = first.strip_prefix("if:") {
        return Some(bare_condition(rest));
    }
    step[1..]
        .iter()
        .map(|l| l.trim_start())
        .find_map(|l| l.strip_prefix("if:"))
        .map(bare_condition)
}

/// R18 over one workflow's comment-stripped text. Every step that downloads the release artifact
/// from its OWN run (no `run-id:`) must run only where a job of this run uploads it. The step is
/// safe when it waits on the builder's success (`needs.<builder>.result == 'success'`), or when
/// the builder's `if:` does not narrow it by event; a builder narrowed by event
/// (`github.event_name`, `github.base_ref`) must also admit the step's own condition, written into
/// its `if:` as one of the alternatives. No builder at all is the same red: the artifact can never
/// exist in that run.
fn release_artifact_findings(name: &str, text: &str) -> Vec<Finding> {
    fn carries(step: &[&str], verb: &str) -> bool {
        let body = step.join("\n");
        body.contains(verb) && body.contains(RELEASE_ARTIFACT)
    }
    let jobs = jobs_of(text);
    let builders: Vec<(&str, Option<String>)> = jobs
        .iter()
        .filter(|(_, lines)| {
            steps_of(lines)
                .iter()
                .any(|s| carries(s, "upload-artifact"))
        })
        .map(|(id, lines)| (id.as_str(), job_condition(lines)))
        .collect();
    let mut bad = Vec::new();
    for (job, lines) in &jobs {
        for step in steps_of(lines) {
            if !carries(&step, "download-artifact") || step.join("\n").contains("run-id:") {
                continue;
            }
            let gate = step_condition(&step).unwrap_or_default();
            let when = if gate.is_empty() {
                "always"
            } else {
                gate.as_str()
            };
            if builders.is_empty() {
                bad.push(Finding::new(
                    "R18",
                    format!(
                        "{name}: job `{job}` downloads the release artifact \
                         (`{RELEASE_ARTIFACT}*`) from its own run, and no job of this workflow \
                         uploads it, so the download can never find it. Build it in this run, or \
                         download it by `run-id:` from the run that built it."
                    ),
                ));
                continue;
            }
            for (builder, cond) in &builders {
                if gate.contains(&format!("needs.{builder}.result == 'success'")) {
                    continue;
                }
                let Some(cond) = cond else { continue };
                let by_event =
                    cond.contains("github.event_name") || cond.contains("github.base_ref");
                if by_event && (gate.is_empty() || !cond.contains(gate.as_str())) {
                    bad.push(Finding::new(
                        "R18",
                        format!(
                            "{name}: job `{job}` downloads the release artifact \
                             (`{RELEASE_ARTIFACT}*`) from its own run when `{when}`, but \
                             `{builder}`, the job that uploads it, runs only when `{cond}`. In \
                             every run where the first holds and the second does not, the artifact \
                             does not exist and the download fails (#740: a merge-group-only \
                             slsa-build under the predev->dev pull request's shards). Admit \
                             `{when}` in `{builder}`'s `if:`."
                        ),
                    ));
                }
            }
        }
    }
    bad
}

/// R19's subject: the R2 cache's WRITE keys, as this repository's secrets name them. The read-only
/// pair (`secrets.R2_CACHE_RO_*`) is another name, not a longer spelling of these.
const R2_WRITE_SECRETS: [&str; 2] = [
    "secrets.R2_CACHE_ACCESS_KEY_ID",
    "secrets.R2_CACHE_SECRET_ACCESS_KEY",
];

/// The R2 write-key secrets `text` names, each as a whole name (`secrets.R2_CACHE_ACCESS_KEY_ID2`
/// is not `secrets.R2_CACHE_ACCESS_KEY_ID`).
fn r2_write_secrets_in(text: &str) -> Vec<&'static str> {
    R2_WRITE_SECRETS
        .into_iter()
        .filter(|s| {
            text.match_indices(*s).any(|(at, m)| {
                !text[at + m.len()..]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            })
        })
        .collect()
}

/// How job `lines` runs candidate code, when it does: a step checks out this repository (an
/// `actions/checkout` with no `repository:` is the candidate), runs cargo, or runs the hop (`ci
/// hop` judges the candidate in-process). A job that only downloads the engine, checks out another
/// repository or downloads artifacts runs none.
fn candidate_code(lines: &[&str]) -> Option<&'static str> {
    for step in steps_of(lines) {
        let body = step.join("\n");
        if body.contains("actions/checkout@") && key_value(&body, "repository").is_none() {
            return Some("checks out the candidate");
        }
        if body.contains("cargo ") {
            return Some("runs cargo");
        }
        if body.contains("ci hop") {
            return Some("runs `ci hop` on the candidate");
        }
    }
    None
}

/// R19 over one workflow's comment-stripped text. A job that runs candidate code names no R2 cache
/// write key: not in its own lines (job env, step env, `with:`), and not through the workflow's
/// top-level `env:`, which every job inherits.
fn r2_write_key_findings(name: &str, text: &str) -> Vec<Finding> {
    let top = r2_write_secrets_in(&top_level_block(text, "env"));
    let mut bad = Vec::new();
    for (job, lines) in jobs_of(text) {
        let Some(how) = candidate_code(&lines) else {
            continue;
        };
        let mut held = r2_write_secrets_in(&lines.join("\n"));
        for s in &top {
            if !held.contains(s) {
                held.push(*s);
            }
        }
        if held.is_empty() {
            continue;
        }
        let named = held
            .iter()
            .map(|s| format!("`{s}`"))
            .collect::<Vec<_>>()
            .join(", ");
        bad.push(Finding::new(
            "R19",
            format!(
                "{name}: job `{job}` {how} and names the R2 cache write key(s) {named}: every \
                 candidate process the job starts can read them from its environment, and `ci hop` \
                 refuses to start with them (INFRA). Give it the read-only `secrets.R2_CACHE_RO_*` \
                 keys; the write keys belong to `cache-publish` alone, a job that runs no candidate \
                 code."
            ),
        ));
    }
    bad
}

/// True when there is an actual composite-action manifest to scan, either on disk or planted by a
/// selftest overlay. Mirrors `Ctx::list`'s own `overlay_adds_it` test: `.github/actions` need not
/// exist in the real tree today (it does not) for a plant UNDER it to be a legitimate root, exactly
/// as a plant into any other not-yet-existing directory is (see `Ctx::list`'s own comment on this).
fn has_composite_actions(cx: &Ctx) -> bool {
    if cx.exists(ACTIONS_DIR) {
        return true;
    }
    let prefix = format!("{ACTIONS_DIR}/");
    cx.overlay()
        .map(|ov| ov.paths().any(|p| p.to_string_lossy().starts_with(&prefix)))
        .unwrap_or(false)
}

/// Every composite-action manifest (`action.yml` / `action.yaml`, at any depth under
/// `.github/actions`) as `(relative path, text)`. Empty, not an error, when there is nothing to
/// scan — unlike `workflow_names`'s floor, a repo with zero composite actions today is not a repo
/// that lost its subject.
fn action_manifests(cx: &Ctx) -> Result<Vec<(String, String)>, String> {
    if !has_composite_actions(cx) {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    // TWO SPELLINGS, ONE SCOPE. `yml` and `yaml` are the same manifest under two names, and a
    // repository that spells every one of them `yml` legitimately has zero `yaml` — so each
    // individual walk declares that zero is a real answer FOR IT. What must not be empty is the
    // UNION, and that is checked below rather than per-extension: a `.github/actions` that exists
    // and holds no manifest at all is a scope this rule is reading nothing of, and zero is the
    // passing answer to every ban.
    for ext in ["yml", "yaml"] {
        let files = cx
            .walk(&WalkSpec::new([ACTIONS_DIR]).ext(ext).allow_empty())
            .map_err(|e| e.to_string())?;
        for f in files {
            let rel = f.rel_str();
            if rel.rsplit('/').next() == Some(&format!("action.{ext}")) {
                out.push((rel, f.text));
            }
        }
    }
    if out.is_empty() {
        return Err(format!(
            "{ACTIONS_DIR} is present and holds no `action.yml`/`action.yaml` at any depth. A \
             composite-action directory with no manifest in it is a scope this rule reads nothing \
             of, and nothing read is not a clean pin set. Remove the directory, or add the manifest \
             it exists for."
        ));
    }
    Ok(out)
}

/// The jobs of a workflow (comments already stripped): each job's name and its lines, from its
/// header (a key at exactly two spaces under the top-level `jobs:`) to the next job or top-level key.
fn jobs_of(text: &str) -> Vec<(String, Vec<&str>)> {
    let mut out: Vec<(String, Vec<&str>)> = Vec::new();
    let mut in_jobs = false;
    for line in text.lines() {
        if !line.starts_with(' ') && !line.trim().is_empty() {
            in_jobs = line.trim_end() == "jobs:";
            continue;
        }
        if !in_jobs {
            continue;
        }
        let b = line.as_bytes();
        if b.len() > 2 && b[0] == b' ' && b[1] == b' ' && b[2] != b' ' {
            if let Some(name) = line.trim().strip_suffix(':') {
                out.push((name.to_string(), Vec::new()));
                continue;
            }
        }
        if let Some((_, lines)) = out.last_mut() {
            lines.push(line);
        }
    }
    out
}

/// The value of `key:` in `text` (a flow mapping or a block line), the first time `key` appears as
/// a key (not as the tail of a longer one): a quoted string up to its closing quote, an `${{ }}`
/// expression whole, or a bare scalar up to whitespace, `,` or `}`.
fn key_value(text: &str, key: &str) -> Option<String> {
    let needle = format!("{key}:");
    let mut from = 0usize;
    while let Some(rel) = text[from..].find(&needle) {
        let at = from + rel;
        from = at + needle.len();
        let before = text[..at].chars().next_back();
        if before.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '-' || c == '.') {
            continue;
        }
        let rest = text[from..].trim_start_matches([' ', '\t']);
        let v = if let Some(q) = rest.strip_prefix('"') {
            q.split('"').next().unwrap_or("")
        } else if let Some(q) = rest.strip_prefix('\'') {
            q.split('\'').next().unwrap_or("")
        } else if rest.starts_with("${{") {
            rest.find("}}").map(|i| &rest[..i + 2]).unwrap_or(rest)
        } else {
            let end = rest
                .find(|c: char| c.is_whitespace() || c == ',' || c == '}')
                .unwrap_or(rest.len());
            &rest[..end]
        };
        return Some(v.trim().to_string());
    }
    None
}

/// `${{ env.NAME }}` -> `NAME`.
fn env_ref(v: &str) -> Option<&str> {
    let inner = v.strip_prefix("${{")?.strip_suffix("}}")?.trim();
    let name = inner.strip_prefix("env.")?;
    (!name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        .then_some(name)
}

/// The step span holding line `at` of `lines`: from the nearest `- ` item at or above it to the
/// next item at that indent (exclusive).
fn step_span(lines: &[&str], at: usize) -> String {
    let indent = |l: &str| l.len() - l.trim_start().len();
    let start = (0..=at)
        .rev()
        .find(|&i| lines[i].trim_start().starts_with("- "))
        .unwrap_or(at);
    let ind = indent(lines[start]);
    let end = (start + 1..lines.len())
        .find(|&i| {
            let l = lines[i];
            !l.trim().is_empty() && indent(l) <= ind
        })
        .unwrap_or(lines.len());
    lines[start..end].join("\n")
}

/// R16 over one workflow's text (comments stripped).
///
/// THE ENGINE IS PINNED BY A COMMIT, AND ITS BYTES BY A DIGEST. promote.yml runs busbar-release's
/// engine with the jobs' tokens; a checkout at a branch or a tag runs whatever that name points at
/// today. The pin may be written in the file (a 40-hex sha) or held outside it (OWNER 2026-10-10:
/// the org variable `vars.ENGINE_REF`, so an engine update never waits in predev's merge queue). The
/// variable form is accepted only when the job proves at run time what the file can no longer show:
/// a step BEFORE the checkout tests the variable against 40 hex and exits on anything else (an
/// unset variable must FAIL, never fall back to the default branch an empty `ref:` checks out), and
/// the downloaded binary runs only after `sha256sum -c` against `ENGINE_SHA256`.
fn engine_pin_findings(name: &str, text: &str) -> Vec<Finding> {
    let mut bad = Vec::new();
    let top_env = top_level_block(text, "env");
    for (job, lines) in jobs_of(text) {
        let job_text = lines.join("\n");
        let downloads = job_text.contains(ENGINE_ASSET);
        let verifies = lines
            .iter()
            .any(|l| l.contains(SHA256_CHECK) && l.contains(SHA256_VAR));
        // THE JUDGE'S BYTES TOO: a job that downloads the pinned oracle runs it only after
        // `sha256sum -c` against the pin's digest.
        if job_text.contains(ORACLE_ASSET)
            && !lines
                .iter()
                .any(|l| l.contains(SHA256_CHECK) && l.contains(ORACLE_SHA256_VAR))
        {
            bad.push(Finding::new(
                "R16",
                format!(
                    "{name}: job `{job}` downloads the pinned oracle ({ORACLE_ASSET}*) without \
                     `{SHA256_CHECK}` against ${ORACLE_SHA256_VAR} (oracle-rust.pin's \
                     sha256_linux_x86_64): the judge would be whatever the release holds."
                ),
            ));
        }
        if downloads && !verifies {
            bad.push(Finding::new(
                "R16",
                format!(
                    "{name}: job `{job}` downloads the engine binary ({ENGINE_ASSET}*) without \
                     `{SHA256_CHECK}` against ${SHA256_VAR}: the bytes it runs with this job's \
                     tokens are whatever the release holds under that name today."
                ),
            ));
        }
        for (i, line) in lines.iter().enumerate() {
            if !line.contains(&format!("repository: {ENGINE_REPO}")) {
                continue;
            }
            let span = step_span(&lines, i);
            let Some(r) = key_value(&span, "ref").filter(|r| !r.is_empty()) else {
                bad.push(Finding::new(
                    "R16",
                    format!(
                        "{name}: job `{job}` checks out {ENGINE_REPO} with no `ref:`, so it runs \
                         the engine's default branch, not a pinned commit."
                    ),
                ));
                continue;
            };
            if is_sha40(&r) {
                continue;
            }
            let Some(var) = env_ref(&r) else {
                bad.push(Finding::new(
                    "R16",
                    format!(
                        "{name}: job `{job}` checks out {ENGINE_REPO} at `{r}`, a branch or tag \
                         the engine's owner can move, not a commit. Pin a 40-hex sha, or \
                         `${{{{ env.RELEASE_REF }}}}` from vars.ENGINE_REF with its shape checked."
                    ),
                ));
                continue;
            };
            // The variable's definition: the job's own env first, then the workflow's.
            let def = key_value(&job_text, var).or_else(|| key_value(&top_env, var));
            match def.as_deref() {
                Some(d) if is_sha40(d) => continue,
                Some(d) if d.starts_with("${{") => {}
                other => {
                    bad.push(Finding::new(
                        "R16",
                        format!(
                            "{name}: job `{job}` checks out {ENGINE_REPO} at ${var} = `{}`, which \
                             is not a commit: a branch or tag the engine's owner can move. Pin a \
                             40-hex sha, or set {var} from vars.ENGINE_REF.",
                            other.unwrap_or("(undefined)")
                        ),
                    ));
                    continue;
                }
            }
            let guarded = lines[..i].iter().any(|l| {
                l.contains(SHA40_TEST)
                    && (l.contains(&format!("${var}\""))
                        || l.contains(&format!("${{{var}}}"))
                        || l.contains(&format!("${var} ")))
                    && l.contains("exit")
            });
            if !guarded {
                bad.push(Finding::new(
                    "R16",
                    format!(
                        "{name}: job `{job}` checks out {ENGINE_REPO} at the variable ${var} with \
                         no step before it that tests ${var} `{SHA40_TEST}` and exits: an unset or \
                         malformed variable then checks out the engine's default branch instead \
                         of failing."
                    ),
                ));
            }
            if !verifies {
                bad.push(Finding::new(
                    "R16",
                    format!(
                        "{name}: job `{job}` pins the engine through ${var} but never runs \
                         `{SHA256_CHECK}` against ${SHA256_VAR}: a variable pin is only a pin \
                         when the bytes are checked at run time."
                    ),
                ));
            }
        }
    }
    bad
}

/// One finding, carrying the rule id that owns it so the row set is derived from the findings
/// rather than restated beside them.
#[derive(Debug, Clone)]
pub struct Finding {
    pub rule: &'static str,
    pub message: String,
}

impl Finding {
    fn new(rule: &'static str, message: impl Into<String>) -> Finding {
        Finding {
            rule,
            message: message.into(),
        }
    }
}

#[derive(Debug, Default)]
pub struct WorkflowRulesGate;

/// Is this label one of the runner vendors' own? `self-hosted` and `busbar-canary` exactly, and
/// anything under the `latchkey-` or `busbar-ec2-` families. GitHub-hosted images are the
/// platform floor and are not vendor labels.
fn is_vendor_label(label: &str) -> bool {
    let l = label.trim().trim_matches(['\'', '"']).to_ascii_lowercase();
    l == "self-hosted"
        || l == "busbar-canary"
        || l.starts_with("latchkey-")
        || l.starts_with("busbar-ec2-")
}

/// The vendor labels one `runs-on` value spells. Text outside `${{ }}` is split into its list and
/// mapping pieces; inside an expression only the quoted string literals count, so
/// `${{ x || 'latchkey-large' }}` is refused while `${{ fromJSON(vars.RUNNERS).large.label }}` and
/// `${{ matrix.os }}` have nothing to refuse.
fn vendor_labels_in(value: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = value;
    let mut outside = String::new();
    while let Some(i) = rest.find("${{") {
        outside.push_str(&rest[..i]);
        outside.push(',');
        let after = &rest[i + 3..];
        let end = after.find("}}").unwrap_or(after.len());
        let expr = &after[..end];
        let mut q: Option<char> = None;
        let mut cur = String::new();
        for c in expr.chars() {
            match q {
                None if c == '\'' || c == '"' => q = Some(c),
                Some(d) if c == d => {
                    if is_vendor_label(&cur) {
                        out.push(cur.trim().to_string());
                    }
                    cur.clear();
                    q = None;
                }
                Some(_) => cur.push(c),
                None => {}
            }
        }
        rest = &after[(end + 2).min(after.len())..];
    }
    outside.push_str(rest);
    for piece in outside.split(['[', ']', ',', '{', '}']) {
        let piece = piece.trim();
        let piece = piece.strip_prefix("labels:").unwrap_or(piece).trim();
        if !piece.is_empty() && is_vendor_label(piece) {
            out.push(piece.trim_matches(['\'', '"']).to_string());
        }
    }
    out
}

/// Every vendor label a `runs-on` in this workflow spells, as (line, job, label). A `runs-on` is a
/// scalar, a flow or block list, or the group form whose `labels:` is either of those.
fn vendor_runs_on(text: &str) -> Vec<(usize, String, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let indent = |l: &str| l.len() - l.trim_start().len();
    let mut out = Vec::new();
    let mut in_jobs = false;
    let mut job = String::new();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        let t = line.trim();
        if indent(line) == 0 && !t.is_empty() {
            in_jobs = t == "jobs:";
        }
        if in_jobs && indent(line) == 2 && t.ends_with(':') {
            job = t.trim_end_matches(':').to_string();
        }
        let Some(inline) = t.strip_prefix("runs-on:") else {
            i += 1;
            continue;
        };
        let base = indent(line);
        let mut values = vec![(i + 1, inline.to_string())];
        let mut j = i + 1;
        while j < lines.len() && (lines[j].trim().is_empty() || indent(lines[j]) > base) {
            let b = lines[j].trim();
            let b = b.strip_prefix("- ").unwrap_or(b);
            if !b.starts_with("group:") && !b.is_empty() {
                values.push((j + 1, b.to_string()));
            }
            j += 1;
        }
        for (n, v) in values {
            let v = v.trim();
            let v = v.strip_prefix("labels:").unwrap_or(v);
            let v = match v.find(" #") {
                Some(k) if !v.contains("${{") => &v[..k],
                _ => v,
            };
            for label in vendor_labels_in(v) {
                out.push((n, job.clone(), label));
            }
        }
        i = j;
    }
    out
}

/// The workflow file names, sorted, with the discovery floor applied. A directory listing that
/// silently drops a missing root is what makes "scanned nothing" indistinguishable from "found
/// nothing", and every rule here is a ban.
fn workflow_names(cx: &Ctx) -> Result<Vec<String>, String> {
    let files = cx
        .walk(
            &WalkSpec::new([WORKFLOWS])
                .exclude([".json"])
                .min_files(MIN_WORKFLOWS),
        )
        .map_err(|e| e.to_string())?;
    let mut out: Vec<String> = files
        .iter()
        .map(|f| f.rel_str())
        .filter(|p| p.ends_with(".yml") || p.ends_with(".yaml"))
        .filter_map(|p| p.strip_prefix(&format!("{WORKFLOWS}/")).map(str::to_string))
        .filter(|n| !n.contains('/'))
        .collect();
    out.sort();
    if out.len() < MIN_WORKFLOWS {
        return Err(format!(
            "{WORKFLOWS} yielded {} workflow file(s), under its floor of {MIN_WORKFLOWS}. Every \
             rule in this gate is a ban, and a scan that found nothing satisfies all of them.",
            out.len()
        ));
    }
    Ok(out)
}

pub fn check(cx: &Ctx) -> Result<Vec<Finding>, String> {
    let mut bad: Vec<Finding> = Vec::new();
    let names = workflow_names(cx)?;
    let read = |n: &str| -> Option<String> {
        let p = format!("{WORKFLOWS}/{n}");
        if cx.exists(&p) {
            cx.read(&p).ok()
        } else {
            None
        }
    };

    // R14. EVERY THIRD-PARTY ACTION RUNS FROM A COMMIT SHA, AND A TAG IS NOT A SHA.
    //
    // The dependabot config states this as a rule, at length, and nothing checked it. Every `uses:`
    // in the tree really is a 40-hex sha today, and reverting any one of them to a tag was proven
    // green against every lint in the structure job — a rule written down in a config file's
    // comment and enforced nowhere survives exactly as long as nobody is in a hurry. The scopes
    // that note names are why this is a pipeline rule and not a style rule: an action that can
    // be force-moved under a name we already trust can push an image and mint an attestation, which
    // is to say it can put a user-facing name on bytes nothing in this repository ever built.
    //
    // SCOPE: EVERY WORKFLOW, PLUS EVERY COMPOSITE ACTION. `workflow_names` covers the former; the
    // latter is `action_manifests` (`.github/actions/**/action.yml`), added because a composite
    // action's `runs.steps` carries the identical `uses:` shape and the identical exposure — CI
    // secrets and, on the promote path, `packages`/`id-token`/`attestations` write. There is no
    // `.github/actions` in this tree today, so that half scans zero files and costs nothing; the
    // day one is added, this rule already covers it rather than needing to be told to.
    //
    // The independently-resolved SHA behind every pin below, re-checked against upstream rather
    // than trusted from whatever a scanner suggested, is `docs/ci/actions-pins.md`.
    //
    // LOCAL `uses:` IS EXEMPT, AND ONLY LOCAL. A `./` reference resolves inside this repository at
    // the caller's own commit; there is no third party and nothing to force-move. A `docker://`
    // reference is exempt for the same reason a SHA is required everywhere else: it names an image
    // by DIGEST, not by a movable ref, so it is already the thing this rule wants and is judged
    // instead by the digest-pin rule over `services:` images.
    //
    // THE TRAILING TAG COMMENT IS PART OF THE PIN: without it Dependabot cannot tell what the sha
    // stands for and silently stops updating it, so the pin rots into a permanently stale,
    // unpatched version.
    let mut targets: Vec<(String, String)> = names
        .iter()
        .map(|n| (n.clone(), read(n).unwrap_or_default()))
        .collect();
    targets.extend(action_manifests(cx)?);
    for (name, raw) in &targets {
        let text = strip_comments(raw);
        for line in text.lines() {
            let Some((reference, comment)) = parse_uses(line) else {
                continue;
            };
            if reference.starts_with("./") || reference.starts_with("docker://") {
                continue;
            }
            let Some((_, at)) = reference.rsplit_once('@') else {
                bad.push(Finding::new(
                    "R14",
                    format!(
                        "{name}: `uses: {reference}` names no ref at all, so it runs whatever the \
                         default branch holds today."
                    ),
                ));
                continue;
            };
            if !is_sha40(at) {
                bad.push(Finding::new(
                    "R14",
                    format!(
                    "{name}: `uses: {reference}` is pinned to '{at}', which is a ref the action's \
                     owner can force-move, not a commit. Our runners hold \
                     packages/id-token/attestations write; the bytes that run must be the bytes \
                     that were reviewed. Pin the sha and keep the tag as a trailing comment so \
                     Dependabot can still bump it."
                ),
                ));
            } else if comment.is_none() {
                bad.push(Finding::new(
                    "R14",
                    format!(
                    "{name}: `uses: {reference}` is a bare sha with no trailing `# <tag>` comment. \
                     Dependabot reads that comment to learn which version the sha stands for; \
                     without it the pin stops being updated and rots into a stale, unpatched \
                     version."
                ),
                ));
            }
        }
    }

    // R15. EVERY ATTESTATION VERIFY NAMES THE WORKFLOW THAT SIGNED, NOT JUST THE REPOSITORY.
    //
    // Asking only which REPOSITORY attested is an org-scoped check being read as a pipeline check.
    // Every workflow in this repository that can be given the attestation scopes answers it equally
    // well — including a workflow added by a pull request, running on a branch, that built an image
    // nothing here staged and pushed it under a staging name. The promote would find a verifying
    // attestation on that tag, conclude the bytes are ours, and mint a user-facing version over
    // them. The gap between those two questions is the whole promote.
    //
    // THE SIGNER IS THE REUSABLE WORKFLOW, NEVER ITS CALLER, because the signing certificate's
    // subject is the file holding the job that requested the token, not whatever called it. Naming
    // the workflow a human would call "the stager" makes every verify FAIL and every promote
    // refuse: a silent-looking one-word error with the whole release path behind it.
    //
    // SO THE ALLOWED SET IS DERIVED FROM THE TREE, NOT RESTATED HERE.
    let mut signers: BTreeSet<String> = BTreeSet::new();
    for name in &names {
        if strip_comments(&read(name).unwrap_or_default())
            .contains("actions/attest-build-provenance")
        {
            signers.insert(format!("GetBusbar/busbar/{WORKFLOWS}/{name}"));
        }
    }
    let signer_list = signers.iter().cloned().collect::<Vec<_>>().join(", ");
    for name in &names {
        let text = strip_comments(&read(name).unwrap_or_default());
        let lines: Vec<&str> = text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            if !is_attestation_verify_statement(line) {
                continue;
            }
            // Follow backslash continuations so a flag on the next line still counts.
            let mut cmd = (*line).to_string();
            let mut j = i;
            while cmd.trim_end().ends_with('\\') && j + 1 < lines.len() {
                j += 1;
                cmd.push('\n');
                cmd.push_str(lines[j]);
            }
            match signer_value(&cmd) {
                None => {
                    bad.push(Finding::new(
                        "R15",
                        format!(
                    "{name}:{}: `gh attestation verify` runs without --signer-workflow, so it \
                     accepts an attestation minted by ANY workflow in this repository -- a branch \
                     workflow that pushed its own bytes under a staging name passes it. Pin the \
                     signer to the reusable workflow that actually attests ({}).",
                    i + 1,
                    if signer_list.is_empty() { "none found in the tree" } else { &signer_list }
                ),
                    ))
                }
                Some(v) if !signers.is_empty() && !signers.contains(&v) => {
                    bad.push(Finding::new(
                        "R15",
                        format!(
                            "{name}:{}: --signer-workflow names '{v}', which does not run \
                         actions/attest-build-provenance in this tree. The signer is the reusable \
                         workflow the attest step lives in, NOT the workflow that calls it -- \
                         naming the caller fails every verify and blocks every promote. Expected \
                         one of: {signer_list}.",
                            i + 1
                        ),
                    ));
                }
                Some(_) => {}
            }
        }
    }

    // R1. NO WORKFLOW MAY BE TRIGGERED BY A VERSION TAG.
    // This is the root of the old order. If a tag push causes a build, then the tag has to exist
    // before the build, and the name is public before anything has verified it. Under the new order
    // a tag is an OUTPUT of a green release, so nothing may key off one.
    for name in &names {
        let text = strip_comments(&read(name).unwrap_or_default());
        if has_v_star_tag_trigger(&top_level_block(&text, "on")) {
            bad.push(Finding::new(
                "R1",
                format!(
                "{name} is triggered by a `v*` tag push. A tag must be the RESULT of a verified \
                 release, never its trigger: keying a build off a tag means the version name is \
                 public before one consumer check has run against it, which is how a release \
                 shipped five of seven assets under a name that could not be taken back."
            ),
            ));
        }
    }

    // R11. NO WORKFLOW MAY PUSH A COMMIT TO A RELEASE BRANCH.
    //
    // A documentation-refresh job once ended by committing back to whichever release branch it ran
    // on. Those branches are protected, so the push is REJECTED there: the job fails, the run
    // concludes failure, and the staging workflow's first gate refuses to stage. Had it instead
    // SUCCEEDED it would have been worse: a new HEAD on a release branch for which no run of any
    // required workflow exists, so the record resolution refuses that sha permanently and there is
    // no release at all.
    //
    // The rule is therefore about the REFSPEC, not about intent: a branch destination that is a
    // release branch, or a VARIABLE (which is how the destination silently became the release
    // branch in the first place), is a violation. Publishing to a fixed, unprotected branch is
    // fine, and so is pushing a tag - the promote must still be able to push the version tag, which
    // is the one user-facing name this whole gate exists to sequence.
    for name in &names {
        let text = strip_comments(&read(name).unwrap_or_default());
        for cmd in git_push_lines(&text) {
            if let Some(dest) = refspec_destination(&cmd) {
                if dest.starts_with('$') || dest == "main" || dest == "qa" {
                    bad.push(Finding::new(
                        "R11",
                        format!(
                        "{name} pushes a commit to `{dest}` (`{cmd}`). Never push to a release \
                         branch from a workflow: qa and main are protected, so the push is \
                         rejected and the run goes red, which stops the release; and if it landed \
                         it would mint a release-branch HEAD that no required run covers, which \
                         resolve-staged refuses forever. Publish to an unprotected branch or \
                         upload an artifact."
                    ),
                    ));
                }
            }
            if pushes_bare_release_branch(&cmd) {
                bad.push(Finding::new(
                    "R11",
                    format!(
                    "{name} pushes directly to a release branch (`{cmd}`). Release branches move \
                     only by a human fast-forward of a green sha; a workflow that writes to them \
                     can create a HEAD nothing has verified."
                ),
                ));
            }
        }
    }

    // R16. THE ENGINE RUNS FROM A COMMIT, AND ITS BYTES FROM A DIGEST ([`engine_pin_findings`]).
    for name in &names {
        let text = strip_comments(&read(name).unwrap_or_default());
        bad.extend(engine_pin_findings(name, &text));
    }

    // R17. NO JOB HARD-CODES A VENDOR RUNNER LABEL.
    //
    // Every job asks the runner gateway for a logical size (small, medium, large, xlarge) and the
    // org Actions variable `vars.RUNNERS` names the `runs-on` label that size maps to. A workflow
    // that spells `latchkey-large` or `self-hosted` has pinned itself to one vendor: moving the
    // fleet then means editing every workflow, and the one that was missed sits queued forever on
    // a label no runner carries. Expressions are fine, including `matrix.os` and `inputs.x`; a
    // quoted vendor literal inside an expression is the same pin and is refused too.
    for name in &names {
        let text = strip_comments(&read(name).unwrap_or_default());
        for (line, job, label) in vendor_runs_on(&text) {
            bad.push(Finding::new(
                "R17",
                format!(
                    "{name}:{line}: job '{job}' runs on the vendor label '{label}'. A workflow \
                     never names a runner vendor: use `fromJSON(vars.RUNNERS).<size>.label` \
                     (size is small, medium, large or xlarge) or the preflight output \
                     `needs.preflight.outputs.runner`."
                ),
            ));
        }
    }

    // R18. A STEP THAT DOWNLOADS THE RELEASE ARTIFACT FROM ITS OWN RUN RUNS ONLY WHERE IT IS BUILT.
    //
    // The shards of a rung that runs the oracle or conformance (`needs_release_artifact=true`: the
    // predev->dev pull request and up) download `slsa-artifact-<sha>` from their own run, after
    // `ci turnstile await-job` reads `slsa-build` green, and a SKIPPED job reads green there. With
    // slsa-build gated to merge groups, every predev->dev run waited on nothing, failed that
    // download on all four shards, and the fold called it INFRA: #740, every run. The rule holds
    // the builder's `if:` to admit every condition a same-run download of its artifact runs under.
    for name in &names {
        let text = strip_comments(&read(name).unwrap_or_default());
        bad.extend(release_artifact_findings(name, &text));
    }

    // R19. NO JOB THAT RUNS CANDIDATE CODE HOLDS THE R2 CACHE WRITE KEYS ([`r2_write_key_findings`]).
    //
    // The shards and the one-runner hop passed `R2_KEY_ID` / `R2_KEY_SECRET` (the write keys) to
    // `ci hop`, whose judge runs the candidate's build scripts, tests and xtask: any of them could
    // read the keys and write the bucket every later hop reads its base reports and step PASSes
    // from. busbar-release 069f032 refuses (INFRA) a hop that holds them; this rule keeps the keys
    // from coming back to any job that runs candidate code, where the hop's refusal is not there.
    for name in &names {
        let text = strip_comments(&read(name).unwrap_or_default());
        bad.extend(r2_write_key_findings(name, &text));
    }

    Ok(bad)
}

/// Is every ban's input read? Used by both the run and the selftest.
fn owed_all() -> Vec<&'static str> {
    RULES.to_vec()
}

fn rule_title(rule: &str) -> &'static str {
    match rule {
        "R1" => "no workflow is triggered by a version tag",
        "R11" => "no workflow pushes a commit to a release branch",
        "R14" => "every third-party action runs from a commit sha",
        "R15" => "every attestation verify names the workflow that signed",
        "R16" => "the engine runs from a commit sha, its bytes from a sha256",
        "R17" => "no job hard-codes a vendor runner label",
        "R18" => "a same-run download of the release artifact runs only where it is built",
        "R19" => "no job that runs candidate code holds the R2 cache write keys",
        _ => "workflow rule",
    }
}

impl Gate for WorkflowRulesGate {
    fn name(&self) -> &'static str {
        "workflow-rules"
    }

    fn owed(&self) -> Vec<String> {
        RULES.iter().map(|s| (*s).to_string()).collect()
    }

    fn run(&self, cx: &Ctx) -> Verdict {
        let mut rows: Vec<Row> = Vec::new();
        match check(cx) {
            Err(e) => {
                // The tree could not be READ. Every rule is a ban, so reporting them individually
                // as passes over a scan that did not happen is the one answer this gate must
                // never give: one FAIL row per rule, naming the reason.
                for rule in RULES {
                    rows.push(Row::fail(*rule, "the workflow scan did not run", e.clone()));
                }
            }
            Ok(bad) => {
                for rule in RULES {
                    let hits: Vec<&Finding> = bad.iter().filter(|f| f.rule == *rule).collect();
                    if hits.is_empty() {
                        rows.push(Row::pass(*rule, rule_title(rule), "no violation"));
                    } else {
                        rows.push(Row::fail(
                            *rule,
                            rule_title(rule),
                            hits.iter()
                                .map(|f| f.message.clone())
                                .collect::<Vec<_>>()
                                .join(" | "),
                        ));
                    }
                }
            }
        }
        Verdict::of(rows)
    }

    fn selftest<'a>(&'a self, cx: &'a Ctx) -> Report<'a> {
        let mut report = Report::new();
        report.push(prove_green(
            cx,
            self,
            "the unmutated tree is green, so every RED below means something",
            &owed_all(),
        ));
        for m in mutations() {
            report.push(m.case(cx, self));
        }
        report
    }
}

// -------------------------------------------------------------------------------------------
// THE STRUCTURAL MUTATIONS, AS SELFTEST CASES.
//
// Each one is a real regression written the way it would actually arrive. A mutation is applied to
// an OVERLAY of the real workflow, never to the tree, so the fixtures cannot drift from the file
// they are about and the plants cannot stack.
//
// A MUTATION THAT CHANGES NOTHING IS A FAILURE, NOT A SKIP. If the anchor a mutation edits has
// moved, the rule stops being proven while the selftest keeps printing a line about it. The anchors
// below are therefore chosen to be structural (`steps:`, the `on:` block) wherever a literal would
// do.
// -------------------------------------------------------------------------------------------

struct Mutation {
    label: &'static str,
    file: &'static str,
    rule: &'static str,
    apply: fn(&str) -> String,
    /// The mutation CREATES the file rather than editing it: no remaining workflow runs
    /// `gh attestation verify`, so the only violation R15 can be shown is a workflow that does.
    creates: bool,
}

/// A case whose answer needs no gate run: the plant could not be made, so the rule is UNPROVEN
/// here rather than passing. Same `expected` and `covers` as the red case it stands in for, so the
/// report reads exactly as it did when this was a `prove_red` with its verdict overwritten.
fn skipped<'a>(name: String, rule: &str) -> crate::gates::CasePlan<'a> {
    crate::gates::Case {
        name,
        covers: vec![rule.to_string()],
        expected: crate::gates::Expect::Red { naming: Vec::new() },
        got: crate::gates::Expect::Skipped,
    }
    .into()
}

impl Mutation {
    fn case<'a>(&self, cx: &'a Ctx, gate: &'a dyn Gate) -> crate::gates::CasePlan<'a> {
        let rel = format!("{WORKFLOWS}/{}", self.file);
        if self.creates {
            if cx.exists(&rel) {
                // SKIPPED without running the gate: the case's answer is already known, and a
                // plan that ran the whole gate in order to throw the verdict away was a whole
                // tree scan spent on a case that proves nothing either way.
                return skipped(
                    format!(
                        "{}: the file this mutation plants already exists, so planting it proves \
                         nothing",
                        self.label
                    ),
                    self.rule,
                );
            }
            let mut ov = Overlay::new();
            ov.set(&rel, (self.apply)(""));
            return prove_red(cx, gate, self.label, &[self.rule], ov, &[self.rule]);
        }
        let original = match cx.read(&rel) {
            Ok(t) => t,
            Err(e) => {
                return skipped(format!("{}: {e}", self.label), self.rule);
            }
        };
        let mutated = (self.apply)(&original);
        if mutated == original {
            // Reported as a case that did not do what it expected, which fails the report — a
            // mutation that edits nothing produces no RED and proves no rule.
            return skipped(
                format!(
                    "{}: the anchor this mutation edits has moved, so the rule is no longer proven",
                    self.label
                ),
                self.rule,
            );
        }
        let mut ov = Overlay::new();
        ov.set(&rel, mutated);
        prove_red(cx, gate, self.label, &[self.rule], ov, &[self.rule])
    }
}

fn replace_once(t: &str, from: &str, to: &str) -> String {
    t.replacen(from, to, 1)
}

/// Replace the top-level `on:` LINE with `block`, whatever trigger list that line carries (flow
/// `on: [pull_request, merge_group]` or block `on:`): the anchor is the key, not today's event
/// list, so adding a trigger cannot silently unprove R1. A block form's indented events stay
/// below the planted ones, still valid YAML, and the planted `v*` trigger is what R1 must see.
fn replant_on(t: &str, block: &str) -> String {
    let mut done = false;
    let mut out = String::with_capacity(t.len() + block.len());
    for line in t.split_inclusive('\n') {
        if !done && (line == "on:\n" || line.starts_with("on: ")) {
            out.push_str(block);
            done = true;
        } else {
            out.push_str(line);
        }
    }
    out
}

fn mutations() -> Vec<Mutation> {
    vec![
        Mutation {
            // THE REGRESSION AS IT WOULD ACTUALLY ARRIVE: the verify is written the way the docs
            // and every README write it -- subject plus repository -- and it passes, on real
            // attested bytes, every time anyone tests it. It only fails to be a pipeline check on
            // the day someone else's workflow attests something.
            label: "R15 an attestation check runs without --signer-workflow",
            file: "zz-planted-verify.yml",
            rule: "R15",
            apply: |_| {
                "jobs:\n  v:\n    steps:\n      - run: |\n          gh attestation verify ./x --repo GetBusbar/busbar\n"
                    .to_string()
            },
            creates: true,
        },
        Mutation {
            // The subtler half: the flag is present and names a workflow that does not run the
            // attest step. The signer is the reusable workflow the attest step lives in, so this
            // spelling fails every verify -- green to read, red only in production.
            label: "R15 the signer is named as a workflow that does not attest",
            file: "zz-planted-verify.yml",
            rule: "R15",
            apply: |_| {
                "jobs:\n  v:\n    steps:\n      - run: |\n          gh attestation verify ./x --repo GetBusbar/busbar --signer-workflow GetBusbar/busbar/.github/workflows/promote.yml\n"
                    .to_string()
            },
            creates: true,
        },
        Mutation {
            label: "R17 a job hard-codes a vendor runs-on label",
            file: "zz-planted-runs-on.yml",
            rule: "R17",
            apply: |_| {
                "jobs:\n  j:\n    runs-on: latchkey-large\n    steps:\n      - run: true\n"
                    .to_string()
            },
            creates: true,
        },
        Mutation {
            label: "R17 a runs-on list names self-hosted",
            file: "zz-planted-runs-on.yml",
            rule: "R17",
            apply: |_| {
                "jobs:\n  j:\n    runs-on: [self-hosted, linux]\n    steps:\n      - run: true\n"
                    .to_string()
            },
            creates: true,
        },
        Mutation {
            label: "R17 an expression falls back to a vendor literal",
            file: "zz-planted-runs-on.yml",
            rule: "R17",
            apply: |_| {
                "jobs:\n  j:\n    runs-on: ${{ inputs.runner || 'latchkey-large' }}\n    steps:\n      - run: true\n".to_string()
            },
            creates: true,
        },
        Mutation {
            // THE REGRESSION AS IT WOULD ACTUALLY ARRIVE: someone copies a snippet out of an
            // action's README, which is always written with the tag, and nothing anywhere notices.
            label: "R14 an action reverts from a sha to a force-movable tag",
            file: "plugin-ci.yml",
            rule: "R14",
            apply: |t| retag_first_pin(t, false),
            creates: false,
        },
        Mutation {
            // The quieter half. The sha stays a sha, so it still looks pinned; the tag comment
            // goes, so Dependabot stops bumping it and the pin rots in place.
            label: "R14 a pin loses the trailing tag comment Dependabot reads",
            file: "plugin-ci.yml",
            rule: "R14",
            apply: |t| retag_first_pin(t, true),
            creates: false,
        },
        Mutation {
            // THE SAME TWO REGRESSIONS IN THE FLOW SPELLING the pipeline workflow itself is
            // written in: a step as one `{ uses: ..., with: ... }` mapping.
            label: "R14 a flow-style action reverts from a sha to a force-movable tag",
            file: "promote.yml",
            rule: "R14",
            apply: |t| retag_first_pin(t, false),
            creates: false,
        },
        Mutation {
            label: "R14 a flow-style pin loses the trailing tag comment Dependabot reads",
            file: "promote.yml",
            rule: "R14",
            apply: |t| retag_first_pin(t, true),
            creates: false,
        },
        Mutation {
            label: "R1 a v* tag trigger comes back",
            file: "promote.yml",
            rule: "R1",
            apply: |t| replant_on(t, "on:\n  push:\n    tags:\n      - \"v*\"\n"),
            creates: false,
        },
        Mutation {
            // THE SAME RULE, IN THE OTHER YAML SPELLING. The block form above was caught; the flow
            // form is ordinary YAML the runner treats identically.
            label: "R1 a v* tag trigger comes back as a FLOW sequence",
            file: "promote.yml",
            rule: "R1",
            apply: |t| replant_on(t, "on:\n  push:\n    tags: [\"v*\"]\n"),
            creates: false,
        },
        Mutation {
            // THE REGRESSION AS IT WOULD ACTUALLY ARRIVE: "just follow dev" -- the engine checked
            // out at its branch, so every hop runs whatever dev holds at that minute.
            label: "R16 the engine is checked out at a branch",
            file: "promote.yml",
            rule: "R16",
            apply: |t| {
                replace_once(
                    t,
                    "repository: example-private/busbar-release, ref: \"${{ env.RELEASE_REF }}\"",
                    "repository: example-private/busbar-release, ref: dev",
                )
            },
            creates: false,
        },
        Mutation {
            // The same through the variable: the pin becomes a release tag.
            label: "R16 the engine pin becomes a movable tag",
            file: "promote.yml",
            rule: "R16",
            apply: |t| {
                replace_once(
                    t,
                    "RELEASE_REF: \"${{ vars.ENGINE_REF }}\"",
                    "RELEASE_REF: v1.6.0",
                )
            },
            creates: false,
        },
        Mutation {
            // The variable form loses its shape check: an unset variable is an empty `ref:`, and
            // an empty `ref:` is the default branch, a silent fallback instead of a FAIL.
            label: "R16 the variable pin's 40-hex shape check is dropped",
            file: "promote.yml",
            rule: "R16",
            apply: |t| drop_first_line_with(t, SHA40_TEST),
            creates: false,
        },
        Mutation {
            label: "R16 the engine binary runs without its sha256 check",
            file: "promote.yml",
            rule: "R16",
            apply: |t| drop_first_line_with(t, SHA256_CHECK),
            creates: false,
        },
        Mutation {
            label: "R16 the pinned oracle runs without its sha256 check",
            file: "promote.yml",
            rule: "R16",
            apply: |t| {
                replace_once(
                    t,
                    "echo \"$ORACLE_SHA256  $RUNNER_TEMP/busbar-oracle\" | sha256sum -c -\n",
                    "",
                )
            },
            creates: false,
        },
        Mutation {
            // The refspec form a promote script documents, which the `HEAD:<dst>` test and the
            // no-refspec test both walked past. THE ANCHOR IS `steps:`, NOT A `uses:` LINE: a
            // structural feature of every job cannot be renamed by a pin bump or a formatting pass.
            label: "R11 a workflow pushes a refspec straight to main",
            file: "promote.yml",
            rule: "R11",
            apply: |t| {
                replace_once(
                    t,
                    "    steps:\n",
                    "    steps:\n      - run: git push origin main:main\n",
                )
            },
            creates: false,
        },
        Mutation {
            // THE REGRESSION AS IT ARRIVED (#740): the release build gated to merge groups while
            // the predev->dev pull request's shards still download its artifact from their run.
            label: "R18 slsa-build goes back to merge-group-only under a pull request's download",
            file: "promote.yml",
            rule: "R18",
            apply: |t| {
                // The shards no longer download the artifact (nothing they run reads it), so the
                // pull request's same-run download is planted back into hop-shard, gated on the
                // rung as it was, with slsa-build narrowed to merge groups.
                let t = plant_step_in_job(
                    t,
                    "hop-shard",
                    "      - if: needs.preflight.outputs.needs_release_artifact == 'true'\n        uses: actions/download-artifact@3e5f45b2cfb9172054b4087a40e8e0b5a5461e7c # v8.0.1\n        with: { name: \"slsa-artifact-${{ env.SHA }}\", path: slsa }\n",
                );
                reif_job(
                    &t,
                    "slsa-build",
                    "github.event_name == 'merge_group' && needs.preflight.outputs.run == '1'",
                )
            },
            creates: false,
        },
        Mutation {
            // THE REGRESSION AS IT STOOD BEFORE busbar-release 069f032: a hop shard's `ci hop` holds
            // the R2 write key again, where every candidate process it starts can read it.
            label: "R19 a hop shard's `ci hop` holds the R2 cache write key",
            file: "promote.yml",
            rule: "R19",
            apply: |t| {
                replace_once(
                    t,
                    r#"R2_RO_KEY_ID: "${{ secrets.R2_CACHE_RO_ACCESS_KEY_ID }}""#,
                    r#"R2_KEY_ID: "${{ secrets.R2_CACHE_ACCESS_KEY_ID }}""#,
                )
            },
            creates: false,
        },
    ]
}

/// Insert `step` (a whole `      - ...\n` step) as the first step of job `job`. A renamed job or one
/// without `steps:` edits nothing, which the selftest reports as unproven.
fn plant_step_in_job(t: &str, job: &str, step: &str) -> String {
    let head = format!("  {job}:");
    let mut in_job = false;
    let mut done = false;
    let mut out = String::with_capacity(t.len() + step.len());
    for line in t.split_inclusive('\n') {
        let bare = line.trim_end_matches('\n');
        if opens_key_at(bare, 2) {
            in_job = bare.trim_end() == head;
        }
        out.push_str(line);
        if !done && in_job && bare == "    steps:" {
            out.push_str(step);
            done = true;
        }
    }
    out
}

/// Replace job `job`'s own `if:` line with `if: <cond>`. The anchor is the job id and its
/// four-space `if:` key, not today's condition, so rewording the condition cannot unprove R18; a
/// renamed or unconditional job edits nothing, which the selftest reports as unproven.
fn reif_job(t: &str, job: &str, cond: &str) -> String {
    let head = format!("  {job}:");
    let mut in_job = false;
    let mut done = false;
    let mut out = String::with_capacity(t.len() + cond.len());
    for line in t.split_inclusive('\n') {
        let bare = line.trim_end_matches('\n');
        if opens_key_at(bare, 2) {
            in_job = bare.trim_end() == head;
        }
        if !done && in_job && opens_key_at(bare, 4) && bare.trim_start().starts_with("if:") {
            out.push_str("    if: ");
            out.push_str(cond);
            out.push('\n');
            done = true;
        } else {
            out.push_str(line);
        }
    }
    out
}

/// `t` without the first line containing `needle` (unchanged when none does: the case then
/// reports its anchor moved).
fn drop_first_line_with(t: &str, needle: &str) -> String {
    let mut done = false;
    t.split_inclusive('\n')
        .filter(|l| {
            if !done && l.contains(needle) {
                done = true;
                false
            } else {
                true
            }
        })
        .collect()
}

/// The R14 mutations both target the FIRST fully-pinned third-party action in the file, found by
/// shape rather than by a literal sha. A literal would rot the day that action is bumped, and a
/// mutation that edits nothing proves nothing.
fn retag_first_pin(t: &str, drop_comment_only: bool) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut done = false;
    for line in t.lines() {
        if done {
            out.push(line.to_string());
            continue;
        }
        let Some((reference, comment)) = parse_uses(line) else {
            out.push(line.to_string());
            continue;
        };
        let Some((repo, at)) = reference.rsplit_once('@') else {
            out.push(line.to_string());
            continue;
        };
        if reference.starts_with("./") || !is_sha40(at) || comment.is_none() {
            out.push(line.to_string());
            continue;
        }
        let comment = comment.unwrap_or_default();
        let tag = comment.trim_start_matches('#').trim();
        let replacement = if line.contains('{') {
            // Flow spelling: the pin sits inside the mapping and the comment follows the brace.
            if drop_comment_only {
                line.rfind('}')
                    .map(|i| line[..=i].to_string())
                    .unwrap_or_else(|| line.to_string())
            } else {
                line.replace(&format!("@{at}"), &format!("@{tag}"))
            }
        } else if drop_comment_only {
            line.replace(&format!(" {comment}"), "")
        } else {
            line.replace(&format!("{repo}@{at} {comment}"), &format!("{repo}@{tag}"))
        };
        out.push(replacement);
        done = true;
    }
    let mut s = out.join("\n");
    if t.ends_with('\n') {
        s.push('\n');
    }
    s
}

#[cfg(test)]
#[path = "tests/workflow_rules_tests.rs"]
mod tests;
