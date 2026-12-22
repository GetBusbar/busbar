// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The admin OpenAPI gate (#309, ADMIN-API-1.6 r5 section 0.1, ONE-SHAPE r3.3 section 5.4): between
//! two final releases of one API major the served document only grows. Two legs, one baseline:
//!
//! - `openapi-additive`: the Busbar leg. Against the baseline no operation, `operationId`,
//!   `x-busbar-verb` or `x-busbar-required-scope` is removed or renamed and no scope is made
//!   stricter; no `x-busbar-reasons` entry is removed or changes its `code`, `status` or
//!   `retryable`; no `x-busbar-extensible-enum` is dropped and no response enum value removed; no
//!   response schema gains `additionalProperties: false`; no `x-busbar-recipe-bound` mark is
//!   removed; a `RateLimit-Policy` or `RateLimit` header is byte-frozen.
//! - `openapi-breaking --since-tag`: the generic leg, the sibling `openapi-diff` crate's additive-only diff
//!   (its `diff.rs`, compiled here file for file): no removed path, operation, status, parameter or
//!   property, no narrowed type, no removed enum value, nothing newly required in a request and
//!   nothing no longer guaranteed in a response.
//!
//! The served document is the committed `dist/default/openapi.json`: the binary embeds those bytes,
//! and dist/default's `served_openapi_equals_committed_file` holds them to the generator with the
//! planes seated (a process here seats no plane, so it cannot regenerate them).
//!
//! The baseline is that file at the newest final release tag (`vX.Y.Z`, no pre-release, no leading
//! zero) reachable from HEAD, a tag at HEAD itself excluded, of the document's API major and at or
//! after the major's floor: `v1.6.0` for v1 (1.5.5 to 1.6.0 is the one sanctioned clean break), a
//! major's first tag for any later one. The tags are fetched from `origin` first; a shallow clone
//! is refused (the reachable set would be wrong). With no such tag there is nothing to compare: both
//! legs say so and pass, as the jobs they replace did (ci/core.yml `openapi-breaking`: "no baseline
//! at or after v1.6.0").

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

use busbar_contract::json;

use crate::Outcome;

/// The generic additive-only diff, the sibling `openapi-diff` crate's own source.
#[path = "../../openapi-diff/src/diff.rs"]
mod diff;

#[cfg(test)]
#[path = "openapi_tests.rs"]
mod tests;

/// The served document (the bytes the default distribution embeds).
pub(crate) const DOCUMENT: &str = "dist/default/openapi.json";
/// The first gated contract of v1.
const FLOOR_V1: (u64, u64, u64) = (1, 6, 0);
const RATELIMIT_HEADERS: [&str; 2] = ["RateLimit-Policy", "RateLimit"];
const METHODS: [&str; 6] = ["get", "put", "post", "delete", "patch", "head"];
const EXTENSIBLE: &str = "x-busbar-extensible-enum";
const RECIPE_BOUND: &str = "x-busbar-recipe-bound";
const VERB: &str = "x-busbar-verb";
const SCOPE: &str = "x-busbar-required-scope";
const REASONS: &str = "x-busbar-reasons";
/// Members whose value maps names to schemas.
const SCHEMA_MAPS: [&str; 4] = ["properties", "patternProperties", "$defs", "definitions"];
/// Members whose value is a schema or an array of schemas.
const SCHEMA_CHILDREN: [&str; 11] = [
    "items",
    "prefixItems",
    "additionalProperties",
    "not",
    "if",
    "then",
    "else",
    "contains",
    "oneOf",
    "anyOf",
    "allOf",
];

/// `openapi-additive`: the Busbar invariants against the baseline.
pub(crate) fn additive(root: &Path, rest: &[String]) -> Outcome {
    arguments(Leg::Additive, rest)?;
    run(Leg::Additive, &Git { root }, &head_document(root)?)
}

/// `openapi-breaking --since-tag`: the generic additive-only diff against the baseline.
pub(crate) fn breaking(root: &Path, rest: &[String]) -> Outcome {
    arguments(Leg::Breaking, rest)?;
    run(Leg::Breaking, &Git { root }, &head_document(root)?)
}

/// Which leg of the gate runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Leg {
    Additive,
    Breaking,
}

impl Leg {
    fn name(self) -> &'static str {
        match self {
            Leg::Additive => "openapi-additive",
            Leg::Breaking => "openapi-breaking",
        }
    }
}

/// The one command line each leg takes: `openapi-additive`, `openapi-breaking --since-tag`.
pub(crate) fn arguments(leg: Leg, rest: &[String]) -> Result<(), String> {
    let ok = match (leg, rest) {
        (Leg::Additive, []) => true,
        (Leg::Breaking, [only]) => only == "--since-tag",
        _ => false,
    };
    if ok {
        return Ok(());
    }
    Err(match leg {
        Leg::Additive => {
            format!("takes no argument (got {rest:?}); usage: openapi-additive")
        }
        Leg::Breaking => format!(
            "the baseline is the last final tag and must be named so (got {rest:?}); usage: \
             openapi-breaking --since-tag"
        ),
    })
}

/// The checkout's own git: the facts the baseline is chosen from (the tests run it over scratch
/// repositories).
pub(crate) struct Git<'a> {
    root: &'a Path,
}

impl Git<'_> {
    fn git(&self, args: &[&str]) -> Result<Vec<u8>, String> {
        let output = Command::new("git")
            .arg("-C")
            .arg(self.root)
            .args(args)
            .output()
            .map_err(|error| format!("git {}: {error}", args.join(" ")))?;
        if !output.status.success() {
            return Err(format!(
                "git {}: {}",
                args.join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        Ok(output.stdout)
    }

    /// Whether the clone is shallow (its reachable tags would be a guess).
    fn shallow(&self) -> Result<bool, String> {
        let out = self.git(&["rev-parse", "--is-shallow-repository"])?;
        Ok(String::from_utf8_lossy(&out).trim() == "true")
    }

    /// Brings every tag of `origin` into the clone.
    fn fetch(&self) -> Result<(), String> {
        self.git(&["fetch", "--quiet", "--force", "--tags", "origin"])
            .map(drop)
    }

    /// The tags reachable from HEAD, those at HEAD itself excluded.
    fn reachable(&self) -> Result<Vec<String>, String> {
        let out = self.git(&[
            "tag",
            "--list",
            "v*",
            "--merged",
            "HEAD",
            "--no-contains",
            "HEAD",
        ])?;
        Ok(String::from_utf8_lossy(&out)
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect())
    }

    /// The bytes of `path` at `tag`.
    fn show(&self, tag: &str, path: &str) -> Result<Vec<u8>, String> {
        self.git(&["show", &format!("refs/tags/{tag}:{path}")])
    }
}

fn head_document(root: &Path) -> Result<json::Value, String> {
    let bytes =
        std::fs::read(root.join(DOCUMENT)).map_err(|error| format!("{DOCUMENT}: {error}"))?;
    parse(DOCUMENT, &bytes)
}

fn parse(name: &str, bytes: &[u8]) -> Result<json::Value, String> {
    json::parse_value(bytes).map_err(|error| format!("{name}: {error}"))
}

/// The baseline a run compares against.
#[derive(Debug)]
pub(crate) enum Baseline {
    /// No final tag of the major at or after its floor is reachable: why, in words.
    Absent(String),
    /// `<tag>:<path>` and the document there.
    Tag { name: String, doc: json::Value },
}

/// The baseline for `head`: refuses a shallow clone, fetches the tags, picks the tag.
pub(crate) fn baseline(repo: &Git<'_>, head: &json::Value) -> Result<Baseline, String> {
    let major = document_major(head)?;
    if repo.shallow()? {
        return Err(
            "the clone is shallow, so the tags reachable from HEAD are unknown; the job needs \
             GIT_DEPTH 0"
                .to_owned(),
        );
    }
    repo.fetch()?;
    let tags = repo.reachable()?;
    let Some(tag) = select_baseline(&tags, major) else {
        let (a, b, c) = floor(major);
        return Ok(Baseline::Absent(format!(
            "no final release tag of v{major} at or after v{a}.{b}.{c} is reachable from HEAD \
             ({} v* tag(s) reachable); no baseline yet, nothing to compare",
            tags.len()
        )));
    };
    let bytes = repo
        .show(&tag, DOCUMENT)
        .map_err(|error| format!("the baseline {tag} has no {DOCUMENT}: {error}"))?;
    let name = format!("{tag}:{DOCUMENT}");
    let doc = parse(&name, &bytes)?;
    Ok(Baseline::Tag { name, doc })
}

/// One leg over `head`: its findings against the baseline, each naming the baseline; none when
/// there is no baseline yet (said on stderr).
pub(crate) fn run(leg: Leg, repo: &Git<'_>, head: &json::Value) -> Outcome {
    match baseline(repo, head)? {
        Baseline::Absent(why) => {
            eprintln!("{}: {why}", leg.name());
            Ok(Vec::new())
        }
        Baseline::Tag { name, doc } => {
            let findings = match leg {
                Leg::Additive => additive_findings(&doc, head),
                Leg::Breaking => diff::breaking_changes(&doc, head),
            };
            eprintln!("{}: baseline {name}", leg.name());
            Ok(findings
                .into_iter()
                .map(|finding| format!("{finding} (against {name})"))
                .collect())
        }
    }
}

// ---- baseline selection -------------------------------------------------------------------------

/// The version of a final release tag `vMAJOR.MINOR.PATCH` (each part decimal digits, no leading
/// zero); `None` for a pre-release, a build, a leading zero or any other tag.
pub(crate) fn final_tag_version(tag: &str) -> Option<(u64, u64, u64)> {
    let mut parts = tag.strip_prefix('v')?.split('.');
    let mut number = || -> Option<u64> {
        let part = parts.next()?;
        let digits = !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
        if !digits || (part.len() > 1 && part.starts_with('0')) {
            return None;
        }
        part.parse().ok()
    };
    let version = (number()?, number()?, number()?);
    parts.next().is_none().then_some(version)
}

fn floor(major: u64) -> (u64, u64, u64) {
    if major == FLOOR_V1.0 {
        FLOOR_V1
    } else {
        (major, 0, 0)
    }
}

/// The baseline tag: the highest final release of `major` at or after its floor, if any.
pub(crate) fn select_baseline<S: AsRef<str>>(tags: &[S], major: u64) -> Option<String> {
    tags.iter()
        .filter_map(|tag| final_tag_version(tag.as_ref()).map(|v| (v, tag.as_ref())))
        .filter(|(version, _)| version.0 == major && *version >= floor(major))
        .max_by_key(|(version, _)| *version)
        .map(|(_, tag)| tag.to_owned())
}

/// The one API major the document's `/api/v<N>/` paths serve.
pub(crate) fn document_major(doc: &json::Value) -> Result<u64, String> {
    let mut majors = BTreeSet::new();
    if let Some(paths) = doc.get("paths").and_then(|p| p.as_object()) {
        for (path, _) in paths.iter() {
            let Some(rest) = path.strip_prefix("/api/v") else {
                continue;
            };
            let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
            if let Ok(major) = digits.parse::<u64>() {
                majors.insert(major);
            }
        }
    }
    let mut each = majors.iter().copied();
    match (each.next(), each.next()) {
        (Some(major), None) => Ok(major),
        (None, _) => Err(format!("{DOCUMENT} serves no /api/v<N>/ path")),
        (Some(_), Some(_)) => Err(format!(
            "{DOCUMENT} serves more than one API major ({majors:?}); gate each major's document \
             against its own baseline"
        )),
    }
}

// ---- document walking ---------------------------------------------------------------------------

/// A JSON Pointer reference token.
fn token(name: &str) -> String {
    name.replace('~', "~0").replace('/', "~1")
}

/// One operation: its method, path, pointer and body.
struct Operation<'v> {
    method: &'static str,
    path: String,
    pointer: String,
    body: &'v json::Value,
}

impl Operation<'_> {
    fn at(&self) -> String {
        format!("{} {}", self.method.to_ascii_uppercase(), self.path)
    }
}

fn operations(doc: &json::Value) -> Vec<Operation<'_>> {
    let mut out = Vec::new();
    let Some(paths) = doc.get("paths").and_then(|p| p.as_object()) else {
        return out;
    };
    for (path, item) in paths.iter() {
        for method in METHODS {
            if let Some(body) = item.get(method).filter(|b| b.as_object().is_some()) {
                out.push(Operation {
                    method,
                    path: path.to_owned(),
                    pointer: format!("/paths/{}/{method}", token(path)),
                    body,
                });
            }
        }
    }
    out
}

/// A local `$ref` target, or the node itself.
fn deref<'v>(doc: &'v json::Value, node: &'v json::Value) -> &'v json::Value {
    match node
        .get("$ref")
        .and_then(|r| r.as_str())
        .and_then(|r| r.strip_prefix('#'))
    {
        Some(pointer) => json::pointer(doc, pointer).unwrap_or(node),
        None => node,
    }
}

/// Each response of an operation: (status, pointer of the response object, the response).
fn responses<'v>(
    doc: &'v json::Value,
    op: &Operation<'v>,
) -> Vec<(String, String, &'v json::Value)> {
    let mut out = Vec::new();
    if let Some(responses) = op.body.get("responses").and_then(|r| r.as_object()) {
        for (status, response) in responses.iter() {
            out.push((
                status.to_owned(),
                format!("{}/responses/{}", op.pointer, token(status)),
                deref(doc, response),
            ));
        }
    }
    out
}

/// The response's declared headers, by name (header `$ref`s resolved).
fn headers<'v>(doc: &'v json::Value, response: &'v json::Value) -> Vec<(String, &'v json::Value)> {
    response
        .get("headers")
        .and_then(|h| h.as_object())
        .map(|headers| {
            headers
                .iter()
                .map(|(name, header)| (name.to_owned(), deref(doc, header)))
                .collect()
        })
        .unwrap_or_default()
}

/// A schema with its JSON Pointer in its own document.
type Place<'v> = (String, &'v json::Value);

/// The schema at `place`, then each schema its `$ref` leads to: all of them constrain the value.
fn layers<'v>(doc: &'v json::Value, place: Place<'v>) -> Vec<Place<'v>> {
    let mut out = vec![place];
    loop {
        let next = out.last().and_then(|(_, schema)| {
            let pointer = schema.get("$ref")?.as_str()?.strip_prefix('#')?;
            Some((pointer.to_owned(), json::pointer(doc, pointer)?))
        });
        match next {
            Some((pointer, schema)) if out.iter().all(|(seen, _)| *seen != pointer) => {
                out.push((pointer, schema));
            }
            _ => return out,
        }
    }
}

/// The response invariants between the baseline's schema and the candidate's at the same place of
/// use, and between every member both state. Each side's `$ref`s are followed in its own document,
/// so a renamed or retargeted component is still compared; `seen` ends a recursive schema.
fn compare_schemas<'v>(
    docs: (&'v json::Value, &'v json::Value),
    was: Place<'v>,
    now: Place<'v>,
    seen: &mut BTreeSet<(String, String)>,
    out: &mut Vec<String>,
) {
    if !seen.insert((was.0.clone(), now.0.clone())) {
        return;
    }
    let (was, now) = (layers(docs.0, was), layers(docs.1, now));
    let extensible =
        |(_, schema): &Place<'_>| schema.get(EXTENSIBLE).and_then(|e| e.as_bool()) == Some(true);
    let closed = |(_, schema): &Place<'_>| closed_object(schema);
    if let Some((at, _)) = was.last() {
        if was.iter().any(extensible) && !now.iter().any(extensible) {
            out.push(format!("{at}: an extensible enum was closed"));
        }
        if !was.iter().any(closed) && now.iter().any(closed) {
            out.push(format!(
                "{at}: a response object gained `additionalProperties: false`"
            ));
        }
    }
    let kept: Vec<_> = now
        .iter()
        .filter_map(|(_, schema)| schema.get("enum")?.as_array())
        .collect();
    for (at, schema) in &was {
        let values = schema.get("enum").and_then(|e| e.as_array());
        for value in values.into_iter().flatten() {
            if kept.is_empty() || !kept.iter().all(|values| values.contains(value)) {
                out.push(format!("{at}: response enum value {} removed", text(value)));
            }
        }
        // The candidate's member at `path` below the schema, in whichever layer states it.
        let member = |path: &[&str]| {
            now.iter().find_map(|(at, schema)| {
                let mut place = (at.clone(), *schema);
                for name in path {
                    place = (format!("{}/{}", place.0, token(name)), place.1.get(*name)?);
                }
                Some(place)
            })
        };
        for map in SCHEMA_MAPS {
            let members = schema.get(map).and_then(|m| m.as_object());
            for (name, old) in members.into_iter().flatten() {
                if let Some(new) = member(&[map, name.as_str()]) {
                    let old = (format!("{at}/{map}/{}", token(name)), old);
                    compare_schemas(docs, old, new, seen, out);
                }
            }
        }
        for name in SCHEMA_CHILDREN {
            let (Some(old), Some((new_at, new))) = (schema.get(name), member(&[name])) else {
                continue;
            };
            let at = format!("{at}/{name}");
            match (old.as_array(), new.as_array()) {
                (Some(old), Some(new)) => {
                    for (index, (old, new)) in old.iter().zip(new).enumerate() {
                        let old = (format!("{at}/{index}"), old);
                        let new = (format!("{new_at}/{index}"), new);
                        compare_schemas(docs, old, new, seen, out);
                    }
                }
                (None, None) => compare_schemas(docs, (at, old), (new_at, new), seen, out),
                _ => {}
            }
        }
    }
}

fn closed_object(schema: &json::Value) -> bool {
    schema.get("additionalProperties").and_then(|a| a.as_bool()) == Some(false)
}

fn text(value: &json::Value) -> String {
    json::to_string(value).unwrap_or_default()
}

// ---- the Busbar invariants against the baseline -------------------------------------------------

/// A scope change that loosens, never tightens: `full` to `read-only`, `<noun>:write` to
/// `<noun>:read`. Every other change of a stated scope is treated as stricter.
pub(crate) fn scope_loosened(was: &str, now: &str) -> bool {
    if was == "full" && now == "read-only" {
        return true;
    }
    match (was.strip_suffix(":write"), now.strip_suffix(":read")) {
        (Some(noun), Some(same)) => noun == same,
        _ => false,
    }
}

/// Every Busbar invariant `candidate` breaks against `baseline`; empty when it keeps them.
pub(crate) fn additive_findings(baseline: &json::Value, candidate: &json::Value) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let now_ops = operations(candidate);
    for was in operations(baseline) {
        let at = was.at();
        let Some(now) = now_ops
            .iter()
            .find(|op| op.method == was.method && op.path == was.path)
        else {
            out.push(format!("{at}: operation removed"));
            continue;
        };
        for member in ["operationId", VERB] {
            if let Some(old) = was.body.get(member).and_then(|m| m.as_str()) {
                match now.body.get(member).and_then(|m| m.as_str()) {
                    None => out.push(format!("{at}: `{member}` {old} removed")),
                    Some(new) if new != old => {
                        out.push(format!("{at}: `{member}` renamed from {old} to {new}"))
                    }
                    Some(_) => {}
                }
            }
        }
        if let Some(old) = was.body.get(SCOPE).and_then(|m| m.as_str()) {
            match now.body.get(SCOPE).and_then(|m| m.as_str()) {
                None => out.push(format!("{at}: `{SCOPE}` {old} removed")),
                Some(new) if new != old && !scope_loosened(old, new) => out.push(format!(
                    "{at}: `{SCOPE}` made stricter, from {old} to {new}"
                )),
                Some(_) => {}
            }
        } else if let Some(new) = now.body.get(SCOPE).and_then(|m| m.as_str()) {
            out.push(format!("{at}: `{SCOPE}` made stricter, from none to {new}"));
        }
        for (status, pointer, response) in responses(baseline, &was) {
            let fresh = responses(candidate, now)
                .into_iter()
                .find(|(s, _, _)| *s == status)
                .map(|(_, _, response)| response);
            for carrier in ["content", "headers"] {
                let entries = response.get(carrier).and_then(|c| c.as_object());
                for (name, entry) in entries.into_iter().flatten() {
                    let new = fresh
                        .and_then(|response| response.get(carrier)?.get(name))
                        .and_then(|entry| deref(candidate, entry).get("schema"));
                    if let (Some(old), Some(new)) = (deref(baseline, entry).get("schema"), new) {
                        let place = format!("{pointer}/{carrier}/{}/schema", token(name));
                        compare_schemas(
                            (baseline, candidate),
                            (place.clone(), old),
                            (place, new),
                            &mut seen,
                            &mut out,
                        );
                    }
                }
            }
            for (name, header) in headers(baseline, response) {
                if !RATELIMIT_HEADERS
                    .iter()
                    .any(|h| h.eq_ignore_ascii_case(&name))
                {
                    continue;
                }
                let kept = fresh
                    .and_then(|response| {
                        headers(candidate, response)
                            .into_iter()
                            .find(|(n, _)| n.eq_ignore_ascii_case(&name))
                    })
                    .is_some_and(|(_, new)| new == header);
                if !kept {
                    out.push(format!(
                        "{at}: response {status} header {name} changed; the pinned rate-limit \
                         headers are frozen (a new revision is a new header pair)"
                    ));
                }
            }
        }
    }
    reasons(baseline, candidate, &mut seen, &mut out);
    recipe_marks(baseline, candidate, "", &mut out);
    out.sort();
    out.dedup();
    out
}

fn reason_table(doc: &json::Value) -> Option<&json::Value> {
    doc.get("components").and_then(|c| c.get(REASONS))
}

fn reasons(
    baseline: &json::Value,
    candidate: &json::Value,
    seen: &mut BTreeSet<(String, String)>,
    out: &mut Vec<String>,
) {
    let Some(was) = reason_table(baseline).and_then(|t| t.as_object()) else {
        return;
    };
    let now = reason_table(candidate);
    for (reason, row) in was.iter() {
        let Some(new) = now.and_then(|now| now.get(reason)) else {
            out.push(format!("reason `{reason}` removed from `{REASONS}`"));
            continue;
        };
        for member in ["code", "status", "retryable"] {
            if row.get(member) != new.get(member) {
                out.push(format!(
                    "reason `{reason}`: `{member}` changed from {} to {}",
                    row.get(member).map(text).unwrap_or_else(|| "absent".into()),
                    new.get(member).map(text).unwrap_or_else(|| "absent".into())
                ));
            }
        }
        if let (Some(old), Some(new)) = (row.get("details_schema"), new.get("details_schema")) {
            let at = format!("/components/{REASONS}/{}/details_schema", token(reason));
            let (old, new) = ((at.clone(), old), (at, new));
            compare_schemas((baseline, candidate), old, new, seen, out);
        }
    }
}

/// Every `x-busbar-recipe-bound` mark of the baseline is still at its place, with its recipe.
fn recipe_marks(baseline: &json::Value, candidate: &json::Value, at: &str, out: &mut Vec<String>) {
    if let Some(members) = baseline.as_object() {
        if let Some(recipe) = baseline.get(RECIPE_BOUND) {
            let pointer = if at.is_empty() { "/" } else { at };
            let kept = json::pointer(candidate, at)
                .and_then(|node| node.get(RECIPE_BOUND))
                .is_some_and(|mark| mark == recipe);
            if !kept {
                out.push(format!(
                    "{pointer}: `{RECIPE_BOUND}` {} removed or changed; a recipe-bound field is \
                     never renamed",
                    text(recipe)
                ));
            }
        }
        for (name, member) in members.iter() {
            recipe_marks(member, candidate, &format!("{at}/{}", token(name)), out);
        }
    } else if let Some(items) = baseline.as_array() {
        for (index, item) in items.iter().enumerate() {
            recipe_marks(item, candidate, &format!("{at}/{index}"), out);
        }
    }
}
