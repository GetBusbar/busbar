// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The admin OpenAPI gate (#309, ADMIN-API-1.6 r5 section 0.1, ONE-MODEL r3.3 section 5.4): between
//! two final releases of one API major the served document only grows. Two legs, one baseline:
//!
//! - `openapi-additive`: the Busbar leg. Against the baseline no operation, `operationId`,
//!   `x-busbar-verb` or `x-busbar-required-scope` is removed or renamed and no scope is made
//!   stricter; no `x-busbar-reasons` entry is removed or changes its `code`, `status` or
//!   `retryable`; no `x-busbar-extensible-enum` is dropped and no response enum value removed; no
//!   response schema gains `additionalProperties: false`; no `x-busbar-recipe-bound` mark is
//!   removed; a `RateLimit-Policy` or `RateLimit` header is byte-frozen.
//! - `openapi-breaking --since-tag`: the generic leg, `tools/openapi-diff`'s additive-only diff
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

use busbar_contract::json::{self, JsonContainerTrait as _, JsonValueTrait as _};

use crate::Outcome;

/// The generic additive-only diff, `tools/openapi-diff`'s own source.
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
const SCHEMA_REF: &str = "#/components/schemas/";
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

/// The git facts the baseline is chosen from; `Git` in a run, a table in the tests.
pub(crate) trait Tags {
    /// Whether the clone is shallow (its reachable tags would be a guess).
    fn shallow(&self) -> Result<bool, String>;
    /// Brings every tag of `origin` into the clone.
    fn fetch(&self) -> Result<(), String>;
    /// The tags reachable from HEAD, those at HEAD itself excluded.
    fn reachable(&self) -> Result<Vec<String>, String>;
    /// The bytes of `path` at `tag`.
    fn show(&self, tag: &str, path: &str) -> Result<Vec<u8>, String>;
}

/// The checkout's own git.
struct Git<'a> {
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
}

impl Tags for Git<'_> {
    fn shallow(&self) -> Result<bool, String> {
        let out = self.git(&["rev-parse", "--is-shallow-repository"])?;
        Ok(String::from_utf8_lossy(&out).trim() == "true")
    }

    fn fetch(&self) -> Result<(), String> {
        self.git(&["fetch", "--quiet", "--force", "--tags", "origin"])
            .map(drop)
    }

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
pub(crate) fn baseline(repo: &dyn Tags, head: &json::Value) -> Result<Baseline, String> {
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
pub(crate) fn run(leg: Leg, repo: &dyn Tags, head: &json::Value) -> Outcome {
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

/// Every schema node under `node` (itself included), with its pointer. `$ref`s are not followed:
/// the components a response reaches are walked by name.
fn schema_nodes<'v>(node: &'v json::Value, at: &str, out: &mut Vec<(String, &'v json::Value)>) {
    if node.as_object().is_none() {
        return;
    }
    out.push((at.to_owned(), node));
    for map in SCHEMA_MAPS {
        if let Some(members) = node.get(map).and_then(|m| m.as_object()) {
            for (name, child) in members.iter() {
                schema_nodes(child, &format!("{at}/{map}/{}", token(name)), out);
            }
        }
    }
    for member in SCHEMA_CHILDREN {
        let Some(child) = node.get(member) else {
            continue;
        };
        match child.as_array() {
            Some(items) => {
                for (index, item) in items.iter().enumerate() {
                    schema_nodes(item, &format!("{at}/{member}/{index}"), out);
                }
            }
            None => schema_nodes(child, &format!("{at}/{member}"), out),
        }
    }
}

/// Every component schema name `node` refers to, at any depth.
fn component_refs(node: &json::Value, out: &mut Vec<String>) {
    if let Some(name) = node
        .get("$ref")
        .and_then(|r| r.as_str())
        .and_then(|r| r.strip_prefix(SCHEMA_REF))
    {
        out.push(name.replace("~1", "/").replace("~0", "~"));
    }
    if let Some(members) = node.as_object() {
        for (_, member) in members.iter() {
            component_refs(member, out);
        }
    } else if let Some(items) = node.as_array() {
        for item in items.iter() {
            component_refs(item, out);
        }
    }
}

/// Every schema node on the response side, with its pointer: the schemas inline under every
/// response (content and headers), every component schema a response reaches (through other
/// components too), and every reason's `details_schema`.
fn response_schemas(doc: &json::Value) -> Vec<(String, &json::Value)> {
    let mut roots: Vec<(String, &json::Value)> = Vec::new();
    for op in operations(doc) {
        for (_, pointer, response) in responses(doc, &op) {
            for carrier in ["content", "headers"] {
                let Some(entries) = response.get(carrier).and_then(|c| c.as_object()) else {
                    continue;
                };
                for (name, entry) in entries.iter() {
                    let entry = deref(doc, entry);
                    if let Some(schema) = entry.get("schema") {
                        roots.push((
                            format!("{pointer}/{carrier}/{}/schema", token(name)),
                            schema,
                        ));
                    }
                }
            }
        }
    }
    if let Some(reasons) = reason_table(doc).and_then(|r| r.as_object()) {
        for (reason, row) in reasons.iter() {
            if let Some(schema) = row.get("details_schema") {
                roots.push((
                    format!("/components/{REASONS}/{}/details_schema", token(reason)),
                    schema,
                ));
            }
        }
    }
    let mut todo = Vec::new();
    for (_, schema) in &roots {
        component_refs(schema, &mut todo);
    }
    let components = doc.get("components").and_then(|c| c.get("schemas"));
    let mut reached = BTreeSet::new();
    while let Some(name) = todo.pop() {
        if !reached.insert(name.clone()) {
            continue;
        }
        if let Some(schema) = components.and_then(|c| c.get(name.as_str())) {
            component_refs(schema, &mut todo);
        }
    }
    let mut out = Vec::new();
    for (pointer, schema) in roots {
        schema_nodes(schema, &pointer, &mut out);
    }
    for name in reached {
        if let Some(schema) = components.and_then(|c| c.get(name.as_str())) {
            schema_nodes(
                schema,
                &format!("/components/schemas/{}", token(&name)),
                &mut out,
            );
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out.dedup_by(|a, b| a.0 == b.0);
    out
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
        }
        for (status, _, response) in responses(baseline, &was) {
            for (name, header) in headers(baseline, response) {
                if !RATELIMIT_HEADERS
                    .iter()
                    .any(|h| h.eq_ignore_ascii_case(&name))
                {
                    continue;
                }
                let kept = responses(candidate, now)
                    .into_iter()
                    .find(|(s, _, _)| *s == status)
                    .and_then(|(_, _, response)| {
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
    reasons(baseline, candidate, &mut out);
    let now_schemas = response_schemas(candidate);
    let now_at = |pointer: &str| {
        now_schemas
            .iter()
            .find(|(p, _)| p == pointer)
            .map(|(_, schema)| *schema)
    };
    for (pointer, was) in response_schemas(baseline) {
        let Some(now) = now_at(&pointer).or_else(|| json::pointer(candidate, &pointer)) else {
            continue;
        };
        if was.get(EXTENSIBLE).and_then(|e| e.as_bool()) == Some(true)
            && now.get(EXTENSIBLE).and_then(|e| e.as_bool()) != Some(true)
        {
            out.push(format!("{pointer}: an extensible enum was closed"));
        }
        if let Some(values) = was.get("enum").and_then(|e| e.as_array()) {
            let kept = now.get("enum").and_then(|e| e.as_array());
            for value in values.iter() {
                if !kept.is_some_and(|kept| kept.iter().any(|v| v == value)) {
                    out.push(format!(
                        "{pointer}: response enum value {} removed",
                        text(value)
                    ));
                }
            }
        }
        if !closed_object(was) && closed_object(now) {
            out.push(format!(
                "{pointer}: a response object gained `additionalProperties: false`"
            ));
        }
    }
    recipe_marks(baseline, candidate, "", &mut out);
    out.sort();
    out.dedup();
    out
}

fn reason_table(doc: &json::Value) -> Option<&json::Value> {
    doc.get("components").and_then(|c| c.get(REASONS))
}

fn reasons(baseline: &json::Value, candidate: &json::Value, out: &mut Vec<String>) {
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
