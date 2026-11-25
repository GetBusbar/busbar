// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `openapi-additive`: the served OpenAPI only adds against the baseline (the Busbar leg).
//! `openapi-breaking --since-tag`: no breaking change since the last final tag (the generic leg,
//! `tools/openapi-diff`'s diff). Red: the decisions are stubs; `openapi_tests.rs` states them.

use std::path::Path;

use busbar_contract::json;

use crate::Outcome;

/// The generic additive-only diff, `tools/openapi-diff`'s own source.
#[path = "../../openapi-diff/src/diff.rs"]
mod diff;

#[cfg(test)]
#[path = "openapi_tests.rs"]
mod tests;

/// The served document (the bytes the default distribution embeds).
pub(crate) const DOCUMENT: &str = "dist/default/openapi.json";

pub(crate) fn additive(root: &Path, rest: &[String]) -> Outcome {
    let _ = (root, rest);
    Err("openapi-additive: not implemented yet".to_owned())
}

pub(crate) fn breaking(root: &Path, rest: &[String]) -> Outcome {
    let _ = (root, rest);
    Err("openapi-breaking: not implemented yet".to_owned())
}

/// Which leg of the gate runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Leg {
    Additive,
    Breaking,
}

/// Red stub.
pub(crate) fn arguments(leg: Leg, rest: &[String]) -> Result<(), String> {
    let _ = (leg, rest);
    Ok(())
}

/// The git facts the baseline is chosen from.
pub(crate) trait Tags {
    fn shallow(&self) -> Result<bool, String>;
    fn fetch(&self) -> Result<(), String>;
    fn reachable(&self) -> Result<Vec<String>, String>;
    fn show(&self, tag: &str, path: &str) -> Result<Vec<u8>, String>;
}

/// The baseline a run compares against.
#[derive(Debug)]
pub(crate) enum Baseline {
    Absent(String),
    Tag { name: String, doc: json::Value },
}

/// Red stub.
pub(crate) fn baseline(repo: &dyn Tags, head: &json::Value) -> Result<Baseline, String> {
    let _ = (repo, head);
    Ok(Baseline::Absent(String::new()))
}

/// Red stub.
pub(crate) fn run(leg: Leg, repo: &dyn Tags, head: &json::Value) -> Outcome {
    let _ = (leg, repo, head, diff::breaking_changes);
    Ok(Vec::new())
}

/// Red stub.
pub(crate) fn final_tag_version(tag: &str) -> Option<(u64, u64, u64)> {
    let _ = tag;
    None
}

/// Red stub.
pub(crate) fn select_baseline<S: AsRef<str>>(tags: &[S], major: u64) -> Option<String> {
    let _ = (tags, major);
    None
}

/// Red stub.
pub(crate) fn document_major(doc: &json::Value) -> Result<u64, String> {
    let _ = doc;
    Err("red".to_owned())
}

/// Red stub.
pub(crate) fn scope_loosened(was: &str, now: &str) -> bool {
    let _ = (was, now);
    false
}

/// Red stub.
pub(crate) fn additive_findings(baseline: &json::Value, candidate: &json::Value) -> Vec<String> {
    let _ = (baseline, candidate);
    Vec::new()
}
