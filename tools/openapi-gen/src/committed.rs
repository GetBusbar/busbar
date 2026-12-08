// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The committed admin document (`dist/default/openapi.json`) against the generator, in a process
//! that seats no plane: the check every MR pipeline runs.

use std::path::Path;

use busbar_contract::json::{self, JsonContainerTrait as _, JsonValueTrait as _};

/// The value as text with every object's members in key order, so two trees compare equal exactly
/// when they hold the same members whatever order their objects were written in.
fn canon(value: &json::Value) -> String {
    if let Some(members) = value.as_object() {
        let mut sorted: Vec<(&str, &json::Value)> = members.iter().collect();
        sorted.sort_by(|a, b| a.0.cmp(b.0));
        let parts: Vec<String> = sorted
            .into_iter()
            .map(|(key, member)| format!("{key:?}:{}", canon(member)))
            .collect();
        return format!("{{{}}}", parts.join(","));
    }
    if let Some(items) = value.as_array() {
        let parts: Vec<String> = items.iter().map(canon).collect();
        return format!("[{}]", parts.join(","));
    }
    json::to_string(value).unwrap_or_default()
}

/// Judges the document `committed`: `Err` says what is stale. The versions and the closed tables
/// (reasons, plugin refusals, unit reasons, audit actions) are the generator's, and every operation
/// the generator declares is there.
///
/// # Errors
/// The document does not parse, or is stale.
pub fn check(committed: &[u8]) -> Result<(), String> {
    let committed = json::parse_value(committed)
        .map_err(|error| format!("the committed document does not parse: {error}"))?;
    let generated = crate::openapi_doc_json();
    let mut stale = Vec::new();
    for (name, of) in [
        ("openapi", [&generated["openapi"], &committed["openapi"]]),
        (
            "info.version",
            [&generated["info"]["version"], &committed["info"]["version"]],
        ),
    ] {
        if canon(of[0]) != canon(of[1]) {
            stale.push(name.to_owned());
        }
    }
    for table in [
        "x-busbar-reasons",
        "x-busbar-plugin-refusals",
        "x-busbar-unit-reasons",
        "x-busbar-audit-actions",
    ] {
        if canon(&generated["components"][table]) != canon(&committed["components"][table]) {
            stale.push(format!("components.{table}"));
        }
    }
    for (path, item) in generated["paths"].as_object().iter().flat_map(|o| o.iter()) {
        for (method, _) in item.as_object().iter().flat_map(|o| o.iter()) {
            if committed["paths"][path].get(method).is_none() {
                stale.push(format!("{} {path}", method.to_uppercase()));
            }
        }
    }
    if stale.is_empty() {
        Ok(())
    } else {
        Err(format!("stale against the generator: {stale:#?}"))
    }
}

/// [`check`] of the document at `path`.
///
/// # Errors
/// The file does not read, or [`check`] refuses it.
pub fn check_file(path: &Path) -> Result<(), String> {
    let committed =
        std::fs::read(path).map_err(|error| format!("read {}: {error}", path.display()))?;
    check(&committed).map_err(|stale| format!("{}: {stale}", path.display()))
}
