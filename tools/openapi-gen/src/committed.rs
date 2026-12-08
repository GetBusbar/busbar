// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The committed admin document (`dist/default/openapi.json`) against the generator, in a process
//! that seats no plane: the check every MR pipeline runs. The whole document is generated and
//! compared, member for member. The few words that are the planes' (`plane_facts`) are the committed
//! document's own; every other member is the generator's. A stale file is never edited by hand: the
//! failing check writes the document to commit ([`check_file`]).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use busbar_contract::json::{self, JsonContainerTrait as _};

/// A committed document that is not the generator's.
struct Stale {
    /// The document to commit, written as the committed file is.
    generated: String,
    /// What differs.
    differences: String,
}

/// Flattens a JSON tree to `JSON pointer -> leaf text`, so two trees are equal exactly when they
/// hold the same members whatever order their objects were written in. An empty container is a leaf.
fn flatten(value: &json::Value, pointer: &str, out: &mut BTreeMap<String, String>) {
    if let Some(members) = value.as_object().filter(|members| !members.is_empty()) {
        for (key, member) in members.iter() {
            let key = key.replace('~', "~0").replace('/', "~1");
            flatten(member, &format!("{pointer}/{key}"), out);
        }
    } else if let Some(items) = value.as_array().filter(|items| !items.is_empty()) {
        for (index, item) in items.iter().enumerate() {
            flatten(item, &format!("{pointer}/{index}"), out);
        }
    } else {
        let leaf = json::to_string(value).unwrap_or_else(|_| "?".to_owned());
        out.insert(pointer.to_owned(), leaf);
    }
}

fn leaves(document: &[u8]) -> Result<BTreeMap<String, String>, String> {
    let tree =
        json::parse_value(document).map_err(|error| format!("it does not parse: {error}"))?;
    let mut out = BTreeMap::new();
    flatten(&tree, "", &mut out);
    Ok(out)
}

/// At most 25 of `items`, under their `label` and count.
fn listed(label: &str, items: &[String]) -> String {
    let mut text = format!("  {label}: {}\n", items.len());
    for item in items.iter().take(25) {
        text.push_str(&format!("    {item}\n"));
    }
    if items.len() > 25 {
        text.push_str(&format!("    ... and {} more\n", items.len() - 25));
    }
    text
}

/// Generates the document around the planes' words `committed` states and compares the two whole.
/// `Err` when `committed` is no such document; `Ok(Some)` when it is stale.
fn compare(committed: &[u8]) -> Result<Option<Stale>, String> {
    let document: serde_json::Value =
        serde_json::from_slice(committed).map_err(|error| format!("it does not parse: {error}"))?;
    let facts = crate::plane_facts::PlaneFacts::stated_by(&document)?;
    let generated = crate::plane_facts::with(facts, || format!("{:#}\n", crate::openapi_doc()));
    let want = leaves(generated.as_bytes())?;
    let have = leaves(committed)?;
    if want == have {
        return Ok(None);
    }
    let only_in = |one: &BTreeMap<String, String>, other: &BTreeMap<String, String>| {
        one.iter()
            .filter(|(at, _)| !other.contains_key(*at))
            .map(|(at, leaf)| format!("{at} = {leaf}"))
            .collect::<Vec<_>>()
    };
    let changed: Vec<String> = want
        .iter()
        .filter_map(|(at, leaf)| {
            let held = have.get(at).filter(|held| *held != leaf)?;
            Some(format!("{at}: generated {leaf}, committed {held}"))
        })
        .collect();
    let differences = [
        listed("generated, not committed", &only_in(&want, &have)),
        listed("committed, not generated", &only_in(&have, &want)),
        listed("different", &changed),
    ]
    .concat();
    Ok(Some(Stale {
        generated,
        differences,
    }))
}

/// Judges the document `committed`: `Err` says what is not the generator's.
///
/// The issuer owner must be installed (`busbar_core_oauth2::install`): its grammar is in the document.
///
/// # Errors
/// The document is not an admin document of this generator, or differs from the generated one.
pub fn check(committed: &[u8]) -> Result<(), String> {
    match compare(committed)? {
        None => Ok(()),
        Some(stale) => Err(stale.differences),
    }
}

/// [`check`] of the document at `path`. When it is stale, the document to commit is written to
/// `target/openapi.generated.json` and, in a CI job, to `ci-reports/junit/openapi.generated.json`,
/// which the job keeps as an artifact.
///
/// # Errors
/// The file does not read, or is not the generator's.
pub fn check_file(path: &Path) -> Result<(), String> {
    let committed =
        std::fs::read(path).map_err(|error| format!("read {}: {error}", path.display()))?;
    let stale = match compare(&committed) {
        Ok(None) => return Ok(()),
        Ok(Some(stale)) => stale,
        Err(error) => return Err(format!("{}: {error}", path.display())),
    };
    let target = std::env::var_os("CARGO_TARGET_DIR").map_or_else(
        || Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target"),
        PathBuf::from,
    );
    let kept = std::env::var_os("CI_PROJECT_DIR")
        .map(|root| PathBuf::from(root).join("ci-reports").join("junit"));
    let mut written = String::new();
    for dir in std::iter::once(target).chain(kept) {
        let file = dir.join("openapi.generated.json");
        let outcome =
            std::fs::create_dir_all(&dir).and_then(|()| std::fs::write(&file, &stale.generated));
        written.push_str(&match outcome {
            Ok(()) => format!("  {}\n", file.display()),
            Err(error) => format!("  {} (not written: {error})\n", file.display()),
        });
    }
    Err(format!(
        "{} is not what the generator writes.\n{}The generated document (a CI job keeps it as an \
         artifact):\n{written}Commit it as it is, never an edit by hand, and the shape digest \
         busbar-core-admin's api_revision test prints.",
        path.display(),
        stale.differences
    ))
}
