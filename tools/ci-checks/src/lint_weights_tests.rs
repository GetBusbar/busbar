// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A11 (LINT-ONCE): `ci/lint-weights.tsv` deals the cross clippy over the lint and lint-x86 shards
//! (busbar-ci templates/engine.yml `.lint-cross`: longest first, each unit to the least-loaded
//! shard, `cargo clippy --no-deps`, so every unit is linted in exactly one shard). Its units are
//! exactly the lint units: every root workspace member by package name, plus the two other
//! manifests `dist/default` and `tools/system-hammer`. Each weight is a whole number of seconds
//! above zero. A member missing here is dealt a default weight and can pile onto one shard; a stale
//! line weighs a unit nobody lints.

use std::collections::BTreeSet;
use std::path::Path;

use super::repo_root;

const LIST: &str = "ci/lint-weights.tsv";
const OTHER_MANIFESTS: [&str; 2] = ["dist/default", "tools/system-hammer"];

/// The `(unit, seconds)` lines of the list; `#` lines and blank lines are skipped.
fn parse(text: &str) -> Result<Vec<(String, u64)>, String> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        let [unit, seconds] = fields[..] else {
            return Err(format!(
                "{LIST}:{}: want `unit<TAB>seconds`, got {line:?}",
                n + 1
            ));
        };
        if unit.is_empty() || unit.trim() != unit {
            return Err(format!(
                "{LIST}:{}: an empty or padded unit: {line:?}",
                n + 1
            ));
        }
        let seconds = seconds
            .parse::<u64>()
            .ok()
            .filter(|s| *s > 0)
            .ok_or_else(|| {
                format!(
                    "{LIST}:{}: seconds must be a whole number above 0: {line:?}",
                    n + 1
                )
            })?;
        out.push((unit.to_owned(), seconds));
    }
    Ok(out)
}

/// The lint units of the tree under `root`: the package name of every `[workspace] members`
/// entry of the root manifest, plus the two other manifests.
fn lint_units(root: &Path) -> Result<BTreeSet<String>, String> {
    let text = std::fs::read_to_string(root.join("Cargo.toml"))
        .map_err(|error| format!("Cargo.toml: {error}"))?;
    let doc = toml_edit::ImDocument::parse(text.as_str())
        .map_err(|error| format!("Cargo.toml: {error}"))?;
    let members = doc
        .get("workspace")
        .and_then(|w| w.get("members"))
        .and_then(toml_edit::Item::as_array)
        .ok_or("Cargo.toml: no [workspace] members")?;
    let mut units = BTreeSet::new();
    for member in members.iter() {
        let dir = member
            .as_str()
            .ok_or("Cargo.toml: a member that is not a string")?;
        if dir.contains(['*', '?', '[']) {
            return Err(format!(
                "Cargo.toml: member {dir:?} is a glob; list members by path"
            ));
        }
        let manifest = format!("{dir}/Cargo.toml");
        let body = std::fs::read_to_string(root.join(&manifest))
            .map_err(|error| format!("{manifest}: {error}"))?;
        let doc = toml_edit::ImDocument::parse(body.as_str())
            .map_err(|error| format!("{manifest}: {error}"))?;
        let name = doc
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(toml_edit::Item::as_str)
            .ok_or_else(|| format!("{manifest}: no [package] name"))?;
        units.insert(name.to_owned());
    }
    units.extend(OTHER_MANIFESTS.iter().map(|m| (*m).to_owned()));
    Ok(units)
}

#[test]
fn lint_weights_name_exactly_the_lint_units() {
    let root = repo_root();
    let text = std::fs::read_to_string(root.join(LIST)).unwrap_or_else(|error| {
        panic!("{LIST}: {error} (busbar-ci .lint-cross deals the lint shards by it)")
    });
    let entries = parse(&text).unwrap_or_else(|error| panic!("{error}"));
    let mut listed = BTreeSet::new();
    for (unit, _) in &entries {
        assert!(listed.insert(unit.clone()), "{LIST}: {unit} listed twice");
    }
    let units = lint_units(&root).unwrap_or_else(|error| panic!("{error}"));
    let missing: Vec<_> = units.difference(&listed).collect();
    let stale: Vec<_> = listed.difference(&units).collect();
    assert!(
        missing.is_empty() && stale.is_empty(),
        "{LIST} must weigh exactly the lint units: missing {missing:?} (measure them: the lint jobs keep target/cargo-timings/), stale {stale:?}"
    );
}

#[test]
fn parse_refuses_malformed_lines() {
    assert_eq!(
        parse("# c\n\nbusbar-kernel\t480\ndist/default\t220\n"),
        Ok(vec![
            ("busbar-kernel".to_owned(), 480),
            ("dist/default".to_owned(), 220)
        ])
    );
    assert!(
        parse("busbar-kernel 480\n").is_err(),
        "a space is not a tab"
    );
    assert!(parse("busbar-kernel\t0\n").is_err(), "zero seconds");
    assert!(parse("busbar-kernel\t4.5\n").is_err(), "not whole seconds");
    assert!(
        parse("busbar-kernel\t480\textra\n").is_err(),
        "a third field"
    );
    assert!(parse(" busbar-kernel\t480\n").is_err(), "a padded unit");
}
