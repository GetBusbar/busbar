// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! CORE'S KEY MOVES (the BREAKING-RELEASE rule): the keys core itself owned under a 1.5.5 spelling,
//! renamed once at upgrade from data, never from a name in Rust source. The rows live in
//! `formats/1.5.5/key-moves.tsv` (its header states the row format and the generator hook), embedded
//! here and parsed strictly ([`parse`]): a malformed row is a test failure and a runtime refusal,
//! never a skip.
//!
//! - `config` rows ([`run_config`]): in step 1.5.5 -> 1, after the planes' moves, each listed key
//!   under its parent scope is renamed in place (value, comments and position kept: the patch writer
//!   replaces the key's span). A parent that already holds the new key refuses CONFIG naming both
//!   paths: the upgrade never overwrites, merges or renames what an operator wrote.
//! - `record` rows ([`rename_columns`]): the records step reads each 1.5.5 table head of the row's
//!   kind with the listed column names renamed, before any row of it is read; a head naming both
//!   spellings refuses (a half-renamed table).
//!
//! Names a plane owned in 1.5.5 never appear in the file: they arrive as the plane's declaration
//! (`Moves`, handed in by the boot).

use std::sync::OnceLock;

use busbar_contract::yaml::{Pairs, Value};

use crate::migrate_1_6::escape_control;
use crate::Refusal;

/// The shipped rows, as written.
pub(crate) const DATA: &str = include_str!("../formats/1.5.5/key-moves.tsv");

/// The scope that names every key of a mapping at its level.
const WILDCARD: &str = "*";

/// The scope segment that names every mapping item of a sequence at its level. Distinct from `*`
/// (mapping values only), so a row walks a list only where it says so.
const ITEMS: &str = "[*]";

/// The scope that names the document root.
const ROOT: &str = ".";

/// A `config` scope's first segment naming every member set an installed plane declares: each
/// entry that writes `members` at a `D_GROUP_PATH` the plane declares, inside its block, after the
/// planes' moves. Core's own key inside a plane's set is moved without a plane word in this file.
pub(crate) const MEMBER_SETS: &str = "@set";

/// The record kinds a `record` row may name: the roles a 1.5.5 table head states.
pub(crate) const RECORD_SCOPES: [&str; 3] = ["key", "usage", "metering"];

/// Where a row's key lives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Surface {
    /// A key of config.yaml.
    Config,
    /// A stored column name of a 1.5.5 record.
    Record,
}

/// One row of the data file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyMove {
    /// Where the key lives.
    pub surface: Surface,
    /// `Config`: the parent mapping's path, one key per segment (`*` every key of a mapping, `[*]`
    /// every mapping item of a sequence; empty: the root).
    /// `Record`: one segment, the record kind.
    pub scope: Vec<String>,
    /// The 1.5.5 spelling.
    pub old: String,
    /// The 1.6.0 spelling.
    pub new: String,
    /// The upgrade notes' text.
    pub note: String,
}

impl KeyMove {
    /// The scope as written in the file.
    fn scope_text(&self) -> String {
        if self.scope.is_empty() {
            ROOT.to_owned()
        } else {
            self.scope.join(".")
        }
    }
}

/// A key name a row may carry: not empty, no `.`, no whitespace or control character, not `*` or
/// `[*]`.
fn plain_key(name: &str) -> bool {
    !name.is_empty()
        && name != WILDCARD
        && name != ITEMS
        && !name
            .chars()
            .any(|c| c == '.' || c.is_whitespace() || c.is_control())
}

/// Parse the data file's text: one [`KeyMove`] per row, in file order. Blank lines and lines
/// starting with `#` are skipped; every other line is a row.
///
/// # Errors
/// The first malformed row, named by its line number: not five TAB-separated non-empty fields, an
/// unknown surface or record kind, a scope or key that is not a plain name, `old` equal to `new`, a
/// (surface, scope, old) listed twice, a `new` listed twice in one scope, or a chain (a `new` that is
/// another row's `old` in the same scope).
pub fn parse(text: &str) -> Result<Vec<KeyMove>, String> {
    let mut rows: Vec<KeyMove> = Vec::new();
    for (index, line) in text.split('\n').enumerate() {
        let number = index + 1;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bad = |what: &str| format!("key-moves.tsv line {number}: {what}");
        let fields: Vec<&str> = line.split('\t').collect();
        let [surface, scope, old, new, note] = fields.as_slice() else {
            return Err(bad(&format!(
                "{} TAB-separated fields, and a row has five (surface, scope, old, new, note)",
                fields.len()
            )));
        };
        if [surface, scope, old, new, note]
            .iter()
            .any(|field| field.trim().is_empty() || field.trim() != **field)
        {
            return Err(bad("a field is empty or starts or ends with whitespace"));
        }
        if note.chars().any(char::is_control) {
            return Err(bad("the note holds a control character"));
        }
        let surface = match *surface {
            "config" => Surface::Config,
            "record" => Surface::Record,
            other => {
                return Err(bad(&format!(
                    "unknown surface `{}` (`config` or `record`)",
                    escape_control(other)
                )))
            }
        };
        let scope: Vec<String> = match surface {
            Surface::Config if *scope == ROOT => Vec::new(),
            Surface::Config => {
                let segments: Vec<String> = scope.split('.').map(str::to_owned).collect();
                if segments
                    .iter()
                    .skip(1)
                    .any(|segment| segment == MEMBER_SETS)
                {
                    return Err(bad(&format!(
                        "`{MEMBER_SETS}` may only be a scope's first segment"
                    )));
                }
                if segments
                    .iter()
                    .any(|segment| segment != WILDCARD && segment != ITEMS && !plain_key(segment))
                {
                    return Err(bad(&format!(
                        "scope `{}` is not a dotted path of keys (`*` for every key, `[*]` for \
                         every sequence item, `.` for the root)",
                        escape_control(scope)
                    )));
                }
                segments
            }
            Surface::Record => {
                if !RECORD_SCOPES.contains(scope) {
                    return Err(bad(&format!(
                        "unknown record kind `{}` (one of {})",
                        escape_control(scope),
                        RECORD_SCOPES.join(", ")
                    )));
                }
                vec![(*scope).to_owned()]
            }
        };
        if !plain_key(old) || !plain_key(new) {
            return Err(bad(
                "old and new must each be one key: no `.`, no whitespace, not `*` or `[*]`",
            ));
        }
        if old == new {
            return Err(bad("old and new are the same key"));
        }
        let row = KeyMove {
            surface,
            scope,
            old: (*old).to_owned(),
            new: (*new).to_owned(),
            note: (*note).to_owned(),
        };
        for earlier in rows
            .iter()
            .filter(|earlier| earlier.surface == row.surface && earlier.scope == row.scope)
        {
            if earlier.old == row.old {
                return Err(bad(&format!(
                    "`{}` under `{}` is listed twice",
                    row.old,
                    row.scope_text()
                )));
            }
            if earlier.new == row.new {
                return Err(bad(&format!(
                    "two keys under `{}` are renamed `{}`",
                    row.scope_text(),
                    row.new
                )));
            }
            if earlier.new == row.old || earlier.old == row.new {
                return Err(bad(&format!(
                    "`{}` under `{}` is both a 1.5.5 and a 1.6.0 spelling (a chain)",
                    if earlier.new == row.old {
                        &row.old
                    } else {
                        &row.new
                    },
                    row.scope_text()
                )));
            }
        }
        rows.push(row);
    }
    Ok(rows)
}

/// The shipped rows, parsed once.
///
/// # Errors
/// The parse's text when the embedded file is malformed (the crate's tests fail first).
pub fn shipped() -> Result<&'static [KeyMove], String> {
    static SHIPPED: OnceLock<Result<Vec<KeyMove>, String>> = OnceLock::new();
    match SHIPPED.get_or_init(|| parse(DATA)) {
        Ok(rows) => Ok(rows.as_slice()),
        Err(text) => Err(text.clone()),
    }
}

/// The refusal for a malformed embedded file, at the config step.
fn malformed(text: &str) -> Refusal {
    Refusal::Config(format!(
        "this busbar's own key-move data is malformed ({text}), so it cannot upgrade a 1.5.5 \
         config; install a correct build; nothing was written"
    ))
}

/// A dotted path for a report or refusal, control characters escaped.
fn shown(path: &[&str]) -> String {
    path.iter()
        .map(|segment| escape_control(segment))
        .collect::<Vec<_>>()
        .join(".")
}

/// The position of the text key `name` among `pairs`.
fn position(pairs: &[(Value, Value)], name: &str) -> Option<usize> {
    pairs
        .iter()
        .position(|(key, _)| matches!(key, Value::Text(text) if text == name))
}

/// Step 1.5.5 -> 1: every shipped `config` row over the template tree.
///
/// # Errors
/// As [`run_config`]; CONFIG when the embedded file is malformed.
pub(crate) fn run_shipped(
    root: &mut Pairs,
    sets: &[Vec<String>],
    report: &mut Vec<String>,
) -> Result<(), Refusal> {
    let rows = shipped().map_err(|text| malformed(&text))?;
    run_config(root, rows, sets, report)
}

/// Every `config` row of `rows`, in order: under each parent its scope names, the key `old` is
/// renamed `new` in place, one report line each. `record` rows are not read here. `sets` is where
/// the installed planes keep their member sets (each the path, from the document root, of a mapping
/// whose entries are sets: [`crate::moves::set_parents`]); a row scoped [`MEMBER_SETS`] runs under
/// each of them, nowhere else.
///
/// # Errors
/// CONFIG naming both paths when a parent holds both `old` and `new`. Any refusal discards the whole
/// plan, edits included.
pub fn run_config(
    root: &mut Pairs,
    rows: &[KeyMove],
    sets: &[Vec<String>],
    report: &mut Vec<String>,
) -> Result<(), Refusal> {
    for row in rows.iter().filter(|row| row.surface == Surface::Config) {
        if row.scope.first().map(String::as_str) == Some(MEMBER_SETS) {
            for scope in set_scopes(root, sets, &row.scope[1..]) {
                let mut walked: Vec<String> = Vec::new();
                rename_under(root, &scope, &mut walked, row, report)?;
            }
            continue;
        }
        let mut walked: Vec<String> = Vec::new();
        rename_under(root, &row.scope, &mut walked, row, report)?;
    }
    Ok(())
}

/// The concrete scope of a [`MEMBER_SETS`] row under each member set `sets` reach: the set's own
/// path (a text-keyed mapping that writes `members` under one of `sets`) followed by `rest`.
fn set_scopes(root: &Pairs, sets: &[Vec<String>], rest: &[String]) -> Vec<Vec<String>> {
    use busbar_contract::member_set::SET_MEMBERS_KEY;
    use busbar_contract::yaml::MappingExt as _;
    let mut out: Vec<Vec<String>> = Vec::new();
    for parent in sets {
        let mut at: Option<&Pairs> = Some(root);
        for segment in parent {
            at = at.and_then(|pairs| match pairs.get_key(segment.as_str()) {
                Some(Value::Map(inner)) => Some(inner),
                _ => None,
            });
        }
        let Some(entries) = at else { continue };
        for (key, entry) in entries {
            let (Value::Text(name), Value::Map(fields)) = (key, entry) else {
                continue;
            };
            if position(fields, SET_MEMBERS_KEY).is_none() {
                continue;
            }
            let mut scope = parent.clone();
            scope.push(name.clone());
            scope.extend(rest.iter().cloned());
            if !out.contains(&scope) {
                out.push(scope);
            }
        }
    }
    out
}

/// Walk `scope` from `at` (a `*` segment visits every mapping value at its level, in order; a `[*]`
/// segment every mapping item of a sequence, named by its index), and rename at each parent reached.
fn rename_under(
    at: &mut Pairs,
    scope: &[String],
    walked: &mut Vec<String>,
    row: &KeyMove,
    report: &mut Vec<String>,
) -> Result<(), Refusal> {
    let Some((first, rest)) = scope.split_first() else {
        return rename_here(at, walked, row, report);
    };
    for (key, value) in at.iter_mut() {
        let Value::Text(name) = &*key else {
            continue;
        };
        if first == ITEMS || (first != WILDCARD && name != first) {
            continue;
        }
        walked.push(name.clone());
        rename_in_value(value, rest, walked, row, report)?;
        walked.pop();
    }
    Ok(())
}

/// [`rename_under`] at `value`, the node a scope segment reached: a mapping is walked on; a
/// sequence is entered only by a `[*]` segment (each mapping item, in order, its index the path
/// segment); anything else holds no key.
fn rename_in_value(
    value: &mut Value,
    scope: &[String],
    walked: &mut Vec<String>,
    row: &KeyMove,
    report: &mut Vec<String>,
) -> Result<(), Refusal> {
    match value {
        Value::Map(inner) => rename_under(inner, scope, walked, row, report),
        Value::Array(items) => {
            let Some((first, rest)) = scope.split_first() else {
                return Ok(());
            };
            if first != ITEMS {
                return Ok(());
            }
            for (index, item) in items.iter_mut().enumerate() {
                let Value::Map(inner) = item else {
                    continue;
                };
                walked.push(index.to_string());
                rename_under(inner, rest, walked, row, report)?;
                walked.pop();
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Rename `row.old` to `row.new` in the parent `at` (reached by `walked`), if `old` is there.
fn rename_here(
    at: &mut Pairs,
    walked: &[String],
    row: &KeyMove,
    report: &mut Vec<String>,
) -> Result<(), Refusal> {
    let Some(from) = position(at, &row.old) else {
        return Ok(());
    };
    let mut path: Vec<&str> = walked.iter().map(String::as_str).collect();
    path.push(&row.old);
    let from_text = shown(&path);
    path.pop();
    path.push(&row.new);
    let to_text = shown(&path);
    if position(at, &row.new).is_some() {
        return Err(Refusal::Config(format!(
            "`{to_text}` is already written, and 1.6.0 renames the 1.5.5 `{from_text}` to it (the \
             same setting); keep one of the two, then boot again; nothing was written"
        )));
    }
    if let Some(pair) = at.get_mut(from) {
        pair.0 = Value::Text(row.new.clone());
    }
    report.push(format!(
        "`{from_text}` renamed `{to_text}`, its value as written ({})",
        escape_control(&row.note)
    ));
    Ok(())
}

/// The record step's view: `names`, the column names of one 1.5.5 table head whose role is the
/// record kind `scope`, renamed by every `record` row of `rows` for that kind.
///
/// # Errors
/// The text (no refusal word: the caller wraps it) when the head names both a row's `old` and its
/// `new`: a half-renamed table, read neither way.
pub fn rename_columns(scope: &str, names: &mut [String], rows: &[KeyMove]) -> Result<(), String> {
    for row in rows.iter().filter(|row| {
        row.surface == Surface::Record && row.scope.first().map(String::as_str) == Some(scope)
    }) {
        let Some(at) = names.iter().position(|name| *name == row.old) else {
            continue;
        };
        if names.contains(&row.new) {
            return Err(format!(
                "names both column `{}` and column `{}`, the 1.5.5 and the 1.6.0 spelling of one \
                 column (a half-renamed table)",
                escape_control(&row.old),
                escape_control(&row.new)
            ));
        }
        if let Some(name) = names.get_mut(at) {
            name.clone_from(&row.new);
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/key_moves_tests.rs"]
mod tests;
