// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! CORE'S VALUE MOVES (the BREAKING-RELEASE rule): the values core itself named under a 1.5.5
//! spelling (hook signals, export streams and fields, outbound style words), rewritten once at
//! upgrade from data, never from a name in Rust source. The rows live in
//! `formats/1.5.5/value-moves.tsv` (its header states the row format), embedded here and parsed
//! strictly ([`parse`]): a malformed row is a test failure and a runtime refusal, never a skip.
//!
//! [`run_shipped`] runs in step 1.5.5 -> 1 beside the key moves: each row's path names a list or a
//! scalar, and every element (or scalar) equal to the row's `old` is replaced in place (the patch
//! writer replaces that value's span only, so comments and positions are kept). A value already new
//! is left, so a second run changes nothing. A row whose `new` is `-` drops the value, and the report
//! says so.

use std::sync::OnceLock;

use busbar_contract::yaml::{Pairs, Value};

use crate::migrate_1_6::escape_control;
use crate::Refusal;

/// The shipped rows, as written.
pub(crate) const DATA: &str = include_str!("../formats/1.5.5/value-moves.tsv");

/// The path segment that names every key of a mapping at its level.
const WILDCARD: &str = "*";

/// The `new` field of a row whose value has no 1.6.0 form.
const DROPPED: &str = "-";

/// One row of the data file (surface `config`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValueMove {
    /// The dotted path from the root to the list or scalar, one key per segment (`*` every key).
    pub path: Vec<String>,
    /// The 1.5.5 word.
    pub old: String,
    /// The 1.6.0 word; `None` when 1.6.0 has no such value (the file's `-`).
    pub new: Option<String>,
    /// The upgrade notes' text.
    pub note: String,
}

impl ValueMove {
    /// The path as written in the file.
    pub fn path_text(&self) -> String {
        self.path.join(".")
    }
}

/// What a row set says about one value at one path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Moved<'a> {
    /// No row names it: it stays as written.
    Same,
    /// It is rewritten to this word.
    To(&'a str),
    /// It has no 1.6.0 form and is removed; the row's note says why.
    Dropped(&'a str),
}

/// A word a row may carry: not empty, no whitespace or control character, no `.`, not `*`.
fn plain_word(word: &str) -> bool {
    !word.is_empty()
        && word != WILDCARD
        && word != DROPPED
        && !word
            .chars()
            .any(|c| c == '.' || c.is_whitespace() || c.is_control())
}

/// Parse the data file's text: one [`ValueMove`] per row, in file order. Blank lines and lines
/// starting with `#` are skipped; every other line is a row.
///
/// # Errors
/// The first malformed row, named by its line number: not five TAB-separated non-empty fields, a
/// surface other than `config`, a path that is not a dotted path of keys, a word that is not plain,
/// `old` equal to `new`, an (path, old) listed twice, a `new` listed twice on one path, or a chain (a
/// `new` that is another row's `old` on the same path).
pub fn parse(text: &str) -> Result<Vec<ValueMove>, String> {
    let mut rows: Vec<ValueMove> = Vec::new();
    for (index, line) in text.split('\n').enumerate() {
        let number = index + 1;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bad = |what: &str| format!("value-moves.tsv line {number}: {what}");
        let fields: Vec<&str> = line.split('\t').collect();
        let [surface, path, old, new, note] = fields.as_slice() else {
            return Err(bad(&format!(
                "{} TAB-separated fields, and a row has five (surface, path, old, new, note)",
                fields.len()
            )));
        };
        if [surface, path, old, new, note]
            .iter()
            .any(|field| field.trim().is_empty() || field.trim() != **field)
        {
            return Err(bad("a field is empty or starts or ends with whitespace"));
        }
        if note.chars().any(char::is_control) {
            return Err(bad("the note holds a control character"));
        }
        if *surface != "config" {
            return Err(bad(&format!(
                "unknown surface `{}` (`config`)",
                escape_control(surface)
            )));
        }
        let segments: Vec<String> = path.split('.').map(str::to_owned).collect();
        if segments
            .iter()
            .any(|segment| segment != WILDCARD && !plain_word(segment))
        {
            return Err(bad(&format!(
                "path `{}` is not a dotted path of keys (`*` for every key)",
                escape_control(path)
            )));
        }
        if !plain_word(old) || !(plain_word(new) || *new == DROPPED) {
            return Err(bad(
                "old and new must each be one word (new may be `-`): no `.`, no whitespace, not `*`",
            ));
        }
        if old == new {
            return Err(bad("old and new are the same word"));
        }
        let row = ValueMove {
            path: segments,
            old: (*old).to_owned(),
            new: (*new != DROPPED).then(|| (*new).to_owned()),
            note: (*note).to_owned(),
        };
        for earlier in rows.iter().filter(|earlier| earlier.path == row.path) {
            if earlier.old == row.old {
                return Err(bad(&format!(
                    "`{}` at `{}` is listed twice",
                    row.old,
                    row.path_text()
                )));
            }
            if row.new.is_some() && earlier.new == row.new {
                return Err(bad(&format!(
                    "two values at `{}` are renamed `{}`",
                    row.path_text(),
                    new
                )));
            }
            if earlier.new.as_deref() == Some(row.old.as_str())
                || row.new.as_deref() == Some(earlier.old.as_str())
            {
                return Err(bad(&format!(
                    "a word at `{}` is both a 1.5.5 and a 1.6.0 spelling (a chain)",
                    row.path_text()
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
pub fn shipped() -> Result<&'static [ValueMove], String> {
    static SHIPPED: OnceLock<Result<Vec<ValueMove>, String>> = OnceLock::new();
    match SHIPPED.get_or_init(|| parse(DATA)) {
        Ok(rows) => Ok(rows.as_slice()),
        Err(text) => Err(text.clone()),
    }
}

/// The refusal for a malformed embedded file.
pub(crate) fn malformed(text: &str) -> Refusal {
    Refusal::Config(format!(
        "this busbar's own value-move data is malformed ({text}), so it cannot upgrade a 1.5.5 \
         config; install a correct build; nothing was written"
    ))
}

/// What `rows` say about the value `word` at the dotted path `path` (as written in the file, `*`
/// included).
pub fn lookup<'a>(rows: &'a [ValueMove], path: &str, word: &str) -> Moved<'a> {
    rows.iter()
        .find(|row| row.old == word && row.path_text() == path)
        .map_or(Moved::Same, |row| match &row.new {
            Some(new) => Moved::To(new),
            None => Moved::Dropped(&row.note),
        })
}

/// Step 1.5.5 -> 1: every shipped row over the template tree.
///
/// # Errors
/// CONFIG when the embedded file is malformed.
pub(crate) fn run_shipped(root: &mut Pairs, report: &mut Vec<String>) -> Result<(), Refusal> {
    let rows = shipped().map_err(|text| malformed(&text))?;
    run(root, rows, report);
    Ok(())
}

/// Every row of `rows`, in order, over `root`: one report line per value rewritten or removed.
pub fn run(root: &mut Pairs, rows: &[ValueMove], report: &mut Vec<String>) {
    for row in rows {
        let mut walked: Vec<String> = Vec::new();
        walk(root, &row.path, &mut walked, row, report);
    }
}

/// Walk `path` from `at` (a `*` segment visits every key at its level, in order); the last segment
/// names the list or scalar that holds the value.
fn walk(
    at: &mut Pairs,
    path: &[String],
    walked: &mut Vec<String>,
    row: &ValueMove,
    report: &mut Vec<String>,
) {
    let Some((first, rest)) = path.split_first() else {
        return;
    };
    if rest.is_empty() {
        let mut drop_keys: Vec<usize> = Vec::new();
        for (index, (key, value)) in at.iter_mut().enumerate() {
            let Value::Text(name) = &*key else { continue };
            if first != WILDCARD && name != first {
                continue;
            }
            let shown = shown_path(walked, name);
            if rewrite_value(value, &shown, row, report) {
                drop_keys.push(index);
            }
        }
        for index in drop_keys.into_iter().rev() {
            at.remove(index);
        }
        return;
    }
    for (key, value) in at.iter_mut() {
        let (Value::Text(name), Value::Map(inner)) = (&*key, value) else {
            continue;
        };
        if first != WILDCARD && name != first {
            continue;
        }
        walked.push(name.clone());
        walk(inner, rest, walked, row, report);
        walked.pop();
    }
}

/// Every value in `root` that a row names under its 1.5.5 spelling: a config stamped 1.6.0 that
/// still carries one was not migrated, and is refused naming the new word (or, for a value 1.6.0
/// removed, saying so) rather than parsed with the word ignored. One line per hit, in row order.
/// The old and new words come from the rows (the migrator's data), never from this source.
pub fn stale_words(root: &Pairs, rows: &[ValueMove]) -> Vec<String> {
    let mut hits = Vec::new();
    for row in rows {
        let mut walked: Vec<String> = Vec::new();
        find(root, &row.path, &mut walked, row, &mut hits);
    }
    hits
}

fn find(
    at: &Pairs,
    path: &[String],
    walked: &mut Vec<String>,
    row: &ValueMove,
    hits: &mut Vec<String>,
) {
    let Some((first, rest)) = path.split_first() else {
        return;
    };
    for (key, value) in at.iter() {
        let Value::Text(name) = key else { continue };
        if first != WILDCARD && name != first {
            continue;
        }
        if rest.is_empty() {
            let held = match value {
                Value::Text(text) => *text == row.old,
                Value::Array(items) => items
                    .iter()
                    .any(|item| matches!(item, Value::Text(text) if *text == row.old)),
                _ => false,
            };
            if held {
                let shown = shown_path(walked, name);
                let old = escape_control(&row.old);
                hits.push(match &row.new {
                    Some(new) => format!(
                        "`{shown}`: `{old}` is the 1.5.5 spelling and is not read; 1.6.0 calls \
                         it `{}`. Write `{}`, or let busbar upgrade the file",
                        escape_control(new),
                        escape_control(new)
                    ),
                    None => format!(
                        "`{shown}`: `{old}` no longer exists in 1.6.0 and is not read: {}. \
                         Remove it",
                        escape_control(&row.note)
                    ),
                });
            }
        } else if let Value::Map(inner) = value {
            walked.push(name.clone());
            find(inner, rest, walked, row, hits);
            walked.pop();
        }
    }
}

/// A dotted path for a report, control characters escaped.
fn shown_path(walked: &[String], last: &str) -> String {
    walked
        .iter()
        .map(String::as_str)
        .chain(std::iter::once(last))
        .map(escape_control)
        .collect::<Vec<_>>()
        .join(".")
}

/// Rewrite `value` (a list or a scalar) for `row`. True when the value is a scalar to be removed
/// with its key.
fn rewrite_value(
    value: &mut Value,
    shown: &str,
    row: &ValueMove,
    report: &mut Vec<String>,
) -> bool {
    let old = escape_control(&row.old);
    let note = escape_control(&row.note);
    match value {
        Value::Text(text) if *text == row.old => match &row.new {
            Some(new) => {
                text.clone_from(new);
                report.push(format!(
                    "`{shown}`: `{old}` renamed `{}` ({note})",
                    escape_control(new)
                ));
                false
            }
            None => {
                report.push(format!("`{shown}`: `{old}` removed ({note})"));
                true
            }
        },
        Value::Array(items) => {
            let already = row.new.as_ref().is_some_and(|new| {
                items
                    .iter()
                    .any(|item| matches!(item, Value::Text(text) if text == new))
            });
            let mut out: Vec<Value> = Vec::with_capacity(items.len());
            for item in items.drain(..) {
                let is_old = matches!(&item, Value::Text(text) if *text == row.old);
                match (&row.new, is_old) {
                    (None, true) => {
                        report.push(format!("`{shown}`: `{old}` removed ({note})"));
                    }
                    (Some(new), true) if already => {
                        report.push(format!(
                            "`{shown}`: `{old}` removed, `{}` is already listed ({note})",
                            escape_control(new)
                        ));
                    }
                    (Some(new), true) => {
                        report.push(format!(
                            "`{shown}`: `{old}` renamed `{}` ({note})",
                            escape_control(new)
                        ));
                        out.push(Value::Text(new.clone()));
                    }
                    (_, false) => out.push(item),
                }
            }
            *items = out;
            false
        }
        _ => false,
    }
}

#[cfg(test)]
#[path = "tests/value_moves_tests.rs"]
mod tests;
