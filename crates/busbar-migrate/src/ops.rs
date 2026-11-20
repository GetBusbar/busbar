// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A step's op table (MIGRATION FRAMEWORK M5): the declarative half of a step, kept deliberately
//! tiny. Four forms and no expression; a path is dotted keys with at most one `*` segment (each key
//! of the mapping there). Fixed semantics for every step: the value moves as written (template text
//! kept); an occupied destination refuses CONFIG naming the path, never overwritten or merged; an
//! absent source does nothing; every applied op records its [`Change`]. The moves run through the
//! one move executor ([`crate::moves::relocate`]), the same one the plugin-declared adopted roots
//! use. The first time a row needs a condition it becomes a typed pass: the table never grows an
//! `if`.

use busbar_contract::yaml::{Pairs, Value, ValueExt};

use crate::change::{shown, Action, Change, Owner};
use crate::moves::{lookup, relocate, take};
use crate::Refusal;

/// One row of a step's table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Op {
    /// The value at `from` moves, as written, to `to` (a rename is a move).
    Move {
        from: &'static str,
        to: &'static str,
    },
    /// The entry at `path` is removed: it means nothing any more, for the reason `because`.
    Remove {
        path: &'static str,
        because: &'static str,
    },
    /// An entry at `path` refuses the upgrade CONFIG with `text` (what to do instead).
    Refuse {
        path: &'static str,
        text: &'static str,
    },
    /// An entry at `path` is kept as written and reported with `text`.
    Report {
        path: &'static str,
        text: &'static str,
    },
}

/// The segments of `path`, and where its one `*` is.
fn segments(path: &str, step: u64) -> Result<(Vec<&str>, Option<usize>), Refusal> {
    let parts: Vec<&str> = path.split('.').collect();
    let malformed = || {
        Refusal::Authored(format!(
            "the upgrade step from format {step} holds the op path `{}`, which is not dotted keys \
             with at most one `*`; nothing was written",
            escape(path)
        ))
    };
    if parts
        .iter()
        .any(|part| part.is_empty() || (part.contains('*') && *part != "*"))
    {
        return Err(malformed());
    }
    let mut stars = parts
        .iter()
        .enumerate()
        .filter(|(_, part)| **part == "*")
        .map(|(at, _)| at);
    let star = stars.next();
    if stars.next().is_some() {
        return Err(malformed());
    }
    Ok((parts, star))
}

fn escape(text: &str) -> String {
    crate::migrate_1_6::escape_control(text)
}

/// `parts` with its `*` (at `star`) replaced by `key`.
fn bind(parts: &[&str], star: Option<usize>, key: Option<&str>) -> Vec<String> {
    parts
        .iter()
        .enumerate()
        .map(|(at, part)| match (star, key) {
            (Some(star), Some(key)) if star == at => key.to_owned(),
            _ => (*part).to_owned(),
        })
        .collect()
}

/// Every concrete path `parts` names in `root`, with the key its `*` took: one path when there is
/// no `*`, one per string key of the mapping at the `*` otherwise (none when that is no mapping).
fn expand(root: &Pairs, parts: &[&str], star: Option<usize>) -> Vec<(Vec<String>, Option<String>)> {
    let Some(at) = star else {
        return vec![(bind(parts, None, None), None)];
    };
    let entries = if at == 0 {
        root
    } else {
        match lookup(root, &parts[..at]) {
            Some(Value::Map(entries)) => entries,
            _ => return Vec::new(),
        }
    };
    entries
        .iter()
        .filter_map(|(key, _)| key.as_str())
        .map(|key| (bind(parts, star, Some(key)), Some(key.to_owned())))
        .collect()
}

/// The value at `path`, if any (a written null counts as written).
fn at<'a>(root: &'a Pairs, path: &[String]) -> Option<&'a Value> {
    let path: Vec<&str> = path.iter().map(String::as_str).collect();
    lookup(root, &path)
}

/// Apply `ops` (the table of the step from format `step`) to `root`, in order, recording one
/// change per entry an op applied to.
///
/// # Errors
/// CONFIG for an occupied destination or a `Refuse` row that matched; VERIFY for a malformed row.
pub(crate) fn apply(
    root: &mut Pairs,
    ops: &[Op],
    step: u64,
    record: &mut dyn FnMut(Change),
) -> Result<(), Refusal> {
    let change = |path: Vec<String>, action, to, note: String| Change {
        step,
        path,
        action,
        to,
        owner: Owner::Core,
        note,
    };
    for op in ops {
        match *op {
            Op::Move { from, to } => {
                let (source, star) = segments(from, step)?;
                let (target, target_star) = segments(to, step)?;
                if star.is_some() != target_star.is_some() {
                    return Err(Refusal::Authored(format!(
                        "the upgrade step from format {step} moves `{}` to `{}`: both paths or \
                         neither must hold a `*`; nothing was written",
                        escape(from),
                        escape(to)
                    )));
                }
                for (path, key) in expand(root, &source, star) {
                    if !at(root, &path).is_some_and(|value| !value.is_null()) {
                        continue;
                    }
                    let dest = bind(&target, target_star, key.as_deref());
                    if at(root, &dest).is_some_and(|value| !value.is_null()) {
                        return Err(Refusal::Config(format!(
                            "`{}` already holds a value, and the upgrade to format {} moves `{}` \
                             there; rename or remove the entry at `{}`, then boot again; nothing \
                             was written",
                            shown(&dest),
                            step + 1,
                            shown(&path),
                            shown(&dest)
                        )));
                    }
                    relocate(root, &path, &dest, &shown(&path))?;
                    record(change(
                        path,
                        Action::Move,
                        Some(dest),
                        format!("as written, by the upgrade to format {}", step + 1),
                    ));
                }
            }
            Op::Remove { path, because } => {
                let (parts, star) = segments(path, step)?;
                for (path, _) in expand(root, &parts, star) {
                    if at(root, &path).is_none() {
                        continue;
                    }
                    take(root, &path);
                    record(change(path, Action::Remove, None, because.to_owned()));
                }
            }
            Op::Refuse { path, text } => {
                let (parts, star) = segments(path, step)?;
                if let Some((path, _)) = expand(root, &parts, star)
                    .into_iter()
                    .find(|(path, _)| at(root, path).is_some())
                {
                    return Err(Refusal::Config(format!(
                        "`{}`: {text}; nothing was written",
                        shown(&path)
                    )));
                }
            }
            Op::Report { path, text } => {
                let (parts, star) = segments(path, step)?;
                for (path, _) in expand(root, &parts, star) {
                    if at(root, &path).is_some() {
                        record(change(path, Action::Report, None, text.to_owned()));
                    }
                }
            }
        }
    }
    Ok(())
}
