// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The change list (MIGRATION FRAMEWORK M2.8): every change a step makes is one typed [`Change`],
//! rendered to the report line the boot logs (never a value). Proof four rests on it: the patch
//! writer refuses VERIFY when an edit's path is claimed by no change of its step
//! ([`crate::patch::rewrite_claimed`]), so a key cannot disappear, move or change without a line.

use crate::migrate_1_6::escape_control;

/// What a change did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// The value at `path` moved, as written, to `to`.
    Move,
    /// The entry at `path` was removed; the note says why.
    Remove,
    /// The entry at `path` is kept as written; the note is what the operator must know or do.
    Report,
    /// A typed pass's own line (its words are the note). It claims no path: a pass that edits
    /// through [`crate::steps::Work::rewrite`] records a typed change for each edit.
    Pass,
}

/// Whose rule made the change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Owner {
    /// Core's own step.
    Core,
    /// The plugin whose root term this is, by a declaration it made (an adopted root).
    Plugin(String),
}

/// One change of one step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    /// The format the step reads (step `v` takes format `v` to `v + 1`).
    pub step: u64,
    /// The path the change is at, one key per segment (empty for a pass's line).
    pub path: Vec<String>,
    /// What it did.
    pub action: Action,
    /// Where a move put the value.
    pub to: Option<Vec<String>>,
    /// Whose rule it is.
    pub owner: Owner,
    /// The reason, or a pass's whole line. Never a value.
    pub note: String,
}

impl Change {
    /// A typed pass's own report line.
    #[must_use]
    pub fn pass(step: u64, line: String) -> Self {
        Self {
            step,
            path: Vec::new(),
            action: Action::Pass,
            to: None,
            owner: Owner::Core,
            note: line,
        }
    }

    /// The report line: the path and what happened to it, never a value.
    #[must_use]
    pub fn line(&self) -> String {
        let path = shown(&self.path);
        match self.action {
            Action::Move => format!(
                "`{path}` moved to `{}`: {}",
                self.to.as_deref().map(shown).unwrap_or_default(),
                self.note
            ),
            Action::Remove => format!("`{path}` removed: {}", self.note),
            Action::Report => format!("`{path}`: {}", self.note),
            Action::Pass => self.note.clone(),
        }
    }

    /// Whether this change accounts for an edit at `edit`: the edit is at, inside or above the
    /// change's path or its destination (removing a mapping a move emptied is above it). A report
    /// and a pass's line claim nothing.
    #[must_use]
    pub fn claims(&self, edit: &[String]) -> bool {
        let related = |path: &[String]| path.starts_with(edit) || edit.starts_with(path);
        match self.action {
            Action::Move => related(&self.path) || self.to.as_deref().is_some_and(related),
            Action::Remove => related(&self.path),
            Action::Report | Action::Pass => false,
        }
    }
}

/// A path as the report shows it: dotted, control characters escaped.
pub(crate) fn shown(path: &[String]) -> String {
    path.iter()
        .map(|segment| escape_control(segment))
        .collect::<Vec<_>>()
        .join(".")
}
