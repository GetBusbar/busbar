// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The **uniform observability envelope** every plugin response rides in — design ticket #85.

use serde::{Deserialize, Serialize};

/// How loud a [`PluginDiagnostic`] is. A plain enum with pinned snake_case wire tokens; an
/// unrecognized level is clamped by the host rather than rejected — a newer plugin inventing a level
/// must not lose the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagLevel {
    /// Something failed and an operator must act.
    Error,
    /// Something degraded; the node kept serving.
    Warn,
    /// Worth recording, needs no action.
    Info,
    /// Detail for a diagnosis in progress.
    Debug,
}

/// One diagnostic a plugin RAISED — the PUBLISHED SHAPE of a reply's `diagnostics` entry.
///
/// ## Why a CODE and not a free-text line
///
/// Free text a plugin emits (its own `tracing` records) is a LOG, and it is not this. busbar's diagnostics are a CATALOGUE — every operator-facing warning carries a stable
/// `BUSBAR-NNNN` code an operator pastes into the docs to land on an entry saying what it means and
/// what to do. A code is a promise the host made, so only the host can make it: a plugin NAMES a
/// code, and the host is what looks it up, refuses one that is not in its registry, and emits
/// through its own diagnostic path. That is the same REPORT/VALIDATE/DECIDE split the metrics half
/// has, applied to the other kind of operator-facing output.
///
/// Producers must keep request content and secrets out of the operator-facing message and fields.
/// For first-party grants, the host forwards the message and selected fields verbatim. For other
/// grants, it sanitizes and truncates the message and field values and filters invalid keys.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PluginDiagnostic {
    /// The catalogue code, as the host spells it (`"BUSBAR-1234"`). A code the host's registry does
    /// not hold is DROPPED — a plugin cannot mint a diagnostic busbar has not documented.
    pub code: String,
    /// How loud it is. Defaults to [`DiagLevel::Warn`], which is the level the overwhelming majority
    /// of the catalogue sits at, so a minimal entry is `{"code":"BUSBAR-1234"}`.
    #[serde(default = "default_level", deserialize_with = "level_or_default")]
    pub level: DiagLevel,
    /// The operator-facing line.
    #[serde(default)]
    pub message: String,
    /// Structured fields for the line (`path`, `error`, …). Key order is the default display order.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub fields: std::collections::BTreeMap<String, String>,
    /// The order the plugin attached its fields in, when that is NOT key order (K9c, export ABI
    /// minor 8) — what a host that renders a first-party plugin's diagnostic as its own catalogue
    /// line writes them in, since a compiled-in site writes its fields in the order it names them.
    /// Absent when the fields were attached in key order, and on an entry written before it
    /// existed: the host then writes `fields` in key order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub order: Vec<String>,
}

impl PluginDiagnostic {
    /// Raise a diagnostic at [`DiagLevel::Warn`] — the catalogue's ordinary level.
    pub fn warn(code: impl Into<String>, message: impl Into<String>) -> PluginDiagnostic {
        PluginDiagnostic::new(code, DiagLevel::Warn, message)
    }

    /// Raise a diagnostic at an explicit level.
    pub fn new(
        code: impl Into<String>,
        level: DiagLevel,
        message: impl Into<String>,
    ) -> PluginDiagnostic {
        PluginDiagnostic {
            code: code.into(),
            level,
            message: message.into(),
            fields: std::collections::BTreeMap::new(),
            order: Vec::new(),
        }
    }

    /// Attach one structured field. Never request content — see this type's doc.
    #[must_use]
    pub fn field(mut self, key: impl Into<String>, value: impl Into<String>) -> PluginDiagnostic {
        let key = key.into();
        let sorted = self.order.is_empty()
            && self
                .fields
                .last_key_value()
                .is_none_or(|(last, _)| last <= &key);
        if self.fields.contains_key(&key) || sorted {
            self.fields.insert(key, value.into());
            return self;
        }
        if self.order.is_empty() {
            self.order = self.fields.keys().cloned().collect();
        }
        self.order.push(key.clone());
        self.fields.insert(key, value.into());
        self
    }

    /// Every field in display order. The first occurrence of each existing key in
    /// [`PluginDiagnostic::order`] comes first, followed by unlisted fields in key order.
    pub fn ordered_fields(&self) -> Vec<(String, String)> {
        self.ordered_fields_up_to(self.fields.len())
    }

    /// Return the first `limit` fields in display order, cloning only those fields.
    pub fn ordered_fields_up_to(&self, limit: usize) -> Vec<(String, String)> {
        let limit = limit.min(self.fields.len());
        let mut fields = Vec::with_capacity(limit);
        if limit == 0 {
            return fields;
        }
        let mut named = std::collections::BTreeSet::new();
        for key in &self.order {
            let Some(value) = self.fields.get(key) else {
                continue;
            };
            if named.insert(key.as_str()) {
                fields.push((key.clone(), value.clone()));
                if fields.len() == limit {
                    return fields;
                }
            }
        }
        let remaining = limit - fields.len();
        fields.extend(
            self.fields
                .iter()
                .filter(|(key, _)| !named.contains(key.as_str()))
                .take(remaining)
                .map(|(key, value)| (key.clone(), value.clone())),
        );
        fields
    }
}

pub use busbar_artifact_metadata::observe::{DiagnosticDecl, SeriesDecl};

/// The level an entry that omits `level` is read at. A free function because `#[serde(default = …)]`
fn default_level() -> DiagLevel {
    DiagLevel::Warn
}

/// Reads a level token; one this build does not know reads as the default, so a newer plugin's
/// entry is clamped by the host instead of dropped.
fn level_or_default<'de, D: serde::Deserializer<'de>>(d: D) -> Result<DiagLevel, D::Error> {
    let token = String::deserialize(d)?;
    Ok(match token.as_str() {
        "error" => DiagLevel::Error,
        "warn" => DiagLevel::Warn,
        "info" => DiagLevel::Info,
        "debug" => DiagLevel::Debug,
        _ => default_level(),
    })
}
