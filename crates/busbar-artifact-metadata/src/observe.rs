// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use serde::{Deserialize, Serialize};

/// Metric series declared by a plugin manifest (`declares.metrics[]`).
///
/// Only first-party plugins are granted reserved `busbar_*` names without a `plugin=` label;
/// host-owned series names are refused at open.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SeriesDecl {
    pub name: String,
    /// Metric kind (`counter`, `gauge`, or `histogram`); mismatches are not granted.
    #[serde(rename = "type")]
    pub kind: String,
    /// Host-incremented counter for deliveries shed at the sink's in-flight bound.
    /// Skipped when false to preserve canonical signature bytes for older manifests.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shed: bool,
}

impl SeriesDecl {
    pub fn new(name: impl Into<String>, kind: impl Into<String>) -> SeriesDecl {
        SeriesDecl {
            name: name.into(),
            kind: kind.into(),
            shed: false,
        }
    }

    #[must_use]
    pub fn shed(mut self) -> SeriesDecl {
        self.shed = true;
        self
    }
}

/// `BUSBAR-NNNN` diagnostic declared by a plugin manifest (`declares.diagnostics[]`).
///
/// Registered into the host diagnostics catalogue for first-party plugins; duplicate codes,
/// unknown classes (`code / 1000`), or invalid severities fail boot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiagnosticDecl {
    /// Numeric code (`1001` renders `BUSBAR-1001`); thousands digit is its class.
    pub code: u16,
    pub slug: String,
    pub title: String,
    /// Catalogue severity token (`benign_recurring`, `actionable`, or `fatal`).
    pub severity: String,
    pub summary: String,
    pub action: String,
    pub since: String,
}
