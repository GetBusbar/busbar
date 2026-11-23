// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The **uniform observability envelope** every plugin response rides in — DECISIONS #85.

use serde::{Deserialize, Serialize};

/// The uniform observability envelope — the ONE response shape, every kind (#85).
///
/// `result` is the kind-specific answer; `metrics` and `diagnostics` are universal and carry what
/// the plugin OBSERVED while producing it. Both are `#[serde(default)]` + skipped when empty, so the
/// common case (a plugin with nothing to report) costs exactly the two bytes of the `result` key's
/// object wrapper and nothing else.
///
/// # Wire form
///
/// ```json
/// {"result":{"Streams":["logs"]},"metrics":[{"name":"x_total","type":"counter","value":1}]}
/// ```
///
/// The `result` key holds whatever the kind's own response enum serializes to, BYTE FOR BYTE — this
/// type adds a wrapper, never a second copy of a kind's semantics. That is what lets one generic
/// seam (`plugin-loader`'s `transport_call_status`) carry every kind's back-channel without a single
/// per-kind branch.
///
/// # Versioning
///
/// The envelope is part of each kind's own ABI version (THE DESIGN, the plugin ABI's per-kind
/// versions): a kind that grows it bumps its own version, never the mechanism's.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Envelope<R> {
    /// The kind-specific answer.
    pub result: R,
    /// Metrics the plugin OBSERVED while producing `result`. Raw entries, each shaped like
    /// [`PluginMetric`]; the host validates and bounds them. Entries stay raw so one malformed
    /// entry is dropped by the host per entry instead of failing the whole envelope parse.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub metrics: Vec<serde_json::Value>,
    /// Diagnostics the plugin RAISED while producing `result`. Raw entries, each shaped like
    /// [`PluginDiagnostic`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<serde_json::Value>,
}

impl<R> Envelope<R> {
    /// The envelope for a plugin with nothing to report — the overwhelmingly common case, and the
    pub fn bare(result: R) -> Envelope<R> {
        Envelope {
            result,
            metrics: Vec::new(),
            diagnostics: Vec::new(),
        }
    }
}

/// One plugin-reported metric sample — the PUBLISHED SHAPE of an entry in [`Envelope::metrics`].
///
/// **This is the hook kind's frozen metric shape, generalized to every kind and NOT otherwise
/// changed.** Field for field, serde attribute for serde attribute, it is the type a hook's
/// `status.metrics` entries have always deserialized into (`busbar-kernel`'s `hooks::wire::HookMetric`,
/// which is now an alias of the host-side twin of this type). That is deliberate and load-bearing:
/// the hook kind is a FUNCTIONAL FIXED POINT for 1.6.0 — its ABI may move, its behaviour may not —
/// so the one shape that already solved "a plugin reports, the host bounds and folds" is the shape
/// every other kind adopts, rather than a second idiom invented beside it.
///
/// Modeled as an ARRAY of these (not a name→value map) precisely so several entries can share a
/// `name` and differ by `labels` — the per-dimension breakdown a flat map cannot carry.
///
/// The host validates metric names and label keys and sanitizes and truncates label values.
/// Producers must keep request content and secrets out of metric names, labels and display text.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PluginMetric {
    /// The series name: `^[a-z][a-z0-9_]{0,63}$` (counters SHOULD end `_total`).
    pub name: String,
    /// `counter` (monotonic over the plugin's lifetime), `gauge` (a point-in-time level), or
    /// `histogram` (a distribution reported via `quantiles` or `buckets`).
    #[serde(rename = "type")]
    pub kind: String,
    /// Producers supply the scalar for counters and gauges. For histograms it is the observation
    /// count. The reader accepts an absent value as zero for compatibility with hook reports.
    #[serde(default)]
    pub value: f64,
    /// Prometheus-style dimensions. Keys `^[a-z][a-z0-9_]{0,63}$`, values sanitized and bounded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub labels: Option<std::collections::BTreeMap<String, String>>,
    /// A `type: histogram` reported as a SUMMARY — precomputed quantiles keyed by a probability in
    /// `[0,1]` as a string (`"0.95"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quantiles: Option<std::collections::BTreeMap<String, f64>>,
    /// A `type: histogram` reported as a native Prometheus histogram — keys are `le` upper bounds as
    /// strings (`"0.5"`, `"+Inf"`), values the CUMULATIVE count at or below that bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buckets: Option<std::collections::BTreeMap<String, f64>>,
    /// PROVENANCE: `true` marks this value an ESTIMATE rather than a directly measured fact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated: Option<bool>,
    /// Confidence interval for an estimated value (finite; `ci_low <= ci_high` or both dropped).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ci_low: Option<f64>,
    /// The upper end of that interval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ci_high: Option<f64>,
    /// Human display name (a UI falls back to `name`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub help: Option<String>,
    /// A display label, sanitized and bounded like `help`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Display unit token (`"ms"`, `"$"`, `"%"`, …) — bounded and sanitized.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    /// Rendering hint: `number` | `gauge` | `counter` | `sparkline` | `histogram` (else dropped).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viz: Option<String>,
    /// Gauge normalization ceiling (finite, else dropped).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<f64>,
}

impl PluginMetric {
    /// A counter sample — the shape nearly every plugin reports and the one an author should reach
    pub fn counter(name: impl Into<String>, value: f64) -> PluginMetric {
        PluginMetric::new(name, "counter", value)
    }

    /// A gauge sample.
    pub fn gauge(name: impl Into<String>, value: f64) -> PluginMetric {
        PluginMetric::new(name, "gauge", value)
    }

    /// A sample of an explicitly-named type. Prefer [`counter`](PluginMetric::counter) /
    pub fn new(name: impl Into<String>, kind: impl Into<String>, value: f64) -> PluginMetric {
        PluginMetric {
            name: name.into(),
            kind: kind.into(),
            value,
            labels: None,
            quantiles: None,
            buckets: None,
            estimated: None,
            ci_low: None,
            ci_high: None,
            help: None,
            label: None,
            unit: None,
            viz: None,
            max: None,
        }
    }

    /// Attach one Prometheus-style dimension. The host drops invalid keys. Use a bounded set of
    /// operator-safe values.
    #[must_use]
    pub fn label(mut self, key: impl Into<String>, value: impl Into<String>) -> PluginMetric {
        self.labels
            .get_or_insert_with(std::collections::BTreeMap::new)
            .insert(key.into(), value.into());
        self
    }

    /// Attach a HELP string.
    #[must_use]
    pub fn help(mut self, help: impl Into<String>) -> PluginMetric {
        self.help = Some(help.into());
        self
    }
}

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

impl DiagLevel {
    /// The stable snake_case wire token — the SAME spelling serde emits, rendered without a JSON
    pub const fn as_token(self) -> &'static str {
        match self {
            DiagLevel::Error => "error",
            DiagLevel::Warn => "warn",
            DiagLevel::Info => "info",
            DiagLevel::Debug => "debug",
        }
    }
}

/// One diagnostic a plugin RAISED — the PUBLISHED SHAPE of an entry in [`Envelope::diagnostics`].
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

/// What a plugin accumulated on the back-channel during ONE call, before it is serialized into an
/// [`Envelope`].
///
/// The AUTHOR-SIDE collector: a plugin builds one of these, the SDK folds it into the envelope, and
/// the plugin never touches the wire. Its own type rather than a bare pair of `Vec`s so the two
/// arrays are always carried and named together — a plugin that grew a diagnostics path and forgot
/// the metrics one is a plugin whose half of the envelope silently disappears.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Observations {
    /// Metrics observed during this call.
    pub metrics: Vec<PluginMetric>,
    /// Diagnostics raised during this call.
    pub diagnostics: Vec<PluginDiagnostic>,
}

impl Observations {
    /// Nothing to report — what a plugin with no back-channel returns, and the default every kind's
    pub fn none() -> Observations {
        Observations::default()
    }

    /// Whether there is anything to carry.
    pub fn is_empty(&self) -> bool {
        self.metrics.is_empty() && self.diagnostics.is_empty()
    }

    /// Record one metric.
    #[must_use]
    pub fn metric(mut self, m: PluginMetric) -> Observations {
        self.metrics.push(m);
        self
    }

    /// Record one diagnostic.
    #[must_use]
    pub fn diagnostic(mut self, d: PluginDiagnostic) -> Observations {
        self.diagnostics.push(d);
        self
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
