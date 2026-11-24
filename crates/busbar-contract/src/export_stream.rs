// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The frozen export-stream vocabulary: [`ExportStream`], its wire tokens and its default field sets.
//!
//! Moved out of `abi::export` (WBS W0-D1A) so the stream vocabulary has one home; the export kind
//! and every consumer name it from here.

use crate::export_calls::codes::ExportField;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// One observability stream an export sink can carry OUT of the engine — the FROZEN word-space of
/// the export projection grammar, the same discipline as the hook phase names.
///
/// The hand-written serde impls below pin the wire spelling to [`ExportStream::as_token`], so a
/// plugin author in any language matches on a stable token, never the Rust variant name. Config
/// parsing and the wire read the SAME table ([`ExportStream::as_token`] /
/// [`ExportStream::from_token`]), so they cannot drift apart.
///
/// FREEZE RULES:
/// - ADDING a stream is ADDITIVE and allowed — an existing config keeps its meaning and an existing
///   sink receives nothing new (it did not subscribe, and `fields:` is an exhaustive override).
/// - RENAMING or SPLITTING a stream is a BREAK for every export plugin and every operator config.
/// - The DEFAULT FIELD SET of a stream ([`ExportStream::default_fields`]) is part of the documented
///   contract: adding a field to it widens what a `fields:`-less sink receives, so it is a
///   DISCLOSURE change and belongs in release notes as one.
///
/// ONE TYPE, BOTH LANES: the discriminant is the stream's position in [`ExportStream::ALL`], the
/// order the export kind's Statement tail (`streams[]`) and `DeliverIn` carry it in; the serde
/// token is [`ExportStream::as_token`].
///
/// `audit` is deliberately NOT here. It was a USE CASE masquerading as a data type: an auditor is a
/// SINK whose projection includes the right streams (`logs` + `identity` + `routing` + `events` +
/// `costs`), which is strictly more expressive than one opaque `audit` firehose.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExportStream {
    /// Aggregate counters/gauges/histograms; no individual attribution. Lowest sensitivity.
    Metrics = 0,
    /// The per-request operational record.
    Logs = 1,
    /// The per-request span tree.
    Traces = 2,
    /// Per-request tokens + spend.
    Costs = 3,
    /// Per-request ROUTING PROVENANCE — candidates, exclusions and their reasons, the selection,
    /// failovers, hook verdicts. The stream that answers "why did this go THERE".
    Rulings = 4,
    /// Engine lifecycle, hash-chained: admin mutations, config applies, plugin loads AND refusals,
    /// boot, shutdown. The only non-aggregate stream that is not per-request.
    Events = 5,
    /// Per-request WHO — the pseudonymization switch: a sink without it gets the same records with
    /// nobody's name attached.
    Identity = 6,
    /// Reserved: request content, superseded by [`ExportStream::Content`] and never produced. The
    /// number stays (never renumbered or reused); its token is refused at config load.
    ReservedRequest = 7,
    /// Reserved: response content, superseded by [`ExportStream::Content`] and never produced. The
    /// number stays (never renumbered or reused); its token is refused at config load.
    ReservedResponse = 8,
    /// Request and response content as chunked lines, one stream (IF r33 section 49). Highest
    /// sensitivity. 7 and 8 stay reserved ([`ExportStream::ReservedRequest`],
    /// [`ExportStream::ReservedResponse`]), which are never produced.
    /// No producer exists in 1.6.0, so a `content` subscription is refused at config load.
    Content = 9,
}

/// The version tag of the pinned `content` line and exchange schema
/// (`docs/export/busbar.content.v2.schema.json`). The schema is closed, so adding, removing or
/// retyping any member bumps this and the schema `$id` together.
pub const CONTENT_SCHEMA: &str = "busbar.content.v2";

impl ExportStream {
    /// Every stream in the frozen vocabulary, in ascending sensitivity order — the ONE list every
    pub const ALL: &'static [ExportStream] = &[
        ExportStream::Metrics,
        ExportStream::Logs,
        ExportStream::Traces,
        ExportStream::Costs,
        ExportStream::Rulings,
        ExportStream::Events,
        ExportStream::Identity,
        ExportStream::ReservedRequest,
        ExportStream::ReservedResponse,
        ExportStream::Content,
    ];

    /// The stable snake_case wire/config token for this stream — the SAME spelling serde emits.
    pub const fn as_token(self) -> &'static str {
        match self {
            ExportStream::Metrics => "metrics",
            ExportStream::Logs => "logs",
            ExportStream::Traces => "traces",
            ExportStream::Costs => "costs",

            ExportStream::Rulings => "routing",
            ExportStream::Events => "events",
            ExportStream::Identity => "identity",
            ExportStream::ReservedRequest => "request_content",
            ExportStream::ReservedResponse => "response_content",
            ExportStream::Content => "content",
        }
    }

    /// Parse a config/wire token into a stream. `None` for anything not in the frozen vocabulary —
    pub fn from_token(tok: &str) -> Option<ExportStream> {
        ExportStream::ALL
            .iter()
            .copied()
            .find(|s| s.as_token() == tok)
    }

    /// Every stream in the vocabulary as its token, joined for a diagnostic ("the streams are …").
    pub fn vocabulary() -> String {
        ExportStream::ALL
            .iter()
            .map(|s| s.as_token())
            .collect::<Vec<_>>()
            .join(" | ")
    }

    /// The DOCUMENTED DEFAULT FIELD SET a sink receives when it subscribes to this stream and writes
    pub const fn default_fields(self) -> &'static [ExportField] {
        use ExportField as F;
        match self {
            ExportStream::Metrics => &[],
            ExportStream::Logs => &[
                F::CorrelationId,
                F::Ts,
                F::IngressProtocol,
                F::MemberSet,
                F::MemberRequested,
                F::MemberServed,
                F::Provider,
                F::Outcome,
                F::Status,
                F::LatencyMs,
                F::Attributes,
                F::Usage,
            ],
            ExportStream::Traces => &[
                F::TraceId,
                F::SpanId,
                F::ParentSpanId,
                F::Name,
                F::Start,
                F::DurationUs,
                F::MemberSet,
                F::Ingress,
                F::Op,
                F::Lane,
                F::Provider,
                F::Member,
            ],
            ExportStream::Costs => &[
                F::CorrelationId,
                F::Ts,
                F::UnitsIn,
                F::UnitsOut,
                F::CostCents,
                F::MemberSet,
                F::Member,
            ],
            ExportStream::Rulings => &[
                F::CorrelationId,
                F::Ts,
                F::Candidates,
                F::Excluded,
                F::Selected,
                F::Failovers,
                F::Hooks,
            ],
            ExportStream::Events => &[
                F::Seq,
                F::Ts,
                F::PrevHash,
                F::Kind,
                F::Actor,
                F::Resource,
                F::Outcome,
                F::NodeId,
            ],
            ExportStream::Identity => &[
                F::CorrelationId,
                F::Ts,
                F::Subject,
                F::IdentityProvider,
                F::KeyId,
                F::Groups,
            ],
            // Reserved slots: refused at config load and never produced, so they grant nothing.
            ExportStream::ReservedRequest | ExportStream::ReservedResponse => &[],
            ExportStream::Content => &[
                F::CorrelationId,
                F::Ts,
                F::DeploymentId,
                F::NodeId,
                F::ContentRef,
            ],
        }
    }

    /// The STRUCTURAL fields of this stream — the ones a `fields:` override may NOT remove.
    pub const fn pinned_fields(self) -> &'static [ExportField] {
        use ExportField as F;
        match self {
            ExportStream::Metrics
            | ExportStream::ReservedRequest
            | ExportStream::ReservedResponse => &[],

            ExportStream::Logs
            | ExportStream::Costs
            | ExportStream::Rulings
            | ExportStream::Identity => &[F::CorrelationId],

            ExportStream::Traces => &[F::TraceId, F::SpanId],

            ExportStream::Events => &[F::Seq, F::Ts, F::PrevHash, F::NodeId],

            ExportStream::Content => &[F::CorrelationId, F::DeploymentId, F::NodeId],
        }
    }
}

/// The wire token IS [`ExportStream::as_token`]: one table for config, the wire and diagnostics.
impl Serialize for ExportStream {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_token())
    }
}

/// Parses through [`ExportStream::from_token`]; an unknown token names the vocabulary.
impl<'de> Deserialize<'de> for ExportStream {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let tok = String::deserialize(deserializer)?;
        ExportStream::from_token(&tok).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "unknown export stream `{tok}`; the vocabulary is {}",
                ExportStream::vocabulary()
            ))
        })
    }
}
