// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The export kind's ABI words: its version, the frozen record field vocabulary ([`ExportField`]), the
//! check phases ([`CheckPhase`]) and the scrape family kinds (`SCRAPE_KIND_*`). The stream vocabulary is
//! [`ExportStream`](crate::export_stream::ExportStream).

use serde::{Deserialize, Serialize};

/// Compatibility path only: export plugins pinned to a pre-1.6.0 contract name the stream vocabulary
/// here. The one definition is [`crate::export_stream::ExportStream`]; this line goes when the export
/// plugins repin onto the MIN-3 interface (W1-P-EXPORT-*).
pub use crate::export_stream::ExportStream;

/// The export kind's ABI version: v1.5.5 shipped `2`, so 1.6.0 ships `3`.
pub const ABI_VERSION: u32 = super::versions::EXPORT.raw();

/// One FIELD of one export record — the frozen field vocabulary the `fields:` projection key selects
/// from. Snake_case on the wire and in config (see [`ExportField::as_token`]).
///
/// A field name is shared across streams where it means the same thing (`correlation_id`, `ts`,
/// `member_set`, `member`), which is what makes a single `fields:` list projectable across a sink's whole
/// subscription. Two spellings are deliberately NOT collapsed: `member_requested` and `member_served`
/// are separate fields because a failover or a router override means the caller did not get what
/// they asked for, and an auditor reconstructing an incident needs both — collapsing them destroys
/// that distinction permanently and silently.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportField {
    /// The join key across every per-request stream.
    CorrelationId,
    /// Record timestamp (epoch seconds).
    Ts,
    /// The ingress protocol the request arrived on.
    IngressProtocol,
    /// The member set that served the request.
    MemberSet,
    /// The member the CALLER asked for.
    MemberRequested,
    /// The member that actually SERVED the request (may differ after a failover/override).
    MemberServed,
    /// The upstream provider.
    Provider,
    /// The router's outcome classification.
    Outcome,
    /// The HTTP status returned to the caller.
    Status,
    /// End-to-end latency in milliseconds.
    LatencyMs,
    /// Trace id (span tree root identity).
    TraceId,
    /// Span id.
    SpanId,
    /// Parent span id (absent on a root span).
    ParentSpanId,
    /// Span name.
    Name,
    /// Span start.
    Start,
    /// Span duration in microseconds.
    DurationUs,
    /// Ingress, as a span attribute.
    Ingress,
    /// Operation, as a span attribute.
    Op,
    /// Lane, as a span attribute.
    Lane,
    /// The member, where a stream carries only one (costs/request_content/response_content/traces).
    Member,
    /// Units consumed in.
    UnitsIn,
    /// Units produced out.
    UnitsOut,
    /// Spend, in cents.
    CostCents,
    /// The authenticated subject.
    Subject,
    /// The identity provider that authenticated the subject.
    IdentityProvider,
    /// The key id the request authenticated with.
    KeyId,
    /// The subject's groups.
    Groups,
    /// The routing candidates considered.
    Candidates,
    /// The excluded candidates AND the reason each was excluded.
    Excluded,
    /// The selected candidate.
    Selected,
    /// The failovers performed.
    Failovers,
    /// The hook verdicts (name, phase, verdict).
    Hooks,
    /// The event's position in the hash chain.
    Seq,
    /// The previous event's hash — the chain link.
    PrevHash,
    /// The event kind.
    Kind,
    /// The actor that caused the event.
    Actor,
    /// The resource the event acted on.
    Resource,
    /// The request items (role + content).
    RequestItems,
    /// The response content.
    Content,
    /// The reason the response ended.
    EndReason,
    /// The deployment the line came from.
    DeploymentId,
    /// The node the line came from.
    NodeId,
    /// The read-time reference to the content a line carries.
    ContentRef,
    /// The unit's RECORD ATTRIBUTES, as its sealed ledger line holds them (`GET /records`
    /// `attributes`): one object, each fact its plane declared (`FK_CORE_SERVED`,
    /// `FK_CORE_NAMED`) under its declared name. Beside, never instead of, the flat
    /// `attr.<key>` label members.
    Attributes,
    /// The unit's sealed usage: `{"classes":{<class>:<count as decimal text>}}`, the class
    /// counts of its ledger line (`GET /records` `usage.classes`). Beside, never instead of,
    /// the flat `usage.<class>` members.
    Usage,
}

impl ExportField {
    /// Every field in the frozen vocabulary — the ONE list every catalog walk iterates. Ordered to
    pub const ALL: &'static [ExportField] = &[
        ExportField::CorrelationId,
        ExportField::Ts,
        ExportField::IngressProtocol,
        ExportField::MemberSet,
        ExportField::MemberRequested,
        ExportField::MemberServed,
        ExportField::Provider,
        ExportField::Outcome,
        ExportField::Status,
        ExportField::LatencyMs,
        ExportField::TraceId,
        ExportField::SpanId,
        ExportField::ParentSpanId,
        ExportField::Name,
        ExportField::Start,
        ExportField::DurationUs,
        ExportField::Ingress,
        ExportField::Op,
        ExportField::Lane,
        ExportField::Member,
        ExportField::UnitsIn,
        ExportField::UnitsOut,
        ExportField::CostCents,
        ExportField::Subject,
        ExportField::IdentityProvider,
        ExportField::KeyId,
        ExportField::Groups,
        ExportField::Candidates,
        ExportField::Excluded,
        ExportField::Selected,
        ExportField::Failovers,
        ExportField::Hooks,
        ExportField::Seq,
        ExportField::PrevHash,
        ExportField::Kind,
        ExportField::Actor,
        ExportField::Resource,
        ExportField::RequestItems,
        ExportField::Content,
        ExportField::EndReason,
        ExportField::DeploymentId,
        ExportField::NodeId,
        ExportField::ContentRef,
        ExportField::Attributes,
        ExportField::Usage,
    ];

    /// The stable snake_case wire/config token for this field — the SAME spelling serde emits, and
    pub const fn as_token(self) -> &'static str {
        match self {
            ExportField::CorrelationId => "correlation_id",
            ExportField::Ts => "ts",
            ExportField::IngressProtocol => "ingress_protocol",
            ExportField::MemberSet => "member_set",
            ExportField::MemberRequested => "member_requested",
            ExportField::MemberServed => "member_served",
            ExportField::Provider => "provider",
            ExportField::Outcome => "outcome",
            ExportField::Status => "status",
            ExportField::LatencyMs => "latency_ms",
            ExportField::TraceId => "trace_id",
            ExportField::SpanId => "span_id",
            ExportField::ParentSpanId => "parent_span_id",
            ExportField::Name => "name",
            ExportField::Start => "start",
            ExportField::DurationUs => "duration_us",
            ExportField::Ingress => "ingress",
            ExportField::Op => "op",
            ExportField::Lane => "lane",
            ExportField::Member => "member",
            ExportField::UnitsIn => "units_in",
            ExportField::UnitsOut => "units_out",
            ExportField::CostCents => "cost_cents",
            ExportField::Subject => "subject",
            ExportField::IdentityProvider => "identity_provider",
            ExportField::KeyId => "key_id",
            ExportField::Groups => "groups",
            ExportField::Candidates => "candidates",
            ExportField::Excluded => "excluded",
            ExportField::Selected => "selected",
            ExportField::Failovers => "failovers",
            ExportField::Hooks => "hooks",
            ExportField::Seq => "seq",
            ExportField::PrevHash => "prev_hash",
            ExportField::Kind => "kind",
            ExportField::Actor => "actor",
            ExportField::Resource => "resource",
            ExportField::RequestItems => "request_items",
            ExportField::Content => "content",
            ExportField::EndReason => "end_reason",
            ExportField::DeploymentId => "deployment_id",
            ExportField::NodeId => "node_id",
            ExportField::ContentRef => "content_ref",
            ExportField::Attributes => "attributes",
            ExportField::Usage => "usage",
        }
    }

    /// Parse a config/wire token into a field. `None` for anything not in the frozen vocabulary, so
    pub fn from_token(tok: &str) -> Option<ExportField> {
        ExportField::ALL
            .iter()
            .copied()
            .find(|f| f.as_token() == tok)
    }

    /// This field's stable BIT POSITION — its index in [`ExportField::ALL`]. The engine's projection
    pub fn bit(self) -> u32 {
        ExportField::ALL
            .iter()
            .position(|f| *f == self)
            .expect("every field is in ExportField::ALL") as u32
    }
}

/// The point of the configuration's VALIDATION a sink's `check` is asked at — so a
/// sink's lines land where the operator has always read them among the configuration's errors.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckPhase {
    /// Among the operational limits' checks (a bound a sink's instances share).
    Limits,
    /// After the limits (each instance's own settings).
    #[default]
    Instances,
}

/// [`ScrapeFamily::kind`]: a counter.
pub const SCRAPE_KIND_COUNTER: u8 = 0;
/// [`ScrapeFamily::kind`]: a gauge.
pub const SCRAPE_KIND_GAUGE: u8 = 1;
/// [`ScrapeFamily::kind`]: a histogram (`_bucket`/`_sum`/`_count` legs as separate
pub const SCRAPE_KIND_HISTOGRAM: u8 = 2;
/// [`ScrapeFamily::kind`]: a summary (`quantile` legs as separate `ScrapeSample`s).
pub const SCRAPE_KIND_SUMMARY: u8 = 3;
/// [`ScrapeFamily::kind`]: untyped.
pub const SCRAPE_KIND_UNTYPED: u8 = 4;

/// `check`'s phase: among the operational limits' checks (a bound this sink's instances
pub const CHECK_PHASE_LIMITS: u32 = 0;
/// `check`'s phase: after the limits, each instance's own settings — the OLD
pub const CHECK_PHASE_INSTANCES: u32 = 1;
