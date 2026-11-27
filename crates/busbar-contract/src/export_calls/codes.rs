// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The export vocabulary core keeps: fields, phases, scrape kinds.
//!
//! These names are core's own and are defined here: they moved out of the old plugin interface
//! folder `abi/`, whose `abi::export` path only re-exports them until `abi/` is deleted.
//! Nothing here is part of the plugin interface.

use serde::{Deserialize, Serialize};

/// One FIELD of one export record — the frozen field vocabulary the `fields:` projection key selects
/// from. Snake_case on the wire and in config (see [`ExportField::as_token`]).
///
/// A field name is shared across streams where it means the same thing (`correlation_id`, `ts`,
/// `member_set`, `member`), which is what makes a single `fields:` list projectable across a sink's whole
/// subscription. Two spellings are deliberately NOT collapsed: `member_requested` and `member_served`
/// are separate fields because a failover or a router override means the caller did not get what
/// they asked for, and an auditor reconstructing an incident needs both — collapsing them destroys
/// that distinction permanently and silently.
///
/// KIND WORDS ONLY (F10). Core names what every plane's unit has (its member set, its member, its
/// outcome, its spend, its sealed usage classes and record attributes); a value only one plane's
/// record shape has is that plane's declared fact and reaches a sink as `attr.<name>`, `attributes`
/// or `usage`, never under a name core defines. The 1.5.5 fields `provider` (bit 6), `tokens_in` and
/// `tokens_out` (20, 21), `messages` (37), `content` (38) and `finish_reason` (39) were such values
/// and are retired: their bits stay unused, never given to another field. The discriminant IS the
/// field's bit ([`ExportField::bit`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum ExportField {
    /// The join key across every per-request stream.
    CorrelationId = 0,
    /// Record timestamp (epoch seconds).
    Ts = 1,
    /// The ingress protocol the request arrived on.
    IngressProtocol = 2,
    /// The member set that served the request.
    MemberSet = 3,
    /// The member the CALLER asked for.
    MemberRequested = 4,
    /// The member that actually SERVED the request (may differ after a failover/override).
    MemberServed = 5,
    /// The router's outcome classification.
    Outcome = 7,
    /// The HTTP status returned to the caller.
    Status = 8,
    /// End-to-end latency in milliseconds.
    LatencyMs = 9,
    /// Trace id (span tree root identity).
    TraceId = 10,
    /// Span id.
    SpanId = 11,
    /// Parent span id (absent on a root span).
    ParentSpanId = 12,
    /// Span name.
    Name = 13,
    /// Span start.
    Start = 14,
    /// Span duration in microseconds.
    DurationUs = 15,
    /// Ingress, as a span attribute.
    Ingress = 16,
    /// Operation, as a span attribute.
    Op = 17,
    /// Lane, as a span attribute.
    Lane = 18,
    /// The member, where a stream carries only one (costs/traces).
    Member = 19,
    /// Spend, in cents.
    CostCents = 22,
    /// The authenticated subject.
    Subject = 23,
    /// The identity provider that authenticated the subject.
    IdentityProvider = 24,
    /// The key id the request authenticated with.
    KeyId = 25,
    /// The subject's groups.
    Groups = 26,
    /// The routing candidates considered.
    Candidates = 27,
    /// The excluded candidates AND the reason each was excluded.
    Excluded = 28,
    /// The selected candidate.
    Selected = 29,
    /// The failovers performed.
    Failovers = 30,
    /// The hook verdicts (name, phase, verdict).
    Hooks = 31,
    /// The event's position in the hash chain.
    Seq = 32,
    /// The previous event's hash — the chain link.
    PrevHash = 33,
    /// The event kind.
    Kind = 34,
    /// The actor that caused the event.
    Actor = 35,
    /// The resource the event acted on.
    Resource = 36,
    /// The deployment the line came from.
    DeploymentId = 40,
    /// The node the line came from.
    NodeId = 41,
    /// The read-time reference to the content a line carries.
    ContentRef = 42,
    /// The unit's RECORD ATTRIBUTES, as its sealed ledger line holds them (`GET /records`
    /// `attributes`): one object, each fact its plane declared (`FK_CORE_SERVED`,
    /// `FK_CORE_NAMED`) under its declared name. Beside, never instead of, the flat
    /// `attr.<key>` label members.
    Attributes = 43,
    /// The unit's sealed usage: `{"classes":{<class>:<count as decimal text>}}`, the class
    /// counts of its ledger line (`GET /records` `usage.classes`). Beside, never instead of,
    /// the flat `usage.<class>` members.
    Usage = 44,
}

/// One past the highest field bit: the size of a table indexed by [`ExportField::bit`] (retired
/// bits included, their slots never written).
pub const FIELD_BITS: usize = ExportField::Usage as usize + 1;

impl ExportField {
    /// Every field in the frozen vocabulary — the ONE list every catalog walk iterates, in bit order.
    pub const ALL: &'static [ExportField] = &[
        ExportField::CorrelationId,
        ExportField::Ts,
        ExportField::IngressProtocol,
        ExportField::MemberSet,
        ExportField::MemberRequested,
        ExportField::MemberServed,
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

    /// This field's stable BIT POSITION — its discriminant, the 1.5.5 bit of every kept field. The
    /// engine's projection masks and record tables are indexed by it; a retired bit is never held.
    pub const fn bit(self) -> u32 {
        self as u32
    }
}

// A projection mask is one u64, and FIELD_BITS sizes the tables indexed by bit.
const _: () = assert!(FIELD_BITS <= 64);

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
