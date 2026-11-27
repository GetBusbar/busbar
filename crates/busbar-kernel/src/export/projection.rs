// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The EXPORT PROJECTION GRAMMAR (design `export-projection-grammar.md`) — the per-instance
//! `streams:` / `fields:` surface, its validation, and the CORE-SIDE ENFORCEMENT that makes an
//! over-reading sink impossible rather than merely forbidden.
//!
//! ## The principle
//!
//! The engine holds everything; **each `export:` INSTANCE is a projection of it**. The plugin does
//! not choose what it sees — the OPERATOR does, per instance, in config. Core builds each sink's
//! payload TO ITS PROJECTION, so an ungranted field is never serialized and therefore never crosses
//! the ABI. That is what makes "an exporter may access everything it is given" a safe statement.
//!
//! ## `fields:` OVERRIDES — and that is a SECURITY property, not a style choice
//!
//! This deliberately INVERTS the `hooks:` combine rule (lists are ADDITIVE there, see
//! `config::overlay`). The asymmetry is justified, not an inconsistency:
//!
//! > If `fields:` were additive, a future busbar version that adds a field to the defaults of a stream
//! > would SILENTLY WIDEN what every already-configured sink receives.
//!
//! Override means the operator's list is EXHAUSTIVE: a field added in a later release can never leak
//! into a sink someone configured a year ago. **Hooks compose BEHAVIOUR, so additive is right there.
//! Projections bound DISCLOSURE, so override is right here.**
//!
//! ## The three things this module refuses to do quietly
//!
//! One defect class recurs across this release — *reports success while quietly not taking
//! effect*. A config surface that validates and then delivers nothing would be a fresh
//! instance of it, hand-built. So all three of these are LOUD errors at `--validate`/boot:
//!
//! 1. a stream this release has **no producer** for ([`stream_produced`]);
//! 2. a stream the instance's **module cannot carry** (the flows its sink declares);
//! 3. a `fields:` list that omits a **pinned** field, or names a field this release does not
//!    produce.

use busbar_contract::export_calls::codes::ExportField;
use busbar_contract::export_stream::ExportStream;

pub(crate) const PRODUCED_FLOWS: &[ExportStream] = &[
    ExportStream::Metrics,
    ExportStream::Logs,
    ExportStream::Traces,
    ExportStream::Events,
];

pub(crate) fn stream_produced(stream: ExportStream) -> bool {
    PRODUCED_FLOWS.contains(&stream)
}

pub(crate) fn produced_fields(stream: ExportStream) -> &'static [ExportField] {
    use ExportField as F;
    match stream {
        ExportStream::Metrics => &[],

        ExportStream::Logs => &[
            F::CorrelationId,
            F::Ts,
            F::IngressProtocol,
            F::MemberSet,
            F::Outcome,
            F::LatencyMs,
            F::Attributes,
            F::Usage,
        ],

        ExportStream::Traces => &[],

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

        // Every other stream: no producer in this release ([`stream_produced`]), so no fields.
        _ => &[],
    }
}

/// The flows whose records carry the unit's label facts as `attr.<name>` members
/// (docs/plugin-interface-1.6-growth.md, Export: "`attr.<key>` (one per FK_LABEL fact, opaque
/// key/value)"): the per-request log, the one per-request record this release produces.
pub(crate) const ATTR_FLOWS: &[ExportStream] = &[ExportStream::Logs];

/// The prefix of a label fact's member name: `attr.<name>`, the name its plane declared.
pub(crate) const ATTR_PREFIX: &str = "attr.";

/// The name a record's read amendment states for its label members, whatever their names.
pub(crate) const ATTR_MEMBERS: &str = "attr.*";

/// One sink's PROJECTION: the flows it subscribes to and the fields it is granted, as two dense
/// bitmasks. `Copy` and pointer-free, so the request-finish path reads it with an `AND`+compare.
///
/// The field mask is a GRANT, not a filter: [`ProjectedRecord`] can only write a field the mask
/// holds, so an ungranted field is never serialized and never reaches a sink.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub(crate) struct Projection {
    flows: u16,
    fields: u64,
    /// The sink is granted the unit's label facts (`attr.<name>`, one member per FK_LABEL fact
    /// its plane stated) on the flows that carry them ([`ATTR_FLOWS`]).
    attrs: bool,
}

impl Projection {
    pub(crate) fn from_parts(flows: &[ExportStream], fields: &[ExportField]) -> Projection {
        let mut p = Projection::default();
        for s in flows {
            p.flows |= 1u16 << stream_bit(*s);
        }
        for f in fields {
            p.fields |= 1u64 << f.bit();
        }
        p
    }

    #[cfg(test)]
    pub(crate) fn for_test(flows: &[ExportStream], fields: &[ExportField]) -> Projection {
        Projection::from_parts(flows, fields)
    }

    #[inline]
    pub(crate) fn wants_stream(self, stream: ExportStream) -> bool {
        self.flows & (1u16 << stream_bit(stream)) != 0
    }

    #[inline]
    pub(crate) fn grants(self, stream: ExportStream, field: ExportField) -> bool {
        self.wants_stream(stream) && self.fields & (1u64 << field.bit()) != 0
    }

    /// This projection with the label facts granted: a sink that names no `fields:` takes the
    /// streams' produced defaults, and a stream that carries labels carries them among those.
    pub(crate) fn with_attrs(self) -> Projection {
        Projection {
            attrs: true,
            ..self
        }
    }

    /// Whether a `stream` record built to this projection carries the unit's label facts.
    #[inline]
    pub(crate) fn grants_attrs(self, stream: ExportStream) -> bool {
        self.attrs && self.wants_stream(stream) && ATTR_FLOWS.contains(&stream)
    }

    #[cfg(test)]
    pub(crate) fn is_empty(self) -> bool {
        self.flows == 0
    }

    #[inline]
    pub(crate) fn union(self, other: Projection) -> Projection {
        Projection {
            flows: self.flows | other.flows,
            fields: self.fields | other.fields,
            attrs: self.attrs || other.attrs,
        }
    }

    #[cfg(test)]
    pub(crate) fn granted_fields(self, stream: ExportStream) -> Vec<ExportField> {
        ExportField::ALL
            .iter()
            .copied()
            .filter(|f| self.grants(stream, *f))
            .collect()
    }
}

fn stream_bit(stream: ExportStream) -> u16 {
    ExportStream::ALL
        .iter()
        .position(|s| *s == stream)
        .expect("every stream is in ExportStream::ALL") as u16
}

/// The config generation's UNION-OF-PROJECTIONS — "what does ANYTHING configured on this generation
/// want". Computed ONCE per config apply, read per request.
///
/// THE COMPUTE GATE, at stream+field granularity: the read runs ONLY when declared, never
/// call-then-discard. It supersedes the one-off `export::request_log_configured()` boolean — one
/// mechanism, not two. If no sink's projection includes a stream, core never assembles a payload for
/// it and there is no hot-path cost.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ProjectionUnion(Projection);

impl ProjectionUnion {
    pub(crate) fn of<'a>(projections: impl IntoIterator<Item = &'a Projection>) -> ProjectionUnion {
        ProjectionUnion(
            projections
                .into_iter()
                .fold(Projection::default(), |acc, p| acc.union(*p)),
        )
    }

    #[inline]
    pub(crate) fn wants_stream(self, stream: ExportStream) -> bool {
        self.0.wants_stream(stream)
    }

    #[cfg(test)]
    pub(crate) fn is_empty(self) -> bool {
        self.0.is_empty()
    }
}

/// One field's value as a producer hands it over, borrowed: rendered straight into the record line.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum FieldValue<'a> {
    U64(u64),
    I64(i64),
    Bool(bool),
    /// A float: a JSON number when finite, else the typed `{"$busbar_f64": ".."}` marker.
    F64(f64),
    Str(&'a str),
    /// A 64-bit id, as its 16-digit lower-case hex text.
    Hex(u64),
    /// The sealed line's attributes, rendered directly into the record buffer.
    StringMap(&'a std::collections::BTreeMap<String, String>),
    /// The sealed class counts inside the record's `usage.classes` object.
    UsageClasses(&'a std::collections::BTreeMap<String, String>),
}

impl From<u64> for FieldValue<'_> {
    fn from(v: u64) -> Self {
        FieldValue::U64(v)
    }
}

impl<'a> From<&'a str> for FieldValue<'a> {
    fn from(v: &'a str) -> Self {
        FieldValue::Str(v)
    }
}

/// The member a traces record carries its full span record under.
pub(crate) const SPAN_MEMBER: &str = "span";

/// A record member, in the order a record lays its members out (by name, as a JSON object map
/// orders its keys).
#[derive(Clone, Copy)]
pub(crate) enum Member {
    /// A field, with its bit ([`ExportField::bit`]).
    Field(ExportField, u32),
    Span,
}

impl Member {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Member::Field(field, _) => field.as_token(),
            Member::Span => SPAN_MEMBER,
        }
    }
}

/// The size of a table indexed by field bit ([`ExportField::bit`]; a retired bit's slot is never
/// written).
pub(crate) const FIELDS: usize = busbar_contract::export_calls::codes::FIELD_BITS;

/// The members a record may carry: every field, and the span member.
pub(crate) const MEMBERS: usize = ExportField::ALL.len() + 1;

/// Every member, by name, and each member's rank in that order (indexed by field bit, the span
/// member last): built once, off the request path.
static MEMBER_ORDER: std::sync::LazyLock<([Member; MEMBERS], [u8; FIELDS + 1])> =
    std::sync::LazyLock::new(crate::off_path::export::member_order);

/// The rank bit a member holds in a record's present-member mask.
fn rank_bit(index: usize) -> u128 {
    1u128 << MEMBER_ORDER.1[index]
}

/// The members a rendered record carries, named in record order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Members {
    fields: u64,
    span: bool,
    /// The record carries label members (`attr.<name>`): named [`ATTR_MEMBERS`].
    attrs: bool,
}

impl Members {
    pub(crate) fn names(self) -> MemberNames {
        MemberNames {
            held: self,
            at: 0,
            attrs_due: self.attrs,
        }
    }

    fn holds(self, member: Member) -> bool {
        match member {
            Member::Field(_, bit) => self.fields & (1u64 << bit) != 0,
            Member::Span => self.span,
        }
    }
}

/// The names of a record's members, in record order.
pub(crate) struct MemberNames {
    held: Members,
    at: usize,
    /// The label members are still to be named, where their prefix sorts among the others.
    attrs_due: bool,
}

impl Iterator for MemberNames {
    type Item = &'static str;

    fn next(&mut self) -> Option<&'static str> {
        while let Some(member) = MEMBER_ORDER.0.get(self.at).copied() {
            if self.attrs_due && member.name() > ATTR_PREFIX {
                self.attrs_due = false;
                return Some(ATTR_MEMBERS);
            }
            self.at += 1;
            if self.held.holds(member) {
                return Some(member.name());
            }
        }
        if std::mem::take(&mut self.attrs_due) {
            return Some(ATTR_MEMBERS);
        }
        None
    }
}

/// One record rendered for one sink: the JSON line the sink is handed, and the members it holds.
#[derive(Debug)]
pub(crate) struct Rendered {
    pub(crate) line: Vec<u8>,
    pub(crate) members: Members,
}

/// A JSON writer over the one buffer a record is rendered into. Strings and floats are written by
/// the JSON facade itself, so the bytes are exactly a serialized document's.
pub(crate) struct JsonOut(pub(crate) Vec<u8>);

impl JsonOut {
    pub(crate) fn byte(&mut self, b: u8) {
        self.0.push(b);
    }

    /// `"name":`, for a member name that needs no escaping.
    pub(crate) fn key(&mut self, name: &str) {
        self.0.push(b'"');
        self.0.extend_from_slice(name.as_bytes());
        self.0.extend_from_slice(b"\":");
    }

    pub(crate) fn str(&mut self, s: &str) {
        let _ = busbar_contract::json::to_writer(&mut self.0, s);
    }

    /// Already-rendered JSON, appended as is.
    pub(crate) fn raw(&mut self, json: &[u8]) {
        self.0.extend_from_slice(json);
    }

    pub(crate) fn u64(&mut self, n: u64) {
        use std::io::Write as _;
        let _ = write!(self.0, "{n}");
    }

    pub(crate) fn i64(&mut self, n: i64) {
        use std::io::Write as _;
        let _ = write!(self.0, "{n}");
    }

    pub(crate) fn bool(&mut self, b: bool) {
        self.0.extend_from_slice(if b { b"true" } else { b"false" });
    }

    /// JSON numbers cannot carry the IEEE-754 non-finite values. This exact one-key marker is
    /// reserved for typed floats in the neutral trace record; strings stay strings.
    pub(crate) fn f64(&mut self, v: f64) {
        if v.is_finite() {
            let _ = busbar_contract::json::to_writer(&mut self.0, &v);
        } else {
            use std::io::Write as _;
            let _ = write!(self.0, "{{\"$busbar_f64\":\"{v}\"}}");
        }
    }

    pub(crate) fn hex(&mut self, id: u64) {
        use std::io::Write as _;
        let _ = write!(self.0, "\"{id:016x}\"");
    }

    pub(crate) fn value(&mut self, value: FieldValue<'_>) {
        match value {
            FieldValue::U64(n) => self.u64(n),
            FieldValue::I64(n) => self.i64(n),
            FieldValue::Bool(b) => self.bool(b),
            FieldValue::F64(v) => self.f64(v),
            FieldValue::Str(s) => self.str(s),
            FieldValue::Hex(id) => self.hex(id),
            FieldValue::StringMap(values) => {
                let _ = busbar_contract::json::to_writer(&mut self.0, values);
            }
            FieldValue::UsageClasses(classes) => {
                self.raw(b"{\"classes\":");
                let _ = busbar_contract::json::to_writer(&mut self.0, classes);
                self.byte(b'}');
            }
        }
    }
}

/// One record built to its sink's projection: a field the projection does not grant is never
/// written, so it never reaches the sink. Members are laid out by name when it is finished.
pub(crate) struct ProjectedRecord<'a> {
    projection: Projection,
    stream: ExportStream,
    values: [Option<FieldValue<'a>>; FIELDS],
    span: Option<&'a [u8]>,
    /// The unit's label facts, where the projection grants them on this stream.
    attrs: &'a [(Box<str>, busbar_ports::FactVal)],
    /// The members written so far, as their rank bits in name order: kept up to date on each
    /// write, so finishing walks only the members the record holds.
    present: u128,
}

impl<'a> ProjectedRecord<'a> {
    pub(crate) fn new(projection: Projection, stream: ExportStream) -> ProjectedRecord<'a> {
        ProjectedRecord {
            projection,
            stream,
            values: [None; FIELDS],
            span: None,
            attrs: &[],
            present: 0,
        }
    }

    pub(crate) fn set(
        &mut self,
        field: ExportField,
        value: impl Into<FieldValue<'a>>,
    ) -> &mut Self {
        if self.projection.grants(self.stream, field) {
            self.values[field.bit() as usize] = Some(value.into());
            self.present |= rank_bit(field.bit() as usize);
        }
        self
    }

    /// Carry the unit's label facts, each as the member `attr.<name>`, where the projection grants
    /// them on this stream; a value is its text or its number, never read.
    pub(crate) fn attrs(&mut self, labels: &'a [(Box<str>, busbar_ports::FactVal)]) -> &mut Self {
        if self.projection.grants_attrs(self.stream) {
            self.attrs = labels;
        }
        self
    }

    /// Carry a full span record (already one JSON object) as the `span` member.
    pub(crate) fn span(&mut self, record: &'a [u8]) -> &mut Self {
        self.span = Some(record);
        self.present |= rank_bit(FIELDS);
        self
    }

    pub(crate) fn finish(&self) -> Rendered {
        let size = self.span.map_or(0, <[u8]>::len) + 192;
        let mut out = JsonOut(Vec::with_capacity(size));
        let mut members = Members::default();
        // The label members sort where their prefix does among the others, by name among
        // themselves; a name outside the declared grammar is never written.
        let mut labels: smallvec::SmallVec<[usize; 8]> = smallvec::SmallVec::new();
        labels.extend((0..self.attrs.len()).filter(|at| attr_name(&self.attrs[*at].0)));
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "sorts the record's label indexes in place in an inline SmallVec (no allocation): one per FK_LABEL key the plane declared (port_serve::labels_of keeps each name once), not a request-sized set"
            )
        )]
        labels.sort_by(|a, b| self.attrs[*a].0.cmp(&self.attrs[*b].0));
        let mut attrs_due = !labels.is_empty();
        let mut wrote = false;
        out.byte(b'{');
        let mut present = self.present;
        while present != 0 {
            let rank = present.trailing_zeros() as usize;
            let member = MEMBER_ORDER.0[rank];
            if attrs_due && member.name() > ATTR_PREFIX {
                attrs_due = false;
                self.write_attrs(&mut out, &labels, &mut wrote);
                members.attrs = true;
            }
            present &= present - 1;
            match member {
                Member::Field(field, bit) => {
                    let Some(value) = self.values[bit as usize] else {
                        continue;
                    };
                    if std::mem::replace(&mut wrote, true) {
                        out.byte(b',');
                    }
                    out.key(field.as_token());
                    out.value(value);
                    members.fields |= 1u64 << bit;
                }
                Member::Span => {
                    let Some(record) = self.span else {
                        continue;
                    };
                    if std::mem::replace(&mut wrote, true) {
                        out.byte(b',');
                    }
                    out.key(SPAN_MEMBER);
                    out.raw(record);
                    members.span = true;
                }
            }
        }
        if attrs_due {
            self.write_attrs(&mut out, &labels, &mut wrote);
            members.attrs = true;
        }
        out.byte(b'}');
        Rendered {
            line: out.0,
            members,
        }
    }

    /// The label members, `"attr.<name>":<value>`, in the order `labels` gives.
    fn write_attrs(&self, out: &mut JsonOut, labels: &[usize], wrote: &mut bool) {
        for at in labels {
            let (name, value) = &self.attrs[*at];
            if std::mem::replace(wrote, true) {
                out.byte(b',');
            }
            out.byte(b'"');
            out.raw(ATTR_PREFIX.as_bytes());
            out.raw(name.as_bytes());
            out.raw(b"\":");
            match value {
                busbar_ports::FactVal::U(n) => out.u64(*n),
                busbar_ports::FactVal::Text(text) => out.str(text),
            }
        }
    }
}

/// Whether `name` is a label name as D_FACT_KEY declares one (`[a-z][a-z0-9_.]{0,63}`), so its
/// member name needs no escaping.
fn attr_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.first().is_some_and(u8::is_ascii_lowercase)
        && bytes.len() <= 64
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.'))
}

/// The projection grammar's config-time resolution, with its refusals: built off the request path.
pub(crate) use crate::off_path::export::resolve_projection;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/projection_tests.rs"]
mod tests;
