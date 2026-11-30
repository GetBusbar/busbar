// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE EXPORT ADAPTER: `typed::export::Export` on the rc.2 export kind (`kinds::export`, abi 3). It alone knows the
//! export vocabulary on the wire: the batch as one TEXT record per line, the snapshot's M_FAMILY / M_NAME / M_HELP /
//! M_SAMPLE / M_LABEL records, the ACK, APPEND, CUSTODY, CONTENT_TYPE and BODY records an answer is, and the
//! D_STREAMS, D_DEST_PATH, D_RECORDER, D_SCOPE and D_DELIVERY describe items. Every read is a borrowed walk over
//! core's bytes; every write goes straight into the answer. Swapping the export wire means rewriting this file; no
//! plugin source changes.

use super::export::{Confirmed, Delivery, Export};
use super::{Ctx, Fail, Settled};
use crate::export as wire;
use crate::export::tag as etag;
use crate::host::Host;
use crate::need::ChainBytes;
use crate::plugin::Describe;
use crate::records::{Full, Out, RecErr, Records, Reply, Writer, tag};

/// A stream core exports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stream(u32);

impl Stream {
    pub const METRICS: Stream = Stream(wire::STREAM_METRICS);
    pub const LOGS: Stream = Stream(wire::STREAM_LOGS);
    pub const TRACES: Stream = Stream(wire::STREAM_TRACES);
    pub const COSTS: Stream = Stream(wire::STREAM_COSTS);
    pub const ROUTING: Stream = Stream(wire::STREAM_ROUTING);
    pub const EVENTS: Stream = Stream(wire::STREAM_EVENTS);
    pub const IDENTITY: Stream = Stream(wire::STREAM_IDENTITY);
    pub const CONTENT: Stream = Stream(wire::STREAM_CONTENT);
}

/// What a render serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope(u32);

impl Scope {
    /// The host exposition.
    pub const METRICS: Scope = Scope(wire::SCOPE_METRICS);
    /// The per-hook families.
    pub const HOOKS: Scope = Scope(wire::SCOPE_HOOKS);
}

/// How far a sink's custody of a delivered line reaches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Custody {
    None,
    /// The receiver answered that it took the lines.
    Accepted,
    Durable,
    Indexed,
}

impl Custody {
    fn level(self) -> u32 {
        match self {
            Custody::None => wire::CUSTODY_NONE,
            Custody::Accepted => wire::CUSTODY_ACCEPTED,
            Custody::Durable => wire::CUSTODY_DURABLE,
            Custody::Indexed => wire::CUSTODY_INDEXED,
        }
    }
}

/// The batch of one deliver: `lines` lines, read in place with `read`, between awaits.
pub struct Batch {
    bytes: ChainBytes,
    lines: u32,
}

impl Batch {
    /// How many lines core states the batch holds.
    pub fn lines(&self) -> u32 {
        self.lines
    }

    /// The batch's lines, borrowed for `f`.
    pub fn read<R>(&self, f: impl FnOnce(Lines<'_>) -> R) -> R {
        self.bytes.with(|bytes| f(Lines { bytes, at: 0 }))
    }
}

/// A batch's lines from a position on. `offset` is where the next line starts; `starting_at` resumes there.
#[derive(Clone, Copy)]
pub struct Lines<'a> {
    bytes: &'a [u8],
    at: usize,
}

/// A batch that is not one line per record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadLine {
    /// The batch's records do not frame.
    Framing,
    /// A record that is not a line; its wire number, for the refusal's text.
    NotALine(u16),
}

impl<'a> Lines<'a> {
    /// A batch's lines over `bytes`, the way core encodes a batch (for a plugin's own unit tests).
    #[doc(hidden)]
    pub fn new(bytes: &'a [u8]) -> Self {
        Lines { bytes, at: 0 }
    }

    /// Where the next line starts, in bytes from the batch's start.
    pub fn offset(&self) -> usize {
        self.at
    }

    /// The lines from `offset` (an `offset()` read earlier) on.
    pub fn starting_at(self, offset: usize) -> Lines<'a> {
        Lines {
            bytes: self.bytes,
            at: offset,
        }
    }

    /// The batch's size in bytes.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl<'a> Iterator for Lines<'a> {
    type Item = Result<&'a [u8], BadLine>;

    fn next(&mut self) -> Option<Self::Item> {
        let mut recs = Records::new(self.bytes.get(self.at..).unwrap_or_default());
        let rec = recs.next_rec()?;
        self.at = self.bytes.len() - recs.rest().len();
        Some(match rec {
            Ok(rec) if rec.tag == tag::TEXT => Ok(rec.body),
            Ok(rec) => Err(BadLine::NotALine(rec.tag)),
            Err(_) => {
                self.at = self.bytes.len();
                Err(BadLine::Framing)
            }
        })
    }
}

/// A deliver's answer: an APPEND for core to perform (the batch into a destination), then how many lines were
/// taken.
pub struct Receipt {
    reply: Reply,
}

impl Receipt {
    /// Core appends the batch to destination `dest` (a `$dest` handle of the settings).
    pub fn append(&mut self, dest: u32) -> Result<(), Full> {
        self.reply
            .put_pod(etag::APPEND, &wire::AppendRec { dest, _r: 0 })
    }

    /// The first `accepted` lines are taken (a prefix; the rest are retried).
    pub fn ack(&mut self, accepted: u64) -> Result<(), Full> {
        self.reply.put_pod(etag::ACK, &wire::Ack { accepted })
    }
}

/// A render's answer: the content type, then the body, written straight into core's answer buffer.
pub struct Body<'w, 'o> {
    out: &'w mut Out<'o>,
}

impl Body<'_, '_> {
    pub fn content_type(&mut self, content_type: &str) -> Result<(), Full> {
        self.out.put_text(etag::CONTENT_TYPE, content_type)
    }

    pub fn body(&mut self, body: &[u8]) -> Result<(), Full> {
        self.out.put(etag::BODY, body)
    }
}

/// The snapshot does not read (a record that does not frame or a part of the wrong size). Core's fault; as a
/// `Fail` it is the refusal a malformed snapshot has always been.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed;

impl From<RecErr> for Malformed {
    fn from(_: RecErr) -> Self {
        Malformed
    }
}

impl From<Malformed> for Fail {
    fn from(_: Malformed) -> Self {
        Fail::from(RecErr::Size)
    }
}

/// The metric snapshot core lends a render, read in place.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    bytes: &'a [u8],
}

impl<'a> Snapshot<'a> {
    /// A snapshot over `bytes`, the way core encodes one (for a plugin's own unit tests).
    #[doc(hidden)]
    pub fn new(bytes: &'a [u8]) -> Self {
        Snapshot { bytes }
    }

    /// Its families in order; `None` is a record that is not a family.
    pub fn families(self) -> impl Iterator<Item = Result<Option<Family<'a>>, Malformed>> + Clone {
        Records::new(self.bytes).map(|rec| {
            let rec = rec?;
            if rec.tag != etag::M_FAMILY {
                return Ok(None);
            }
            let (head, parts) = rec.pod_tail::<wire::FamilyRec>()?;
            Ok(Some(Family { head, parts }))
        })
    }
}

/// A metric family's kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FamilyKind {
    Counter,
    Gauge,
    Histogram,
    Summary,
    Untyped,
}

/// One metric family.
#[derive(Clone, Copy)]
pub struct Family<'a> {
    head: wire::FamilyRec,
    parts: &'a [u8],
}

/// One part of a family.
#[derive(Clone, Copy)]
pub enum FamilyPart<'a> {
    Name(&'a [u8]),
    Help(&'a [u8]),
    Sample(Sample<'a>),
    Other,
}

impl<'a> Family<'a> {
    pub fn kind(&self) -> FamilyKind {
        match self.head.kind {
            wire::FAMILY_COUNTER => FamilyKind::Counter,
            wire::FAMILY_GAUGE => FamilyKind::Gauge,
            wire::FAMILY_HISTOGRAM => FamilyKind::Histogram,
            wire::FAMILY_SUMMARY => FamilyKind::Summary,
            _ => FamilyKind::Untyped,
        }
    }

    /// Its parts in order.
    pub fn parts(
        &self,
    ) -> impl Iterator<Item = Result<FamilyPart<'a>, Malformed>> + Clone + use<'a> {
        Records::new(self.parts).map(|rec| {
            let rec = rec?;
            Ok(match rec.tag {
                etag::M_NAME => FamilyPart::Name(rec.body),
                etag::M_HELP => FamilyPart::Help(rec.body),
                etag::M_SAMPLE => {
                    let (head, labels) = rec.pod_tail::<wire::SampleRec>()?;
                    FamilyPart::Sample(Sample { head, labels })
                }
                _ => FamilyPart::Other,
            })
        })
    }
}

/// What a sample is within its family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Value,
    Bucket,
    Quantile,
    Sum,
    Count,
    Unknown,
}

/// One sample of a family.
#[derive(Clone, Copy)]
pub struct Sample<'a> {
    head: wire::SampleRec,
    labels: &'a [u8],
}

/// One label of a sample: its key and value.
pub type Label<'a> = (&'a str, &'a [u8]);

impl<'a> Sample<'a> {
    pub fn role(&self) -> Role {
        match self.head.role {
            wire::SAMPLE_VALUE => Role::Value,
            wire::SAMPLE_BUCKET => Role::Bucket,
            wire::SAMPLE_QUANTILE => Role::Quantile,
            wire::SAMPLE_SUM => Role::Sum,
            wire::SAMPLE_COUNT => Role::Count,
            _ => Role::Unknown,
        }
    }
    pub fn value(&self) -> f64 {
        self.head.value
    }
    /// A bucket's upper bound or a quantile's rank.
    pub fn bound(&self) -> f64 {
        self.head.bound
    }
    pub fn ts_ms(&self) -> u64 {
        self.head.ts_ms
    }
    /// Its labels in order; `None` is a record that is not a label.
    pub fn labels(
        &self,
    ) -> impl Iterator<Item = Result<Option<Label<'a>>, Malformed>> + Clone + use<'a> {
        Records::new(self.labels).map(|rec| {
            let rec = rec?;
            if rec.tag != etag::M_LABEL {
                return Ok(None);
            }
            Ok(Some(rec.pair()?))
        })
    }
}

/// The export's describe items, written where the plugin's `describe` calls them.
pub trait ExportDescribe {
    /// The streams the sink takes.
    fn streams(&mut self, streams: &[Stream]) -> &mut Self;
    /// The settings pointer of the `$dest` core appends to ("" for the settings themselves).
    fn dest_path(&mut self, pointer: &'static str) -> &mut Self;
    /// The sink consumes the host metric recorder: its retention and per-key gauge bound.
    fn recorder(&mut self, retention_s: u64, key_gauge_limit: u64) -> &mut Self;
    /// One scope the sink renders and the path core mounts it at.
    fn scope(&mut self, scope: Scope, path: &str) -> &mut Self;
    /// How many deliveries this instance holds pending custody at most (D_DELIVERY), 1 to 4096. A sink that
    /// sets `CONFIRMS` states it exactly once, with `Stream::CONTENT` among its streams and no `dest_path`;
    /// core refuses any other shape, and a capacity above 4096, at admit.
    fn delivery(&mut self, pending_capacity: u64) -> &mut Self;
}

impl ExportDescribe for Describe<'_> {
    fn streams(&mut self, streams: &[Stream]) -> &mut Self {
        let mut body = [0u8; 16];
        let n = streams.len().min(body.len());
        for (b, s) in body.iter_mut().zip(&streams[..n]) {
            *b = s.0 as u8;
        }
        self.item(etag::D_STREAMS, &body[..n])
    }
    fn dest_path(&mut self, pointer: &'static str) -> &mut Self {
        self.item_text(etag::D_DEST_PATH, pointer)
    }
    fn recorder(&mut self, retention_s: u64, key_gauge_limit: u64) -> &mut Self {
        self.item_parts(
            etag::D_RECORDER,
            &[&retention_s.to_le_bytes(), &key_gauge_limit.to_le_bytes()],
        )
    }
    fn scope(&mut self, scope: Scope, path: &str) -> &mut Self {
        self.item_parts(
            etag::D_SCOPE,
            &[&scope.0.to_le_bytes(), &[0; 4], path.as_bytes()],
        )
    }
    fn delivery(&mut self, pending_capacity: u64) -> &mut Self {
        self.item(etag::D_DELIVERY, &pending_capacity.to_le_bytes())
    }
}

/// The export's settled item, written where the plugin's `settled` calls it.
pub trait ExportSettled {
    /// The highest custody this instance reaches.
    fn custody(&mut self, custody: Custody, recheck_s: u32) -> Result<(), Full>;
}

impl ExportSettled for Settled<'_, '_> {
    fn custody(&mut self, custody: Custody, recheck_s: u32) -> Result<(), Full> {
        let rec = wire::CustodyRec {
            level: custody.level(),
            recheck_s,
        };
        self.out().put_pod(etag::CUSTODY, &rec)
    }
}

/// `Open::describe` of a typed sink, in the rc.2 sinks' order: the methods and the span-record fact, then the schema
/// and the plugin's own items (its streams, scopes and paths among them, where it writes them).
pub fn describe<T: Export>(d: &mut Describe<'_>) {
    let mut methods = 0;
    if T::DELIVERS {
        methods |= wire::M_DELIVER;
    }
    if T::RENDERS {
        methods |= wire::M_RENDER;
    }
    if T::CONFIRMS {
        methods |= wire::M_CONFIRM;
    }
    d.methods(methods);
    if T::SPAN_RECORDS {
        d.facts(wire::FB_SPAN_RECORDS);
    }
    super::adapter::describe_head::<T>(d);
}

/// The legacy `Export::deliver`: the batch stays core's for the chain; the receipt is the chain's answer.
pub async fn deliver<T: Export>(
    p: &T,
    h: &'static Host,
    stream: u32,
    id: u64,
    attempt: u32,
    lines: u32,
    batch: ChainBytes,
) -> Result<Reply, Fail> {
    let delivery = Delivery {
        stream: Stream(stream),
        id,
        attempt,
    };
    let batch = Batch {
        bytes: batch,
        lines,
    };
    let mut out = Receipt {
        reply: Reply::new(),
    };
    p.deliver(Ctx::new(h), delivery, batch, &mut out).await?;
    Ok(out.reply)
}

/// The legacy `Export::render`: the snapshot and the answer buffer are core's, borrowed for the call.
pub fn render<T: Export>(
    p: &T,
    h: &Host,
    scope: u32,
    snapshot: &[u8],
    out: &mut Out<'_>,
) -> Result<(), Fail> {
    p.render(
        Ctx::new(h),
        Scope(scope),
        Snapshot { bytes: snapshot },
        &mut Body { out },
    )
}

/// The legacy `Export::confirm`: one CUSTODY record.
pub async fn confirm<T: Export>(p: &T, h: &'static Host, delivery: u64) -> Result<Reply, Fail> {
    let Confirmed { custody, recheck_s } = p.confirm(Ctx::new(h), delivery).await?;
    let mut reply = Reply::new();
    reply.put_pod(
        etag::CUSTODY,
        &wire::CustodyRec {
            level: custody.level(),
            recheck_s,
        },
    )?;
    Ok(reply)
}

/// `typed_plugin!(Export, T, ..)`'s kind arm: the legacy export trait over the typed one.
#[doc(hidden)]
#[macro_export]
macro_rules! __typed_export {
    ($T:ty) => {
        impl $crate::Export for $T {
            fn deliver(
                &self,
                h: &'static $crate::__wire::host::Host,
                stream: u32,
                delivery: u64,
                attempt: u32,
                lines: u32,
                batch: $crate::__wire::need::ChainBytes,
            ) -> impl ::core::future::Future<
                Output = ::core::result::Result<
                    $crate::__wire::records::Reply,
                    $crate::__wire::fail::Fail,
                >,
            > + Send {
                $crate::typed::export_adapter::deliver(
                    self, h, stream, delivery, attempt, lines, batch,
                )
            }
            fn render(
                &self,
                h: &$crate::__wire::host::Host,
                scope: u32,
                snapshot: $crate::__wire::types::Bytes<'_>,
                out: &mut $crate::__wire::records::Out<'_>,
            ) -> ::core::result::Result<(), $crate::__wire::fail::Fail> {
                $crate::typed::export_adapter::render(self, h, scope, snapshot.get(), out)
            }
            fn confirm(
                &self,
                h: &'static $crate::__wire::host::Host,
                delivery: u64,
            ) -> impl ::core::future::Future<
                Output = ::core::result::Result<
                    $crate::__wire::records::Reply,
                    $crate::__wire::fail::Fail,
                >,
            > + Send {
                $crate::typed::export_adapter::confirm(self, h, delivery)
            }
        }
    };
}
