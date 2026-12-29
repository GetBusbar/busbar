// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Host-side export request encoders, describe decoders, and answer decoders.

use crate::host_side::answer::Answer;
use crate::kinds::export::export::{
    AUDIT_HEADS_MAX, Ack, AppendRec, AuditBatchRec, AuditBoundsRec, AuditMarkRec, CUSTODY_ACCEPTED,
    CUSTODY_INDEXED, CustodyRec, DeliveryRec, M_CONFIRM, M_DELIVER, M_RENDER, RETIRED_STREAMS,
    RecorderRec, SAMPLE_BUCKET, SAMPLE_QUANTILE, STREAM_CONTENT, STREAM_COUNT, ScopeRec, tag,
};
use crate::kinds::export::export::{FamilyRec, SampleRec};
use crate::records::{Full, RecErr, Records, Writer, record_size, tag as generic};

pub struct FamilyIn<'a> {
    pub kind: u32,
    pub name: &'a str,
    pub help: &'a str,
    pub samples: &'a [SampleIn<'a>],
}

pub struct SampleIn<'a> {
    pub value: f64,
    pub bound: f64,
    pub ts_ms: u64,
    pub role: u32,
    pub labels: &'a [(&'a str, &'a str)],
}

/// Position on one node's audit chain (`position == 0` with zero hash means nothing held).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditMark {
    pub node: [u8; 16],
    pub position: u64,
    pub hash: [u8; 32],
}

/// Maximum audit batch byte and line limits declared by `D_AUDIT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditBounds {
    pub max_bytes: u64,
    pub max_lines: u32,
}

/// Contiguous per-node audit batch (`first..=last`) committed by `prev_hash` and `last_hash`.
#[derive(Clone, Copy)]
pub struct AuditBatch<'a> {
    pub node: [u8; 16],
    pub first: u64,
    pub last: u64,
    pub prev_hash: [u8; 32],
    pub last_hash: [u8; 32],
    pub lines: &'a [&'a [u8]],
}

// Debug logs counts and positions only, never line bodies, node ids, or hashes.
impl core::fmt::Debug for AuditBatch<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AuditBatch")
            .field("first", &self.first)
            .field("last", &self.last)
            .field("lines", &self.lines.len())
            .field("bytes", &self.bytes())
            .finish()
    }
}

impl AuditBatch<'_> {
    /// What a durable acknowledgement must repeat: (node, last, last_hash).
    pub fn acknowledged(&self) -> AuditMark {
        AuditMark {
            node: self.node,
            position: self.last,
            hash: self.last_hash,
        }
    }

    /// The head this batch continues: (node, first - 1, prev_hash). None for a batch whose positions are not
    /// `first >= 1`, contiguous and one per line.
    pub fn continues(&self) -> Option<AuditMark> {
        let count = u64::try_from(self.lines.len()).ok()?;
        let prev = self.first.checked_sub(1)?;
        (count > 0 && prev.checked_add(count) == Some(self.last)).then_some(AuditMark {
            node: self.node,
            position: prev,
            hash: self.prev_hash,
        })
    }

    /// The sum of the line bodies, the quantity `AuditBounds::max_bytes` bounds.
    pub fn bytes(&self) -> u64 {
        self.lines
            .iter()
            .map(|line| line.len() as u64)
            .fold(0, u64::saturating_add)
    }
}

/// A `deliver` request: one `TEXT` record per line.
pub fn encode_batch(w: &mut impl Writer, lines: &[&[u8]]) -> Result<(), Full> {
    for line in lines {
        w.put(generic::TEXT, line)?;
    }
    Ok(())
}

pub fn encode_snapshot(w: &mut impl Writer, families: &[FamilyIn<'_>]) -> Result<(), Full> {
    for family in families {
        w.put_pod_nested(
            tag::M_FAMILY,
            &FamilyRec {
                kind: family.kind,
                _r: 0,
            },
            |family_out| {
                family_out.put_text(tag::M_NAME, family.name)?;
                family_out.put_text(tag::M_HELP, family.help)?;
                for sample in family.samples {
                    let bound = if sample.role == SAMPLE_BUCKET || sample.role == SAMPLE_QUANTILE {
                        sample.bound
                    } else {
                        f64::NAN
                    };
                    family_out.put_pod_nested(
                        tag::M_SAMPLE,
                        &SampleRec {
                            value: sample.value,
                            bound,
                            ts_ms: sample.ts_ms,
                            role: sample.role,
                            _r: 0,
                        },
                        |sample_out| {
                            for (name, value) in sample.labels {
                                let name_len = u32::try_from(name.len()).map_err(|_| Full)?;
                                sample_out.put_parts(
                                    tag::M_LABEL,
                                    &[
                                        &name_len.to_le_bytes(),
                                        &[0; 4],
                                        name.as_bytes(),
                                        value.as_bytes(),
                                    ],
                                )?;
                            }
                            Ok(())
                        },
                    )?;
                }
                Ok(())
            },
        )?;
    }
    Ok(())
}

/// A CUSTODY record read as a `CustodyRec`, its level checked to be ACCEPTED..=INDEXED.
fn custody(rec: crate::records::Rec<'_>) -> Result<CustodyRec, RecErr> {
    let rec = rec.pod::<CustodyRec>()?;
    if rec.level < CUSTODY_ACCEPTED || rec.level > CUSTODY_INDEXED {
        return Err(RecErr::Size);
    }
    Ok(rec)
}

type Delivered<'o> = (u64, Option<(u32, &'o [u8])>, Option<CustodyRec>);

fn delivered<'o>(mut recs: Records<'o>, confirm: bool) -> Result<Delivered<'o>, RecErr> {
    let mut append = None;
    let mut accepted = None;
    let mut seen = None;
    while let Some(next) = recs.next_rec() {
        let rec = next?;
        match rec.tag {
            tag::APPEND => {
                if append.is_some() || accepted.is_some() {
                    return Err(RecErr::Size);
                }
                let (head, tail) = rec.pod_tail::<AppendRec>()?;
                if head._r != 0 {
                    return Err(RecErr::Reserved);
                }
                append = Some((head.dest, tail));
            }
            tag::ACK => {
                if accepted.is_some() {
                    return Err(RecErr::Size);
                }
                accepted = Some(rec.pod::<Ack>()?.accepted);
            }
            tag::CUSTODY => {
                // After ACK only, never after APPEND, once.
                if accepted.is_none() || append.is_some() || seen.is_some() {
                    return Err(RecErr::Size);
                }
                let found = custody(rec)?;
                if found.recheck_s > 0 && !confirm {
                    return Err(RecErr::Size);
                }
                seen = Some(found);
            }
            generic::METRIC | generic::LEDGER | generic::LEDGER_UNREAD => {}
            other => return Err(RecErr::Unknown(other)),
        }
    }
    let accepted = accepted.ok_or(RecErr::Truncated)?;
    Ok((accepted, append, seen))
}

/// Decodes a `deliver` OK answer (`APPEND?`, `ACK`, optional `CUSTODY` after `ACK` only).
pub fn decode_delivered<'o>(a: &Answer<'o>, confirm: bool) -> Result<Delivered<'o>, RecErr> {
    delivered(a.records(), confirm)
}

fn confirmed(recs: Records<'_>) -> Result<CustodyRec, RecErr> {
    let mut found = None;
    for next in recs {
        let rec = next?;
        match rec.tag {
            tag::CUSTODY if found.is_none() => {
                let value = rec.pod::<CustodyRec>()?;
                if value.level > CUSTODY_INDEXED {
                    return Err(RecErr::Size);
                }
                found = Some(value);
            }
            generic::METRIC | generic::LEDGER | generic::LEDGER_UNREAD => {}
            tag::CUSTODY => return Err(RecErr::Size),
            other => return Err(RecErr::Unknown(other)),
        }
    }
    found.ok_or(RecErr::Truncated)
}

/// Decodes a `confirm` OK answer (exactly one `CUSTODY`, including `CUSTODY_NONE`).
pub fn decode_confirmed(a: &Answer<'_>) -> Result<CustodyRec, RecErr> {
    confirmed(a.records())
}

/// Upper bound on `D_DELIVERY::pending_capacity` (higher values are rejected at admit, never clamped).
pub const PENDING_CAPACITY_MAX: u64 = 4096;

/// Decodes `D_DELIVERY::pending_capacity` and validates `M_CONFIRM`/`STREAM_CONTENT`/`D_DEST_PATH` invariants.
pub fn decode_delivery(describe: Records<'_>, methods: u64) -> Result<Option<u64>, RecErr> {
    let mut capacity = None;
    let mut content = false;
    let mut dest = false;
    let mut streams = false;
    for next in describe {
        let rec = next?;
        match rec.tag {
            tag::D_STREAMS => {
                if streams {
                    return Err(RecErr::Size);
                }
                streams = true;
                content = rec.body.iter().any(|&id| u32::from(id) == STREAM_CONTENT);
            }
            tag::D_DELIVERY => {
                if capacity.is_some() {
                    return Err(RecErr::Size);
                }
                let pending = rec.pod::<DeliveryRec>()?.pending_capacity;
                if pending == 0 || pending > PENDING_CAPACITY_MAX {
                    return Err(RecErr::Size);
                }
                capacity = Some(pending);
            }
            tag::D_DEST_PATH => dest = true,
            _ => {}
        }
    }
    let confirm = methods & M_CONFIRM != 0;
    if confirm != capacity.is_some() || (confirm && (!content || dest)) {
        return Err(RecErr::Size);
    }
    Ok(capacity)
}

fn ceiling(mut recs: Records<'_>) -> Result<Option<u32>, RecErr> {
    let mut level = None;
    while let Some(next) = recs.next_rec() {
        let rec = next?;
        // The ceiling is the answer's last record: anything after it, a second CUSTODY included, is out of place.
        if level.is_some() {
            return Err(RecErr::Size);
        }
        if rec.tag == tag::CUSTODY {
            let found = custody(rec)?;
            if found.recheck_s != 0 {
                return Err(RecErr::Size);
            }
            level = Some(found.level);
        }
    }
    Ok(level)
}

/// Decodes an optional trailing `CUSTODY` ceiling (`1..=3`, `recheck_s == 0`) from an export `open` answer.
pub fn decode_ceiling(a: &Answer<'_>) -> Result<Option<u32>, RecErr> {
    ceiling(a.records())
}

fn mark_rec(mark: &AuditMark) -> AuditMarkRec {
    AuditMarkRec {
        node: mark.node,
        position: mark.position,
        hash: mark.hash,
    }
}

fn mark_of(rec: &AuditMarkRec) -> AuditMark {
    AuditMark {
        node: rec.node,
        position: rec.position,
        hash: rec.hash,
    }
}

/// An audit `deliver` request: AUDIT_BATCH, then one TEXT record per line in position order (the line exactly, no
/// newline). The same batch always encodes to the same bytes.
pub fn encode_audit_batch(w: &mut impl Writer, batch: &AuditBatch<'_>) -> Result<(), Full> {
    w.put_pod(
        tag::AUDIT_BATCH,
        &AuditBatchRec {
            node: batch.node,
            first: batch.first,
            last: batch.last,
            prev_hash: batch.prev_hash,
            last_hash: batch.last_hash,
        },
    )?;
    encode_batch(w, batch.lines)
}

/// The exporter's reading of an audit `deliver` request (the conformance kit's doubles and the round trip): the
/// head and the lines. AUDIT_BATCH first, exactly once, then TEXT only, one per position (`first >= 1`,
/// `last - first + 1` lines); anything else is a `RecErr`.
pub fn decode_audit_batch(recs: Records<'_>) -> Result<(AuditBatchRec, Vec<&[u8]>), RecErr> {
    let mut recs = recs;
    let head = match recs.next_rec().transpose()? {
        Some(rec) if rec.tag == tag::AUDIT_BATCH => rec.pod::<AuditBatchRec>()?,
        Some(rec) => return Err(RecErr::Unknown(rec.tag)),
        None => return Err(RecErr::Truncated),
    };
    let mut lines = Vec::new();
    for next in recs {
        let rec = next?;
        if rec.tag != generic::TEXT {
            return Err(RecErr::Unknown(rec.tag));
        }
        lines.push(rec.body);
    }
    let count = u64::try_from(lines.len()).map_err(|_| RecErr::Size)?;
    if head.first == 0 || count == 0 || head.first.checked_add(count - 1) != Some(head.last) {
        return Err(RecErr::Size);
    }
    Ok((head, lines))
}

/// Decoded `STREAM_AUDIT` `deliver` answer.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AuditReply<'o> {
    Ack(AuditMark),
    Append {
        dest: u32,
        tail: &'o [u8],
        ack: AuditMark,
    },
    Gap(AuditMark),
    NotDurable,
}

// Debug logs positions and lengths only, never tails, node ids, or hashes.
impl core::fmt::Debug for AuditReply<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            AuditReply::Ack(ack) => f
                .debug_struct("Ack")
                .field("position", &ack.position)
                .finish(),
            AuditReply::Append { dest, tail, ack } => f
                .debug_struct("Append")
                .field("dest", dest)
                .field("tail", &tail.len())
                .field("position", &ack.position)
                .finish(),
            AuditReply::Gap(head) => f
                .debug_struct("Gap")
                .field("position", &head.position)
                .finish(),
            AuditReply::NotDurable => f.write_str("NotDurable"),
        }
    }
}

/// Writes one audit answer (the plugin side's shape; the conformance kit's doubles and the round trip use it).
pub fn encode_audit_reply(w: &mut impl Writer, reply: &AuditReply<'_>) -> Result<(), Full> {
    match reply {
        AuditReply::Ack(ack) => w.put_pod(tag::AUDIT_ACK, &mark_rec(ack)),
        AuditReply::Append { dest, tail, ack } => {
            w.put_pod_tail(tag::APPEND, &AppendRec { dest: *dest, _r: 0 }, tail)?;
            w.put_pod(tag::AUDIT_ACK, &mark_rec(ack))
        }
        AuditReply::Gap(head) => w.put_pod(tag::AUDIT_GAP, &mark_rec(head)),
        AuditReply::NotDurable => w.put(tag::AUDIT_NOT_DURABLE, &[]),
    }
}

fn audit_reply(recs: Records<'_>) -> Result<AuditReply<'_>, RecErr> {
    let mut append: Option<(u32, &[u8])> = None;
    let mut outcome = None;
    for next in recs {
        let rec = next?;
        match rec.tag {
            tag::APPEND => {
                if append.is_some() || outcome.is_some() {
                    return Err(RecErr::Size);
                }
                let (head, tail) = rec.pod_tail::<AppendRec>()?;
                if head._r != 0 {
                    return Err(RecErr::Reserved);
                }
                append = Some((head.dest, tail));
            }
            tag::AUDIT_ACK | tag::AUDIT_GAP | tag::AUDIT_NOT_DURABLE => {
                if outcome.is_some() {
                    return Err(RecErr::Size);
                }
                // APPEND is followed by AUDIT_ACK only.
                if append.is_some() && rec.tag != tag::AUDIT_ACK {
                    return Err(RecErr::Size);
                }
                outcome = Some(match rec.tag {
                    tag::AUDIT_ACK => AuditReply::Ack(mark_of(&rec.pod::<AuditMarkRec>()?)),
                    tag::AUDIT_GAP => AuditReply::Gap(mark_of(&rec.pod::<AuditMarkRec>()?)),
                    _ if rec.body.is_empty() => AuditReply::NotDurable,
                    _ => return Err(RecErr::Size),
                });
            }
            generic::METRIC | generic::LEDGER | generic::LEDGER_UNREAD => {}
            other => return Err(RecErr::Unknown(other)),
        }
    }
    match (outcome.ok_or(RecErr::Truncated)?, append) {
        (AuditReply::Ack(ack), Some((dest, tail))) => Ok(AuditReply::Append { dest, tail, ack }),
        (reply, _) => Ok(reply),
    }
}

/// Decodes a `STREAM_AUDIT` `deliver` OK answer (`AUDIT_ACK`, `APPEND`+`AUDIT_ACK`, `AUDIT_GAP`, or `AUDIT_NOT_DURABLE`).
pub fn decode_audit_reply<'o>(a: &Answer<'o>) -> Result<AuditReply<'o>, RecErr> {
    audit_reply(a.records())
}

/// Decodes `D_AUDIT` bounds (requires `M_DELIVER`, `max_bytes > 0`, `max_lines >= 2`).
pub fn decode_audit_bounds(
    describe: Records<'_>,
    methods: u64,
) -> Result<Option<AuditBounds>, RecErr> {
    let mut bounds = None;
    for next in describe {
        let rec = next?;
        if rec.tag != tag::D_AUDIT {
            continue;
        }
        if bounds.is_some() || methods & M_DELIVER == 0 {
            return Err(RecErr::Size);
        }
        let stated = rec.pod::<AuditBoundsRec>()?;
        if stated._r != 0 {
            return Err(RecErr::Reserved);
        }
        if stated.max_bytes == 0 || stated.max_lines < 2 {
            return Err(RecErr::Size);
        }
        bounds = Some(AuditBounds {
            max_bytes: stated.max_bytes,
            max_lines: stated.max_lines,
        });
    }
    Ok(bounds)
}

/// Encodes `AUDIT_HEAD` records for an export `open` answer.
pub fn encode_audit_heads(w: &mut impl Writer, heads: &[AuditMark]) -> Result<(), Full> {
    for head in heads {
        w.put_pod(tag::AUDIT_HEAD, &mark_rec(head))?;
    }
    Ok(())
}

fn audit_heads(recs: Records<'_>, declared: bool) -> Result<Vec<AuditMark>, RecErr> {
    let mut heads: Vec<AuditMark> = Vec::new();
    for next in recs {
        let rec = next?;
        match rec.tag {
            tag::AUDIT_HEAD => {
                if !declared || heads.len() >= AUDIT_HEADS_MAX as usize {
                    return Err(RecErr::Size);
                }
                let head = mark_of(&rec.pod::<AuditMarkRec>()?);
                // A node it holds nothing for is not stated; one head per node.
                if head.position == 0 || heads.iter().any(|h| h.node == head.node) {
                    return Err(RecErr::Size);
                }
                heads.push(head);
            }
            // The ceiling stays last (`decode_ceiling` checks it); the settled part comes before the heads.
            tag::CUSTODY => {}
            _ if !heads.is_empty() => return Err(RecErr::Size),
            _ => {}
        }
    }
    Ok(heads)
}

/// Decodes `AUDIT_HEAD` records from an export `open` answer (allowed only when `D_AUDIT` was declared).
pub fn decode_audit_heads(a: &Answer<'_>, declared: bool) -> Result<Vec<AuditMark>, RecErr> {
    audit_heads(a.records(), declared)
}

/// Per-item export describe metadata (`D_STREAMS`, `D_SCOPE*`, `D_SCOPES_PATH`, `D_RECORDER`).
pub struct DescribeItems {
    pub streams: Option<u32>,
    pub scopes: Vec<(u32, Box<str>)>,
    pub scopes_path: bool,
    pub recorder: Option<RecorderRec>,
}

/// Validates strictly ascending non-retired `STREAM_*` IDs in `D_STREAMS`.
fn streams_mask(body: &[u8]) -> Result<u32, RecErr> {
    if body.is_empty() || body.len() > STREAM_COUNT as usize {
        return Err(RecErr::Size);
    }
    let mut mask = 0u32;
    let mut prev: Option<u8> = None;
    for &id in body {
        if u32::from(id) >= STREAM_COUNT
            || RETIRED_STREAMS.contains(&u32::from(id))
            || prev.is_some_and(|p| id <= p)
        {
            return Err(RecErr::Size);
        }
        mask |= 1 << id;
        prev = Some(id);
    }
    Ok(mask)
}

/// The export describe's own items (see [`DescribeItems`]). Every violation is a `RecErr` the registry turns into
/// DescribeInvalid.
pub fn decode_describe_items(describe: Records<'_>, methods: u64) -> Result<DescribeItems, RecErr> {
    let mut streams = None;
    let mut scopes = Vec::new();
    let mut scopes_path = false;
    let mut one_instance = false;
    let mut recorder = None;
    for next in describe {
        let rec = next?;
        match rec.tag {
            tag::D_STREAMS => {
                if streams.is_some() {
                    return Err(RecErr::Size);
                }
                streams = Some(streams_mask(rec.body)?);
            }
            tag::D_SCOPE => {
                let (head, tail) = rec.pod_tail::<ScopeRec>()?;
                if head._r != 0 {
                    return Err(RecErr::Reserved);
                }
                let path = core::str::from_utf8(tail).map_err(|_| RecErr::Utf8)?;
                scopes.push((head.scope, path.into()));
            }
            tag::D_SCOPES_PATH => {
                if scopes_path || methods & M_RENDER == 0 {
                    return Err(RecErr::Size);
                }
                core::str::from_utf8(rec.body).map_err(|_| RecErr::Utf8)?;
                scopes_path = true;
            }
            tag::D_ONE_INSTANCE => {
                if one_instance {
                    return Err(RecErr::Size);
                }
                if core::str::from_utf8(rec.body)
                    .map_err(|_| RecErr::Utf8)?
                    .is_empty()
                {
                    return Err(RecErr::Size);
                }
                one_instance = true;
            }
            tag::D_RECORDER => {
                if recorder.is_some() {
                    return Err(RecErr::Size);
                }
                recorder = Some(rec.pod::<RecorderRec>()?);
            }
            _ => {}
        }
    }
    Ok(DescribeItems {
        streams,
        scopes,
        scopes_path,
        recorder,
    })
}

/// Checks whether the worst-case framed `D_AUDIT` batch fits within `max_out`.
pub fn audit_fits(bounds: AuditBounds, max_out: usize) -> bool {
    let (Some(head), Some(one)) = (
        record_size(core::mem::size_of::<AuditBatchRec>()),
        record_size(1),
    ) else {
        return false;
    };
    let worst = u128::from(bounds.max_lines)
        .checked_mul((one - 1) as u128)
        .and_then(|lines| lines.checked_add(u128::from(bounds.max_bytes)))
        .and_then(|body| body.checked_add(head as u128));
    worst.is_some_and(|worst| worst <= max_out as u128)
}

/// The OK answer of `render`: exactly one CONTENT_TYPE and exactly one BODY, in either order; METRIC
/// records are passed over; anything else is a contract break. The one grammar of a render answer.
pub fn rendered<'o>(recs: Records<'o>) -> Result<(&'o str, &'o [u8]), RecErr> {
    let mut content_type = None;
    let mut body = None;
    for next in recs {
        let rec = next?;
        match rec.tag {
            tag::CONTENT_TYPE if content_type.is_none() => content_type = Some(rec.text()?),
            tag::BODY if body.is_none() => body = Some(rec.body),
            generic::METRIC | generic::LEDGER | generic::LEDGER_UNREAD => {}
            other => return Err(RecErr::Unknown(other)),
        }
    }
    match (content_type, body) {
        (Some(content_type), Some(body)) => Ok((content_type, body)),
        _ => Err(RecErr::Truncated),
    }
}

#[cfg(test)]
#[path = "export_audit_tests.rs"]
mod audit_tests;

#[cfg(test)]
#[path = "export_tests.rs"]
mod tests;
