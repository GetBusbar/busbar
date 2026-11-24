// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The export adapter: `ExportPort` over the export kind's `Proxy` (IF §11.3, §8.5, round 33 §49, round 34 §50).
//!
//! `deliver` encodes one `TEXT` record per line straight into the chain's request buffer, runs the proxy's one
//! step loop and decodes the answer into [`Delivered`] (no intermediate vocabulary). `render` is sync. The
//! describe rules (D_STREAMS, D_SCOPE, D_RECORDER, FB_SPAN_RECORDS, D_DELIVERY) are checked once by
//! [`decode_describe`]; the `open` ceiling by [`ExportAdapter::open`].
//!
//! Gaps against frozen-but-unlanded neighbours, each to be closed by its owner (see the W1-L7 handoff):
//! - L2 owns the shared `PortError`/`OpenError` builder; until it lands, [`ExportAdapter::failed`] builds the
//!   export kind's `PortError` from the answer by the same rule (scrub then cut, facts, `ErrorBook::resolve`).
//! - L2's `open_export` calls [`decode_describe`] on the image's describe and [`ExportAdapter::open`] on the
//!   open answer; the instance's destination count comes from its bound D_DEST_PATH items.

use core::sync::atomic::AtomicBool;
use std::sync::Arc;

use crate::call::kinds::export::Proxy;
use crate::call::Mono;
use busbar_contract::export_stream::ExportStream;
use busbar_plugin_abi::fail::{fact, failed::F_LIMIT, CallError, FaultReason};
use busbar_plugin_abi::host_side::answer::Answer;
use busbar_plugin_abi::host_side::caller::{BoxFut, Caller};
use busbar_plugin_abi::host_side::driver::Driver;
use busbar_plugin_abi::host_side::needs::Needs;
use busbar_plugin_abi::host_side::out_bufs::{sync_bufs, BufQueues};
use busbar_plugin_abi::host_side::scrub::fail_text;
use busbar_plugin_abi::kinds::export::export::{
    tag, AuditBatchRec, CustodyRec, RecorderRec, ScopeRec, CUSTODY_ACCEPTED, FB_SPAN_RECORDS,
    M_CONFIRM, M_RENDER, STREAM_AUDIT, STREAM_CONTENT, STREAM_COSTS, STREAM_COUNT, STREAM_EVENTS,
    STREAM_IDENTITY, STREAM_LOGS, STREAM_METRICS, STREAM_REQUEST_CONTENT, STREAM_RESPONSE_CONTENT,
    STREAM_ROUTING, STREAM_TRACES,
};
use busbar_plugin_abi::records::Records;
use busbar_plugin_abi::records::{record_size, tag as generic, RecErr};
use busbar_plugin_abi::types::{KindCode, Status};

use crate::instance::ErrorBook;
use busbar_ports::codec::export::{
    decode_audit_bounds, decode_audit_heads, decode_audit_reply, decode_ceiling, decode_confirmed,
    decode_delivered, decode_delivery, encode_audit_batch, encode_batch, encode_snapshot,
    AuditReply,
};
use busbar_ports::export::{
    AuditAnswer, AuditBatch, AuditBounds, AuditError, AuditMark, Custody, Delivered, ExportPort,
    FamilyIn, NotDurable, RecorderNeeds, ScopeInfo, PRODUCER_SCOPES,
};
use busbar_ports::{CallCx, PortError};

// Round 28/29/33: the ten STREAM_* numbers are pinned to core's `ExportStream` (the enum's one home is
// `busbar_contract::export_stream`), so a renumbering on either side is a compile error here.
const _: () = {
    assert!(STREAM_METRICS == ExportStream::Metrics as u32);
    assert!(STREAM_LOGS == ExportStream::Logs as u32);
    assert!(STREAM_TRACES == ExportStream::Traces as u32);
    assert!(STREAM_COSTS == ExportStream::Costs as u32);
    assert!(STREAM_ROUTING == ExportStream::Rulings as u32);
    assert!(STREAM_EVENTS == ExportStream::Events as u32);
    assert!(STREAM_IDENTITY == ExportStream::Identity as u32);
    assert!(STREAM_REQUEST_CONTENT == ExportStream::ReservedRequest as u32);
    assert!(STREAM_RESPONSE_CONTENT == ExportStream::ReservedResponse as u32);
    assert!(STREAM_CONTENT == ExportStream::Content as u32);
    assert!(ExportStream::ALL.len() == STREAM_COUNT as usize);
};

/// What one export image's describe stated (§8.5), decoded and validated once at open.
pub struct Described {
    /// One bit per declared STREAM_* id (`1 << id`), 0 when the image declared none.
    pub streams: u32,
    pub scopes: Vec<ScopeInfo>,
    pub recorder: Option<RecorderNeeds>,
    /// FB_SPAN_RECORDS (round 29).
    pub span_records: bool,
    /// The image declared M_CONFIRM (round 33).
    pub confirm: bool,
    /// The declared bound retained for the core custody scheduler.
    pub pending_capacity: Option<u64>,
    /// Row 21: D_AUDIT, the image carries the audit stream with these bounds; None = it never holds the record.
    pub audit: Option<AuditBounds>,
}

/// D_STREAMS: one ascending `u8` STREAM_* id per byte, 1..=STREAM_COUNT bytes. Anything else is `Size`.
fn streams_mask(body: &[u8]) -> Result<u32, RecErr> {
    if body.is_empty() || body.len() > STREAM_COUNT as usize {
        return Err(RecErr::Size);
    }
    let mut mask = 0u32;
    let mut prev: Option<u8> = None;
    for &id in body {
        if u32::from(id) >= STREAM_COUNT || prev.is_some_and(|p| id <= p) {
            return Err(RecErr::Size);
        }
        mask |= 1 << id;
        prev = Some(id);
    }
    Ok(mask)
}

/// The export describe (§8.5): D_STREAMS (at most one, valid body), D_SCOPE*, D_RECORDER (at most one),
/// FB_SPAN_RECORDS only with STREAM_TRACES declared, and round 33's D_DELIVERY rules (`decode_delivery`, validation
/// only in 1.6.0), and row 21's D_AUDIT (`decode_audit_bounds`). Every violation is a `RecErr` the registry turns
/// into DescribeInvalid.
pub fn decode_describe(
    describe: Records<'_>,
    methods: u64,
    facts: u64,
) -> Result<Described, RecErr> {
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
                scopes.push(ScopeInfo {
                    scope: head.scope,
                    path: path.into(),
                });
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
                let r = rec.pod::<RecorderRec>()?;
                recorder = Some(RecorderNeeds {
                    retention_s: r.retention_s,
                    key_gauge_limit: r.key_gauge_limit,
                });
            }
            _ => {}
        }
    }
    // D_SCOPES_PATH: the image serves the scopes core's producers declare and names none of its own.
    if scopes_path {
        if !scopes.is_empty() {
            return Err(RecErr::Size);
        }
        scopes = PRODUCER_SCOPES
            .iter()
            .map(|s| ScopeInfo {
                scope: s.scope,
                path: s.path.into(),
            })
            .collect();
    }
    let streams = streams.unwrap_or(0);
    let span_records = facts & FB_SPAN_RECORDS != 0;
    if span_records && streams & (1 << STREAM_TRACES) == 0 {
        return Err(RecErr::Size);
    }
    let pending_capacity = decode_delivery(describe, methods)?;
    let audit = decode_audit_bounds(describe, methods)?;
    Ok(Described {
        streams,
        scopes,
        recorder,
        span_records,
        confirm: methods & M_CONFIRM != 0,
        pending_capacity,
        audit,
    })
}

/// A decoded `deliver` answer as the port's value. No CUSTODY reads ACCEPTED with no recheck (round 33). An
/// APPEND's `dest` is the instance-local handle: 0 or past `dest_count` bindings it is FAULT BadRecords. APPEND
/// carries no custody (a file sink's is ACCEPTED, decided by core, §8.5). The handle is the `{"$dest": n}` the binder
/// wrote, numbered from 1 (core resolves it with `ConfigBinder::dest(instance, handle)`): 0 is never one.
pub fn delivered_from(
    accepted: u64,
    append: Option<(u32, &[u8])>,
    custody: Option<CustodyRec>,
    dest_count: u32,
) -> Result<Delivered, RecErr> {
    match append {
        Some((dest, tail)) => {
            if dest == 0 || dest > dest_count {
                return Err(RecErr::Size);
            }
            Ok(Delivered::Append {
                dest,
                bytes: (!tail.is_empty()).then(|| tail.to_vec()),
                accepted,
            })
        }
        None => Ok(Delivered::Acked {
            accepted,
            custody: custody.map_or(
                Custody {
                    level: CUSTODY_ACCEPTED,
                    recheck_s: 0,
                },
                |c| Custody {
                    level: c.level,
                    recheck_s: c.recheck_s,
                },
            ),
        }),
    }
}

/// Row 21: a decoded audit answer judged against the batch it answers (designer 2 (b)-(d)). An AUDIT_ACK must
/// repeat exactly (node, last, last_hash): anything else is a fault of the instance, never durable. APPEND (a file
/// sink) names a bound destination (1..=`dest_count`) with an empty tail (the lines stored verbatim, opaque) and
/// is durable only after core's synced append. AUDIT_GAP names the batch's node and a head strictly behind the
/// one the batch continues (W3: position < first - 1; position 0 only with the all-zero hash); a head equal to
/// (last, last_hash) is the acknowledgement (c); any other head (at the predecessor, at or ahead of `first`) is
/// a fault, so a plugin can never make core skip positions.
pub fn audit_answer(
    batch: &AuditBatch<'_>,
    reply: AuditReply<'_>,
    dest_count: u32,
) -> Result<AuditAnswer, RecErr> {
    let expected = batch.acknowledged();
    match reply {
        AuditReply::Ack(ack) if ack == expected => Ok(AuditAnswer::Durable),
        AuditReply::Append { dest, tail, ack } if ack == expected => {
            if dest == 0 || dest > dest_count || !tail.is_empty() {
                return Err(RecErr::Size);
            }
            Ok(AuditAnswer::Append { dest })
        }
        AuditReply::Ack(_) | AuditReply::Append { .. } => Err(RecErr::Size),
        AuditReply::Gap(head) => {
            if head.node != batch.node {
                return Err(RecErr::Size);
            }
            // (c): the sink already holds the batch whole.
            if head == expected {
                return Ok(AuditAnswer::Durable);
            }
            // W3: valid only strictly behind the predecessor (never at or ahead of what core sent: that would make
            // core continue after a head the plugin chose); position 0 only with the all-zero hash.
            let Some(predecessor) = batch.continues() else {
                return Err(RecErr::Size);
            };
            if head.position >= predecessor.position || (head.position == 0 && head.hash != [0; 32])
            {
                return Err(RecErr::Size);
            }
            Ok(AuditAnswer::Gap(head))
        }
        AuditReply::NotDurable => Ok(AuditAnswer::NotDurable(NotDurable::Stated)),
    }
}

/// Core's own words for an audit batch core built wrong (not contiguous, or past the stated bounds): the caller
/// must build or split it again; nothing was sent.
fn audit_unsendable(text: &str) -> PortError {
    PortError::Failed {
        code: F_LIMIT,
        text: text.into(),
        retry_after_s: None,
        backend_status: None,
        error: None,
    }
}

/// Row 21 (W4, ruling 15:06 (1)): the heads an instance stated at open, as core takes them. A file sink (the APPEND
/// form: the instance has a bound D_DEST_PATH destination, `dest_count` > 0) never states one: core reads that
/// sink's head from the file itself (the last complete batch whose stamp verifies), so a stated head there is a
/// fault of the instance, never a trusted head. A remote sink states the head it holds.
pub fn trusted_audit_heads(
    heads: Vec<AuditMark>,
    dest_count: u32,
) -> Result<Vec<AuditMark>, RecErr> {
    if dest_count > 0 && !heads.is_empty() {
        return Err(RecErr::Size);
    }
    Ok(heads)
}

/// Row 21 (W5): whether the largest batch D_AUDIT states fits the instance's request buffer (`max_out`) framed:
/// the AUDIT_BATCH record, then per line its record head, the body and at most `ALIGN - 1` padding bytes, so at
/// most `record_size(AuditBatchRec) + max_lines * (record_size(1) - 1) + max_bytes`. A bound that cannot fit
/// would fail every batch for ever (and stall line-creating traffic), so it is refused at open.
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

/// Row 21 (W8): whether core built `batch` so it can be sent under `bounds`. Red stub: the old shape (a retryable
/// port failure).
pub fn audit_sendable(batch: &AuditBatch<'_>, bounds: AuditBounds) -> Result<(), AuditError> {
    if batch.continues().is_none() {
        return Err(AuditError::Port(audit_unsendable(
            "the audit batch is not one contiguous run of positions",
        )));
    }
    let count = u32::try_from(batch.lines.len()).unwrap_or(u32::MAX);
    if count > bounds.max_lines || batch.bytes() > bounds.max_bytes {
        return Err(AuditError::Port(audit_unsendable(
            "the audit batch exceeds the bounds the exporter stated",
        )));
    }
    Ok(())
}

fn bad_records(e: RecErr) -> PortError {
    PortError::Call(CallError::Fault(FaultReason::BadRecords(e)))
}

/// A batch or snapshot that does not fit the request buffer is core's own doing: a FAILED with core's words, no
/// plugin text and no facts.
fn too_big() -> PortError {
    PortError::Failed {
        code: F_LIMIT,
        text: "the request does not fit the export request buffer".into(),
        retry_after_s: None,
        backend_status: None,
        error: None,
    }
}

/// Core's own words for a content-path failure: the plugin's text never enters an engine record there (§8.5).
const CONTENT_FAILED: &str = "the content sink reported a failure";

/// The export port over one instance's proxy.
pub struct ExportAdapter<N: Needs> {
    proxy: Proxy,
    metrics: Option<std::sync::Arc<busbar_ports::metric::InstanceMetrics>>,
    needs: Arc<N>,
    errors: &'static ErrorBook,
    undeclared_warned: AtomicBool,
    described: Described,
    dest_count: u32,
    ceiling: Option<u32>,
    /// Row 21: the heads the instance stated at open (AUDIT_HEAD), empty when it states none.
    heads: Vec<AuditMark>,
}

impl<N: Needs> ExportAdapter<N> {
    /// Built by `open_export` after the image's describe was decoded and the `open` chain answered `opened`.
    /// Round 33: the optional last CUSTODY of the open answer is the instance's ceiling; a malformed one is FAULT
    /// BadRecords and the open fails. `dest_count` = the instance's bound D_DEST_PATH destinations; `errors` = the
    /// owning image's book (§11.2).
    pub fn open(
        proxy: Proxy,
        needs: Arc<N>,
        errors: &'static ErrorBook,
        described: Described,
        dest_count: u32,
        opened: &Answer<'_>,
    ) -> Result<Self, CallError> {
        let ceiling =
            decode_ceiling(opened).map_err(|e| CallError::Fault(FaultReason::BadRecords(e)))?;
        let heads = decode_audit_heads(opened, described.audit.is_some())
            .and_then(|heads| trusted_audit_heads(heads, dest_count))
            .map_err(|e| CallError::Fault(FaultReason::BadRecords(e)))?;
        // W5: D_AUDIT's bounds must fit the instance's request buffer, else no batch could ever be sent.
        if let Some(bounds) = described.audit {
            if !audit_fits(bounds, proxy.instance().max_out) {
                return Err(CallError::Fault(FaultReason::BadRecords(RecErr::Size)));
            }
        }
        Ok(Self {
            proxy,
            metrics: None,
            needs,
            errors,
            undeclared_warned: AtomicBool::new(false),
            described,
            dest_count,
            ceiling,
            heads,
        })
    }

    pub(crate) fn recording(
        mut self,
        metrics: Option<std::sync::Arc<busbar_ports::metric::InstanceMetrics>>,
    ) -> Self {
        self.metrics = metrics;
        self
    }
    pub fn proxy(&self) -> &Proxy {
        &self.proxy
    }

    /// The `PortError` of a REFUSED or FAILED answer. `content` = the answer is for STREAM_CONTENT `deliver` or a
    /// `confirm`: core keeps only the code and the facts, its own fixed text, and `error: None` (an ERROR record
    /// there is accepted and dropped, never FAULT; round 34, T13).
    fn failed(&self, a: &Answer<'_>, content: bool) -> PortError {
        let (code, raw) = a.fail().unwrap_or((0, ""));
        let (text, error): (Box<str>, _) = if content {
            (CONTENT_FAILED.into(), None)
        } else {
            let inst = self.proxy.instance();
            (
                fail_text(&inst.scrub, raw).into_owned().into_boxed_str(),
                self.errors.resolve(a.fail_error(), &self.undeclared_warned),
            )
        };
        if a.status == Status::REFUSED {
            PortError::Refused { code, text, error }
        } else {
            PortError::Failed {
                code,
                text,
                retry_after_s: a.fail_fact(fact::FACT_RETRY_AFTER_S),
                backend_status: a.fail_fact(fact::FACT_BACKEND_STATUS),
                error,
            }
        }
    }
}

impl<N: Needs> ExportPort for ExportAdapter<N> {
    fn streams(&self) -> u32 {
        self.described.streams
    }

    fn scopes(&self) -> &[ScopeInfo] {
        &self.described.scopes
    }

    fn recorder(&self) -> Option<RecorderNeeds> {
        self.described.recorder.as_ref().map(|r| RecorderNeeds {
            retention_s: r.retention_s,
            key_gauge_limit: r.key_gauge_limit,
        })
    }

    fn span_records(&self) -> bool {
        self.described.span_records
    }

    fn deliver<'a>(
        &'a self,
        cx: CallCx,
        stream: u32,
        delivery: u64,
        attempt: u32,
        lines: &'a [&'a [u8]],
    ) -> BoxFut<'a, Result<Delivered, PortError>> {
        Box::pin(async move {
            let inst = self.proxy.instance();
            let mut req = BufQueues::global().acquire(inst.max_out);
            encode_batch(&mut req, lines).map_err(|_| too_big())?;
            let caller = Caller {
                plugin: &inst.identity,
                kind: KindCode::Export,
                name: &inst.name,
                instance: inst.id,
                slot: inst.slot,
                chain: 0,
                deadline: cx.deadline,
                stack: cx.stack,
                out_of_process: false,
                mono_ns: cx.mono_ns,
                limits: inst.limits,
            };
            let mut drv = Driver::new(&*self.needs, caller);
            let owned = self
                .proxy
                .deliver(
                    &mut drv,
                    crate::call::at(&cx),
                    req,
                    stream,
                    delivery,
                    attempt,
                    u32::try_from(lines.len()).unwrap_or(u32::MAX),
                )
                .await
                .map_err(PortError::Call)?;
            let a = owned.answer();
            if !a.is_ok() {
                return Err(self.failed(&a, stream == STREAM_CONTENT));
            }
            let (accepted, append, custody) =
                decode_delivered(&a, self.described.confirm).map_err(bad_records)?;
            let result =
                delivered_from(accepted, append, custody, self.dest_count).map_err(bad_records)?;
            super::accepted(&a, self.metrics.as_deref(), result)
        })
    }

    fn audit_bounds(&self) -> Option<AuditBounds> {
        self.described.audit
    }

    fn audit_heads(&self) -> &[AuditMark] {
        &self.heads
    }

    fn audit<'a>(
        &'a self,
        cx: CallCx,
        batch: &'a AuditBatch<'a>,
    ) -> BoxFut<'a, Result<AuditAnswer, PortError>> {
        Box::pin(async move {
            let Some(bounds) = self.described.audit else {
                return Err(PortError::Call(CallError::NotDeclared));
            };
            if batch.continues().is_none() {
                return Err(audit_unsendable(
                    "the audit batch is not one contiguous run of positions",
                ));
            }
            let count = u32::try_from(batch.lines.len()).unwrap_or(u32::MAX);
            if count > bounds.max_lines || batch.bytes() > bounds.max_bytes {
                return Err(audit_unsendable(
                    "the audit batch exceeds the bounds the exporter stated",
                ));
            }
            let inst = self.proxy.instance();
            let mut req = BufQueues::global().acquire(inst.max_out);
            encode_audit_batch(&mut req, batch).map_err(|_| too_big())?;
            let caller = Caller {
                plugin: &inst.identity,
                kind: KindCode::Export,
                name: &inst.name,
                instance: inst.id,
                slot: inst.slot,
                chain: 0,
                deadline: cx.deadline,
                stack: cx.stack,
                out_of_process: false,
                mono_ns: cx.mono_ns,
                limits: inst.limits,
            };
            let mut drv = Driver::new(&*self.needs, caller);
            // `delivery` and `attempt` are 0 on STREAM_AUDIT: the batch is named by (node, first) and a retry is the
            // same bytes.
            let owned = self
                .proxy
                .deliver(
                    &mut drv,
                    crate::call::at(&cx),
                    req,
                    STREAM_AUDIT,
                    0,
                    0,
                    count,
                )
                .await
                .map_err(PortError::Call)?;
            let a = owned.answer();
            if !a.is_ok() {
                // Not durable: the caller keeps the batch. Only the code is kept; no plugin text reaches a record.
                let (code, _) = a.fail().unwrap_or((0, ""));
                let not = if a.status == Status::REFUSED {
                    NotDurable::Refused { code }
                } else {
                    NotDurable::Failed {
                        code,
                        retry_after_s: a.fail_fact(fact::FACT_RETRY_AFTER_S),
                    }
                };
                return Ok(AuditAnswer::NotDurable(not));
            }
            let reply = decode_audit_reply(&a).map_err(bad_records)?;
            let answer = audit_answer(batch, reply, self.dest_count).map_err(bad_records)?;
            super::accepted(&a, self.metrics.as_deref(), answer)
        })
    }

    fn custody_ceiling(&self) -> Option<u32> {
        self.ceiling
    }

    fn pending_capacity(&self) -> Option<u64> {
        self.described.pending_capacity
    }

    fn confirm(&self, cx: CallCx, delivery: u64) -> BoxFut<'_, Result<Custody, PortError>> {
        Box::pin(async move {
            let inst = self.proxy.instance();
            let req = BufQueues::global().acquire(inst.max_out);
            let caller = Caller {
                plugin: &inst.identity,
                kind: KindCode::Export,
                name: &inst.name,
                instance: inst.id,
                slot: inst.slot,
                chain: 0,
                deadline: cx.deadline,
                stack: cx.stack,
                out_of_process: false,
                mono_ns: cx.mono_ns,
                limits: inst.limits,
            };
            let mut drv = Driver::new(&*self.needs, caller);
            let owned = self
                .proxy
                .confirm(&mut drv, crate::call::at(&cx), req, delivery)
                .await
                .map_err(PortError::Call)?;
            let answer = owned.answer();
            if !answer.is_ok() {
                return Err(self.failed(&answer, true));
            }
            let custody = decode_confirmed(&answer).map_err(bad_records)?;
            super::accepted(
                &answer,
                self.metrics.as_deref(),
                Custody {
                    level: custody.level,
                    recheck_s: custody.recheck_s,
                },
            )
        })
    }

    fn render(
        &self,
        scope: u32,
        snapshot: &[FamilyIn<'_>],
        sink: &mut dyn FnMut(&str, &[u8]),
    ) -> Result<(), PortError> {
        let inst = self.proxy.instance();
        sync_bufs(inst.max_out, |args, out| {
            encode_snapshot(args, snapshot).map_err(|_| too_big())?;
            let a = self
                .proxy
                .render(out, Mono::NONE, scope, args.bytes())
                .map_err(PortError::Call)?;
            if !a.is_ok() {
                return Err(self.failed(&a, false));
            }
            let (content_type, body) = rendered(a.records()).map_err(bad_records)?;
            super::accepted(&a, self.metrics.as_deref(), ())?;
            sink(content_type, body);
            Ok(())
        })
    }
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
            generic::METRIC => {}
            other => return Err(RecErr::Unknown(other)),
        }
    }
    match (content_type, body) {
        (Some(content_type), Some(body)) => Ok((content_type, body)),
        _ => Err(RecErr::Truncated),
    }
}
