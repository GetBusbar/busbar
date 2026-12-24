// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Export adapter implementing `ExportPort` over a native export plugin `Proxy`.

use core::sync::atomic::AtomicBool;
use std::sync::Arc;

use crate::call::kinds::export::Proxy;
use crate::call::Mono;
use busbar_contract::export_stream::ExportStream;
use busbar_plugin_sdk::fail::{fact, failed::F_LIMIT, CallError, FaultReason};
use busbar_plugin_sdk::host_side::answer::Answer;
use busbar_plugin_sdk::host_side::caller::{BoxFut, Caller};
use busbar_plugin_sdk::host_side::codec::export::{decode_describe_items, rendered, DescribeItems};
use busbar_plugin_sdk::host_side::driver::Driver;
use busbar_plugin_sdk::host_side::needs::Needs;
use busbar_plugin_sdk::host_side::out_bufs::{sync_bufs, BufQueues};
use busbar_plugin_sdk::host_side::scrub::fail_text;
use busbar_plugin_sdk::kinds::export::export::{
    CustodyRec, CUSTODY_ACCEPTED, FB_SPAN_RECORDS, M_CONFIRM, RETIRED_STREAMS, STREAM_AUDIT,
    STREAM_CONTENT, STREAM_COSTS, STREAM_COUNT, STREAM_EVENTS, STREAM_IDENTITY, STREAM_LOGS,
    STREAM_METRICS, STREAM_ROUTING, STREAM_TRACES,
};
use busbar_plugin_sdk::records::{RecErr, Records};
use busbar_plugin_sdk::types::{KindCode, Status};

use crate::instance::ErrorBook;
pub use busbar_plugin_sdk::host_side::codec::export::audit_fits;
use busbar_ports::codec::export::{
    decode_audit_bounds, decode_audit_heads, decode_audit_reply, decode_ceiling, decode_confirmed,
    decode_delivered, decode_delivery, encode_audit_batch, encode_batch, encode_snapshot,
    AuditReply,
};
use busbar_ports::export::{
    AuditAnswer, AuditBatch, AuditBounds, AuditError, AuditMark, Custody, Delivered, ExportPort,
    FamilyIn, NotDurable, RecorderNeeds, ScopeInfo, Unsendable, PRODUCER_SCOPES,
};
use busbar_ports::{CallCx, PortError};

// Pin live ABI `STREAM_*` numbers to `ExportStream` so renumbering fails at compile time.
const _: () = {
    assert!(STREAM_METRICS == ExportStream::Metrics as u32);
    assert!(STREAM_LOGS == ExportStream::Logs as u32);
    assert!(STREAM_TRACES == ExportStream::Traces as u32);
    assert!(STREAM_COSTS == ExportStream::Costs as u32);
    assert!(STREAM_ROUTING == ExportStream::Rulings as u32);
    assert!(STREAM_EVENTS == ExportStream::Events as u32);
    assert!(STREAM_IDENTITY == ExportStream::Identity as u32);
    assert!(STREAM_CONTENT == ExportStream::Content as u32);
    // Every id below STREAM_COUNT is a live stream or a retired one, never both.
    assert!(ExportStream::ALL.len() + RETIRED_STREAMS.len() == STREAM_COUNT as usize);
};

/// Export-specific metadata decoded and validated from a plugin's describe answer.
pub struct Described {
    /// Bitmask of declared `STREAM_*` ids (`1 << id`).
    pub streams: u32,
    pub scopes: Vec<ScopeInfo>,
    pub recorder: Option<RecorderNeeds>,
    pub span_records: bool,
    pub confirm: bool,
    pub pending_capacity: Option<u64>,
    pub audit: Option<AuditBounds>,
}

/// Decode and validate export-specific describe items.
pub fn decode_describe(
    describe: Records<'_>,
    methods: u64,
    facts: u64,
) -> Result<Described, RecErr> {
    let DescribeItems {
        streams,
        scopes,
        scopes_path,
        recorder,
    } = decode_describe_items(describe, methods)?;
    let mut scopes: Vec<ScopeInfo> = scopes
        .into_iter()
        .map(|(scope, path)| ScopeInfo { scope, path })
        .collect();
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
        recorder: recorder.map(|r| RecorderNeeds {
            retention_s: r.retention_s,
            key_gauge_limit: r.key_gauge_limit,
        }),
        span_records,
        confirm: methods & M_CONFIRM != 0,
        pending_capacity,
        audit,
    })
}

/// Convert a decoded `deliver` answer into [`Delivered`], bounds-checking any `APPEND` handle (`1..=dest_count`).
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

/// Validate an audit `deliver` answer against `batch`: `AUDIT_ACK` must match `(node, last, last_hash)`,
/// and `AUDIT_GAP` must point strictly behind `batch`'s predecessor (preventing position skips).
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
            if head == expected {
                return Ok(AuditAnswer::Durable);
            }
            // Require gap strictly behind predecessor so a plugin cannot force core to skip positions.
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

/// Validate open-time `AUDIT_HEAD` records; file sinks (`dest_count > 0`) must not state heads
/// because core reads the head directly from the file.
pub fn trusted_audit_heads(
    heads: Vec<AuditMark>,
    dest_count: u32,
) -> Result<Vec<AuditMark>, RecErr> {
    if dest_count > 0 && !heads.is_empty() {
        return Err(RecErr::Size);
    }
    Ok(heads)
}

/// Verify `batch` satisfies `bounds` before sending; returns [`AuditError::Unsendable`] if not.
pub fn audit_sendable(batch: &AuditBatch<'_>, bounds: AuditBounds) -> Result<(), AuditError> {
    if batch.continues().is_none() {
        return Err(AuditError::Unsendable(Unsendable::NotContiguous));
    }
    let count = u32::try_from(batch.lines.len()).unwrap_or(u32::MAX);
    if count > bounds.max_lines || batch.bytes() > bounds.max_bytes {
        return Err(AuditError::Unsendable(Unsendable::PastBounds));
    }
    Ok(())
}

fn bad_records(e: RecErr) -> PortError {
    PortError::Call(CallError::Fault(FaultReason::BadRecords(e)))
}

fn too_big() -> PortError {
    PortError::Failed {
        code: F_LIMIT,
        text: "the request does not fit the export request buffer".into(),
        retry_after_s: None,
        backend_status: None,
        error: None,
    }
}

/// Fixed message for content-path failures so untrusted plugin text never enters engine records.
const CONTENT_FAILED: &str = "the content sink reported a failure";

/// [`ExportPort`] implementation over a native export plugin proxy.
pub struct ExportAdapter<N: Needs> {
    proxy: Proxy,
    metrics: Option<std::sync::Arc<busbar_ports::metric::InstanceMetrics>>,
    ledger: Option<std::sync::Arc<busbar_ports::ledger::InstanceLedger>>,
    needs: Arc<N>,
    errors: &'static ErrorBook,
    undeclared_warned: AtomicBool,
    described: Described,
    dest_count: u32,
    ceiling: Option<u32>,
    heads: Vec<AuditMark>,
}

impl<N: Needs> ExportAdapter<N> {
    /// Construct an [`ExportAdapter`] from decoded describe metadata and the `open` answer.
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
        if let Some(bounds) = described.audit {
            if !audit_fits(bounds, proxy.instance().max_out) {
                return Err(CallError::Fault(FaultReason::BadRecords(RecErr::Size)));
            }
        }
        Ok(Self {
            proxy,
            metrics: None,
            ledger: None,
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

    pub(crate) fn ledgering(
        mut self,
        ledger: Option<std::sync::Arc<busbar_ports::ledger::InstanceLedger>>,
    ) -> Self {
        self.ledger = ledger;
        self
    }

    fn sinks(&self, key: busbar_ports::ledger::LedgerKey) -> super::Sinks<'_> {
        super::Sinks {
            metrics: self.metrics.as_deref(),
            ledger: self.ledger.as_deref(),
            key,
        }
    }
    pub fn proxy(&self) -> &Proxy {
        &self.proxy
    }

    /// Judge a parsed answer: `decode` an OK one and keep what it recorded, or report its failure. A
    /// malformed answer is charged to the instance.
    fn judged<'o, T>(
        &self,
        a: &Answer<'o>,
        content: bool,
        key: busbar_ports::ledger::LedgerKey,
        decode: impl FnOnce(&Answer<'o>) -> Result<T, RecErr>,
    ) -> Result<T, PortError> {
        let judged = if a.is_ok() {
            decode(a)
                .map_err(bad_records)
                .and_then(|value| super::accepted(a, self.sinks(key), value))
        } else {
            Err(self.failed(a, content))
        };
        judged.map_err(|e| super::charged(self.proxy.instance(), e))
    }

    /// Build `PortError` from a `REFUSED`/`FAILED` answer; content-stream errors drop plugin text.
    fn failed(&self, a: &Answer<'_>, content: bool) -> PortError {
        let Some((code, raw)) = a.fail() else {
            return PortError::Call(CallError::Fault(FaultReason::MissingFail));
        };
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
            let content = stream == STREAM_CONTENT;
            self.judged(&owned.answer(), content, cx.ledger, |a| {
                let (accepted, append, custody) = decode_delivered(a, self.described.confirm)?;
                delivered_from(accepted, append, custody, self.dest_count)
            })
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
    ) -> BoxFut<'a, Result<AuditAnswer, AuditError>> {
        Box::pin(async move {
            let Some(bounds) = self.described.audit else {
                return Err(AuditError::Port(PortError::Call(CallError::NotDeclared)));
            };
            audit_sendable(batch, bounds)?;
            let count = u32::try_from(batch.lines.len()).unwrap_or(u32::MAX);
            let inst = self.proxy.instance();
            let mut req = BufQueues::global().acquire(inst.max_out);
            encode_audit_batch(&mut req, batch)
                .map_err(|_| AuditError::Unsendable(Unsendable::TooBig))?;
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
                    STREAM_AUDIT,
                    0,
                    0,
                    count,
                )
                .await
                .map_err(|e| AuditError::Port(PortError::Call(e)))?;
            let a = owned.answer();
            if !a.is_ok() {
                // Not durable: the caller keeps the batch. Only the code is kept; no plugin text reaches a record.
                let Some((code, _)) = a.fail() else {
                    return Err(AuditError::Port(PortError::Call(
                        inst.charge(FaultReason::MissingFail),
                    )));
                };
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
            self.judged(&a, false, cx.ledger, |a| {
                audit_answer(batch, decode_audit_reply(a)?, self.dest_count)
            })
            .map_err(AuditError::Port)
        })
    }

    fn custody_ceiling(&self) -> Option<u32> {
        self.ceiling
    }

    fn pending_capacity(&self) -> Option<u64> {
        self.described.pending_capacity
    }

    fn declared_code(&self, number: u16) -> Option<busbar_ports::PluginCode> {
        self.errors.declared(number)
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
            self.judged(&owned.answer(), true, cx.ledger, |a| {
                let custody = decode_confirmed(a)?;
                Ok(Custody {
                    level: custody.level,
                    recheck_s: custody.recheck_s,
                })
            })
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
            // A render is made for no request (an exposition scrape): its rows are unattributed.
            let key = busbar_ports::ledger::LedgerKey::NONE;
            let (content_type, body) = self.judged(&a, false, key, |a| rendered(a.records()))?;
            sink(content_type, body);
            Ok(())
        })
    }
}
