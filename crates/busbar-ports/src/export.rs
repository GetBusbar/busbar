// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The export port (IF §11.3, round 33 §49); `adapters::export::ExportAdapter` is its one implementation.

use busbar_plugin_sdk::host_side::caller::BoxFut;

use crate::{CallCx, PortError};

pub use busbar_plugin_sdk::host_side::codec::export::{
    AuditBatch, AuditBounds, AuditMark, FamilyIn, SampleIn,
};

pub struct ScopeInfo {
    pub scope: u32,
    pub path: Box<str>,
}

/// A pull scope a metric producer declares: the id core hands `render` and the path core serves it at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PullScope {
    pub scope: u32,
    pub path: &'static str,
}

/// The pull scopes core's metric producers declare, in scope order: the recorder's general registry and the
/// families the configured hooks report (IF §12.17). An export image stating D_SCOPES_PATH is handed exactly
/// these at open and serves them; it names no scope of its own.
pub const PRODUCER_SCOPES: &[PullScope] = &[
    PullScope {
        scope: busbar_plugin_sdk::export::SCOPE_METRICS,
        path: "/metrics",
    },
    PullScope {
        scope: busbar_plugin_sdk::export::SCOPE_HOOKS,
        path: "/metrics/hooks",
    },
];

pub struct RecorderNeeds {
    pub retention_s: u64,
    pub key_gauge_limit: u64,
}

/// Round 7. `Acked` = ACK only. `Append` = APPEND then ACK: `dest` is the instance-local handle (checked
/// against the instance's bindings by the adapter: out of range => FAULT BadRecords), `bytes` None = the batch.
/// Round 33: `Acked.custody` = the CUSTODY answered for the prefix (absent = ACCEPTED, `recheck_s` 0). `Append`
/// carries none: a file sink's custody is ACCEPTED, decided by core (§8.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Custody {
    pub level: u32,
    pub recheck_s: u32,
}

#[derive(Debug)]
pub enum Delivered {
    Acked {
        accepted: u64,
        custody: Custody,
    },
    Append {
        dest: u32,
        bytes: Option<Vec<u8>>,
        accepted: u64,
    },
}

/// Row 21. What the exporter answered for one audit batch. Only `Durable` (and `Append` once core's disk lane has
/// synced it) frees the batch; every other answer, and every `Err` of [`ExportPort::audit`], leaves it with the
/// caller: never dropped, never diverted. It resends the same bytes, except after [`AuditError::Unsendable`]
/// (core built it wrong: rebuilt or split, the same lines and positions, never reissued).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditAnswer {
    /// AUDIT_ACK repeating (node, last, last_hash): the sink holds the batch durably.
    Durable,
    /// APPEND{dest} then a matching AUDIT_ACK (a file sink): core appends the lines verbatim to the bound
    /// destination and syncs file and directory; durable only once that returns.
    Append { dest: u32 },
    /// AUDIT_GAP: the batch does not continue what the sink holds; this is its head.
    Gap(AuditMark),
    /// Not durable now; the batch stays with the caller.
    NotDurable(NotDurable),
}

/// Row 21. Why an audit batch is not durable. No plugin text: only the code (bounded) reaches a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotDurable {
    /// The sink answered AUDIT_NOT_DURABLE.
    Stated,
    /// A REFUSED status, its code.
    Refused { code: u32 },
    /// A FAILED status, its code and its retry hint.
    Failed {
        code: u32,
        retry_after_s: Option<u64>,
    },
}

/// Row 21 (W8). Why [`ExportPort::audit`] has no answer for a batch.
#[derive(Debug)]
pub enum AuditError {
    /// Core built the batch wrong; nothing was sent. Never resent as it is: the caller rebuilds or splits it.
    Unsendable(Unsendable),
    /// The call did not answer (the instance failed, faulted or is gone): not durable, the caller keeps the batch
    /// and resends the same bytes.
    Port(PortError),
}

/// Row 21 (W8). How core built an audit batch wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unsendable {
    /// The positions are not `first >= 1`, contiguous and one per line.
    NotContiguous,
    /// More lines or line bytes than the exporter's D_AUDIT bounds.
    PastBounds,
    /// The framed batch does not fit the instance's request buffer.
    TooBig,
}

impl AuditError {
    /// Whether the caller may resend the same bytes.
    pub fn resend(&self) -> bool {
        matches!(self, AuditError::Port(_))
    }
}

pub trait ExportPort: Send + Sync + 'static {
    fn streams(&self) -> u32;
    /// D_SCOPE items: core mounts each path on its own listener and serves `render(scope)` there. Round 12: a
    /// path another instance already claims on the same listener refuses the config at load (§12.26).
    fn scopes(&self) -> &[ScopeInfo];
    /// D_RECORDER, clamped by core; the kernel's recorder keeps at least this for this instance.
    fn recorder(&self) -> Option<RecorderNeeds>;
    /// Round 29: the image declared FB_SPAN_RECORDS (§8.5). K8's traces pump adds the `span` member only for these.
    fn span_records(&self) -> bool;
    /// Round 7: returns what the plugin answered; for `Append` the kernel's export pump then calls
    /// `DiskSink::append` (§12.21) with the instance's bound destination and either `bytes` or, when None, the
    /// batch it delivered (no copy). Round 33: `delivery` and `attempt` are the pump's (minted and counted per
    /// §8.5), passed through unchanged.
    fn deliver<'a>(
        &'a self,
        cx: CallCx,
        stream: u32,
        delivery: u64,
        attempt: u32,
        lines: &'a [&'a [u8]],
    ) -> BoxFut<'a, Result<Delivered, PortError>>;
    /// Round 33: the custody ceiling the instance stated in its `open` answer (§8.5), None if it stated none.
    /// Read by K8C's admin instance view in 1.6.0 and by the 1.6.x config-load check.
    fn custody_ceiling(&self) -> Option<u32>;
    /// Pending custody capacity declared in D_DELIVERY; None means no confirm method.
    fn pending_capacity(&self) -> Option<u64>;
    /// The instance's plugin-declared code for a number core raises on its behalf (the disk lane's faults,
    /// IF 12.21); None when the image did not declare that number (core then reports the fault without a code).
    fn declared_code(&self, _number: u16) -> Option<crate::PluginCode> {
        None
    }
    /// Re-check custody without resending bytes. NONE asks core to reoffer the held prefix.
    fn confirm(&self, cx: CallCx, delivery: u64) -> BoxFut<'_, Result<Custody, PortError>>;
    /// Writes CONTENT_TYPE and BODY through `sink` while the answer buffer is live (no copy into a Vec).
    fn render(
        &self,
        scope: u32,
        snapshot: &[FamilyIn<'_>],
        sink: &mut dyn FnMut(&str, &[u8]),
    ) -> Result<(), PortError>;
    /// Row 21: Some = the image stated D_AUDIT (it carries the audit stream and may be named in `audit.to`), with
    /// its batch bounds. None = it can never hold the audit record.
    fn audit_bounds(&self) -> Option<AuditBounds> {
        None
    }
    /// Row 21: the heads the instance stated at open (AUDIT_HEAD), one per node, in the order stated.
    fn audit_heads(&self) -> &[AuditMark] {
        &[]
    }
    /// Row 21: hand one audit batch (one in flight per node: the caller sends the node's next batch only after
    /// this one is durable). W8: `Err` is not durable either, and says what the caller does: `Port` = keep the
    /// batch and resend the same bytes; `Unsendable` = core built it wrong, nothing was sent, rebuild or split it
    /// (never resend it as it is: it would fail the same way for ever). [`AuditError::resend`] tells them apart.
    fn audit<'a>(
        &'a self,
        cx: CallCx,
        batch: &'a AuditBatch<'a>,
    ) -> BoxFut<'a, Result<AuditAnswer, AuditError>> {
        let _ = (cx, batch);
        Box::pin(async {
            Err(AuditError::Port(PortError::Call(
                busbar_plugin_sdk::fail::CallError::NotDeclared,
            )))
        })
    }
}
