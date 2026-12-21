// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Host-side export port.

use busbar_plugin_sdk::host_side::caller::BoxFut;

use crate::{CallCx, PortError};

pub use busbar_plugin_sdk::host_side::codec::export::{
    AuditBatch, AuditBounds, AuditMark, FamilyIn, SampleIn,
};

pub struct ScopeInfo {
    pub scope: u32,
    pub path: Box<str>,
}

/// Pull-metric scope exposed by core's metric producers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PullScope {
    pub scope: u32,
    pub path: &'static str,
}

/// Pull scopes declared by core's metric producers, passed to `D_SCOPES_PATH` exporters at open.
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

/// Delivery custody level and recheck interval reported for `Delivered::Acked`.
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

/// Exporter outcome for one audit batch. Only `Durable` (or `Append` after disk sync) frees
/// the batch; every other outcome or error leaves it with the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditAnswer {
    /// Batch persisted durably by the sink.
    Durable,
    /// File sink: core appends verbatim to `dest` and fsyncs file and directory before marking durable.
    Append { dest: u32 },
    /// Batch does not continue the sink's current head.
    Gap(AuditMark),
    /// Not durable now; batch stays with the caller.
    NotDurable(NotDurable),
}

/// Reason an audit batch is not durable (bounded codes only, no plugin text).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotDurable {
    /// Sink answered `AUDIT_NOT_DURABLE`.
    Stated,
    /// Sink refused with `code`.
    Refused { code: u32 },
    /// Sink failed with `code` and optional retry hint.
    Failed {
        code: u32,
        retry_after_s: Option<u64>,
    },
}

/// Failure from [`ExportPort::audit`]; callers resend identical bytes only when [`Self::resend`] is true.
#[derive(Debug)]
pub enum AuditError {
    /// Core constructed an invalid batch; nothing was sent and it must be rebuilt or split.
    Unsendable(Unsendable),
    /// Transport/instance failure; batch is not durable and may be resent unchanged.
    Port(PortError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unsendable {
    NotContiguous,
    PastBounds,
    TooBig,
}

impl AuditError {
    pub fn resend(&self) -> bool {
        matches!(self, AuditError::Port(_))
    }
}

pub trait ExportPort: Send + Sync + 'static {
    fn streams(&self) -> u32;
    fn scopes(&self) -> &[ScopeInfo];
    fn recorder(&self) -> Option<RecorderNeeds>;
    fn span_records(&self) -> bool;
    /// Delivers `lines` to the exporter; `Delivered::Append` delegates disk write to `DiskSink::append`.
    fn deliver<'a>(
        &'a self,
        cx: CallCx,
        stream: u32,
        delivery: u64,
        attempt: u32,
        lines: &'a [&'a [u8]],
    ) -> BoxFut<'a, Result<Delivered, PortError>>;
    fn custody_ceiling(&self) -> Option<u32>;
    /// Pending custody capacity declared in `D_DELIVERY`; `None` means no confirm method.
    fn pending_capacity(&self) -> Option<u64>;
    fn declared_code(&self, _number: u16) -> Option<crate::PluginCode> {
        None
    }
    /// Re-checks custody without resending bytes; `NONE` asks core to reoffer the held prefix.
    fn confirm(&self, cx: CallCx, delivery: u64) -> BoxFut<'_, Result<Custody, PortError>>;
    /// Writes `CONTENT_TYPE` and `BODY` directly from the live answer buffer into `sink`.
    fn render(
        &self,
        scope: u32,
        snapshot: &[FamilyIn<'_>],
        sink: &mut dyn FnMut(&str, &[u8]),
    ) -> Result<(), PortError>;
    /// `D_AUDIT` batch bounds if the exporter can carry the audit stream; `None` otherwise.
    fn audit_bounds(&self) -> Option<AuditBounds> {
        None
    }
    fn audit_heads(&self) -> &[AuditMark] {
        &[]
    }
    /// Delivers one audit batch (one in flight per node); see [`AuditError::resend`] on error.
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
