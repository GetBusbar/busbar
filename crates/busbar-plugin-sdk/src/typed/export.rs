// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE EXPORT KIND, typed: a sink takes what core hands it (a batch of lines to deliver, a metric snapshot to render)
//! and says how far it got. Core owns retry, ordering, spooling and custody bookkeeping.

use super::{Ctx, Fail, Plugin};

/// An export sink.
pub trait Export: Plugin {
    /// It delivers batches (`deliver`).
    const DELIVERS: bool = false;
    /// It renders snapshots (`render`).
    const RENDERS: bool = false;
    /// It confirms custody of earlier deliveries (`confirm`).
    const CONFIRMS: bool = false;
    /// Its trace lines are span records.
    const SPAN_RECORDS: bool = false;

    /// Deliver one batch; the batch is read in place through `batch.read(..)`, between awaits. Write how many
    /// lines were taken (and an APPEND for core to perform) into `out`. Default: unsupported.
    fn deliver(
        &self,
        cx: Ctx<'static>,
        delivery: Delivery,
        batch: Batch,
        out: &mut Receipt,
    ) -> impl Future<Output = Result<(), Fail>> + Send {
        let _ = (cx, delivery, batch, out);
        async { Err(Fail::unsupported()) }
    }

    /// Render `snapshot` for `scope` into `out`. Default: unsupported.
    fn render(
        &self,
        cx: Ctx<'_>,
        scope: Scope,
        snapshot: Snapshot<'_>,
        out: &mut Body<'_, '_>,
    ) -> Result<(), Fail> {
        let _ = (cx, scope, snapshot, out);
        Err(Fail::unsupported())
    }

    /// The custody delivery `delivery` reached. Default: unsupported.
    fn confirm(
        &self,
        cx: Ctx<'static>,
        delivery: u64,
    ) -> impl Future<Output = Result<Confirmed, Fail>> + Send {
        let _ = (cx, delivery);
        async { Err(Fail::unsupported()) }
    }
}

/// What a deliver is: its stream, its delivery id and attempt.
#[derive(Clone, Copy, Debug)]
pub struct Delivery {
    pub stream: Stream,
    /// The id core keeps for this line set across attempts.
    pub id: u64,
    pub attempt: u32,
}

/// What `confirm` answers: the custody reached, and when core should ask again (0: never).
#[derive(Clone, Copy, Debug)]
pub struct Confirmed {
    pub custody: Custody,
    pub recheck_s: u32,
}

/// The batch, the line reader, the receipt and body sinks, the snapshot reader, the streams and scopes, custody
/// levels, and the kind's describe and settled items.
pub use super::export_adapter::{
    BadLine, Batch, Body, Custody, ExportDescribe, ExportSettled, Family, FamilyKind, FamilyPart,
    Label, Lines, Malformed, Receipt, Role, Sample, Scope, Snapshot, Stream,
};
