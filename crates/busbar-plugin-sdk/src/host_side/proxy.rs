// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Shared execution path for kind proxies and session handles over `busbar-ffi`'s `Instance` / `Session`.
//!
//! Refuses quarantined instances, runs entries under the watchdog word, and routes faults and malformed
//! answers to the fault sink. Handles are `Send` + `!Sync` so concurrent calls on one session are prevented statically.

use crate::ffi::Kind;
use crate::ffi::host::{OutLease, Session};

use crate::fail::{CallError, FaultReason};
use crate::host_side::answer::{Answer, DeferredAnswer, OwnedAnswer};
use crate::host_side::driver::{Driver, First, Instance, report_fault, step};
use crate::host_side::needs::Needs;
use crate::host_side::out_bufs::HostOut;
use crate::types::Status;

/// Watchdog entry index for a kind method (`M_*` bit position).
pub(crate) const fn entry(method_bit: u64) -> u8 {
    method_bit.trailing_zeros() as u8
}

fn run_sync(
    inst: &Instance,
    entry: u8,
    buf: &mut HostOut,
    call: impl FnOnce(&mut OutLease) -> Status,
) -> Result<Status, CallError> {
    if !inst.is_live() {
        return Err(CallError::Quarantined);
    }
    // None: busbar-ffi's ACTIVE stack is full, a host fault and not the plugin's (no sink, no quarantine).
    step(inst.slot, entry, None, buf, call).ok_or(CallError::Fault(FaultReason::BadInstance))
}

/// One sync entry: `call` runs on `buf` (lent to the plugin for it) under the watchdog word of the instance's
/// slot. The answer borrows `buf`.
pub(crate) fn sync<'o>(
    inst: &Instance,
    entry: u8,
    buf: &'o mut HostOut,
    call: impl FnOnce(&mut OutLease) -> Status,
) -> Result<Answer<'o>, CallError> {
    let status = run_sync(inst, entry, buf, call)?;
    Answer::parse(status, buf.bytes()).map_err(|reason| report_fault(inst.slot, false, reason))
}

/// Deferred-envelope counterpart of [`sync`]: skips the generic OK record walk so the kind decoder
/// can validate and deliver in one pass (`Answer::deferred`).
pub(crate) fn sync_deferred<'o>(
    inst: &Instance,
    entry: u8,
    buf: &'o mut HostOut,
    call: impl FnOnce(&mut OutLease) -> Status,
) -> Result<DeferredAnswer<'o>, CallError> {
    let status = run_sync(inst, entry, buf, call)?;
    Answer::deferred(status, buf.bytes()).map_err(|reason| report_fault(inst.slot, false, reason))
}

/// The fixed-storage counterpart of `sync`. Exactly one callback; no buffer-queue acquisition, growth or replay.
/// The caller has already admitted and charged the input and the complete output backing.
pub(crate) fn sync_fixed<'o>(
    inst: &Instance,
    entry: u8,
    buf: &'o mut [u8],
    call: impl for<'loan> FnOnce(&mut OutLease<'loan>) -> Status,
) -> Result<(Answer<'o>, usize), CallError> {
    if !inst.is_live() {
        return Err(CallError::Quarantined);
    }
    let cap = buf.len().min(inst.max_out);
    let buf = &mut buf[..cap];
    let (status, len) = crate::host_side::driver::step_fixed(inst.slot, entry, buf, |lease| {
        let status = call(lease);
        (status, lease.len())
    })
    .ok_or(CallError::Fault(FaultReason::BadInstance))?;
    let bytes = buf
        .get(..len)
        .ok_or_else(|| report_fault(inst.slot, false, FaultReason::BadInstance))?;
    Answer::parse(status, bytes)
        .map(|answer| (answer, len))
        .map_err(|reason| report_fault(inst.slot, false, reason))
}

fn run_opener<K: Kind>(
    inst: &Instance,
    entry: u8,
    buf: &mut HostOut,
    call: impl FnOnce(&mut OutLease) -> (Status, Option<Session<K>>),
) -> Result<(Status, Option<Session<K>>), CallError> {
    if !inst.is_live() {
        return Err(CallError::Quarantined);
    }
    step(inst.slot, entry, None, buf, call).ok_or(CallError::Fault(FaultReason::BadInstance))
}

/// One session opener: the handle exists if and only if the answer is OK with a leading session TOKEN (which
/// busbar-ffi's `open_sessionN` consumed). REFUSED and FAILED are `(None, answer)`.
pub(crate) fn opener<'o, K: Kind>(
    inst: &Instance,
    entry: u8,
    buf: &'o mut HostOut,
    call: impl FnOnce(&mut OutLease) -> (Status, Option<Session<K>>),
) -> Result<(Option<Session<K>>, Answer<'o>), CallError> {
    let (status, session) = run_opener(inst, entry, buf, call)?;
    // On Err, `session` drops here: busbar-ffi cancels the token the plugin minted.
    Answer::parse_opener(status, buf.bytes())
        .map(|answer| (session, answer))
        .map_err(|reason| report_fault(inst.slot, false, reason))
}

/// Deferred-envelope counterpart of [`opener`]: skips the generic OK record walk (`Answer::deferred_opener`).
pub(crate) fn opener_deferred<'o, K: Kind>(
    inst: &Instance,
    entry: u8,
    buf: &'o mut HostOut,
    call: impl FnOnce(&mut OutLease) -> (Status, Option<Session<K>>),
) -> Result<(Option<Session<K>>, DeferredAnswer<'o>), CallError> {
    let (status, session) = run_opener(inst, entry, buf, call)?;
    Answer::deferred_opener(status, buf.bytes())
        .map(|answer| (session, answer))
        .map_err(|reason| report_fault(inst.slot, false, reason))
}

/// Runs an async chain step loop starting with `start` on `req`, returning an owned answer.
pub(crate) async fn chain<'a, 'i, K, N, F>(
    inst: &'a Instance,
    drv: &'a mut Driver<'a, N>,
    entry: u8,
    req: HostOut,
    start: F,
) -> Result<OwnedAnswer, CallError>
where
    K: Kind,
    N: Needs,
    F: FnOnce(&mut HostOut, &mut OutLease) -> First<'i, K> + Send,
{
    if !inst.is_live() {
        return Err(CallError::Quarantined);
    }
    drv.run::<K, F>(entry, inst.max_out, req, start)
        .await
        .map(|finished| finished.answer)
}

/// Moves `req`'s pooled block into `ChainBufs` (zero copy); `busbar-ffi` zeroes and returns the block when the token retires.
pub fn staged(req: &mut HostOut) -> (crate::ffi::host::ChainBufs, usize) {
    let mut bufs = crate::ffi::host::ChainBufs::new();
    let at = match req.take_block() {
        Some((block, len)) => bufs.lend_block(block, len, crate::host_side::out_bufs::give_back),
        None => bufs.push(Vec::new()),
    };
    (bufs, at)
}

/// Monotonic timestamp (`Call::mono_ns`) passed into each call, or 0 inside a `Pure` selection.
pub(crate) fn now() -> u64 {
    if crate::host_side::entry::pure() {
        return 0;
    }
    crate::host_side::host_vt::vt::mono()
}
