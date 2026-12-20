// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The shared halves of the kind proxies and session handles (IF §10.4; W1-A4b).
//!
//! Each kind module's `Proxy` (and, for plane and transport, `SessionHandle`) is a thin typed face over
//! busbar-ffi's `Instance<K>` / `Session<K>`, which own the raw entries (UNSAFE-MIN r3.1). What is common to
//! every method lives here, once: refuse a quarantined instance, run the entry under the watchdog word on the
//! caller's buffer, and turn the terminal status into a validated answer (a FAULT, or a broken answer, is
//! reported to the fault sink, which quarantines the instance, and is `Err(CallError::Fault)`).
//!
//! No function here takes or returns a raw `Token`: chain tokens stay in busbar-ffi's `Chain`, session tokens in
//! its `Session`, and the handles built over them are `Send` and not `Sync`, so two entries on one token need
//! two `&mut` borrows, which the borrow checker refuses (I6).

use crate::ffi::Kind;
use crate::ffi::host::{OutLease, Session};

use crate::fail::{CallError, FaultReason};
use crate::host_side::answer::{Answer, DeferredAnswer, OwnedAnswer};
use crate::host_side::driver::{Driver, First, Instance, report_fault, step};
use crate::host_side::needs::Needs;
use crate::host_side::out_bufs::HostOut;
use crate::types::Status;

/// The watchdog's entry index of a kind method: its `M_*` bit number (IF §10.6).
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

/// One async entry: the step loop (§10.5) with `start` making the first step, on `req`. The answer is owned.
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

/// A chain's argument buffers: `req`'s pooled block lent as buffer 0, its written bytes as the argument, and the
/// index to build the raw argument from. busbar-ffi keeps the block until the token retires, then zeroes those
/// bytes (I11) and gives the block back to the queues (`out_bufs::give_back`): no copy and no allocation (IF §0 I5: an
/// async chain's request buffer is the pooled one). `req` is empty after.
pub fn staged(req: &mut HostOut) -> (crate::ffi::host::ChainBufs, usize) {
    let mut bufs = crate::ffi::host::ChainBufs::new();
    let at = match req.take_block() {
        Some((block, len)) => bufs.lend_block(block, len, crate::host_side::out_bufs::give_back),
        None => bufs.push(Vec::new()),
    };
    (bufs, at)
}

/// The clock reading a proxy hands in with a call (`Call::mono_ns`): the engine's monotonic clock, read
/// once here per crossing, in place of the call back every time-aware plugin made (core 2.0). 0 inside a
/// pure selection (no host service authority), which a plugin reads as "not given".
pub(crate) fn now() -> u64 {
    if crate::host_side::entry::pure() {
        return 0;
    }
    crate::host_side::host_vt::vt::mono()
}
