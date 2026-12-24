// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Single plugin table invocation choke point across all five boundary shims:
//! [`plain`], [`opens`], [`on`], [`ends`], and [`chain`].
//!
//! Every crossing checks quarantine/probe gating, enters the watchdog/arena guard, notifies the
//! crossing recorder, invokes the table entry, and validates the answer envelope.

pub mod ffi;
pub mod kinds;
pub mod layout;
pub mod record;

use std::sync::Arc;

use busbar_plugin_sdk::fail::{CallError, FaultReason};
use busbar_plugin_sdk::host_side::answer::{Answer, DeferredAnswer, OwnedAnswer};
use busbar_plugin_sdk::host_side::driver::{Driver, Instance};
use busbar_plugin_sdk::host_side::needs::Needs;
use busbar_plugin_sdk::host_side::out_bufs::HostOut;
use busbar_plugin_sdk::types::{Bytes, Pair, Status};

pub use ffi::{Call, Kind, Live, LiveSession};

/// Monotonic nanosecond clock reading passed in `Call::mono_ns` (`NONE` = 0 means omitted).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Mono(pub u64);

impl Mono {
    pub const NONE: Mono = Mono(0);
}

/// Live plugin instance bound to a specific [`Kind`].
pub struct Bound<K: Kind> {
    live: Arc<Live<K>>,
    inst: Arc<Instance>,
}

impl<K: Kind> Clone for Bound<K> {
    fn clone(&self) -> Self {
        Bound {
            live: Arc::clone(&self.live),
            inst: Arc::clone(&self.inst),
        }
    }
}

impl<K: Kind> Bound<K> {
    pub fn bind(inst: Arc<Instance>) -> Option<Bound<K>> {
        let live = ffi::live::<K>(&inst)?;
        Some(Bound { live, inst })
    }
    pub fn instance(&self) -> &Arc<Instance> {
        &self.inst
    }
    pub fn declares(&self, method: u8) -> bool {
        self.inst.methods & (1u64 << method) != 0
    }
    /// Constructs an already-retired session handle (`tok == 0`) after a tokenless `FINISH_CLOSED` opener.
    pub fn retired_session(&self) -> Sess<K> {
        Sess {
            session: self.live.retired_session(),
            inst: Arc::clone(&self.inst),
        }
    }
}

/// Live plugin session (`Send`, `!Sync`); dropping cancels the plugin token.
pub use busbar_ports::KindSession as Sess;

fn host_fault() -> CallError {
    // The boundary crate's nesting bound was reached: a host fault, not the plugin's (no sink, no
    // quarantine).
    CallError::Fault(FaultReason::BadInstance)
}

/// Strategy for validating a shim's answer envelope ([`Eager`] or [`Envelope`]).
pub trait Judge: Copy {
    type Out<'o>;
    fn judge<'o>(self, status: Status, bytes: &'o [u8]) -> Result<Self::Out<'o>, FaultReason>;
    fn judge_opener<'o>(
        self,
        status: Status,
        bytes: &'o [u8],
    ) -> Result<Self::Out<'o>, FaultReason>;
}

/// Eagerly validates the full answer envelope via `Answer::parse`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Eager;

impl Judge for Eager {
    type Out<'o> = Answer<'o>;
    fn judge<'o>(self, status: Status, bytes: &'o [u8]) -> Result<Answer<'o>, FaultReason> {
        Answer::parse(status, bytes)
    }
    fn judge_opener<'o>(self, status: Status, bytes: &'o [u8]) -> Result<Answer<'o>, FaultReason> {
        Answer::parse_opener(status, bytes)
    }
}

/// Per-call envelope validation mode for plane adapter calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Envelope {
    Whole,
    /// Validate status eagerly; defer OK record validation to the plane adapter's single walk.
    Deferred,
}

impl Judge for Envelope {
    type Out<'o> = DeferredAnswer<'o>;
    fn judge<'o>(self, status: Status, bytes: &'o [u8]) -> Result<DeferredAnswer<'o>, FaultReason> {
        match self {
            Envelope::Whole => Answer::parse(status, bytes).map(DeferredAnswer::Walked),
            Envelope::Deferred => Answer::deferred(status, bytes),
        }
    }

    fn judge_opener<'o>(
        self,
        status: Status,
        bytes: &'o [u8],
    ) -> Result<DeferredAnswer<'o>, FaultReason> {
        match self {
            Envelope::Whole => Answer::parse_opener(status, bytes).map(DeferredAnswer::Walked),
            Envelope::Deferred => Answer::deferred_opener(status, bytes),
        }
    }
}

/// Cold-path call gate: admits `FAULTED` streak calls or claims a single-flight recovery probe
/// under the slot table's cold mutex, settling with `NoVerdict` on drop if cancelled.
struct Probe {
    slot: u32,
    epoch: u32,
    won: u64,
    settled: bool,
    streak: bool,
}

/// How often [`Probe::claim`] reads a state that keeps moving under it before refusing the call.
const CLAIM_LOOKS: u32 = 4;

impl Probe {
    /// `Ok(None)` when the instance went live again since the caller looked: the call needs no guard.
    #[cold]
    fn claim(inst: &Instance) -> Result<Option<Probe>, CallError> {
        let guard = |won: Option<u64>| Probe {
            slot: inst.slot,
            epoch: inst.epoch(),
            won: won.unwrap_or(0),
            settled: false,
            streak: won.is_none(),
        };
        // Any read below may race a transition, so look again a few times while the state admits a call.
        for _ in 0..CLAIM_LOOKS {
            if !inst.may_enter() {
                break;
            }
            if inst.is_live() {
                return Ok(None);
            }
            if inst.faulted() {
                return Ok(Some(guard(None)));
            }
            let won = crate::instance::claim_probe(inst.slot, inst.epoch());
            if won.is_some() {
                return Ok(Some(guard(won)));
            }
        }
        Err(CallError::Quarantined)
    }

    #[cold]
    fn settle<T>(mut self, result: Result<T, CallError>) -> Result<T, CallError> {
        self.settled = true;
        if result.is_ok() {
            crate::instance::answered(self.slot, self.epoch, self.streak);
            return result;
        }
        if self.streak {
            return result;
        }
        let probed = match &result {
            Ok(_) => crate::instance::Probed::NoVerdict,
            Err(CallError::Fault(_)) => crate::instance::Probed::Faulted,
            Err(_) => crate::instance::Probed::NoVerdict,
        };
        crate::instance::settle_probe(self.slot, self.epoch, self.won, probed);
        result
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        if !self.settled && !self.streak {
            crate::instance::settle_probe(
                self.slot,
                self.epoch,
                self.won,
                crate::instance::Probed::NoVerdict,
            );
        }
    }
}

/// Plain synchronous call; returned answer borrows `buf`.
pub fn plain<'o, K: Kind>(
    to: &Bound<K>,
    method: u8,
    call: &Call<'_>,
    list: &[Pair<'_>],
    buf: &'o mut HostOut,
) -> Result<Answer<'o>, CallError> {
    plain_as(to, method, call, list, buf, Eager)
}

pub fn plain_as<'o, K: Kind, J: Judge>(
    to: &Bound<K>,
    method: u8,
    call: &Call<'_>,
    list: &[Pair<'_>],
    buf: &'o mut HostOut,
    envelope: J,
) -> Result<J::Out<'o>, CallError> {
    if !to.inst.is_live() {
        if let Some(probe) = Probe::claim(&to.inst)? {
            return probe.settle(plain_entered(to, method, call, list, buf, envelope));
        }
    }
    plain_entered(to, method, call, list, buf, envelope)
}

fn plain_entered<'o, K: Kind, J: Judge>(
    to: &Bound<K>,
    method: u8,
    call: &Call<'_>,
    list: &[Pair<'_>],
    buf: &'o mut HostOut,
    envelope: J,
) -> Result<J::Out<'o>, CallError> {
    let inst = &*to.inst;
    let status = ffi::guard(inst.slot, method, buf, |lease| {
        record::toward(inst, method, 0, call, list);
        ffi::plain(&to.live, method, call, lease)
    })
    .ok_or_else(host_fault)?;
    record::back(inst, method, status, buf.bytes());
    envelope
        .judge(status, buf.bytes())
        .map_err(|reason| inst.fault(reason))
}

/// Session-opening synchronous call; returns `Some(Sess)` only on `OK` with a leading `TOKEN`.
pub fn opens<'o, K: Kind>(
    to: &Bound<K>,
    method: u8,
    call: &Call<'_>,
    list: &[Pair<'_>],
    buf: &'o mut HostOut,
) -> Result<(Option<Sess<K>>, Answer<'o>), CallError> {
    opens_as(to, method, call, list, buf, Eager)
}

pub fn opens_as<'o, K: Kind, J: Judge>(
    to: &Bound<K>,
    method: u8,
    call: &Call<'_>,
    list: &[Pair<'_>],
    buf: &'o mut HostOut,
    envelope: J,
) -> Result<(Option<Sess<K>>, J::Out<'o>), CallError> {
    if !to.inst.is_live() {
        if let Some(probe) = Probe::claim(&to.inst)? {
            return probe.settle(opens_entered(to, method, call, list, buf, envelope));
        }
    }
    opens_entered(to, method, call, list, buf, envelope)
}

fn opens_entered<'o, K: Kind, J: Judge>(
    to: &Bound<K>,
    method: u8,
    call: &Call<'_>,
    list: &[Pair<'_>],
    buf: &'o mut HostOut,
    envelope: J,
) -> Result<(Option<Sess<K>>, J::Out<'o>), CallError> {
    let inst = &*to.inst;
    let (status, session) = ffi::guard(inst.slot, method, buf, |lease| {
        record::toward(inst, method, 0, call, list);
        ffi::opens(&to.live, method, call, lease)
    })
    .ok_or_else(host_fault)?;
    record::back(inst, method, status, buf.bytes());
    match envelope.judge_opener(status, buf.bytes()) {
        Ok(answer) => Ok((
            session.map(|session| Sess {
                inst: Arc::clone(&to.inst),
                session,
            }),
            answer,
        )),
        // `session` drops here: the boundary crate cancels the token the plugin minted.
        Err(reason) => Err(inst.fault(reason)),
    }
}

/// Synchronous call on a live session.
pub fn on<'o, K: Kind>(
    s: &mut Sess<K>,
    method: u8,
    call: &Call<'_>,
    list: &[Pair<'_>],
    buf: &'o mut HostOut,
) -> Result<Answer<'o>, CallError> {
    on_as(s, method, call, list, buf, Eager)
}

pub fn on_as<'o, K: Kind, J: Judge>(
    s: &mut Sess<K>,
    method: u8,
    call: &Call<'_>,
    list: &[Pair<'_>],
    buf: &'o mut HostOut,
    envelope: J,
) -> Result<J::Out<'o>, CallError> {
    if !s.inst.is_live() {
        if let Some(probe) = Probe::claim(&s.inst)? {
            return probe.settle(on_entered(s, method, call, list, buf, envelope));
        }
    }
    on_entered(s, method, call, list, buf, envelope)
}

fn on_entered<'o, K: Kind, J: Judge>(
    s: &mut Sess<K>,
    method: u8,
    call: &Call<'_>,
    list: &[Pair<'_>],
    buf: &'o mut HostOut,
    envelope: J,
) -> Result<J::Out<'o>, CallError> {
    let Sess { inst, session } = s;
    let inst = &**inst;
    let token = ffi::token(session);
    let status = ffi::guard(inst.slot, method, buf, |lease| {
        record::toward(inst, method, token, call, list);
        ffi::on(session, method, call, lease)
    })
    .ok_or_else(host_fault)?;
    record::back(inst, method, status, buf.bytes());
    envelope
        .judge(status, buf.bytes())
        .map_err(|reason| inst.fault(reason))
}

/// Synchronous session call into caller-owned fixed storage (no shared buffer, no growth, no replay).
pub fn on_fixed<'o, K: Kind>(
    s: &mut Sess<K>,
    method: u8,
    call: &Call<'_>,
    list: &[Pair<'_>],
    buf: &'o mut [u8],
) -> Result<(Answer<'o>, usize), CallError> {
    if !s.inst.is_live() {
        if let Some(probe) = Probe::claim(&s.inst)? {
            return probe.settle(on_fixed_entered(s, method, call, list, buf));
        }
    }
    on_fixed_entered(s, method, call, list, buf)
}

fn on_fixed_entered<'o, K: Kind>(
    s: &mut Sess<K>,
    method: u8,
    call: &Call<'_>,
    list: &[Pair<'_>],
    buf: &'o mut [u8],
) -> Result<(Answer<'o>, usize), CallError> {
    let Sess { inst, session } = s;
    let inst = &**inst;
    let cap = buf.len().min(inst.max_out);
    let buf = buf.get_mut(..cap).ok_or_else(host_fault)?;
    let token = ffi::token(session);
    let (status, len) = ffi::guard_fixed(inst.slot, method, buf, |lease| {
        record::toward(inst, method, token, call, list);
        let status = ffi::on(session, method, call, lease);
        (status, lease.len())
    })
    .ok_or_else(host_fault)?;
    let bytes = buf
        .get(..len)
        .ok_or_else(|| inst.fault(FaultReason::BadInstance))?;
    record::back(inst, method, status, bytes);
    Answer::parse(status, bytes)
        .map(|answer| (answer, len))
        .map_err(|reason| inst.fault(reason))
}

/// Session-ending synchronous call; consumes `s` without cancelling on drop.
pub fn ends<'o, K: Kind>(
    s: Sess<K>,
    method: u8,
    call: &Call<'_>,
    buf: &'o mut HostOut,
) -> Result<Answer<'o>, CallError> {
    ends_as(s, method, call, buf, Eager)
}

pub fn ends_as<'o, K: Kind, J: Judge>(
    s: Sess<K>,
    method: u8,
    call: &Call<'_>,
    buf: &'o mut HostOut,
    envelope: J,
) -> Result<J::Out<'o>, CallError> {
    if !s.inst.is_live() {
        // Refused: `s` drops here and the boundary crate cancels the token.
        if let Some(probe) = Probe::claim(&s.inst)? {
            return probe.settle(ends_entered(s, method, call, buf, envelope));
        }
    }
    ends_entered(s, method, call, buf, envelope)
}

fn ends_entered<'o, K: Kind, J: Judge>(
    s: Sess<K>,
    method: u8,
    call: &Call<'_>,
    buf: &'o mut HostOut,
    envelope: J,
) -> Result<J::Out<'o>, CallError> {
    let Sess { inst, session } = s;
    let inst = &*inst;
    let token = ffi::token(&session);
    let status = ffi::guard(inst.slot, method, buf, |lease| {
        record::toward(inst, method, token, call, &[]);
        ffi::ends(session, method, call, lease)
    })
    .ok_or_else(host_fault)?;
    record::back(inst, method, status, buf.bytes());
    envelope
        .judge(status, buf.bytes())
        .map_err(|reason| inst.fault(reason))
}

/// Async method chain returning the terminal owned answer.
pub async fn chain<'a, K: Kind, N: Needs, P>(
    to: &'a Bound<K>,
    drv: &'a mut Driver<'a, N>,
    method: u8,
    at: Mono,
    req: HostOut,
    lends: bool,
    pack: P,
) -> Result<OwnedAnswer, CallError>
where
    P: for<'b> FnOnce(u64, Bytes<'b>, &mut dyn FnMut(&Call<'_>) -> Status) -> Status + Send + 'a,
{
    if !to.inst.is_live() {
        // Held across the call: a dropped probe future releases the probe.
        if let Some(probe) = Probe::claim(&to.inst)? {
            let answer = chain_entered(to, drv, method, at, req, lends, pack).await;
            return probe.settle(answer);
        }
    }
    chain_entered(to, drv, method, at, req, lends, pack).await
}

pub(crate) async fn chain_entered<'a, K: Kind, N: Needs, P>(
    to: &'a Bound<K>,
    drv: &'a mut Driver<'a, N>,
    method: u8,
    at: Mono,
    req: HostOut,
    lends: bool,
    pack: P,
) -> Result<OwnedAnswer, CallError>
where
    P: for<'b> FnOnce(u64, Bytes<'b>, &mut dyn FnMut(&Call<'_>) -> Status) -> Status + Send + 'a,
{
    let inst = &*to.inst;
    let live = &*to.live;
    let owned = ffi::run::<K, N, _>(drv, method, inst.max_out, req, move |req, lease| {
        let (bufs, blob_at) = if lends {
            let (bufs, at) = ffi::staged(req);
            (bufs, Some(at))
        } else {
            (ffi::ChainBufs::new(), None)
        };
        ffi::starts(
            live,
            method,
            bufs,
            |bufs, cross| {
                let blob = blob_at.map(|at| bufs.get(at));
                pack(at.0, blob.unwrap_or(Bytes::EMPTY), &mut |call: &Call<
                    '_,
                >| {
                    record::toward_start(
                        inst,
                        method,
                        call.mono_ns(),
                        call.head(),
                        blob.map(|blob| blob.get()),
                    );
                    cross(call)
                })
            },
            lease,
        )
    })
    .await?;
    let answer = owned.answer();
    record::back(inst, method, answer.status, answer.records().rest());
    Ok(owned)
}

/// Extract the operation's monotonic clock reading from `cx`.
pub fn at(cx: &busbar_ports::CallCx) -> Mono {
    Mono(cx.mono_ns)
}
