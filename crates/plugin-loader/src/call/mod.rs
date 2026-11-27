// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The one place a call is built and a table entry invoked (DESIGN-interface-revision C.3, G.1 item 7).
//!
//! Every method of every kind crosses through one of the five functions here, one per shim of the
//! boundary crate: [`plain`], [`opens`], [`on`], [`ends`], [`chain`] (and the fixed-storage twin of the
//! hot session call). Each does the same five things, in this order, and nothing else does any of them:
//!
//! 1. refuse a quarantined instance without a call;
//! 2. enter the entry guard (owner for log attribution, the watchdog word, the arena reset) on the
//!    caller's answer block;
//! 3. show the recorder what is about to cross;
//! 4. invoke the table entry by its index;
//! 5. validate the terminal answer with the one validator of the answer envelope, charging the instance
//!    for a break. The `_as` twins with [`Envelope::Deferred`] judge the status here and leave an OK
//!    answer's per-record check to the plane adapter's one walk, which charges a break the same way
//!    (PERF-ANSWER-ONE-WALK).
//!
//! `frame` builds the call record; `kinds` holds the seven typed faces (one function per method, its
//! head record, its text and blob positions); `record` is the recorder; `ffi` is the bolt onto the
//! boundary crate and the host half.

pub mod ffi;
pub mod frame;
pub mod kinds;
pub mod layout;
pub mod record;

use std::sync::Arc;

use busbar_plugin_sdk::fail::{CallError, FaultReason};
use busbar_plugin_sdk::host_side::answer::{Answer, DeferredAnswer, OwnedAnswer};
use busbar_plugin_sdk::host_side::driver::{Driver, Instance};
use busbar_plugin_sdk::host_side::needs::Needs;
use busbar_plugin_sdk::host_side::out_bufs::HostOut;
use busbar_plugin_sdk::types::{Pair, Status};

pub use ffi::{Call, Kind, Live, LiveSession};
pub use frame::{Frame, Mono};

/// One live instance of kind `K` as the adapters hold it: the host's instance record (slot, limits,
/// declared methods and facts, scrub set) and the boundary crate's live instance behind it.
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
    /// None when `inst` is an instance of another kind.
    pub fn bind(inst: Arc<Instance>) -> Option<Bound<K>> {
        let live = ffi::live::<K>(&inst)?;
        Some(Bound { live, inst })
    }
    pub fn instance(&self) -> &Arc<Instance> {
        &self.inst
    }
    /// Whether the image declared table entry `method` (its D_METHODS bit).
    pub fn declares(&self, method: u8) -> bool {
        self.inst.methods & (1u64 << method) != 0
    }
}

/// A live session and the instance it runs on (defined beside the ports, which name it). `Send`, not
/// `Sync`: every call takes `&mut`, so one entry per token runs at a time; dropping it cancels the token.
pub use busbar_ports::KindSession as Sess;

fn host_fault() -> CallError {
    // The boundary crate's nesting bound was reached: a host fault, not the plugin's (no sink, no
    // quarantine).
    CallError::Fault(FaultReason::BadInstance)
}

/// How a shim judges the answer envelope (step 5): [`Eager`] walks and judges the whole answer now
/// (`Answer::parse`), as every kind's calls do; [`Envelope`] lets the plane adapter choose, per call, to defer an OK
/// answer's records to its one walk.
pub trait Judge: Copy {
    /// What the shim answers.
    type Out<'o>;
    fn judge<'o>(self, status: Status, bytes: &'o [u8]) -> Result<Self::Out<'o>, FaultReason>;
    fn judge_opener<'o>(
        self,
        status: Status,
        bytes: &'o [u8],
    ) -> Result<Self::Out<'o>, FaultReason>;
}

/// The whole envelope, judged now: an `Answer`.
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

/// The plane adapter's choice of envelope: a `DeferredAnswer` either way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Envelope {
    /// Walk and judge the whole answer now (`Answer::parse`): `DeferredAnswer::Walked`.
    Whole,
    /// Judge the status (and a REFUSED/FAILED answer whole) now and leave an OK answer's records to the kind
    /// decoder's one walk (`Answer::deferred`: an `Unwalked`, PERF-ANSWER-ONE-WALK). That walk charges the
    /// instance for an envelope refusal exactly as this layer would have: only the plane adapter.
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

/// PLUGIN-FAULT-POLICY v3: the gate's cold side. A call that found its instance not LIVE enters if the instance
/// serves with a fault streak (FAULTED: an answer then clears the streak, designer 2A B1), or if it wins the
/// instance's recovery probe (one CAS on the state word, no lock); every other call is refused `Quarantined`. The won probe reports what its call came to when it is settled, or, if the call is dropped
/// first (a cancelled future), that it ended with no verdict, so the probe is never left out.
struct Probe {
    slot: u32,
    epoch: u32,
    /// The probe generation this call won (designer 2A-sec-B M3): its outcome settles that probe and no later one.
    won: u64,
    settled: bool,
    /// The call entered a FAULTED instance, not a recovery probe: only its answer is reported.
    streak: bool,
}

impl Probe {
    #[cold]
    fn claim(inst: &Instance) -> Result<Probe, CallError> {
        let streak = inst.faulted();
        if streak || inst.claim_probe() {
            Ok(Probe {
                slot: inst.slot,
                epoch: inst.epoch(),
                won: if streak {
                    0
                } else {
                    crate::instance::probe_won(inst.slot)
                },
                settled: false,
                streak,
            })
        } else {
            Err(CallError::Quarantined)
        }
    }

    /// The call returned `result`. An answer (whatever its status) goes back to its judge, the kind's decode or
    /// walk, and is reported to the slot table as answered, not yet served: a judge that refuses it charges the
    /// instance ([`Instance::charge`], the verdict on that answer), and only an answer no judge refused clears a
    /// streak or closes the instance (designer 2A-sec-B M1). A FAULT of the call itself was charged on the FAULT
    /// path; anything else is no verdict.
    #[cold]
    fn settle<T>(mut self, result: Result<T, CallError>) -> Result<T, CallError> {
        self.settled = true;
        if result.is_ok() {
            crate::instance::answered(self.slot, self.epoch, self.streak);
            return result;
        }
        if self.streak {
            // A FAULT was already charged on the fault path; any other error leaves the streak as it is.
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

/// Shim 1: a plain call. The answer borrows `buf`.
pub fn plain<
    'o,
    K: Kind,
    H: zerocopy::IntoBytes + zerocopy::Immutable,
    const T: usize,
    const B: usize,
>(
    to: &Bound<K>,
    method: u8,
    at: Mono,
    frame: &Frame<'_, H, T, B>,
    list: &[Pair<'_>],
    buf: &'o mut HostOut,
) -> Result<Answer<'o>, CallError> {
    plain_as(to, method, at, frame, list, buf, Eager)
}

/// `plain`, its envelope judged as `envelope` says.
pub fn plain_as<
    'o,
    K: Kind,
    H: zerocopy::IntoBytes + zerocopy::Immutable,
    J: Judge,
    const T: usize,
    const B: usize,
>(
    to: &Bound<K>,
    method: u8,
    at: Mono,
    frame: &Frame<'_, H, T, B>,
    list: &[Pair<'_>],
    buf: &'o mut HostOut,
    envelope: J,
) -> Result<J::Out<'o>, CallError> {
    if !to.inst.is_live() {
        let probe = Probe::claim(&to.inst)?;
        return probe.settle(plain_entered(to, method, at, frame, list, buf, envelope));
    }
    plain_entered(to, method, at, frame, list, buf, envelope)
}

fn plain_entered<
    'o,
    K: Kind,
    H: zerocopy::IntoBytes + zerocopy::Immutable,
    J: Judge,
    const T: usize,
    const B: usize,
>(
    to: &Bound<K>,
    method: u8,
    at: Mono,
    frame: &Frame<'_, H, T, B>,
    list: &[Pair<'_>],
    buf: &'o mut HostOut,
    envelope: J,
) -> Result<J::Out<'o>, CallError> {
    let inst = &*to.inst;
    let call = frame.call(at);
    let status = ffi::guard(inst.slot, method, buf, |lease| {
        record::toward(inst, method, 0, &call, list);
        ffi::plain(&to.live, method, &call, lease)
    })
    .ok_or_else(host_fault)?;
    record::back(inst, method, status, buf.bytes());
    envelope
        .judge(status, buf.bytes())
        .map_err(|reason| inst.fault(reason))
}

/// Shim 2: a call that opens a session. The session exists if and only if the answer is OK with a
/// leading session TOKEN; REFUSED and FAILED are `(None, answer)`.
pub fn opens<
    'o,
    K: Kind,
    H: zerocopy::IntoBytes + zerocopy::Immutable,
    const T: usize,
    const B: usize,
>(
    to: &Bound<K>,
    method: u8,
    at: Mono,
    frame: &Frame<'_, H, T, B>,
    list: &[Pair<'_>],
    buf: &'o mut HostOut,
) -> Result<(Option<Sess<K>>, Answer<'o>), CallError> {
    opens_as(to, method, at, frame, list, buf, Eager)
}

/// `opens`, its envelope judged as `envelope` says. A deferred answer the decoder later refuses drops the
/// session it carries there, as `opens` drops it here.
pub fn opens_as<
    'o,
    K: Kind,
    H: zerocopy::IntoBytes + zerocopy::Immutable,
    J: Judge,
    const T: usize,
    const B: usize,
>(
    to: &Bound<K>,
    method: u8,
    at: Mono,
    frame: &Frame<'_, H, T, B>,
    list: &[Pair<'_>],
    buf: &'o mut HostOut,
    envelope: J,
) -> Result<(Option<Sess<K>>, J::Out<'o>), CallError> {
    if !to.inst.is_live() {
        let probe = Probe::claim(&to.inst)?;
        return probe.settle(opens_entered(to, method, at, frame, list, buf, envelope));
    }
    opens_entered(to, method, at, frame, list, buf, envelope)
}

fn opens_entered<
    'o,
    K: Kind,
    H: zerocopy::IntoBytes + zerocopy::Immutable,
    J: Judge,
    const T: usize,
    const B: usize,
>(
    to: &Bound<K>,
    method: u8,
    at: Mono,
    frame: &Frame<'_, H, T, B>,
    list: &[Pair<'_>],
    buf: &'o mut HostOut,
    envelope: J,
) -> Result<(Option<Sess<K>>, J::Out<'o>), CallError> {
    let inst = &*to.inst;
    let call = frame.call(at);
    let (status, session) = ffi::guard(inst.slot, method, buf, |lease| {
        record::toward(inst, method, 0, &call, list);
        ffi::opens(&to.live, method, &call, lease)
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

/// Shim 3: a call on a live session.
pub fn on<
    'o,
    K: Kind,
    H: zerocopy::IntoBytes + zerocopy::Immutable,
    const T: usize,
    const B: usize,
>(
    s: &mut Sess<K>,
    method: u8,
    at: Mono,
    frame: &Frame<'_, H, T, B>,
    list: &[Pair<'_>],
    buf: &'o mut HostOut,
) -> Result<Answer<'o>, CallError> {
    on_as(s, method, at, frame, list, buf, Eager)
}

/// `on`, its envelope judged as `envelope` says.
pub fn on_as<
    'o,
    K: Kind,
    H: zerocopy::IntoBytes + zerocopy::Immutable,
    J: Judge,
    const T: usize,
    const B: usize,
>(
    s: &mut Sess<K>,
    method: u8,
    at: Mono,
    frame: &Frame<'_, H, T, B>,
    list: &[Pair<'_>],
    buf: &'o mut HostOut,
    envelope: J,
) -> Result<J::Out<'o>, CallError> {
    if !s.inst.is_live() {
        let probe = Probe::claim(&s.inst)?;
        return probe.settle(on_entered(s, method, at, frame, list, buf, envelope));
    }
    on_entered(s, method, at, frame, list, buf, envelope)
}

fn on_entered<
    'o,
    K: Kind,
    H: zerocopy::IntoBytes + zerocopy::Immutable,
    J: Judge,
    const T: usize,
    const B: usize,
>(
    s: &mut Sess<K>,
    method: u8,
    at: Mono,
    frame: &Frame<'_, H, T, B>,
    list: &[Pair<'_>],
    buf: &'o mut HostOut,
    envelope: J,
) -> Result<J::Out<'o>, CallError> {
    let Sess { inst, session } = s;
    let inst = &**inst;
    let call = frame.call(at);
    let token = ffi::token(session);
    let status = ffi::guard(inst.slot, method, buf, |lease| {
        record::toward(inst, method, token, &call, list);
        ffi::on(session, method, &call, lease)
    })
    .ok_or_else(host_fault)?;
    record::back(inst, method, status, buf.bytes());
    envelope
        .judge(status, buf.bytes())
        .map_err(|reason| inst.fault(reason))
}

/// Shim 3 on caller-owned fixed storage: exactly one call, no shared buffer, no growth, no replay. The caller has
/// already admitted and charged the input and the whole output backing. Answers the validated answer
/// and the bytes written.
pub fn on_fixed<
    'o,
    K: Kind,
    H: zerocopy::IntoBytes + zerocopy::Immutable,
    const T: usize,
    const B: usize,
>(
    s: &mut Sess<K>,
    method: u8,
    at: Mono,
    frame: &Frame<'_, H, T, B>,
    list: &[Pair<'_>],
    buf: &'o mut [u8],
) -> Result<(Answer<'o>, usize), CallError> {
    if !s.inst.is_live() {
        let probe = Probe::claim(&s.inst)?;
        return probe.settle(on_fixed_entered(s, method, at, frame, list, buf));
    }
    on_fixed_entered(s, method, at, frame, list, buf)
}

fn on_fixed_entered<
    'o,
    K: Kind,
    H: zerocopy::IntoBytes + zerocopy::Immutable,
    const T: usize,
    const B: usize,
>(
    s: &mut Sess<K>,
    method: u8,
    at: Mono,
    frame: &Frame<'_, H, T, B>,
    list: &[Pair<'_>],
    buf: &'o mut [u8],
) -> Result<(Answer<'o>, usize), CallError> {
    let Sess { inst, session } = s;
    let inst = &**inst;
    let cap = buf.len().min(inst.max_out);
    let buf = buf.get_mut(..cap).ok_or_else(host_fault)?;
    let call = frame.call(at);
    let token = ffi::token(session);
    let (status, len) = ffi::guard_fixed(inst.slot, method, buf, |lease| {
        record::toward(inst, method, token, &call, list);
        let status = ffi::on(session, method, &call, lease);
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

/// Shim 4: the call that ends a session. It consumes the handle: the plugin removes the session
/// whatever it answers, so nothing is cancelled afterwards.
pub fn ends<
    'o,
    K: Kind,
    H: zerocopy::IntoBytes + zerocopy::Immutable,
    const T: usize,
    const B: usize,
>(
    s: Sess<K>,
    method: u8,
    at: Mono,
    frame: &Frame<'_, H, T, B>,
    buf: &'o mut HostOut,
) -> Result<Answer<'o>, CallError> {
    ends_as(s, method, at, frame, buf, Eager)
}

/// `ends`, its envelope judged as `envelope` says.
pub fn ends_as<
    'o,
    K: Kind,
    H: zerocopy::IntoBytes + zerocopy::Immutable,
    J: Judge,
    const T: usize,
    const B: usize,
>(
    s: Sess<K>,
    method: u8,
    at: Mono,
    frame: &Frame<'_, H, T, B>,
    buf: &'o mut HostOut,
    envelope: J,
) -> Result<J::Out<'o>, CallError> {
    if !s.inst.is_live() {
        // Refused: `s` drops here and the boundary crate cancels the token.
        let probe = Probe::claim(&s.inst)?;
        return probe.settle(ends_entered(s, method, at, frame, buf, envelope));
    }
    ends_entered(s, method, at, frame, buf, envelope)
}

fn ends_entered<
    'o,
    K: Kind,
    H: zerocopy::IntoBytes + zerocopy::Immutable,
    J: Judge,
    const T: usize,
    const B: usize,
>(
    s: Sess<K>,
    method: u8,
    at: Mono,
    frame: &Frame<'_, H, T, B>,
    buf: &'o mut HostOut,
    envelope: J,
) -> Result<J::Out<'o>, CallError> {
    let Sess { inst, session } = s;
    let inst = &*inst;
    let call = frame.call(at);
    let token = ffi::token(&session);
    let status = ffi::guard(inst.slot, method, buf, |lease| {
        record::toward(inst, method, token, &call, &[]);
        ffi::ends(session, method, &call, lease)
    })
    .ok_or_else(host_fault)?;
    record::back(inst, method, status, buf.bytes());
    envelope
        .judge(status, buf.bytes())
        .map_err(|reason| inst.fault(reason))
}

/// Shim 5: an async method, to its terminal answer. `req` holds the method's one byte argument
/// (`blobs[0]`), already encoded; it is lent as it stands and kept by the chain until the token retires.
/// `lends` false: the method takes no bytes and `req` is only the chain's working block. `head` is the
/// method's numbers, read during the starting call only. The answer is owned.
pub async fn chain<
    'a,
    K: Kind,
    N: Needs,
    H: zerocopy::IntoBytes + zerocopy::Immutable + Send + 'a,
>(
    to: &'a Bound<K>,
    drv: &'a mut Driver<'a, N>,
    method: u8,
    at: Mono,
    head: H,
    req: HostOut,
    lends: bool,
) -> Result<OwnedAnswer, CallError> {
    if !to.inst.is_live() {
        // Held across the call: a dropped probe future releases the probe.
        let probe = Probe::claim(&to.inst)?;
        let answer = chain_entered(to, drv, method, at, head, req, lends).await;
        return probe.settle(answer);
    }
    chain_entered(to, drv, method, at, head, req, lends).await
}

/// Shim 5 past the gate: the caller holds the instance's probe (a background probe, or [`chain`]'s own).
pub(crate) async fn chain_entered<
    'a,
    K: Kind,
    N: Needs,
    H: zerocopy::IntoBytes + zerocopy::Immutable + Send + 'a,
>(
    to: &'a Bound<K>,
    drv: &'a mut Driver<'a, N>,
    method: u8,
    at: Mono,
    head: H,
    req: HostOut,
    lends: bool,
) -> Result<OwnedAnswer, CallError> {
    let inst = &*to.inst;
    let live = &*to.live;
    let owned = ffi::run::<K, N, _>(drv, method, inst.max_out, req, move |req, lease| {
        record::toward_start(
            inst,
            method,
            at.0,
            head.as_bytes(),
            if lends { Some(req.bytes()) } else { None },
        );
        let (bufs, blob_at) = if lends {
            let (bufs, at) = ffi::staged(req);
            (bufs, Some(at))
        } else {
            (ffi::ChainBufs::new(), None)
        };
        ffi::starts(live, method, at.0, head.as_bytes(), bufs, blob_at, lease)
    })
    .await?;
    let answer = owned.answer();
    record::back(inst, method, answer.status, answer.records().rest());
    Ok(owned)
}

/// The operation's one clock reading, as the port call carries it. Every adapter takes its `Mono` from
/// here, so the reading is made once by the caller of the port and never by an adapter or a plugin.
pub fn at(cx: &busbar_ports::CallCx) -> Mono {
    Mono(cx.mono_ns)
}

#[cfg(test)]
#[path = "../tests/forged_context_tests.rs"]
#[deny(unsafe_code)]
mod forged_context_tests;
