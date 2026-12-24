// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plugin images, host-side `Instance`, and the async Need step driver.

use core::any::Any;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use crate::ffi::Kind;
use crate::ffi::host::{Chain, Instance as LiveInstance, OpenAnswer, OutLease, Resumed, Started};
use zerocopy::FromBytes;

use crate::fail::{CallError, FaultReason};
use crate::host_side::answer::OwnedAnswer;
use crate::host_side::caller::{Caller, InstanceLimits, next_chain};
use crate::host_side::needs::{
    ConnId, DirNeed, FetchNeed, NeedErr, NeedOut, Needs, OpenNeed, RES_FIXED, RecordNeed, TlsMode,
    status_of,
};
use crate::host_side::out_bufs::{BufQueues, ChainBufs, HostOut};
use crate::host_side::scrub::Scrub;
use crate::host_side::watch::{self, ENTRY_CANCEL, ENTRY_RESUME};
use crate::need::{NeedRec, dir, egress, need_flag, need_status, op};
use crate::records::{
    RawWrite, RecDelRec, RecErr, RecPredRec, RecPutRec, Records, TokenRec, commit, tag,
};
use crate::types::{KindCode, Status, Token};

/// Mapped plugin image (`Linked` is compiled in; `Loaded` stays resident for process lifetime and is never `dlclose`d).
pub enum Image {
    Linked,
    Loaded(LoadedImage),
}

/// Resident dynamic-library metadata holding the image SHA-256 and staged backing handle.
pub struct LoadedImage {
    sha256: [u8; 32],
    _staged: Box<dyn core::any::Any + Send + Sync>,
}
impl LoadedImage {
    pub fn new(sha256: [u8; 32], staged: Box<dyn core::any::Any + Send + Sync>) -> Self {
        LoadedImage {
            sha256,
            _staged: staged,
        }
    }
    pub fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }
}

/// Per-slot atomic state word (`(epoch << 32) | st`) and watchdog ceiling table.
///
/// Healthy calls pay a single `Acquire` load; state transitions except `claim_probe` happen on the cold path.
pub struct SlotCell {
    state: AtomicU64,
    ceilings_us: [AtomicU32; 64],
}
impl SlotCell {
    /// Serving normally (breaker closed).
    pub const LIVE: u64 = 0;
    /// Breaker open; calls are refused until cooldown or recovery.
    pub const OPEN: u64 = 1;
    /// Lease is being released.
    pub const CLOSING: u64 = 2;
    /// Cooldown elapsed; a single caller may win [`Self::claim_probe`].
    pub const PROBE: u64 = 3;
    /// Latched on integrity evidence; refuses all calls until a fresh verified lease.
    pub const STOPPED: u64 = 4;
    /// Serving with a non-zero consecutive fault streak cleared by the next clean answer.
    pub const FAULTED: u64 = 5;

    pub fn new(epoch: u32, ceilings: &[u32; 64]) -> SlotCell {
        SlotCell {
            state: AtomicU64::new((u64::from(epoch) << 32) | Self::LIVE),
            ceilings_us: core::array::from_fn(|i| {
                AtomicU32::new(ceilings.get(i).copied().unwrap_or(0))
            }),
        }
    }
    pub fn is_live(&self, epoch: u32) -> bool {
        self.state.load(Ordering::Acquire) == ((u64::from(epoch) << 32) | Self::LIVE)
    }
    /// Returns whether the slot is serving (`LIVE` or `FAULTED`) in `epoch`.
    pub fn serving(&self, epoch: u32) -> bool {
        matches!(self.state(epoch), Some(Self::LIVE | Self::FAULTED))
    }
    /// Returns the state bits if the slot is still in `epoch`.
    pub fn state(&self, epoch: u32) -> Option<u64> {
        let word = self.state.load(Ordering::Acquire);
        ((word >> 32) as u32 == epoch).then_some(word & 0xFFFF_FFFF)
    }
    /// Atomically transitions `(epoch, from)` to `(epoch, to)`.
    pub fn shift(&self, epoch: u32, from: u64, to: u64) -> bool {
        let at = u64::from(epoch) << 32;
        self.state
            .compare_exchange(at | from, at | to, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
    /// Test-only direct `LIVE -> OPEN` transition without breaker accounting.
    #[cfg(any(test, feature = "conformance"))]
    pub fn quarantine(&self, epoch: u32) -> bool {
        self.shift(epoch, Self::LIVE, Self::OPEN)
    }
    /// Atomically claims the single recovery probe (`PROBE -> OPEN`).
    pub fn claim_probe(&self, epoch: u32) -> bool {
        self.shift(epoch, Self::PROBE, Self::OPEN)
    }
    /// Latches `STOPPED` from any active/open/probe state in `epoch`.
    pub fn stop(&self, epoch: u32) -> bool {
        loop {
            match self.state(epoch) {
                Some(st @ (Self::LIVE | Self::FAULTED | Self::OPEN | Self::PROBE)) => {
                    if self.shift(epoch, st, Self::STOPPED) {
                        return true;
                    }
                }
                _ => return false,
            }
        }
    }
    pub fn epoch(&self) -> u32 {
        (self.state.load(Ordering::Acquire) >> 32) as u32
    }
    pub fn ceilings_us(&self) -> &[AtomicU32; 64] {
        &self.ceilings_us
    }
}

/// Registry-owned metadata used to assemble a live [`Instance`].
pub struct InstanceParts {
    pub image: Arc<Image>,
    pub identity: Arc<str>,
    pub name: Arc<str>,
    pub id: u64,
    pub slot: u32,
    pub cell: Arc<SlotCell>,
    pub epoch: u32,
    pub limits: InstanceLimits,
    pub max_out: usize,
    pub methods: u64,
    pub facts: u64,
    pub scrub: Arc<Scrub>,
    /// Slot lease and config binding kept alive until after `close` returns and `image` drops.
    pub tether: Box<dyn Any + Send + Sync>,
}

/// Kind-erased host handle to a live plugin instance.
///
/// Field drop order is load-bearing: `live` and `life` run `close` before `image` drops, and `_tether` drops last.
pub struct Instance {
    live: Arc<dyn Any + Send + Sync>,
    life: Arc<dyn Lifecycle>,
    image: Arc<Image>,
    cell: Arc<SlotCell>,
    epoch: u32,
    pub kind: KindCode,
    pub identity: Arc<str>,
    pub name: Arc<str>,
    pub id: u64,
    pub slot: u32,
    pub limits: InstanceLimits,
    pub max_out: usize,
    pub methods: u64,
    pub facts: u64,
    pub scrub: Arc<Scrub>,
    _tether: Box<dyn Any + Send + Sync>,
}
impl Instance {
    pub fn new<K: Kind>(parts: InstanceParts, live: LiveInstance<K>) -> Arc<Instance> {
        let InstanceParts {
            image,
            identity,
            name,
            id,
            slot,
            cell,
            epoch,
            limits,
            max_out,
            methods,
            facts,
            scrub,
            tether,
        } = parts;
        // Run dropped-session cancels under this slot's owner/watch scope and fault reporting.
        let live = Arc::new(live.with_cancel_scope(slot, session_cancel));
        let life: Arc<dyn Lifecycle> = Arc::clone(&live) as Arc<dyn Lifecycle>;
        Arc::new(Instance {
            live,
            life,
            image,
            cell,
            epoch,
            kind: K::CODE,
            identity,
            name,
            id,
            slot,
            limits,
            max_out,
            methods,
            facts,
            scrub,
            _tether: tether,
        })
    }
    /// Downcasts the underlying live instance to kind `K`.
    pub fn live<K: Kind>(&self) -> Option<Arc<LiveInstance<K>>> {
        Arc::clone(&self.live).downcast::<LiveInstance<K>>().ok()
    }
    pub fn is_live(&self) -> bool {
        self.cell.is_live(self.epoch)
    }
    pub fn claim_probe(&self) -> bool {
        self.cell.claim_probe(self.epoch)
    }
    /// Fast pre-check returning true when the slot is `LIVE`, `FAULTED`, or `PROBE`.
    pub fn may_enter(&self) -> bool {
        let word = self.cell.state.load(Ordering::Acquire);
        let at = u64::from(self.epoch) << 32;
        word == (at | SlotCell::LIVE)
            || word == (at | SlotCell::FAULTED)
            || word == (at | SlotCell::PROBE)
    }
    pub fn faulted(&self) -> bool {
        self.cell.state(self.epoch) == Some(SlotCell::FAULTED)
    }
    pub fn epoch(&self) -> u32 {
        self.epoch
    }
    /// Charges a post-gate contract violation through the refusal sink (falling back to fault sink).
    pub fn charge(&self, reason: FaultReason) -> CallError {
        report_refusal(self.slot, reason)
    }
    /// Reports a pre-answer call-layer fault through the instance fault sink.
    pub fn fault(&self, reason: FaultReason) -> CallError {
        report_fault(self.slot, false, reason)
    }
    /// Test-only direct `LIVE -> OPEN` move without breaker or audit updates.
    #[cfg(any(test, feature = "conformance"))]
    pub fn quarantine(&self) {
        self.cell.quarantine(self.epoch);
    }
    pub fn ceilings_us(&self) -> &[AtomicU32; 64] {
        self.cell.ceilings_us()
    }
    pub fn image(&self) -> &Arc<Image> {
        &self.image
    }
    /// Invokes the generic `health` entry and decodes its `HEALTH` record.
    pub fn health(&self) -> Result<(u32, String), CallError> {
        let mut buf = BufQueues::global().acquire(self.max_out);
        let answer = crate::host_side::proxy::sync(self, watch::ENTRY_HEALTH, &mut buf, |lease| {
            self.life.health(lease)
        })?;
        if !answer.is_ok() {
            return Err(self.charge(FaultReason::BadStatus(answer.status.0)));
        }
        match crate::generic::decode_health(buf.bytes()) {
            Ok(health) => Ok((health.state, health.reason.to_owned())),
            Err(e) => Err(self.charge(FaultReason::BadRecords(e))),
        }
    }
    /// Invokes the generic `drain` entry with `deadline_ms` before closing.
    pub fn drain(&self, deadline_ms: u64) -> Result<(), CallError> {
        let mut buf = BufQueues::global().acquire(self.max_out);
        let answer = crate::host_side::proxy::sync(self, watch::ENTRY_DRAIN, &mut buf, |lease| {
            self.life.drain(deadline_ms, lease)
        })?;
        if !answer.is_ok() {
            return Err(self.charge(FaultReason::BadStatus(answer.status.0)));
        }
        match answer.records().next() {
            None => Ok(()),
            Some(Ok(rec)) => Err(self.charge(FaultReason::BadRecords(
                crate::records::RecErr::Unknown(rec.tag),
            ))),
            Some(Err(e)) => Err(self.charge(FaultReason::BadRecords(e))),
        }
    }
}

trait Lifecycle: Send + Sync {
    fn health(&self, lease: &mut OutLease) -> crate::ffi::Status;
    fn drain(&self, deadline_ms: u64, lease: &mut OutLease) -> crate::ffi::Status;
}

impl<K: Kind> Lifecycle for LiveInstance<K> {
    fn health(&self, lease: &mut OutLease) -> crate::ffi::Status {
        LiveInstance::health(self, lease)
    }
    fn drain(&self, deadline_ms: u64, lease: &mut OutLease) -> crate::ffi::Status {
        LiveInstance::drain(self, deadline_ms, lease)
    }
}

struct Closed;

impl Lifecycle for Closed {
    fn health(&self, _lease: &mut OutLease) -> crate::ffi::Status {
        crate::ffi::Status::FAULT
    }
    fn drain(&self, _deadline_ms: u64, _lease: &mut OutLease) -> crate::ffi::Status {
        crate::ffi::Status::FAULT
    }
}

const DRAIN_ON_STOP_MS: u64 = 0;

impl Drop for Instance {
    /// Drains the instance, then drops the live handle under the `ENTRY_CLOSE` owner/watch guard so close logs
    /// remain attributed and scrubbed before `_tether` releases the slot lease.
    fn drop(&mut self) {
        let _migration = crate::host_side::entry::MigrationScope::deny();
        // A refused drain (the instance does not serve) or a broken answer is already charged; close follows anyway.
        let _ = self.drain(DRAIN_ON_STOP_MS);
        drop(core::mem::replace(&mut self.life, Arc::new(Closed)));
        let closed: Arc<dyn Any + Send + Sync> = Arc::new(());
        let mut live = Some(core::mem::replace(&mut self.live, closed));
        let mut out = BufQueues::global().acquire(self.max_out);
        let _ = crate::host_side::entry::guard(
            self.slot,
            crate::host_side::watch::ENTRY_CLOSE,
            &mut out,
            |_| drop(live.take()),
        );
        drop(live);
    }
}

/// Single-chain async Need step driver.
///
/// Each `Driver::new` assigns a fresh `caller.chain`, and proxy methods borrow `&mut Driver` exclusively
/// so two live chains can never share a chain id.
pub struct Driver<'a, N: Needs> {
    needs: &'a N,
    caller: Caller<'a>,
    max_steps: u32,
    row: NeedRow,
    open: bool,
    store_migration: Option<Arc<crate::host_side::entry::StoreMigrationAdmission>>,
    answer_hint: Option<&'a AtomicUsize>,
}
impl<'a, N: Needs> Driver<'a, N> {
    /// Creates a driver with a fresh `caller.chain`, `max_steps = 10_000`, and the kind's default Need row.
    pub fn new(needs: &'a N, caller: Caller<'a>) -> Self {
        let mut caller = caller;
        caller.chain = next_chain();
        Driver {
            needs,
            caller,
            max_steps: 10_000,
            row: NeedRow::of(caller.kind, false),
            open: false,
            store_migration: None,
            answer_hint: None,
        }
    }
    pub fn with_max_steps(self, max_steps: u32) -> Self {
        Driver { max_steps, ..self }
    }
    pub fn caller(&self) -> &Caller<'a> {
        &self.caller
    }
    /// Attaches store-migration authority (honored only for `Store` open chains, whichever of this and
    /// [`Self::for_open`] is called first).
    pub fn with_store_migration(
        self,
        admission: Arc<crate::host_side::entry::StoreMigrationAdmission>,
    ) -> Self {
        Driver {
            store_migration: Some(admission),
            ..self
        }
    }
    /// The store-migration authority this chain's steps run under.
    fn migration(&self) -> Option<&Arc<crate::host_side::entry::StoreMigrationAdmission>> {
        self.store_migration
            .as_ref()
            .filter(|_| self.open && self.caller.kind == KindCode::Store)
    }
    /// Marks this driver as an image-owned `open` chain (audits faults instead of quarantining).
    pub fn for_open(self) -> Self {
        Driver {
            row: NeedRow::of(self.caller.kind, true),
            open: true,
            ..self
        }
    }
    /// Replaces the allowed Need op mask (e.g. `NeedRow::EMPTY` or `row.with_directory()`).
    pub fn with_row(self, row: NeedRow) -> Self {
        Driver { row, ..self }
    }
    /// Pre-sizes the initial answer buffer from `hint` and updates `hint` when the answer size class changes.
    pub fn with_answer_hint(self, hint: &'a AtomicUsize) -> Self {
        Driver {
            answer_hint: Some(hint),
            ..self
        }
    }

    /// Runs the Need step loop to completion, validating Need replies, enforcing step/deadline bounds,
    /// cancelling on drop, and releasing chain resources iff any Need ran.
    pub async fn run<'i, K, F>(
        &mut self,
        entry: u8,
        max_out: usize,
        req: HostOut,
        start: F,
    ) -> Result<Finished<K>, CallError>
    where
        K: Kind,
        F: FnOnce(&mut HostOut, &mut OutLease) -> First<'i, K> + Send,
    {
        let caller = &self.caller;
        let hint = self.answer_hint;
        let sized = hint.map_or(0, |hint| hint.load(Ordering::Relaxed));
        let mut guard: ChainGuard<'_, 'i, N, K> = ChainGuard {
            chain: None,
            needs: self.needs,
            caller,
            image_owned: self.open,
            needed: false,
            bufs: ChainBufs {
                req,
                out: [block_for(max_out, sized), HostOut::default()],
                results: HostOut::default(),
            },
        };
        let first = {
            let ChainBufs { req, out, .. } = &mut guard.bufs;
            step(caller.slot, entry, self.migration(), &mut out[0], |lease| {
                start(req, lease)
            })
        };
        self.run_started(max_out, sized, guard, first).await
    }

    #[inline(never)]
    async fn run_started<'g, 'i, K: Kind>(
        &'g self,
        max_out: usize,
        sized: usize,
        mut guard: ChainGuard<'g, 'i, N, K>,
        first: Option<First<'i, K>>,
    ) -> Result<Finished<K>, CallError> {
        let caller = &self.caller;
        let hint = self.answer_hint;
        let (mut status, mut instance) = match first {
            None => return Err(CallError::Fault(FaultReason::BadInstance)),
            Some(First::Done(status, instance)) => (status, instance),
            Some(First::Need(chain)) => {
                guard.chain = Some(chain);
                (Status::NEED, None)
            }
        };
        let mut cur = 0usize;
        let mut steps = 0u32;
        while status == Status::NEED {
            steps += 1;
            if steps > self.max_steps {
                return Err(CallError::Steps);
            }
            if Instant::now() > caller.deadline {
                return Err(CallError::Deadline);
            }
            let tok = guard.chain.as_ref().map_or(0, Chain::token);
            let count = match check_need_answer(guard.bufs.out[cur].bytes(), tok, self.row) {
                Ok(count) => count,
                Err(reason) => {
                    guard.cancel();
                    return Err(self.fault(reason));
                }
            };
            guard.needed = true;
            guard.bufs.on_need(max_out);
            {
                let ChainBufs { out, results, .. } = &mut guard.bufs;
                if let Err(reason) = run_needs(
                    self.needs,
                    caller,
                    out[cur].bytes(),
                    results,
                    count,
                    max_out,
                )
                .await
                {
                    guard.cancel();
                    return Err(self.fault(reason));
                }
            }
            let next = 1 - cur;
            let resumed = {
                let Some(chain) = guard.chain.as_mut() else {
                    return Err(self.fault(FaultReason::MissingToken));
                };
                resume_tap(caller.slot, guard.bufs.results.bytes());
                // The block itself is lent, never copied: it may hold secrets, and goes back zeroed.
                let (results, _) = crate::host_side::proxy::staged(&mut guard.bufs.results);
                step(
                    caller.slot,
                    ENTRY_RESUME,
                    self.migration(),
                    &mut guard.bufs.out[next],
                    |lease| chain.resume_with(results, lease),
                )
            };
            guard.bufs.out[cur].reset();
            guard.bufs.results.reset();
            cur = next;
            match resumed {
                None => return Err(CallError::Fault(FaultReason::BadInstance)),
                Some(Resumed::Need) => {}
                Some(Resumed::Done(done, opened)) => {
                    status = done;
                    instance = opened;
                    guard.chain = None;
                }
            }
        }
        match status {
            Status::OK | Status::REFUSED | Status::FAILED => {
                let buf = core::mem::take(&mut guard.bufs.out[cur]);
                if let Some(hint) = hint {
                    note_size(hint, sized, buf.bytes().len());
                }
                match OwnedAnswer::new(status, buf) {
                    Ok(answer) => Ok(Finished { answer, instance }),
                    Err(reason) => {
                        // The refused instance closes under this slot's owner and watchdog.
                        if let Some(live) = instance {
                            let _ = step_fixed(caller.slot, watch::ENTRY_CLOSE, &mut [], |_| {
                                drop(live)
                            });
                        }
                        Err(self.fault(reason))
                    }
                }
            }
            Status::FAULT if has_need(guard.bufs.out[cur].bytes()) => {
                Err(self.fault(FaultReason::MissingToken))
            }
            Status::FAULT => Err(self.fault(FaultReason::Panic)),
            Status(other) => Err(self.fault(FaultReason::BadStatus(other))),
        }
    }

    /// A FAULT this chain met: reported to the fault sink (Instance owner: quarantine + audit `plugin_fault`;
    /// Image owner: audit, the instance-to-be refused) and returned.
    fn fault(&self, reason: FaultReason) -> CallError {
        report_fault(self.caller.slot, self.open, reason)
    }
}

/// Installs the process-wide fault sink `sink(slot, image_owned, reason)` (first call wins).
pub fn set_fault_sink(sink: fn(slot: u32, image_owned: bool, reason: FaultReason)) {
    let _ = FAULT_SINK.set(sink);
}

pub(crate) fn report_fault(slot: u32, image_owned: bool, reason: FaultReason) -> CallError {
    if let Some(sink) = FAULT_SINK.get() {
        sink(slot, image_owned, reason);
    }
    CallError::Fault(reason)
}

static FAULT_SINK: OnceLock<fn(u32, bool, FaultReason)> = OnceLock::new();

/// Installs the post-gate answer refusal sink `sink(slot, reason)` (first call wins).
pub fn set_refusal_sink(sink: fn(slot: u32, reason: FaultReason)) {
    let _ = REFUSAL_SINK.set(sink);
}

pub(crate) fn report_refusal(slot: u32, reason: FaultReason) -> CallError {
    match REFUSAL_SINK.get() {
        Some(sink) => {
            sink(slot, reason);
            CallError::Fault(reason)
        }
        None => report_fault(slot, false, reason),
    }
}

static REFUSAL_SINK: OnceLock<fn(u32, FaultReason)> = OnceLock::new();

/// Installs a tap invoked before resuming a parked chain with Need result bytes (first call wins).
pub fn set_resume_tap(tap: fn(slot: u32, results: &[u8])) {
    let _ = RESUME_TAP.set(tap);
}

static RESUME_TAP: OnceLock<fn(u32, &[u8])> = OnceLock::new();

#[inline(always)]
fn resume_tap(slot: u32, results: &[u8]) {
    if let Some(tap) = RESUME_TAP.get() {
        tap(slot, results);
    }
}

/// What the first step of a chain came to: a final status (and, for `open`, the instance its INSTANCE named),
/// or a parked chain on NEED. Built from busbar-ffi's `Started` (kind methods) or `OpenAnswer` (`open`).
pub enum First<'i, K: Kind> {
    Done(Status, Option<LiveInstance<K>>),
    Need(Chain<'i, K>),
}
impl<'i, K: Kind> From<Started<'i, K>> for First<'i, K> {
    fn from(started: Started<'i, K>) -> Self {
        match started {
            Started::Done(status) => First::Done(status, None),
            Started::Need(chain) => First::Need(chain),
        }
    }
}
impl<K: Kind> From<OpenAnswer<K>> for First<'static, K> {
    fn from(answer: OpenAnswer<K>) -> Self {
        match answer {
            OpenAnswer::Done(status, instance) => First::Done(status, instance),
            OpenAnswer::Chain(chain) => First::Need(chain),
        }
    }
}

/// A finished chain: its validated answer and, for an `open` chain answering OK + INSTANCE, the instance (the
/// registry builds its handle in this same poll, §10.4).
pub struct Finished<K: Kind> {
    pub answer: OwnedAnswer,
    pub instance: Option<LiveInstance<K>>,
}

/// Bitmask of Need ops permitted for a chain (disallowed ops fault with `NeedNotAllowed`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NeedRow(u16);
impl NeedRow {
    pub const EMPTY: NeedRow = NeedRow(0);
    const CONN: u16 = (1 << op::OPEN)
        | (1 << op::STARTTLS)
        | (1 << op::WRITE)
        | (1 << op::READ)
        | (1 << op::CLOSE);
    const FETCH: u16 = 1 << op::FETCH;
    const SECRET: u16 = 1 << op::SECRET;
    const RECORD: u16 = 1 << op::RECORD;
    const CHILD: u16 = 1 << op::CHILD;
    /// Default Need row for `kind` (`Transport` permits `SECRET` only during `open`).
    pub const fn of(kind: KindCode, open: bool) -> NeedRow {
        NeedRow(match kind {
            KindCode::Store => Self::CONN | Self::SECRET,
            KindCode::Secret | KindCode::Export => Self::CONN | Self::FETCH | Self::SECRET,
            KindCode::Auth => Self::CONN | Self::FETCH | Self::SECRET | Self::RECORD,
            KindCode::Hook => Self::FETCH | Self::SECRET | Self::RECORD | Self::CHILD,
            KindCode::Plane => Self::FETCH | Self::SECRET | Self::RECORD | (1 << op::CREDENTIAL),
            KindCode::Transport if open => Self::SECRET,
            KindCode::Transport => 0,
        })
    }
    /// Enables `DIRECTORY` for `FB_PROVISION` auth `serve`/`refresh` chains.
    pub const fn with_directory(self) -> NeedRow {
        NeedRow(self.0 | (1 << op::DIRECTORY))
    }
    pub const fn allows(self, op: u32) -> bool {
        op < 16 && (self.0 & (1 << op)) != 0
    }
}

/// Owns an in-flight chain and guarantees drop order: cancel under owner/watch scope, release Needs if used,
/// then zero and return pooled buffers.
pub(crate) struct ChainGuard<'g, 'i, N: Needs, K: Kind> {
    chain: Option<Chain<'i, K>>,
    needs: &'g N,
    caller: &'g Caller<'g>,
    image_owned: bool,
    needed: bool,
    bufs: ChainBufs,
}

impl<N: Needs, K: Kind> ChainGuard<'_, '_, N, K> {
    fn cancel(&mut self) {
        let _migration = crate::host_side::entry::MigrationScope::deny();
        let Some(chain) = self.chain.take() else {
            return;
        };
        let _outermost = Outermost::enter();
        let status = {
            let _owner = crate::host_side::entry::Owning::set(self.caller.slot);
            let _watched = Watched::enter(self.caller.slot, ENTRY_CANCEL);
            chain.cancel()
        };
        cancelled(self.caller.slot, self.image_owned, status);
    }
}

/// What a `cancel` answered: OK is nothing; FAULT (a panicking `Drop` in the plugin) or any other status is the
/// owner's fault, reported to the sink (an instance's: quarantine and audit; an image's `open` chain: audit).
fn cancelled(slot: u32, image_owned: bool, status: Status) {
    match status {
        Status::OK => {}
        Status::FAULT => {
            report_fault(slot, image_owned, FaultReason::Panic);
        }
        Status(other) => {
            report_fault(slot, image_owned, FaultReason::BadStatus(other));
        }
    }
}

/// Cancels a dropped session under the instance's owner/watch scope with migration denied.
fn session_cancel(slot: u32, cancel: &mut dyn FnMut() -> Status) {
    let _outermost = Outermost::enter();
    let _migration = crate::host_side::entry::MigrationScope::deny();
    let status = {
        let _owner = crate::host_side::entry::Owning::set(slot);
        let _watched = Watched::enter(slot, ENTRY_CANCEL);
        cancel()
    };
    cancelled(slot, false, status);
}

impl<N: Needs, K: Kind> Drop for ChainGuard<'_, '_, N, K> {
    fn drop(&mut self) {
        self.cancel();
        if self.needed {
            self.needs.release(self.caller);
        }
    }
}

/// The watchdog word for one step: set on entry, restored on return and on unwind.
struct Watched {
    _entry: watch::Entry,
}
impl Watched {
    fn enter(slot: u32, entry: u8) -> Watched {
        Watched {
            _entry: watch::Entry::enter(slot, entry),
        }
    }
}

std::thread_local! {
    /// Entries of this thread now running inside `step`/`step_fixed`, outermost included.
    static ENTRY_DEPTH: core::cell::Cell<u32> = const { core::cell::Cell::new(0) };
}

/// Resets and zeroes the thread-local crypto arena when the outermost entry on this thread exits.
struct Outermost;

impl Outermost {
    fn enter() -> Outermost {
        ENTRY_DEPTH.with(|depth| depth.set(depth.get().saturating_add(1)));
        Outermost
    }
}

impl Drop for Outermost {
    fn drop(&mut self) {
        let left = ENTRY_DEPTH.with(|depth| {
            let left = depth.get().saturating_sub(1);
            depth.set(left);
            left
        });
        if left == 0 {
            crate::host_side::host_vt::reset_arena();
        }
    }
}

/// Runs one plugin entry under the outermost-arena, migration, owner, and watchdog guards.
///
/// Returns `None` if `busbar-ffi`'s `ACTIVE` nesting stack is full (host-side limit, not a plugin fault).
pub(crate) fn step<R>(
    slot: u32,
    entry: u8,
    migration: Option<&Arc<crate::host_side::entry::StoreMigrationAdmission>>,
    out: &mut HostOut,
    call: impl FnOnce(&mut OutLease) -> R,
) -> Option<R> {
    let _outermost = Outermost::enter();
    let _migration = crate::host_side::entry::MigrationScope::set(migration.map(Arc::clone));
    let _owner = crate::host_side::entry::Owning::set(slot);
    let _watched = Watched::enter(slot, entry);
    out.lend(call)
}

/// Acquires a pooled `HostOut` pre-sized to the class that holds `bytes` (clamped to `max_out`).
pub fn block_for(max_out: usize, bytes: usize) -> HostOut {
    let mut out = BufQueues::global().acquire(max_out);
    let bytes = bytes.min(max_out);
    if bytes > out.capacity() {
        let _ = out.room(bytes);
    }
    out
}

/// Updates the size hint `last` only when `now` falls in a different buffer-slab class than `seen`.
pub fn note_size(last: &AtomicUsize, seen: usize, now: usize) {
    if class_index(now) != class_index(seen) {
        last.store(now, Ordering::Relaxed);
    }
}

/// The buffer-store class that holds `bytes` (None: past the largest).
fn class_index(bytes: usize) -> Option<usize> {
    crate::ffi::host::CLASSES
        .iter()
        .position(|&class| class >= bytes)
}

/// One synchronous entry on caller-owned, fixed output storage. Uses the same owner and watchdog guards
/// as `step`; the loan cannot grow, escape the callback, or transfer the lender's allocation.
pub(crate) fn step_fixed<R>(
    slot: u32,
    entry: u8,
    out: &mut [u8],
    call: impl for<'loan> FnOnce(&mut OutLease<'loan>) -> R,
) -> Option<R> {
    let _outermost = Outermost::enter();
    let _migration = crate::host_side::entry::MigrationScope::deny();
    let _owner = crate::host_side::entry::Owning::set(slot);
    let _watched = Watched::enter(slot, entry);
    OutLease::with_fixed(out, call)
}

/// At most this many Needs in one step (§6.1); more is FAULT.
const MAX_NEEDS: usize = 64;

/// Whether an answer holds a NEED record (a FAULT that came from a NEED answer with no usable TOKEN).
fn has_need(bytes: &[u8]) -> bool {
    Records::new(bytes)
        .filter_map(Result::ok)
        .any(|rec| rec.tag == tag::NEED)
}

/// A NEED answer, before any Need runs: well framed, only NEED and TOKEN records, exactly one TOKEN and it is
/// this chain's, 1..=64 NEEDs, each NEED's op in the row. The NEED count, or the FAULT.
fn check_need_answer(bytes: &[u8], tok: Token, row: NeedRow) -> Result<usize, FaultReason> {
    let mut tokens = 0usize;
    let mut needs = 0usize;
    for rec in Records::new(bytes) {
        let rec = rec.map_err(FaultReason::BadRecords)?;
        match rec.tag {
            tag::TOKEN => {
                let token = rec.pod::<TokenRec>().map_err(FaultReason::BadRecords)?;
                if token.token != tok || tok == 0 {
                    return Err(FaultReason::BadToken);
                }
                tokens += 1;
            }
            tag::NEED => {
                let (need, _) = rec.pod_tail::<NeedRec>().map_err(FaultReason::BadRecords)?;
                if !row.allows(need.op) {
                    return Err(FaultReason::NeedNotAllowed(need.op));
                }
                needs += 1;
            }
            other => return Err(FaultReason::UnknownTag(other)),
        }
    }
    match tokens {
        0 => Err(FaultReason::MissingToken),
        1 if (1..=MAX_NEEDS).contains(&needs) => Ok(needs),
        1 => Err(FaultReason::BadRecords(RecErr::Size)),
        _ => Err(FaultReason::BadToken),
    }
}

/// Runs a checked NEED answer's Needs in order, writing one NEED_RES per Need into `results`. A Need that
/// breaks its decode row is INVALID without running; the first failure makes the rest SKIPPED. Each Need's data
/// cap leaves room for every later Need's fixed part, so every Need gets its record.
async fn run_needs<N: Needs>(
    needs: &N,
    cx: &Caller<'_>,
    answer: &[u8],
    results: &mut HostOut,
    count: usize,
    max_out: usize,
) -> Result<(), FaultReason> {
    let mut failed = false;
    let mut left = count;
    for rec in Records::new(answer).filter_map(Result::ok) {
        if rec.tag != tag::NEED {
            continue;
        }
        left = left.saturating_sub(1);
        let op = NeedRec::read_from_prefix(rec.body).map_or(0, |(need, _)| need.op);
        let reserved = RES_FIXED.saturating_mul(left + 1);
        let cap = max_out.saturating_sub(results.bytes().len().saturating_add(reserved));
        let mut res =
            NeedOut::begin(results, op, cap).map_err(|_| FaultReason::BadRecords(RecErr::Size))?;
        if failed {
            res.finish(need_status::SKIPPED);
            continue;
        }
        let outcome = match decode_need(rec.body) {
            Ok(need) => run_one(needs, cx, need, &mut res).await,
            Err(err) => Err(err),
        };
        match outcome {
            Ok(()) => res.finish(need_status::OK),
            Err(err) => {
                failed = true;
                res.finish(status_of(err));
            }
        }
    }
    Ok(())
}

async fn run_one<N: Needs>(
    needs: &N,
    cx: &Caller<'_>,
    need: Need<'_>,
    res: &mut NeedOut<'_>,
) -> Result<(), NeedErr> {
    match need {
        Need::Open(n) => needs.open(cx, n, res).await,
        Need::StartTls { conn, tls } => needs.starttls(cx, conn, tls, res).await,
        Need::Write { conn, bytes } => needs.write(cx, conn, bytes, res).await,
        Need::Read { conn, max } => needs.read(cx, conn, max, res).await,
        Need::Close { conn, reusable } => {
            needs.close(cx, conn, reusable).await;
            Ok(())
        }
        Need::Fetch(n) => needs.fetch(cx, n, res).await,
        Need::Secret { handle } => needs.secret(cx, handle, res).await,
        Need::Record(n) => needs.record(cx, n, res).await,
        Need::Directory(n) => needs.directory(cx, n, res).await,
        Need::UnboundCredential => Err(NeedErr::Denied),
        Need::Child { payload } => needs.child(cx, payload, res).await,
    }
}

/// One decoded Need, exactly what its handler gets (§10.3). Produced only by `decode_need`, so every value is
/// well formed for its row of the decode table.
#[derive(Clone, Copy)]
pub enum Need<'a> {
    Open(OpenNeed<'a>),
    StartTls {
        conn: ConnId,
        tls: TlsMode<'a>,
    },
    Write {
        conn: ConnId,
        bytes: &'a [u8],
    },
    Read {
        conn: ConnId,
        max: u32,
    },
    Close {
        conn: ConnId,
        reusable: bool,
    },
    Fetch(FetchNeed<'a>),
    Secret {
        handle: u32,
    },
    Record(RecordNeed<'a>),
    Directory(DirNeed<'a>),
    /// Plane chains (open and admin) have no request authority.
    UnboundCredential,
    /// Payload for the single granted child request.
    Child {
        payload: &'a [u8],
    },
}

const INVALID: NeedErr = NeedErr::Invalid;

/// Ok when `cond` holds, else INVALID.
fn ensure(cond: bool) -> Result<(), NeedErr> {
    if cond { Ok(()) } else { Err(INVALID) }
}

fn text(bytes: &[u8]) -> Result<&str, NeedErr> {
    core::str::from_utf8(bytes).map_err(|_| INVALID)
}

/// A NEED body split into its Pod and its four arguments (back to back, lengths in `lens`, nothing after).
fn split(body: &[u8]) -> Result<(NeedRec, [&[u8]; 4]), NeedErr> {
    let (rec, mut tail) = NeedRec::read_from_prefix(body).map_err(|_| INVALID)?;
    let mut args: [&[u8]; 4] = [&[]; 4];
    for (arg, &len) in args.iter_mut().zip(rec.lens.iter()) {
        let len = usize::try_from(len).map_err(|_| INVALID)?;
        let (this, rest) = tail.split_at_checked(len).ok_or(INVALID)?;
        *arg = this;
        tail = rest;
    }
    ensure(tail.is_empty())?;
    Ok((rec, args))
}

/// The stated egress class (bits 16..=19), 0..=4.
fn egress_of(flags: u32) -> Result<u32, NeedErr> {
    let class = (flags & need_flag::EGRESS_MASK) >> need_flag::EGRESS_SHIFT;
    ensure(class <= egress::LOOPBACK_ALLOWED)?;
    Ok(class)
}

/// A conn id (`a`): never 0.
fn conn(a: u64) -> Result<ConnId, NeedErr> {
    ensure(a != 0)?;
    Ok(ConnId(a))
}

/// Nested PAIR records, each a well-formed pair.
fn pairs(arg: &[u8], max: usize) -> Result<Records<'_>, NeedErr> {
    let recs = Records::new(arg);
    let mut n = 0usize;
    for rec in recs {
        let rec = rec.map_err(|_| INVALID)?;
        ensure(rec.tag == tag::PAIR)?;
        rec.pair().map_err(|_| INVALID)?;
        n += 1;
    }
    ensure(n <= max)?;
    Ok(recs)
}

/// Fail-closed decoder for one `NEED` record body; unused fields/args or malformed payloads return `Invalid`.
pub fn decode_need(body: &[u8]) -> Result<Need<'_>, NeedErr> {
    let (rec, [a0, a1, a2, a3]) = split(body)?;
    let mode = rec.flags & need_flag::TLS_MASK;
    match rec.op {
        op::OPEN => {
            ensure(rec.flags & !(need_flag::TLS_MASK | need_flag::EGRESS_MASK) == 0)?;
            let egress = egress_of(rec.flags)?;
            ensure(rec.a == 0 && rec.b == 0 && a3.is_empty())?;
            let dest = text(a0)?;
            ensure(!dest.is_empty())?;
            let (sni, alpn) = (text(a1)?, text(a2)?);
            let tls = match mode {
                need_flag::TLS_NONE => {
                    ensure(rec.secret == 0 && rec.trust == 0 && sni.is_empty() && alpn.is_empty())?;
                    TlsMode::None
                }
                need_flag::TLS_REQUIRED => {
                    ensure(rec.secret == 0)?;
                    TlsMode::Required {
                        sni,
                        alpn,
                        trust: rec.trust,
                    }
                }
                need_flag::TLS_MUTUAL if rec.secret != 0 => TlsMode::Mutual {
                    sni,
                    alpn,
                    trust: rec.trust,
                    cert: rec.secret,
                },
                need_flag::TLS_INBAND => TlsMode::Inband {
                    sni,
                    alpn,
                    trust: rec.trust,
                    cert: (rec.secret != 0).then_some(rec.secret),
                },
                _ => return Err(INVALID),
            };
            Ok(Need::Open(OpenNeed { dest, tls, egress }))
        }
        op::STARTTLS => {
            ensure(rec.flags & !need_flag::TLS_MASK == 0)?;
            ensure(rec.b == 0 && a2.is_empty() && a3.is_empty())?;
            let conn = conn(rec.a)?;
            let (sni, alpn) = (text(a0)?, text(a1)?);
            let tls = match mode {
                need_flag::TLS_REQUIRED if rec.secret == 0 => TlsMode::Required {
                    sni,
                    alpn,
                    trust: rec.trust,
                },
                need_flag::TLS_MUTUAL if rec.secret != 0 => TlsMode::Mutual {
                    sni,
                    alpn,
                    trust: rec.trust,
                    cert: rec.secret,
                },
                _ => return Err(INVALID),
            };
            Ok(Need::StartTls { conn, tls })
        }
        op::WRITE => {
            ensure(rec.flags == 0 && rec.b == 0 && rec.secret == 0 && rec.trust == 0)?;
            ensure(a1.is_empty() && a2.is_empty() && a3.is_empty())?;
            Ok(Need::Write {
                conn: conn(rec.a)?,
                bytes: a0,
            })
        }
        op::READ => {
            ensure(rec.flags == 0 && rec.secret == 0 && rec.trust == 0)?;
            ensure(a0.is_empty() && a1.is_empty() && a2.is_empty() && a3.is_empty())?;
            let max = u32::try_from(rec.b).map_err(|_| INVALID)?;
            ensure(max != 0)?;
            Ok(Need::Read {
                conn: conn(rec.a)?,
                max,
            })
        }
        op::CLOSE => {
            ensure(rec.flags & !need_flag::REUSABLE == 0)?;
            ensure(rec.b == 0 && rec.secret == 0 && rec.trust == 0)?;
            ensure(a0.is_empty() && a1.is_empty() && a2.is_empty() && a3.is_empty())?;
            Ok(Need::Close {
                conn: conn(rec.a)?,
                reusable: rec.flags & need_flag::REUSABLE != 0,
            })
        }
        op::FETCH => {
            const STATUS_ONLY: u32 = crate::vocab::net1::FETCH_STATUS_ONLY;
            ensure(rec.flags & !(need_flag::TLS_MASK | need_flag::EGRESS_MASK | STATUS_ONLY) == 0)?;
            let egress = egress_of(rec.flags)?;
            ensure(rec.a == 0)?;
            // Status-only FETCH discards the body, so setting a max_body limit is rejected.
            ensure(rec.flags & STATUS_ONLY == 0 || rec.b == 0)?;
            let cert = match mode {
                need_flag::TLS_NONE if rec.secret == 0 => None,
                need_flag::TLS_MUTUAL if rec.secret != 0 => Some(rec.secret),
                _ => return Err(INVALID),
            };
            let (method, url) = (text(a0)?, text(a1)?);
            ensure(!method.is_empty() && !url.is_empty())?;
            Ok(Need::Fetch(FetchNeed {
                method,
                url,
                headers: pairs(a2, usize::MAX)?,
                body: a3,
                max_body: rec.b,
                trust: rec.trust,
                cert,
                egress,
                status_only: rec.flags & STATUS_ONLY != 0,
            }))
        }
        op::SECRET => {
            ensure(rec.flags == 0 && rec.a == 0 && rec.b == 0 && rec.trust == 0)?;
            ensure(a0.is_empty() && a1.is_empty() && a2.is_empty() && a3.is_empty())?;
            ensure(rec.secret != 0)?;
            Ok(Need::Secret { handle: rec.secret })
        }
        op::RECORD => decode_record(&rec, [a0, a1, a2, a3]).map(Need::Record),
        op::DIRECTORY => decode_directory(&rec, [a0, a1, a2, a3]).map(Need::Directory),
        op::CREDENTIAL => {
            use crate::need::credential::{MINT, REVOKE};
            ensure(
                matches!(rec.flags, MINT | REVOKE)
                    && rec.a == 0
                    && rec.b == 0
                    && rec.secret == 0
                    && rec.trust == 0,
            )?;
            ensure(!a0.is_empty() && a1.is_empty() && a2.is_empty() && a3.is_empty())?;
            Ok(Need::UnboundCredential)
        }
        op::CHILD => {
            // The plugin names no plane, route, member, credential or URL: every field but the payload is 0.
            ensure(
                rec.flags == 0 && rec.a == 0 && rec.b == 0 && rec.secret == 0 && rec.trust == 0,
            )?;
            ensure(a1.is_empty() && a2.is_empty() && a3.is_empty())?;
            Ok(Need::Child { payload: a0 })
        }
        _ => Err(INVALID),
    }
}

fn decode_record<'a>(rec: &NeedRec, args: [&'a [u8]; 4]) -> Result<RecordNeed<'a>, NeedErr> {
    let [key, value, a2, a3] = args;
    ensure(rec.secret == 0 && rec.trust == 0 && a2.is_empty() && a3.is_empty())?;
    if rec.flags & need_flag::REC_SEALED != 0 {
        return match rec.flags & !need_flag::REC_SEALED {
            need_flag::REC_GET => {
                ensure(rec.a == 0 && rec.b == 0 && value.is_empty())?;
                Ok(RecordNeed::GetSealed(key))
            }
            need_flag::REC_PUT => {
                ensure(rec.b == 0)?;
                Ok(RecordNeed::PutSealed(key, value, rec.a))
            }
            need_flag::REC_CLAIM => {
                ensure(rec.b == 0)?;
                Ok(RecordNeed::ClaimSealed(key, value, rec.a))
            }
            _ => Err(INVALID),
        };
    }
    match rec.flags {
        need_flag::REC_GET | need_flag::REC_DEL => {
            ensure(rec.a == 0 && rec.b == 0 && value.is_empty())?;
            Ok(if rec.flags == need_flag::REC_GET {
                RecordNeed::Get(key)
            } else {
                RecordNeed::Del(key)
            })
        }
        need_flag::REC_PUT => {
            ensure(rec.b == 0)?;
            Ok(RecordNeed::Put(key, value, rec.a))
        }
        need_flag::REC_CLAIM => {
            ensure(rec.b == 0)?;
            Ok(RecordNeed::Claim(key, value, rec.a))
        }
        need_flag::REC_LIST => {
            ensure(rec.a == 0 && value.is_empty())?;
            Ok(RecordNeed::List(
                key,
                u32::try_from(rec.b).map_err(|_| INVALID)?,
            ))
        }
        need_flag::REC_COMMIT => {
            ensure(rec.a == 0 && rec.b == 0 && value.is_empty())?;
            Ok(RecordNeed::Commit(commit_records(key)?))
        }
        _ => Err(INVALID),
    }
}

/// A COMMIT's nested records: REC_PRED* then REC_PUT/REC_DEL, 1..=MAX_OPS, each well formed with a key (§12.5).
fn commit_records(arg: &[u8]) -> Result<Records<'_>, NeedErr> {
    let recs = Records::new(arg);
    let allowed = commit::REC_CALLER;
    let mut n = 0u32;
    let mut mutating = false;
    for rec in recs {
        let rec = rec.map_err(|_| INVALID)?;
        n += 1;
        match rec.tag {
            tag::REC_PRED => {
                ensure(!mutating)?;
                let (head, tail) = rec.pod_tail::<RecPredRec>().map_err(|_| INVALID)?;
                ensure(head.flags & !(commit::PRED_MASK | allowed) == 0)?;
                let key = usize::try_from(head.key_len).map_err(|_| INVALID)?;
                ensure((1..=tail.len()).contains(&key))?;
                match head.flags & commit::PRED_MASK {
                    commit::PRED_ABSENT | commit::PRED_PRESENT => ensure(key == tail.len())?,
                    commit::PRED_EQUALS => {}
                    _ => return Err(INVALID),
                }
            }
            tag::REC_PUT => {
                mutating = true;
                let (head, tail) = rec.pod_tail::<RecPutRec>().map_err(|_| INVALID)?;
                ensure(head.flags & !allowed == 0)?;
                let key = usize::try_from(head.key_len).map_err(|_| INVALID)?;
                ensure((1..=tail.len()).contains(&key))?;
            }
            tag::REC_DEL => {
                mutating = true;
                let (head, key) = rec.pod_tail::<RecDelRec>().map_err(|_| INVALID)?;
                ensure(head.flags & !allowed == 0 && head._r == 0 && !key.is_empty())?;
            }
            _ => return Err(INVALID),
        }
    }
    ensure((1..=commit::MAX_OPS).contains(&n))?;
    Ok(recs)
}

/// An id-shaped argument: non-empty UTF-8 of at most `dir::MAX_ID` bytes.
fn dir_id(arg: &[u8]) -> Result<&str, NeedErr> {
    ensure(!arg.is_empty() && arg.len() <= dir::MAX_ID as usize)?;
    text(arg)
}

fn decode_directory<'a>(rec: &NeedRec, args: [&'a [u8]; 4]) -> Result<DirNeed<'a>, NeedErr> {
    let [a0, a1, a2, a3] = args;
    let flags = rec.flags;
    ensure(flags & !(0xFFFF | dir::PULL) == 0)?;
    ensure(rec.secret == 0 && rec.trust == 0 && rec.b == 0)?;
    let op = flags & dir::OP_MASK;
    let kind = (flags >> dir::KIND_SHIFT) & 0xF;
    let apply = (flags >> dir::APPLY_SHIFT) & 0xF;
    let state = (flags >> dir::STATE_SHIFT) & 0xF;
    let pull = flags & dir::PULL != 0;
    let counts = op == dir::SCAN || op == dir::COUNT;
    ensure(kind == dir::SUBJECT || kind == dir::GROUP || (kind == dir::MEMBER && counts))?;
    ensure(apply == 0 || op == dir::APPLY)?;
    ensure(apply & dir::APPLY_REPLACE_MEMBERS == 0 || kind == dir::GROUP)?;
    ensure(!pull || op == dir::CREATE || op == dir::APPLY)?;
    let live = |s: u32| s == dir::STATE_ACTIVE || s == dir::STATE_INACTIVE;
    match op {
        dir::CREATE if kind == dir::SUBJECT => ensure(live(state))?,
        dir::APPLY if apply & dir::APPLY_STATE != 0 => ensure(kind == dir::SUBJECT && live(state))?,
        _ => ensure(state == 0)?,
    }
    ensure(rec.a == 0 || op == dir::APPLY || op == dir::DELETE || op == dir::SCAN)?;
    let scope = |arg: &'a [u8]| -> Result<&'a str, NeedErr> {
        if kind == dir::MEMBER {
            dir_id(arg)
        } else {
            ensure(arg.is_empty())?;
            Ok("")
        }
    };
    match op {
        dir::GET => {
            ensure(a1.is_empty() && a2.is_empty() && a3.is_empty())?;
            Ok(DirNeed::Get {
                kind,
                id: dir_id(a0)?,
            })
        }
        dir::LOOKUP => {
            ensure(a2.is_empty() && a3.is_empty())?;
            ensure(a1.len() <= dir::MAX_DOCUMENT as usize)?;
            Ok(DirNeed::Lookup {
                kind,
                index: dir_id(a0)?,
                value: a1,
            })
        }
        dir::SCAN => {
            ensure(a2.is_empty() && a3.is_empty() && a1.len() <= dir::MAX_ID as usize)?;
            let limit = match u32::try_from(rec.a) {
                Ok(n) if (1..=dir::MAX_SCAN).contains(&n) => n,
                _ => dir::MAX_SCAN,
            };
            Ok(DirNeed::Scan {
                kind,
                scope: scope(a0)?,
                after: text(a1)?,
                limit,
            })
        }
        dir::COUNT => {
            ensure(a1.is_empty() && a2.is_empty() && a3.is_empty())?;
            Ok(DirNeed::Count {
                kind,
                scope: scope(a0)?,
            })
        }
        dir::CREATE => {
            ensure(a0.is_empty() && a3.is_empty() && a1.len() <= dir::MAX_DOCUMENT as usize)?;
            Ok(DirNeed::Create {
                kind,
                state,
                pull,
                document: a1,
                indexes: pairs(a2, dir::MAX_INDEXES as usize)?,
            })
        }
        dir::APPLY => {
            ensure(a1.len() <= dir::MAX_DOCUMENT as usize)?;
            ensure(apply & dir::APPLY_DOCUMENT != 0 || a1.is_empty())?;
            ensure(apply & dir::APPLY_INDEXES != 0 || a2.is_empty())?;
            ensure(kind == dir::GROUP || a3.is_empty())?;
            Ok(DirNeed::Apply {
                kind,
                id: dir_id(a0)?,
                expected_version: rec.a,
                apply,
                state,
                document: a1,
                indexes: pairs(a2, dir::MAX_INDEXES as usize)?,
                members: members(a3)?,
            })
        }
        dir::DELETE => {
            ensure(a1.is_empty() && a2.is_empty() && a3.is_empty())?;
            Ok(DirNeed::Delete {
                kind,
                id: dir_id(a0)?,
                expected_version: rec.a,
            })
        }
        _ => Err(INVALID),
    }
}

/// An APPLY's member changes: DM_ADD/DM_REMOVE/DM_REPLACE records, each an id, at most MAX_MEMBERS_PER_APPLY.
fn members(arg: &[u8]) -> Result<Records<'_>, NeedErr> {
    let recs = Records::new(arg);
    let mut n = 0u32;
    for rec in recs {
        let rec = rec.map_err(|_| INVALID)?;
        ensure(matches!(
            rec.tag,
            dir::DM_ADD | dir::DM_REMOVE | dir::DM_REPLACE
        ))?;
        dir_id(rec.body)?;
        n += 1;
    }
    ensure(n <= dir::MAX_MEMBERS_PER_APPLY)?;
    Ok(recs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::{Reply, Writer};
    use zerocopy::IntoBytes;

    /// A NEED body: the Pod (lens filled in) and its four arguments back to back.
    fn body(
        op: u32,
        flags: u32,
        a: u64,
        b: u64,
        secret: u32,
        trust: u32,
        args: [&[u8]; 4],
    ) -> Vec<u8> {
        let rec = NeedRec {
            op,
            flags,
            a,
            b,
            secret,
            trust,
            lens: args.map(|arg| arg.len() as u32),
        };
        let mut bytes = rec.as_bytes().to_vec();
        for arg in args {
            bytes.extend_from_slice(arg);
        }
        bytes
    }
    const E: &[u8] = &[];

    const DEST: &[u8] = b"db:5432";

    #[test]
    fn a_size_is_noted_only_when_its_class_changes() {
        let last = AtomicUsize::new(0);
        note_size(&last, 0, 100);
        assert_eq!(last.load(Ordering::Relaxed), 0, "class 0 both: no store");
        note_size(&last, 0, 60 << 10);
        assert_eq!(last.load(Ordering::Relaxed), 60 << 10, "class 0 to class 1");
        note_size(&last, 60 << 10, 50 << 10);
        assert_eq!(
            last.load(Ordering::Relaxed),
            60 << 10,
            "class 1 both: no store"
        );
        note_size(&last, 60 << 10, 10);
        assert_eq!(last.load(Ordering::Relaxed), 10, "back to class 0");
    }

    /// A session cancelled outside any other entry is an outermost entry: what it was lent is wiped at its
    /// exit, so the next one starts the thread's crypto arena over.
    #[test]
    fn fix1_a_session_cancel_resets_the_crypto_arena() {
        use crate::host_side::host_vt::{HOST, TestCrypto, vt};
        std::thread::spawn(|| {
            let lent_at = || {
                let mut at = 0;
                session_cancel(7, &mut || {
                    at = HOST.scoped(|ctx| {
                        let lent = vt::random::<TestCrypto>(ctx, 32);
                        assert_eq!(lent.out.get().len(), 32);
                        lent.out.get().as_ptr().addr()
                    });
                    Status::OK
                });
                at
            };
            let first = lent_at();
            assert_eq!(lent_at(), first, "the second cancel reuses the wiped arena");
        })
        .join()
        .expect("test thread");
    }

    #[test]
    fn a_block_for_a_known_size_is_the_class_that_holds_it() {
        let classes = crate::host_side::out_bufs::CLASSES;
        for (bytes, class) in [
            (0, classes[0]),
            (100, classes[0]),
            (classes[0], classes[0]),
            (classes[0] + 1, classes[1]),
            (60 << 10, classes[1]),
            (classes[1] + 1, classes[2]),
        ] {
            let out = block_for(16 << 20, bytes);
            assert_eq!(out.capacity(), class, "{bytes} bytes");
            assert!(out.bytes().is_empty());
            assert!(out.whole().iter().all(|&byte| byte == 0));
        }
        assert_eq!(
            block_for(classes[0], classes[1]).capacity(),
            classes[0],
            "never past max_out"
        );
    }

    #[test]
    fn open_rows() {
        let ok = |flags: u32, secret: u32, trust: u32, args: [&[u8]; 4]| {
            decode_need_owned(op::OPEN, flags, 0, 0, secret, trust, args)
        };
        let plain = [DEST, E, E, E];
        assert!(matches!(
            ok(0, 0, 0, plain),
            Ok(Shape::Open(TlsKind::None, 0))
        ));
        assert!(matches!(
            ok(1 | (3 << 16), 0, 2, [DEST, &b"db"[..], &b"h2"[..], E]),
            Ok(Shape::Open(TlsKind::Required, 3))
        ));
        assert!(matches!(
            ok(2, 5, 0, plain),
            Ok(Shape::Open(TlsKind::Mutual, 0))
        ));
        assert!(matches!(
            ok(3, 0, 0, plain),
            Ok(Shape::Open(TlsKind::Inband(false), 0))
        ));
        assert!(matches!(
            ok(3, 4, 0, plain),
            Ok(Shape::Open(TlsKind::Inband(true), 0))
        ));
        type BadRow<'a> = (u32, u32, u32, [&'a [u8]; 4], &'a str);
        let bad: [BadRow<'_>; 11] = [
            (2, 0, 0, plain, "MUTUAL without a cert"),
            (4, 0, 0, plain, "a mode past INBAND"),
            (5 << 16, 0, 0, plain, "an egress class past 4"),
            (0x200, 0, 0, plain, "the retired unverified bit"),
            (0x100, 0, 0, plain, "REUSABLE is CLOSE's"),
            (0, 1, 0, plain, "a cert on a plaintext dial"),
            (
                0,
                0,
                0,
                [DEST, &b"sni"[..], E, E],
                "SNI on a plaintext dial",
            ),
            (0, 0, 0, [E; 4], "no dest"),
            (0, 0, 0, [&[0xFF][..], E, E, E], "a dest that is not UTF-8"),
            (0, 0, 0, [DEST, E, E, &b"x"[..]], "an unused argument"),
            (1, 3, 0, plain, "a cert on REQUIRED"),
        ];
        for (flags, secret, trust, args, why) in bad {
            assert_eq!(
                ok(flags, secret, trust, args).err(),
                Some(NeedErr::Invalid),
                "{why}"
            );
        }
    }

    #[test]
    fn a_need_whose_lengths_do_not_add_up_is_invalid() {
        let mut bytes = body(op::SECRET, 0, 0, 0, 1, 0, [E; 4]);
        bytes.push(0);
        assert_eq!(
            decode_need(&bytes).err(),
            Some(NeedErr::Invalid),
            "a trailing byte"
        );
        let mut rec = NeedRec::read_from_prefix(&body(op::WRITE, 0, 1, 0, 0, 0, [b"abc", E, E, E]))
            .map(|(rec, _)| rec)
            .expect("pod");
        rec.lens[0] = 9;
        let mut short = rec.as_bytes().to_vec();
        short.extend_from_slice(b"abc");
        assert_eq!(
            decode_need(&short).err(),
            Some(NeedErr::Invalid),
            "an argument past the body"
        );
        assert_eq!(
            decode_need(&[0u8; 8]).err(),
            Some(NeedErr::Invalid),
            "shorter than NeedRec"
        );
        assert_eq!(
            decode_need(&body(0, 0, 0, 0, 0, 0, [E; 4])).err(),
            Some(NeedErr::Invalid),
            "op 0"
        );
        assert_eq!(
            decode_need(&body(10, 0, 0, 0, 0, 0, [E; 4])).err(),
            Some(NeedErr::Invalid),
            "op 10"
        );
    }

    #[test]
    fn a_status_only_fetch_decodes_and_the_bit_is_invalid_everywhere_else() {
        const STATUS_ONLY: u32 = crate::vocab::net1::FETCH_STATUS_ONLY;
        assert_eq!(STATUS_ONLY, 1 << 24);
        const E: &[u8] = &[];
        let args: [&[u8]; 4] = [b"POST", b"https://hooks.test/in", E, b"line"];
        let class = 3 << need_flag::EGRESS_SHIFT;
        let fetch = |flags: u32, secret: u32, trust: u32| {
            let bytes = body(op::FETCH, flags, 0, 0, secret, trust, args);
            match decode_need(&bytes) {
                Ok(Need::Fetch(n)) => Ok((
                    n.status_only,
                    n.egress,
                    n.cert,
                    n.trust,
                    n.max_body,
                    n.method.to_owned(),
                    n.url.to_owned(),
                    n.body.to_vec(),
                )),
                Ok(_) => panic!("a FETCH decodes to a FETCH"),
                Err(e) => Err(e),
            }
        };
        let full = fetch(class, 0, 9).expect("a full FETCH");
        let status = fetch(class | STATUS_ONLY, 0, 9).expect("a status-only FETCH");
        assert!(!full.0 && status.0);
        assert_eq!(
            (
                status.1, status.2, status.3, &status.5, &status.6, &status.7
            ),
            (full.1, full.2, full.3, &full.5, &full.6, &full.7),
            "the bit changes nothing but status_only"
        );
        assert_eq!(status.1, 3, "the stated egress class");
        let mutual = fetch(class | STATUS_ONLY | need_flag::TLS_MUTUAL, 4, 9).expect("mutual");
        assert_eq!((mutual.0, mutual.2), (true, Some(4)));

        // The checks a full FETCH passes still refuse a status-only one.
        for (flags, secret) in [
            // An egress class out of range.
            (STATUS_ONLY | (0xF << need_flag::EGRESS_SHIFT), 0),
            // A certificate without the mutual mode, and the mutual mode without a certificate.
            (STATUS_ONLY | class, 4),
            (STATUS_ONLY | class | need_flag::TLS_MUTUAL, 0),
            // Any other stray bit.
            (STATUS_ONLY | class | (1 << 25), 0),
            (STATUS_ONLY | class | (1 << 20), 0),
            (class | (1 << 25), 0),
        ] {
            assert_eq!(
                fetch(flags, secret, 0).err(),
                Some(NeedErr::Invalid),
                "flags {flags:#x}"
            );
        }
        let no_url = body(op::FETCH, STATUS_ONLY, 0, 0, 0, 0, [b"POST", E, E, E]);
        assert_eq!(decode_need(&no_url).err(), Some(NeedErr::Invalid));
        let with_a = body(op::FETCH, STATUS_ONLY, 1, 0, 0, 0, args);
        assert_eq!(decode_need(&with_a).err(), Some(NeedErr::Invalid));

        // The bit is FETCH's alone.
        let open = body(
            op::OPEN,
            STATUS_ONLY,
            0,
            0,
            0,
            0,
            [b"db.test:5432", E, E, E],
        );
        assert_eq!(decode_need(&open).err(), Some(NeedErr::Invalid));
        let write = body(op::WRITE, STATUS_ONLY, 1, 0, 0, 0, [b"x", E, E, E]);
        assert_eq!(decode_need(&write).err(), Some(NeedErr::Invalid));
        let close = body(op::CLOSE, STATUS_ONLY, 1, 0, 0, 0, [E; 4]);
        assert_eq!(decode_need(&close).err(), Some(NeedErr::Invalid));
        let secret = body(op::SECRET, STATUS_ONLY, 0, 0, 1, 0, [E; 4]);
        assert_eq!(decode_need(&secret).err(), Some(NeedErr::Invalid));
    }

    /// A status-only FETCH reads no body, so a body limit on it is a limit nothing applies. Stating one is
    /// refused: INVALID, no handler run. A full FETCH states any limit, 0 included.
    #[test]
    fn a_status_only_fetch_that_states_a_body_limit_is_invalid() {
        const STATUS_ONLY: u32 = crate::vocab::net1::FETCH_STATUS_ONLY;
        const E: &[u8] = &[];
        let args: [&[u8]; 4] = [b"POST", b"https://hooks.test/in", E, b"line"];
        let class = 3 << need_flag::EGRESS_SHIFT;
        let limit = |flags: u32, max_body: u64| {
            let bytes = body(op::FETCH, flags, 0, max_body, 0, 0, args);
            match decode_need(&bytes) {
                Ok(Need::Fetch(n)) => Ok((n.status_only, n.max_body)),
                Ok(_) => panic!("a FETCH decodes to a FETCH"),
                Err(e) => Err(e),
            }
        };
        assert_eq!(limit(class | STATUS_ONLY, 0), Ok((true, 0)));
        for max_body in [1, 4096, u64::MAX] {
            assert_eq!(
                limit(class | STATUS_ONLY, max_body).err(),
                Some(NeedErr::Invalid),
                "status only with max_body {max_body}"
            );
            assert_eq!(limit(class, max_body), Ok((false, max_body)));
        }
        assert_eq!(limit(class, 0), Ok((false, 0)));
    }

    #[test]
    fn rec_sealed_decodes_on_get_put_and_claim_only() {
        use crate::need::need_flag::{
            REC_CLAIM, REC_COMMIT, REC_DEL, REC_GET, REC_LIST, REC_PUT, REC_SEALED,
        };
        let decode = |flags: u32, a: u64, args: [&[u8]; 4]| {
            let bytes = body(op::RECORD, flags, a, 0, 0, 0, args);
            match decode_need(&bytes) {
                Ok(Need::Record(n)) => Ok(match n {
                    RecordNeed::GetSealed(key) => ("get-sealed", key.to_vec(), Vec::new(), 0),
                    RecordNeed::PutSealed(key, value, ttl) => {
                        ("put-sealed", key.to_vec(), value.to_vec(), ttl)
                    }
                    RecordNeed::ClaimSealed(key, value, ttl) => {
                        ("claim-sealed", key.to_vec(), value.to_vec(), ttl)
                    }
                    RecordNeed::Get(key) => ("get", key.to_vec(), Vec::new(), 0),
                    RecordNeed::Put(key, value, ttl) => ("put", key.to_vec(), value.to_vec(), ttl),
                    RecordNeed::Claim(key, value, ttl) => {
                        ("claim", key.to_vec(), value.to_vec(), ttl)
                    }
                    RecordNeed::Del(_) | RecordNeed::List(..) | RecordNeed::Commit(_) => {
                        ("other", Vec::new(), Vec::new(), 0)
                    }
                }),
                Ok(_) => Err(NeedErr::Invalid),
                Err(error) => Err(error),
            }
        };
        assert_eq!(
            decode(REC_GET | REC_SEALED, 0, [b"k", E, E, E]),
            Ok(("get-sealed", b"k".to_vec(), Vec::new(), 0))
        );
        assert_eq!(
            decode(REC_PUT | REC_SEALED, 60, [b"k", b"v", E, E]),
            Ok(("put-sealed", b"k".to_vec(), b"v".to_vec(), 60))
        );
        assert_eq!(
            decode(REC_CLAIM | REC_SEALED, 600, [b"k", b"v", E, E]),
            Ok(("claim-sealed", b"k".to_vec(), b"v".to_vec(), 600))
        );
        assert_eq!(
            decode(REC_GET, 0, [b"k", E, E, E]),
            Ok(("get", b"k".to_vec(), Vec::new(), 0))
        );
        assert_eq!(
            decode(REC_PUT, 60, [b"k", b"v", E, E]),
            Ok(("put", b"k".to_vec(), b"v".to_vec(), 60))
        );
        assert_eq!(
            decode(REC_CLAIM, 600, [b"k", b"v", E, E]),
            Ok(("claim", b"k".to_vec(), b"v".to_vec(), 600))
        );
        // A sealed GET is still a GET: no value, no TTL.
        assert_eq!(
            decode(REC_GET | REC_SEALED, 1, [b"k", E, E, E]),
            Err(NeedErr::Invalid)
        );
        assert_eq!(
            decode(REC_GET | REC_SEALED, 0, [b"k", b"v", E, E]),
            Err(NeedErr::Invalid)
        );
        for sub in [REC_DEL, REC_LIST, REC_COMMIT] {
            assert_eq!(
                decode(sub | REC_SEALED, 0, [b"k", E, E, E]),
                Err(NeedErr::Invalid),
                "{sub}: REC_SEALED is GET/PUT/CLAIM only"
            );
        }
        assert_eq!(
            decode(REC_GET | REC_SEALED | 0x10, 0, [b"k", E, E, E]),
            Err(NeedErr::Invalid),
            "an unknown bit beside REC_SEALED"
        );
        assert_eq!(
            decode(REC_SEALED, 0, [b"k", E, E, E]),
            Err(NeedErr::Invalid),
            "REC_SEALED alone names no op"
        );
    }

    #[test]
    fn the_need_row_is_the_kind_table() {
        use KindCode::*;
        let row = |kind, open| {
            let r = NeedRow::of(kind, open);
            [
                op::OPEN,
                op::STARTTLS,
                op::WRITE,
                op::READ,
                op::CLOSE,
                op::FETCH,
                op::SECRET,
                op::RECORD,
                op::DIRECTORY,
            ]
            .map(|op| r.allows(op))
        };
        let (y, n) = (true, false);
        assert_eq!(row(Store, false), [y, y, y, y, y, n, y, n, n]);
        assert_eq!(row(Secret, false), [y, y, y, y, y, y, y, n, n]);
        assert_eq!(row(Auth, false), [y, y, y, y, y, y, y, y, n]);
        assert_eq!(row(Hook, false), [n, n, n, n, n, y, y, y, n]);
        assert_eq!(row(Export, false), [y, y, y, y, y, y, y, n, n]);
        assert_eq!(row(Plane, false), [n, n, n, n, n, y, y, y, n]);
        assert_eq!(row(Transport, false), [n; 9]);
        assert_eq!(row(Transport, true), [n, n, n, n, n, n, y, n, n]);
        for kind in KindCode::ALL {
            if kind != Transport {
                assert_eq!(
                    NeedRow::of(kind, true),
                    NeedRow::of(kind, false),
                    "{kind:?}: open uses the kind's row"
                );
            }
        }
        assert!(
            NeedRow::of(Auth, false)
                .with_directory()
                .allows(op::DIRECTORY)
        );
        assert!((0..32).all(|op| !NeedRow::EMPTY.allows(op)));
        assert!(!NeedRow::of(Auth, false).allows(0) && !NeedRow::of(Auth, false).allows(16));
    }

    #[test]
    fn a_need_answer_is_checked_before_any_need_runs() {
        let row = NeedRow::of(KindCode::Secret, false);
        let tok: Token = (1 << 32) | 3;
        let answer = |token: Option<u64>, needs: &[u32], extra: Option<u16>| {
            let mut r = Reply::new();
            for &op in needs {
                r.put(tag::NEED, &body(op, 0, 0, 0, 1, 0, [E; 4]))
                    .expect("need");
            }
            if let Some(token) = token {
                r.put_pod(tag::TOKEN, &TokenRec { token }).expect("token");
            }
            if let Some(t) = extra {
                r.put(t, b"x").expect("extra");
            }
            r.as_bytes().to_vec()
        };
        assert_eq!(
            check_need_answer(&answer(Some(tok), &[op::SECRET; 2], None), tok, row),
            Ok(2)
        );
        assert_eq!(
            check_need_answer(&answer(None, &[op::SECRET], None), tok, row),
            Err(FaultReason::MissingToken)
        );
        assert_eq!(
            check_need_answer(&answer(Some(tok + 1), &[op::SECRET], None), tok, row),
            Err(FaultReason::BadToken),
            "a TOKEN that is not this chain's"
        );
        assert_eq!(
            check_need_answer(&answer(Some(tok), &[op::RECORD], None), tok, row),
            Err(FaultReason::NeedNotAllowed(op::RECORD))
        );
        assert_eq!(
            check_need_answer(&answer(Some(tok), &[], None), tok, row),
            Err(FaultReason::BadRecords(RecErr::Size)),
            "a NEED answer with no NEED"
        );
        assert_eq!(
            check_need_answer(&answer(Some(tok), &[op::SECRET; 65], None), tok, row),
            Err(FaultReason::BadRecords(RecErr::Size)),
            "65 NEEDs"
        );
        assert_eq!(
            check_need_answer(
                &answer(Some(tok), &[op::SECRET], Some(tag::ERROR)),
                tok,
                row
            ),
            Err(FaultReason::UnknownTag(tag::ERROR))
        );
        let mut two = answer(Some(tok), &[op::SECRET], None);
        two.extend(answer(Some(tok), &[], None));
        assert_eq!(
            check_need_answer(&two, tok, row),
            Err(FaultReason::BadToken),
            "two TOKENs"
        );
    }

    #[test]
    fn the_chain_guard_is_send() {
        struct NoNeeds;
        impl Needs for NoNeeds {
            async fn open(
                &self,
                _: &Caller<'_>,
                _: OpenNeed<'_>,
                _: &mut NeedOut<'_>,
            ) -> Result<(), NeedErr> {
                Err(NeedErr::Denied)
            }
            async fn starttls(
                &self,
                _: &Caller<'_>,
                _: ConnId,
                _: TlsMode<'_>,
                _: &mut NeedOut<'_>,
            ) -> Result<(), NeedErr> {
                Err(NeedErr::Denied)
            }
            async fn write(
                &self,
                _: &Caller<'_>,
                _: ConnId,
                _: &[u8],
                _: &mut NeedOut<'_>,
            ) -> Result<(), NeedErr> {
                Err(NeedErr::Denied)
            }
            async fn read(
                &self,
                _: &Caller<'_>,
                _: ConnId,
                _: u32,
                _: &mut NeedOut<'_>,
            ) -> Result<(), NeedErr> {
                Err(NeedErr::Denied)
            }
            async fn close(&self, _: &Caller<'_>, _: ConnId, _: bool) {}
            async fn fetch(
                &self,
                _: &Caller<'_>,
                _: FetchNeed<'_>,
                _: &mut NeedOut<'_>,
            ) -> Result<(), NeedErr> {
                Err(NeedErr::Denied)
            }
            async fn secret(
                &self,
                _: &Caller<'_>,
                _: u32,
                _: &mut NeedOut<'_>,
            ) -> Result<(), NeedErr> {
                Err(NeedErr::Denied)
            }
            async fn record(
                &self,
                _: &Caller<'_>,
                _: RecordNeed<'_>,
                _: &mut NeedOut<'_>,
            ) -> Result<(), NeedErr> {
                Err(NeedErr::Denied)
            }
            async fn directory(
                &self,
                _: &Caller<'_>,
                _: DirNeed<'_>,
                _: &mut NeedOut<'_>,
            ) -> Result<(), NeedErr> {
                Err(NeedErr::Denied)
            }
            fn release(&self, _: &Caller<'_>) {}
        }
        fn send<T: Send>() {}
        send::<ChainGuard<'static, 'static, NoNeeds, crate::ffi::kind::Secret>>();
        send::<First<'static, crate::ffi::kind::Store>>();
        send::<Finished<crate::ffi::kind::Plane>>();
    }

    /// The decoded shape, for the row tests above.
    #[derive(Debug)]
    enum TlsKind {
        None,
        Required,
        Mutual,
        Inband(bool),
    }
    #[derive(Debug)]
    enum Shape {
        Open(TlsKind, u32),
    }
    fn decode_need_owned(
        op: u32,
        flags: u32,
        a: u64,
        b: u64,
        secret: u32,
        trust: u32,
        args: [&[u8]; 4],
    ) -> Result<Shape, NeedErr> {
        let bytes = body(op, flags, a, b, secret, trust, args);
        match decode_need(&bytes)? {
            Need::Open(OpenNeed { tls, egress, .. }) => Ok(Shape::Open(
                match tls {
                    TlsMode::None => TlsKind::None,
                    TlsMode::Required { .. } => TlsKind::Required,
                    TlsMode::Mutual { .. } => TlsKind::Mutual,
                    TlsMode::Inband { cert, .. } => TlsKind::Inband(cert.is_some()),
                },
                egress,
            )),
            _ => Err(NeedErr::Invalid),
        }
    }

    /// A COMMIT argument of `n` REC_DEL records.
    fn commit_of_dels(n: u32) -> Vec<u8> {
        let mut r = Reply::new();
        for i in 0..n {
            let head = RecDelRec { flags: 0, _r: 0 };
            let key = i.to_le_bytes();
            r.put_parts(tag::REC_DEL, &[head.as_bytes(), &key])
                .expect("one REC_DEL");
        }
        r.as_bytes().to_vec()
    }

    #[test]
    fn lim_max_ops_at_limit_accepted() {
        let bytes = commit_of_dels(commit::MAX_OPS);
        assert!(
            commit_records(&bytes).is_ok(),
            "a commit of exactly the bound decodes"
        );
    }

    #[test]
    fn lim_max_ops_over_limit_refused() {
        let bytes = commit_of_dels(commit::MAX_OPS + 1);
        assert_eq!(
            commit_records(&bytes).err(),
            Some(NeedErr::Invalid),
            "a commit past the bound is refused"
        );
    }
}

#[cfg(test)]
#[path = "driver_tests.rs"]
mod side_tests;
