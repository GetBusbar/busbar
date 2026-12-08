// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The store adapter: the kernel's `busbar_contract::persistence::PersistenceBackend` over the store kind's `Proxy`
//! (IF §11.3), with the §8.8 encoders and decoders. `info` is read once at open and cached (round 6). An instance
//! whose describe declared `store::F_BLOCKING_FILE` makes every entry as one job on core's store lane
//! (`StoreLane`, round 11), never on a tokio worker; every other store runs inline (I5, B-CHAIN).

use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::call::kinds::store::Proxy;
use crate::call::Mono;
use busbar_contract::persistence::{
    control, BackendInfo, Call, ClockObservation, CommitKey, DatasetId, Decision, Durability,
    Failure, Page, PersistenceBackend, PreparedCandidate, Read, ReadResult, Scan,
};
use busbar_contract::plugin::KernelSeal;
use busbar_plugin_sdk::fail::refused::{R_CONFIG, R_INVALID};
use busbar_plugin_sdk::fail::{CallError, FaultReason};
use busbar_plugin_sdk::host_side::answer::Answer;
use busbar_plugin_sdk::host_side::caller::{CallStack, Caller};
use busbar_plugin_sdk::host_side::driver::{block_for, note_size, Driver, Instance};
use busbar_plugin_sdk::host_side::needs::Needs;
use busbar_plugin_sdk::host_side::out_bufs::{sync_bufs, HostOut};
use busbar_plugin_sdk::host_side::scrub::Scrub;
use busbar_plugin_sdk::kinds::store::store as wire;
use busbar_plugin_sdk::records::Full;
use busbar_plugin_sdk::types::Status;

use crate::instance::{ErrorBook, OpenError};
use busbar_ports::codec::store::{self as codec, CommitVerdict, ScanOutcome};

/// A store call's chain deadline when the operator set no `limits.timeout_ms` (today's store deadline).
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// Core's store lane. No thread set of its own: tokio's blocking threads supply the threads; the per-instance
/// `limits.max_inflight` (§12.22) bounds how many jobs one store has in flight.
#[derive(Clone)]
pub(crate) struct StoreLane {
    rt: tokio::runtime::Handle,
}

impl StoreLane {
    pub(crate) fn new(rt: tokio::runtime::Handle) -> Self {
        Self { rt }
    }

    /// Runs `job` on a blocking thread and awaits its `JoinHandle`. A panic that escaped the entry wrapper
    /// (`JoinError`) is `CallError::Fault`. Dropping the returned future detaches the job, which runs to
    /// completion and drops its answer (an unobserved commit, resolved by the kernel's readback).
    pub(crate) fn run<R: Send + 'static>(
        &self,
        job: impl FnOnce() -> Result<R, CallError> + Send + 'static,
    ) -> impl Future<Output = Result<R, CallError>> + Send + 'static {
        let handle = self.rt.spawn_blocking(job);
        async move {
            handle
                .await
                .unwrap_or(Err(CallError::Fault(FaultReason::Panic)))
        }
    }
}

/// A lane job's one poll: an `F_BLOCKING_FILE` store has an empty Need row, so its chain ends in its first poll.
/// Pending is impossible and is a FAULT, returned after the future (and its `ChainGuard`'s inline cancel) dropped.
pub(crate) fn once<R>(chain: impl Future<Output = R>) -> Result<R, CallError> {
    let mut chain = pin!(chain);
    match chain.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(done) => Ok(done),
        Poll::Pending => Err(CallError::Fault(FaultReason::NeedNotAllowed(0))),
    }
}

/// The lane for an instance whose describe facts carry `F_BLOCKING_FILE`, else none (inline).
fn lane_for(facts: u64, rt: &tokio::runtime::Handle) -> Option<StoreLane> {
    (facts & wire::F_BLOCKING_FILE != 0).then(|| StoreLane::new(rt.clone()))
}

/// The store port over one opened instance. Every inline call borrows `state`; a lane call moves one `Arc` of
/// it into its job (I5's stated lane pair).
pub struct StoreAdapter<N: Needs> {
    state: Arc<State<N>>,
}

struct State<N: Needs> {
    /// None only inside `Drop`, which hands a lane instance's last proxy (and so its `close`) to the lane.
    proxy: Option<Proxy>,
    metrics: Option<std::sync::Arc<busbar_ports::metric::InstanceMetrics>>,
    /// SDK rc.2: the instance's ledger door (its D_LEDGER things). The store is core's own persistence: a call is
    /// made for no request, so its rows are unattributed (`LedgerKey::NONE`).
    ledger: Option<std::sync::Arc<busbar_ports::ledger::InstanceLedger>>,
    needs: Arc<N>,
    info: BackendInfo,
    errors: &'static ErrorBook,
    undeclared: AtomicBool,
    lane: Option<StoreLane>,
    seal: Box<dyn KernelSeal + Send + Sync>,
    /// HOT-3 B: per method ([`Op::method`]), the bytes this instance's last request and answer held.
    sizes: [Sizes; 4],
}

/// HOT-3 B: one method's last request and answer lengths, so the next of each is lent a pooled block of the class
/// that holds it (a store scan or a large read answers past 4 KiB every time; without this every such answer
/// grew its block from 4 KiB, a zeroed allocation, a copy and a wipe, and the grown block was freed). Written only when
/// the class changes (`note_size`), so a steady size is a read per call. Relaxed: a size from a concurrent call is
/// as good a guess as this one's, and a wrong guess costs one grow (from the buffer store).
#[derive(Default)]
struct Sizes {
    request: AtomicUsize,
    answer: AtomicUsize,
}

/// One store request, owning what the kernel handed over, so a lane job can carry it.
enum Op {
    Read(Arc<Read>),
    Scan(Arc<Scan>),
    Commit(PreparedCandidate, CommitKey),
    Clock(DatasetId),
}

impl Op {
    /// The method's index in [`State::sizes`].
    fn method(&self) -> usize {
        match self {
            Op::Read(_) => 0,
            Op::Scan(_) => 1,
            Op::Commit(..) => 2,
            Op::Clock(_) => 3,
        }
    }
}

impl<N: Needs> StoreAdapter<N> {
    /// Called by the registry right after INSTANCE and before `open_store` returns (inside the lane job for a lane
    /// store). Before any call it refuses a store whose describe facts lack `FB_ATOMIC_COMMIT` (ruling 3,
    /// BUSBAR-3180). Retains the store's kernel seal for candidate encoding, makes the one sync `info` call,
    /// refuses a refused, failed or malformed answer and a durability that
    /// disagrees with the describe facts, and picks the lane by `F_BLOCKING_FILE`.
    pub fn new(
        proxy: Proxy,
        needs: Arc<N>,
        rt: &tokio::runtime::Handle,
        seal: Box<dyn KernelSeal + Send + Sync>,
    ) -> Result<Self, OpenError> {
        Self::new_recording(proxy, needs, rt, seal, None, None, &ErrorBook::None)
    }

    pub(crate) fn new_recording(
        proxy: Proxy,
        needs: Arc<N>,
        rt: &tokio::runtime::Handle,
        seal: Box<dyn KernelSeal + Send + Sync>,
        metrics: Option<std::sync::Arc<busbar_ports::metric::InstanceMetrics>>,
        ledger: Option<std::sync::Arc<busbar_ports::ledger::InstanceLedger>>,
        errors: &'static ErrorBook,
    ) -> Result<Self, OpenError> {
        let inst: &Instance = proxy.instance();
        let facts = inst.facts;
        atomic_commit(facts, &inst.name, &inst.identity)?;
        let undeclared = AtomicBool::new(false);
        let info = sync_bufs(inst.max_out, |_, out| {
            let answer = proxy.info(out).map_err(OpenError::Call)?;
            let info = info_answer(&answer, &inst.scrub, errors, &undeclared)?;
            durability(facts, &info)?;
            super::record_answer(
                &answer,
                super::Sinks {
                    metrics: metrics.as_deref(),
                    ledger: ledger.as_deref(),
                    key: busbar_ports::ledger::LedgerKey::NONE,
                },
            )
            .map_err(|e| OpenError::Call(CallError::Fault(e)))?;
            Ok::<_, OpenError>(info)
        })?;
        let state = State {
            proxy: Some(proxy),
            metrics,
            ledger,
            needs,
            info,
            errors,
            undeclared,
            lane: lane_for(facts, rt),
            seal,
            sizes: Default::default(),
        };
        Ok(Self {
            state: Arc::new(state),
        })
    }

    /// PLUGIN-FAULT-POLICY v3: this store's background recovery probe, for the registry to register with its
    /// slot table: one `clock` of the instance's own dataset, cheap and without effect, started by the core
    /// flusher's tick once the open instance's cooldown has passed, so no request is ever a store's probe. It
    /// holds the adapter weakly: a dropped store answers no verdict. `(slot, epoch, prober)`.
    pub(crate) fn prober(&self) -> Option<(u32, u32, crate::instance::StoreProber)> {
        let inst: &Instance = self.state.proxy.as_ref()?.instance();
        let (slot, epoch) = (inst.slot, inst.epoch());
        let state = Arc::downgrade(&self.state);
        let prober: crate::instance::StoreProber =
            Arc::new(move || -> crate::instance::ProbeFuture {
                let state = state.clone();
                Box::pin(async move {
                    match state.upgrade() {
                        Some(state) => state.probe().await,
                        None => crate::instance::Probed::NoVerdict,
                    }
                })
            });
        Some((slot, epoch, prober))
    }
}

impl<N: Needs> PersistenceBackend for StoreAdapter<N> {
    fn info(&self) -> BackendInfo {
        self.state.info
    }

    fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
        let n = request.addresses.len();
        Box::pin(self.state.call(Op::Read(request), move |a, info| {
            let read = codec::decode_read(a, n).map_err(|_| Failure::Corrupt)?;
            let (ReadResult::Values { observed_at, .. }
            | ReadResult::TimeGuardFailed { observed_at }) = &read;
            authority(info, observed_at, false)?;
            Ok(read)
        }))
    }

    fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
        let operation = Op::Scan(request.clone());
        Box::pin(async move {
            match self
                .state
                .call(operation, move |a, _| {
                    codec::decode_scan(a, &request).map_err(|_| Failure::Corrupt)
                })
                .await?
            {
                ScanOutcome::Page(page) => Ok(page),
                ScanOutcome::Stale => Err(Failure::StaleScan),
            }
        })
    }

    fn commit(&self, candidate: PreparedCandidate, key: CommitKey) -> Call<'_, Decision> {
        Box::pin(async move {
            let verdict = self
                .state
                .call(Op::Commit(candidate, key), |a, info| {
                    let verdict = codec::decode_commit_verdict(a).map_err(|_| Failure::Unknown)?;
                    match &verdict {
                        CommitVerdict::Decided(Decision::TimeGuardFailed { observed_at }) => {
                            authority(info, observed_at, true)?;
                        }
                        CommitVerdict::CapacityRefused { authority }
                            if *authority != info.clock_authority =>
                        {
                            return Err(Failure::Unknown);
                        }
                        _ => {}
                    }
                    Ok(verdict)
                })
                .await?;
            match verdict {
                CommitVerdict::Decided(decision) => Ok(decision),
                CommitVerdict::CapacityRefused { .. } => Err(Failure::Refused),
            }
        })
    }

    fn clock(&self, dataset: DatasetId) -> Call<'_, ClockObservation> {
        Box::pin(self.state.call(Op::Clock(dataset), |a, info| {
            let clock = codec::decode_clock(a).map_err(|_| Failure::Corrupt)?;
            authority(info, &clock, false)?;
            Ok(clock)
        }))
    }

    /// M16: the instance's `max_out`, the buffer every request is encoded into; a candidate that does not fit is
    /// refused `Overloaded` before it is sent (`exec`).
    fn max_commit_bytes(&self) -> Option<usize> {
        self.state
            .proxy
            .as_ref()
            .map(|proxy| proxy.instance().max_out)
    }
}

impl<N: Needs> State<N> {
    /// The background clock probe, inline or as one lane job like every call of this store. The flusher holds
    /// the instance's probe; the call passes the gate as that probe (`Proxy::clock_probe`).
    async fn probe(self: Arc<Self>) -> crate::instance::Probed {
        match &self.lane {
            None => self.probe_once().await,
            Some(lane) => {
                let state = Arc::clone(&self);
                lane.run(move || once(state.probe_once()))
                    .await
                    .unwrap_or(crate::instance::Probed::Failed)
            }
        }
    }

    /// One `clock` of the instance's dataset: any answer is an answered probe, a FAULT was charged on the
    /// FAULT path (it reopened the cell), anything else (its deadline) a failed one.
    async fn probe_once(&self) -> crate::instance::Probed {
        use crate::instance::Probed;
        let Some(proxy) = &self.proxy else {
            return Probed::NoVerdict;
        };
        let inst: &Instance = proxy.instance();
        let op = Op::Clock(self.info.dataset);
        let Ok(req) = request_at(
            inst.max_out,
            &op,
            &*self.seal,
            &self.sizes[op.method()].request,
        ) else {
            return Probed::NoVerdict;
        };
        let mut drv = Driver::new(&*self.needs, caller(inst));
        match proxy.clock_probe(&mut drv, req).await {
            Ok(_) => Probed::Answered,
            Err(CallError::Fault(_)) => Probed::Faulted,
            Err(_) => Probed::Failed,
        }
    }

    /// Inline, or as one lane job that encodes, drives, polls once and decodes on the lane thread; only the
    /// decoded value crosses back.
    async fn call<T: Send + 'static>(
        self: &Arc<Self>,
        op: Op,
        decode: impl FnOnce(&Answer<'_>, &BackendInfo) -> Result<T, Failure> + Send + 'static,
    ) -> Result<T, Failure> {
        let commit = matches!(op, Op::Commit(..));
        match &self.lane {
            None => self.exec(&op, decode).await,
            Some(lane) => {
                let state = Arc::clone(self);
                // The lane finishes the call as the work of whoever submitted it (upkeep or not).
                let attribution = busbar_contract::work_count::Attribution::current();
                lane.run(move || {
                    let _attributed = attribution.enter();
                    once(state.exec(&op, decode))
                })
                .await
                .unwrap_or_else(|e| Err(call_failure(e, commit)))
            }
        }
    }

    async fn exec<T>(
        &self,
        op: &Op,
        decode: impl FnOnce(&Answer<'_>, &BackendInfo) -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        let commit = matches!(op, Op::Commit(..));
        admit(&self.info, op)?;
        let Some(proxy) = &self.proxy else {
            return Err(Failure::Overloaded);
        };
        let inst: &Instance = proxy.instance();
        let sizes = &self.sizes[op.method()];
        let req = request_at(inst.max_out, op, &*self.seal, &sizes.request)
            .map_err(|_| Failure::Overloaded)?;
        let mut drv = Driver::new(&*self.needs, caller(inst)).with_answer_hint(&sizes.answer);
        let answer = match op {
            // The persistence port carries no clock reading: none is handed in, and a store that needs
            // the time asks the host once.
            Op::Read(_) => proxy.read(&mut drv, Mono::NONE, req).await,
            Op::Scan(_) => proxy.scan(&mut drv, Mono::NONE, req).await,
            Op::Commit(..) => proxy.commit(&mut drv, Mono::NONE, req).await,
            Op::Clock(_) => proxy.clock(&mut drv, Mono::NONE, req).await,
        }
        .map_err(|e| call_failure(e, commit))?;
        busbar_contract::work_count::tally(busbar_contract::work_count::Work::StoreRoundTrip);
        match op {
            Op::Read(read) => busbar_contract::work_count::note_store_trip("read", read),
            Op::Scan(scan) => busbar_contract::work_count::note_store_trip("scan", scan),
            Op::Commit(_, key) => busbar_contract::work_count::note_store_trip("commit", key),
            Op::Clock(dataset) => busbar_contract::work_count::note_store_trip("clock", dataset),
        }
        if commit {
            busbar_contract::work_count::tally(busbar_contract::work_count::Work::StoreCommit);
        }
        let answer = answer.answer();
        if let Some(e) =
            crate::answer::port_error(&inst.scrub, self.errors, &self.undeclared, &answer)
        {
            tracing::warn!(plugin = %inst.identity, instance = %inst.name, error = ?e, "store call not answered OK");
        }
        if answer.status != Status::OK {
            return Err(status_failure(answer.status, commit));
        }
        let result = decode(&answer, &self.info)?;
        super::record_answer(
            &answer,
            super::Sinks {
                metrics: self.metrics.as_deref(),
                ledger: self.ledger.as_deref(),
                key: busbar_ports::ledger::LedgerKey::NONE,
            },
        )
        .map_err(|_| {
            if commit {
                Failure::Unknown
            } else {
                Failure::Corrupt
            }
        })?;
        Ok(result)
    }
}

impl<N: Needs> Drop for State<N> {
    /// A lane instance's last proxy drops on the lane, so its `Drop for Instance` closes it there (§11.3).
    fn drop(&mut self) {
        if let (Some(lane), Some(proxy)) = (&self.lane, self.proxy.take()) {
            drop(lane.rt.spawn_blocking(move || drop(proxy)));
        }
    }
}

/// The request records of `op` in a pooled buffer growing up to the instance's `max_out` (§8.8 encoders), lent at
/// the class that held this method's last request (`last`, HOT-3 B: a large commit or read is encoded without a
/// grow); `last` then records this request's length when its class changed (`note_size`).
fn request_at(
    max_out: usize,
    op: &Op,
    seal: &(dyn KernelSeal + Send + Sync),
    last: &AtomicUsize,
) -> Result<HostOut, Full> {
    let seen = last.load(Ordering::Relaxed);
    let mut req = block_for(max_out, seen);
    match op {
        Op::Read(r) => codec::encode_read(&mut req, r)?,
        Op::Scan(s) => codec::encode_scan(&mut req, s)?,
        Op::Commit(c, k) => codec::encode_candidate(&mut req, c, k, seal)?,
        Op::Clock(d) => codec::encode_dataset(&mut req, d)?,
    }
    note_size(last, seen, req.bytes().len());
    Ok(req)
}

/// The request records of `op` as the first request of its method encodes them (no size seen yet).
#[cfg(test)]
fn request(
    max_out: usize,
    op: &Op,
    seal: &(dyn KernelSeal + Send + Sync),
) -> Result<HostOut, Full> {
    request_at(max_out, op, seal, &AtomicUsize::new(0))
}

/// The chain's caller, borrowed from the instance (round 14: no refcount RMW); `Driver::new` mints `chain`.
fn caller(inst: &Instance) -> Caller<'_> {
    let timeout = match inst.limits.timeout_ms {
        0 => DEFAULT_TIMEOUT,
        ms => Duration::from_millis(u64::from(ms)),
    };
    Caller {
        plugin: &inst.identity,
        kind: inst.kind,
        name: &inst.name,
        instance: inst.id,
        slot: inst.slot,
        chain: 0,
        deadline: Instant::now() + timeout,
        stack: CallStack::default(),
        out_of_process: false,
        mono_ns: 0,
        limits: inst.limits,
    }
}

/// Before any byte is sent: the request names this instance's dataset, a continued scan states its generation
/// unless it allows change, and (round 30) every commit passes `control::admit`, the one choke point.
fn admit(info: &BackendInfo, op: &Op) -> Result<(), Failure> {
    let dataset = match op {
        Op::Read(r) => r.dataset,
        Op::Scan(s) => s.dataset,
        Op::Commit(c, _) => c.candidate().id.dataset,
        Op::Clock(d) => *d,
    };
    if dataset != info.dataset {
        return Err(Failure::Refused);
    }
    match op {
        Op::Scan(s) if s.after.is_some() && s.generation.is_none() && !s.allow_change => {
            Err(Failure::Refused)
        }
        Op::Commit(c, _) => control::admit(c),
        _ => Ok(()),
    }
}

/// A store-authoritative observation must name the clock authority the instance's `info` stated (C-STORE-INFO).
fn authority(info: &BackendInfo, seen: &ClockObservation, commit: bool) -> Result<(), Failure> {
    if seen.authority == info.clock_authority {
        Ok(())
    } else if commit {
        Err(Failure::Unknown)
    } else {
        Err(Failure::Corrupt)
    }
}

/// A chain that ended without an answer. A commit may have executed (the kernel resolves it by readback); a read
/// observed nothing. An undeclared method was never sent.
fn call_failure(e: CallError, commit: bool) -> Failure {
    match e {
        CallError::NotDeclared => Failure::Refused,
        _ if commit => Failure::Unknown,
        _ => Failure::Unavailable,
    }
}

/// REFUSED is before any mutation; FAILED is unevaluated or unknown, so a commit's outcome is Unknown.
fn status_failure(status: Status, commit: bool) -> Failure {
    if status == Status::REFUSED {
        Failure::Refused
    } else if commit {
        Failure::Unknown
    } else {
        Failure::Unavailable
    }
}

/// Decode INFO or propagate the declared plugin diagnostic into the open failure.
fn info_answer(
    answer: &Answer<'_>,
    scrub: &Scrub,
    errors: &ErrorBook,
    undeclared: &AtomicBool,
) -> Result<BackendInfo, OpenError> {
    if let Some(error) = crate::answer::port_error(scrub, errors, undeclared, answer) {
        return Err(crate::answer::open_error(error));
    }
    if !answer.is_ok() {
        return Err(invalid("the store's `info` answer is malformed"));
    }
    codec::decode_info(answer).map_err(|_| invalid("the store's `info` answer is malformed"))
}

/// Round 12: `info` answers DUR_EPHEMERAL exactly when the describe facts carry `FB_EPHEMERAL`.
fn durability(facts: u64, info: &BackendInfo) -> Result<(), OpenError> {
    if (facts & wire::FB_EPHEMERAL != 0) == (info.durability == Durability::Ephemeral) {
        Ok(())
    } else {
        Err(invalid(
            "the store's `info` durability disagrees with its describe facts",
        ))
    }
}

/// Ruling 3 (board M17, BUSBAR-3180): a store that does not declare `FB_ATOMIC_COMMIT` in its describe facts has not
/// promised that one `commit` applies whole or not at all, so it is refused by that declared fact before any read
/// or write: at `check` (`--validate`, `Registry::check_endpoints_with_refs`) and at open (`StoreAdapter::new`).
/// `name` is the configured instance, `module` the store image's identity.
pub(crate) fn atomic_commit(facts: u64, name: &str, module: &str) -> Result<(), OpenError> {
    if facts & wire::FB_ATOMIC_COMMIT != 0 {
        return Ok(());
    }
    Err(OpenError::Config {
        code: R_CONFIG,
        text: format!(
            "BUSBAR-3180: {name} (module {module}) is a store that does not declare FB_ATOMIC_COMMIT: it has not \
             promised that one commit applies whole or not at all, so busbar refuses it before any read or write. \
             Install a store release that declares it.\n\
             See https://getbusbar.com/docs/1.6/errors/BUSBAR-3180"
        ),
        error: None,
    })
}

fn invalid(text: &str) -> OpenError {
    OpenError::Config {
        code: R_INVALID,
        text: text.to_owned(),
        error: None,
    }
}

#[cfg(test)]
#[path = "store_tests.rs"]
mod tests;

/// HOT-3 B: what a large store answer costs in steady state. The image is a real linked store, admitted and opened
/// through the registry as production opens one (`test_host::NativeStores`), and called through the
/// `PersistenceBackend` the kernel holds. `grow` is counted on this thread (busbar-ffi's local counter); the
/// buffer queues' allocations are process-wide, so the case runs in its own process of this test binary.
#[cfg(test)]
mod grow_tests {
    use super::*;
    use busbar_contract::persistence::Address;
    use busbar_plugin_sdk::host_side::caller::InstanceLimits;
    use busbar_plugin_sdk::host_side::out_bufs::BufQueues;

    use crate::instance::{InstanceSpec, OpenPurpose, StoreSeal};
    use crate::test_host::{admit_linked, NativeStores, PlainBinder};

    const DATASET: [u8; 16] = [0x41; 16];
    const DOMAIN: [u8; 16] = [0x42; 16];
    const AUTHORITY: [u8; 16] = [0x43; 16];
    const OBSERVED_AT: u64 = 1_700_000_000;
    /// The one value the image reads back: with its record heads the answer fits the 64 KiB class, not 4 KiB.
    const VALUE_LEN: usize = 60 << 10;

    /// The store image: `read` answers every address with a value of [`VALUE_LEN`] bytes; the rest answer the
    /// least the adapter decodes.
    mod image {
        use super::{AUTHORITY, DATASET, DOMAIN, OBSERVED_AT, VALUE_LEN};

        use busbar_plugin_sdk::fail::Fail;
        use busbar_plugin_sdk::host::Host;
        use busbar_plugin_sdk::need::ChainBytes;
        use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
        use busbar_plugin_sdk::records::{Out, Records, Reply, Writer};
        use busbar_plugin_sdk::store as wire;
        use busbar_plugin_sdk::Store;

        pub struct LargeStore;

        impl Open for LargeStore {
            async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
                Ok(LargeStore)
            }
            fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
                Ok(())
            }
            fn describe(d: &mut Describe<'_>) {
                d.schema(r#"{"type":"object"}"#);
                // Inline (no F_BLOCKING_FILE): the call runs on the thread that awaits it.
                d.facts(wire::FB_EPHEMERAL | wire::FB_ATOMIC_COMMIT);
            }
        }

        impl Store for LargeStore {
            async fn read(&self, _h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
                let addresses = req.with(|bytes| {
                    Records::new(bytes)
                        .filter(|rec| matches!(rec, Ok(rec) if rec.tag == wire::tag::ADDRESS))
                        .count()
                });
                let mut reply = Reply::new();
                let done = wire::ReadDone {
                    code: wire::READ_VALUES,
                    _r: 0,
                    observed_at: OBSERVED_AT,
                    authority: AUTHORITY,
                };
                reply.put_pod(wire::tag::READ_DONE, &done)?;
                let value = vec![0x5Au8; VALUE_LEN];
                for _ in 0..addresses {
                    let found = wire::ValueRec { found: 1, _r: 0 };
                    reply.put_pod_tail(wire::tag::VALUE, &found, &value)?;
                }
                Ok(reply)
            }

            async fn scan(&self, _h: &'static Host, _req: ChainBytes) -> Result<Reply, Fail> {
                let mut reply = Reply::new();
                let done = wire::ScanDone {
                    code: wire::SCAN_PAGE,
                    continuation: wire::SCAN_EXHAUSTED,
                    generation: 0,
                };
                reply.put_pod(wire::tag::SCAN_DONE, &done)?;
                Ok(reply)
            }

            async fn commit(&self, _h: &'static Host, _cand: ChainBytes) -> Result<Reply, Fail> {
                let mut reply = Reply::new();
                let done = wire::Committed {
                    code: wire::COMMIT_APPLIED,
                    _r: 0,
                    observed_at: OBSERVED_AT,
                    authority: AUTHORITY,
                };
                reply.put_pod(wire::tag::COMMITTED, &done)?;
                Ok(reply)
            }

            async fn clock(&self, _h: &'static Host, _dataset: ChainBytes) -> Result<Reply, Fail> {
                let mut reply = Reply::new();
                let clock = wire::ClockRec {
                    observed_at: OBSERVED_AT,
                    authority: AUTHORITY,
                };
                reply.put_pod(wire::tag::CLOCK, &clock)?;
                Ok(reply)
            }

            fn info(&self, _h: &Host, out: &mut Out<'_>) -> Result<(), Fail> {
                let info = wire::InfoRec {
                    dataset: DATASET,
                    atomic_domain: DOMAIN,
                    clock_authority: AUTHORITY,
                    physical_version: 1,
                    durability: wire::DUR_EPHEMERAL,
                };
                out.put_pod(wire::tag::INFO, &info)?;
                Ok(())
            }
        }

        busbar_plugin_sdk::plugin!(Store, LargeStore, name: "grow-large-store");
    }

    /// Names the one test a child process of this binary runs (the child runs the case itself).
    const OWN_PROCESS: &str = "BUSBAR_STORE_GROW_OWN_PROCESS";

    /// Runs `case` in a fresh process of this test binary that runs only the test `name` of this module, so no
    /// other test takes or returns a pooled block while it measures. Passes only when that child ran exactly
    /// this one test and it passed.
    fn own_process(name: &str, case: impl FnOnce()) {
        let path = module_path!().split_once("::").map_or("", |(_, rest)| rest);
        let full = format!("{path}::{name}");
        if std::env::var_os(OWN_PROCESS).is_some_and(|child| *child == *full) {
            case();
            return;
        }
        let out = std::process::Command::new(std::env::current_exe().expect("this test binary"))
            .args(["--exact", &full, "--test-threads=1", "--nocapture"])
            .env(OWN_PROCESS, &full)
            .output()
            .expect("run this test in its own process");
        let (stdout, stderr) = (
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        assert!(
            out.status.success() && stdout.contains("test result: ok. 1 passed; 0 failed"),
            "{full} in its own process: {}\n{stdout}\n{stderr}",
            out.status
        );
    }

    fn seal() -> StoreSeal {
        Arc::new(|| -> Box<dyn KernelSeal + Send + Sync> {
            Box::new(busbar_contract::plugin::TestKernelSeal)
        })
    }

    fn spec() -> InstanceSpec<'static> {
        InstanceSpec {
            purpose: OpenPurpose::Canonical,
            store_migration: None,
            identity: "grow-large-store",
            name: "large",
            config_json: b"{}",
            limits: InstanceLimits::default(),
            public_url: None,
            caller_upstreams: &[],
            token_exchange_upstreams: &[],
            route_auth: None,
            expected_units: None,
            private_reach: &[],
        }
    }

    fn read_one() -> Arc<Read> {
        Arc::new(Read {
            dataset: DatasetId(DATASET),
            addresses: vec![Address {
                namespace: [5; 16],
                key: b"large".to_vec(),
            }],
            time: None,
        })
    }

    /// A store that answers 60 KiB every time: after the first answer (which grows its block once and teaches
    /// the instance the size), every answer is lent a pooled block of the class that holds it. Steady state: no
    /// `grow` (no copy of the written bytes, no second wipe) and at most one allocation per answer; the pool
    /// keeps the block, so in a process doing nothing else it is none.
    #[test]
    fn a_steady_large_answer_takes_a_pooled_block_and_never_grows() {
        own_process(
            "a_steady_large_answer_takes_a_pooled_block_and_never_grows",
            || {
                const ROUNDS: u64 = 8;
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(1)
                    .enable_time()
                    .build()
                    .expect("runtime");
                let admitted = admit_linked(&image::PLUGIN).expect("the linked store image admits");
                let stores = NativeStores::new(admitted, Arc::new(PlainBinder))
                    .expect("one registry over the store image");
                let handle = rt
                    .block_on(stores.open(&spec(), seal()))
                    .expect("the store opens");
                let backend = &handle.backend;
                let one = || {
                    let got = rt.block_on(backend.read(read_one()));
                    let values = match got {
                        Ok(ReadResult::Values { values, .. }) => values,
                        other => panic!("the store answers its value: {other:?}"),
                    };
                    let value = values.first().and_then(Option::as_ref).expect("found");
                    assert_eq!(
                        value.expose(&busbar_contract::plugin::TestKernelSeal).len(),
                        VALUE_LEN
                    );
                };
                one();
                let grows = busbar_plugin_sdk::ffi::host::grows_on_this_thread();
                let misses = BufQueues::global().misses();
                for _ in 0..ROUNDS {
                    one();
                }
                let grows = busbar_plugin_sdk::ffi::host::grows_on_this_thread() - grows;
                let misses = BufQueues::global().misses() - misses;
                println!("BUF-GROW store_large_answer grows={grows} pool_allocations={misses} rounds={ROUNDS}");
                assert_eq!(grows, 0, "{ROUNDS} steady 60 KiB answers grew their block");
                assert!(
                    misses + grows <= ROUNDS,
                    "{misses} pool allocations for {ROUNDS} steady answers"
                );
                assert_eq!(misses, 0, "the pool kept the answer block between answers");
                drop(handle);
            },
        );
    }

    /// The large store image as one live instance whose operator set `limits.timeout_ms`.
    fn live_instance(timeout_ms: u32) -> Arc<Instance> {
        use busbar_plugin_sdk::ffi::host::{OpenAnswer, OutLease};
        use busbar_plugin_sdk::ffi::image::Admitted;
        use busbar_plugin_sdk::host_side::driver::{Image, InstanceParts};
        use busbar_plugin_sdk::store::Marker;
        use busbar_plugin_sdk::types::{KindCode, Status};

        use crate::instance::{ErrorBook, SlotRecord};

        const MAX_OUT: usize = 1 << 16;
        let process = crate::test_host::shared_process().expect("the process plugin resources");
        let lease = process.slots().alloc(
            SlotRecord {
                kind: KindCode::Store,
                name: Arc::from("store-timeout"),
                scrub: Arc::new(Scrub::new()),
                errors: &ErrorBook::None,
                undeclared_warned: AtomicBool::new(false),
            },
            &crate::watchdog::describe_row(),
        );
        let admitted = Admitted::linked(&image::PLUGIN).expect("the linked store image admits");
        let mut out = OutLease::new(vec![0; 4096], MAX_OUT).expect("a free ACTIVE slot");
        let OpenAnswer::Done(Status::OK, Some(live)) =
            admitted.open::<Marker>(&crate::host_fns::HOST, b"{}".to_vec(), 0, &mut out)
        else {
            panic!("open answers OK with INSTANCE");
        };
        drop(out);
        Instance::new(
            InstanceParts {
                image: Arc::new(Image::Linked),
                identity: Arc::from("grow-large-store"),
                name: Arc::from("store-timeout"),
                id: 1,
                slot: lease.slot(),
                cell: Arc::clone(lease.cell()),
                epoch: lease.epoch(),
                limits: InstanceLimits {
                    timeout_ms,
                    ..InstanceLimits::default()
                },
                max_out: MAX_OUT,
                methods: 0,
                facts: wire::FB_EPHEMERAL | wire::FB_ATOMIC_COMMIT,
                scrub: Arc::new(Scrub::new()),
                tether: Box::new(lease),
            },
            live,
        )
    }

    /// DEFAULT_TIMEOUT is 30 s: a store call's chain deadline, when the operator set no
    /// `limits.timeout_ms` (0), is exactly 30 s after the call is made; an operator's own
    /// `timeout_ms` (30001) replaces it.
    #[test]
    fn default_timeout_fires_at_its_published_value() {
        assert_eq!(DEFAULT_TIMEOUT, Duration::from_secs(30));
        let unset = live_instance(0);
        let before = Instant::now();
        let deadline = caller(&unset).deadline;
        let after = Instant::now();
        assert!(deadline >= before + Duration::from_secs(30));
        assert!(deadline <= after + Duration::from_secs(30));
        let set = live_instance(30_001);
        let before = Instant::now();
        let deadline = caller(&set).deadline;
        let after = Instant::now();
        assert!(deadline >= before + Duration::from_millis(30_001));
        assert!(deadline <= after + Duration::from_millis(30_001));
    }
}
