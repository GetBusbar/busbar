// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Store adapter implementing `PersistenceBackend` over a native store plugin `Proxy`.
//!
//! Stores declaring `F_BLOCKING_FILE` execute on `StoreLane` (tokio blocking threads); all others run inline.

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
use busbar_plugin_sdk::records::{Full, RecErr};
use busbar_plugin_sdk::types::Status;

use crate::instance::{ErrorBook, OpenError};
use busbar_ports::codec::store::{self as codec, CommitVerdict, ScanOutcome};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// Runs blocking-file store calls on tokio's blocking threads (bounded by `limits.max_inflight`).
#[derive(Clone)]
pub(crate) struct StoreLane {
    rt: tokio::runtime::Handle,
}

impl StoreLane {
    pub(crate) fn new(rt: tokio::runtime::Handle) -> Self {
        Self { rt }
    }

    /// Run `job` on a blocking thread; dropping the future detaches the job (resolved by kernel readback).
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

/// Poll a blocking-file store chain once; `Pending` is a fault since `F_BLOCKING_FILE` stores emit no NEEDs.
pub(crate) fn once<R>(chain: impl Future<Output = R>) -> Result<R, CallError> {
    let mut chain = pin!(chain);
    match chain.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(done) => Ok(done),
        Poll::Pending => Err(CallError::Fault(FaultReason::NeedNotAllowed(0))),
    }
}

fn lane_for(facts: u64, rt: &tokio::runtime::Handle) -> Option<StoreLane> {
    (facts & wire::F_BLOCKING_FILE != 0).then(|| StoreLane::new(rt.clone()))
}

/// [`PersistenceBackend`] implementation over a native store plugin instance.
pub struct StoreAdapter<N: Needs> {
    state: Arc<State<N>>,
}

struct State<N: Needs> {
    /// `None` only inside `Drop`, which moves a lane instance's proxy onto the lane to close it.
    proxy: Option<Proxy>,
    metrics: Option<std::sync::Arc<busbar_ports::metric::InstanceMetrics>>,
    ledger: Option<std::sync::Arc<busbar_ports::ledger::InstanceLedger>>,
    needs: Arc<N>,
    info: BackendInfo,
    errors: &'static ErrorBook,
    undeclared: AtomicBool,
    lane: Option<StoreLane>,
    seal: Box<dyn KernelSeal + Send + Sync>,
    sizes: [Sizes; 4],
}

/// Per-method request/answer size hints so pooled blocks start at the right size class without growing.
#[derive(Default)]
struct Sizes {
    request: AtomicUsize,
    answer: AtomicUsize,
}

enum Op {
    Read(Arc<Read>),
    Scan(Arc<Scan>),
    Commit(PreparedCandidate, CommitKey),
    Clock(DatasetId),
}

impl Op {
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
    /// Verify `FB_ATOMIC_COMMIT`, fetch and validate `info`, and select inline vs `StoreLane`.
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

    /// Background `clock` recovery prober holding a weak reference to this adapter.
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
            let read = codec::decode_read(a, n)?;
            let (ReadResult::Values { observed_at, .. }
            | ReadResult::TimeGuardFailed { observed_at }) = &read;
            authority(info, observed_at)?;
            Ok(read)
        }))
    }

    fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
        let operation = Op::Scan(request.clone());
        Box::pin(async move {
            match self
                .state
                .call(operation, move |a, _| codec::decode_scan(a, &request))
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
                    let verdict = codec::decode_commit_verdict(a)?;
                    match &verdict {
                        CommitVerdict::Decided(Decision::TimeGuardFailed { observed_at }) => {
                            authority(info, observed_at)?;
                        }
                        CommitVerdict::CapacityRefused { authority }
                            if *authority != info.clock_authority =>
                        {
                            return Err(RecErr::Reserved);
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
        Box::pin(self.state.call(Op::Clock(dataset), decode_clock))
    }

    fn max_commit_bytes(&self) -> Option<usize> {
        self.state
            .proxy
            .as_ref()
            .map(|proxy| proxy.instance().max_out)
    }
}

impl<N: Needs> State<N> {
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
            Ok(owned) => {
                let answer = owned.answer();
                if answer.status != Status::OK {
                    return Probed::Failed;
                }
                match decode_clock(&answer, &self.info) {
                    Ok(_) => Probed::Answered,
                    Err(e) => {
                        // The probe's answer was never counted as accepted, so this is a plain fault.
                        inst.fault(super::record_fault(e));
                        Probed::Faulted
                    }
                }
            }
            Err(CallError::Fault(_)) => Probed::Faulted,
            Err(_) => Probed::Failed,
        }
    }

    async fn call<T: Send + 'static>(
        self: &Arc<Self>,
        op: Op,
        decode: impl FnOnce(&Answer<'_>, &BackendInfo) -> Result<T, RecErr> + Send + 'static,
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
        decode: impl FnOnce(&Answer<'_>, &BackendInfo) -> Result<T, RecErr>,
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
        // A malformed answer is charged to the instance; a commit it answered may still have applied.
        let malformed = |reason: FaultReason| {
            inst.charge(reason);
            if commit {
                Failure::Unknown
            } else {
                Failure::Corrupt
            }
        };
        let result = decode(&answer, &self.info).map_err(|e| malformed(super::record_fault(e)))?;
        super::record_answer(
            &answer,
            super::Sinks {
                metrics: self.metrics.as_deref(),
                ledger: self.ledger.as_deref(),
                key: busbar_ports::ledger::LedgerKey::NONE,
            },
        )
        .map_err(malformed)?;
        Ok(result)
    }
}

impl<N: Needs> Drop for State<N> {
    fn drop(&mut self) {
        if let (Some(lane), Some(proxy)) = (&self.lane, self.proxy.take()) {
            drop(lane.rt.spawn_blocking(move || drop(proxy)));
        }
    }
}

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

/// Refuse an observation from another clock than the one the store's `info` named.
fn authority(info: &BackendInfo, seen: &ClockObservation) -> Result<(), RecErr> {
    if seen.authority == info.clock_authority {
        Ok(())
    } else {
        Err(RecErr::Reserved)
    }
}

fn decode_clock(a: &Answer<'_>, info: &BackendInfo) -> Result<ClockObservation, RecErr> {
    let clock = codec::decode_clock(a)?;
    authority(info, &clock)?;
    Ok(clock)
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

fn durability(facts: u64, info: &BackendInfo) -> Result<(), OpenError> {
    if (facts & wire::FB_EPHEMERAL != 0) == (info.durability == Durability::Ephemeral) {
        Ok(())
    } else {
        Err(invalid(
            "the store's `info` durability disagrees with its describe facts",
        ))
    }
}

/// Refuse stores that do not declare `FB_ATOMIC_COMMIT` (`BUSBAR-3180`).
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
