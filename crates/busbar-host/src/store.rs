// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Store plugin host: opens a `FB_ATOMIC_COMMIT` store and drives `read`, `scan`, `commit`, and `clock`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::errors::Refusal;
use busbar_plugin_sdk::ffi::{KindCode, Status};
use busbar_plugin_sdk::host_side::codec::store as codec;
use busbar_plugin_sdk::host_side::entry::StoreMigrationAdmission;
use busbar_plugin_sdk::host_side::{BufQueues, CallStack, Caller, Driver, HostOut, OwnedAnswer};
use busbar_plugin_sdk::store as s;

pub use codec::{CandidateHead, Condition, Durability, Info, Mutation, Observed, ReadOut, ScanOut};
pub use codec::{ScanRequest, TimeGuard, Verdict, Wiping};
pub use s::{AttemptId, CODEC_VERSION, MAX_SLOTS};

use crate::egress::Accept;
use crate::image::{Image, OUT_MAX, PLUGIN_REFUSED};
use crate::needs::{Bound, Host, Opening};

const CALL_DEADLINE: Duration = Duration::from_secs(30);

/// Error returned when a store call fails or produces a malformed answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// Transport error, deadline, fault, or `FAILED`: commit outcome is unknown and requires readback.
    Unknown(String),
    /// `REFUSED`: store rejected the operation without mutating state.
    Refused(u32),
    Corrupt,
}

/// The largest commit request: the biggest block the buffer queues keep.
const COMMIT_OUT: usize = 1 << 20;

/// Opened store plugin instance.
const CALLS_MAX: usize = 16;

pub struct Store {
    proxy: s::Proxy,
    info: Info,
    max_out: usize,
    commit_out: usize,
    bound: Option<Bound>,
    settled_config: Option<Vec<u8>>,
    // `F_BLOCKING_FILE` stores execute on `spawn_blocking` to avoid stalling tokio workers.
    blocking: bool,
    turns: tokio::sync::Semaphore,
}

impl std::fmt::Debug for Store {
    impl_one! { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.debug_struct("Store").field("info", &self.info).finish() } }
}

macro_rules! store_call {
    ($self:expr, $op:ident, $req:expr) => {
        match (&$self.bound, $self.blocking.then(tokio::runtime::Handle::try_current).and_then(Result::ok)) {
            // F_BLOCKING_FILE stores run on a dedicated spawn_blocking thread with a fresh Proxy::bind, never a tokio worker.
            (_, Some(rt)) => {
                let (inst, req, inner) = (Arc::clone($self.proxy.instance()), $req, rt.clone());
                let lane = move || s::Proxy::bind(Arc::clone(&inst)).map(|proxy| inner.block_on(async { proxy.$op(&mut Driver::new(&Host, caller_of(&inst)), req).await }));
                let ran = rt.spawn_blocking(lane).await.ok().flatten();
                Self::judged(ran.ok_or_else(|| Failure::Unknown("the store lane failed".into()))?)?
            }
            (Some(bound), None) => {
                let mut driver = Driver::new(bound, $self.caller());
                Self::judged(Box::pin($self.proxy.$op(&mut driver, $req)).await)?
            }
            (None, None) => {
                let mut driver = Driver::new(&Host, $self.caller());
                Self::judged(Box::pin($self.proxy.$op(&mut driver, $req)).await)?
            }
        }
    };
}

fn caller_of(inst: &busbar_plugin_sdk::host_side::driver::Instance) -> Caller<'_> {
    Caller {
        plugin: &inst.identity,
        kind: KindCode::Store,
        name: &inst.name,
        instance: inst.id,
        slot: inst.slot,
        chain: 0,
        deadline: Instant::now() + CALL_DEADLINE,
        stack: CallStack::default(),
        out_of_process: false,
        mono_ns: 0,
        limits: inst.limits,
    }
}

impl Store {
    impl_one! {
        /// Runs the dry-run `CHECK` phase for a store image.
        pub fn check(image: &Image, settings: &[u8], accept: Accept) -> Result<Vec<String>, Refusal> { image.check::<s::Marker>("store", settings, accept) }
        /// Opens `image` as the node's store instance and reads its `Info`.
        pub fn open(image: &Image, settings: &[u8], accept: Accept) -> Result<Arc<Self>, Refusal> { Self::open_with(image, settings, None, accept, false) }
    }

    /// Opens `image` with optional `opening` NEED answers and migration admission policy.
    pub fn open_with(
        image: &Image,
        settings: &[u8],
        opening: Option<&Opening>,
        accept: Accept,
        recoverable_allowed: bool,
    ) -> Result<Arc<Self>, Refusal> {
        let refuse = |why: String| Refusal::new(PLUGIN_REFUSED, why);
        let declared_out =
            crate::instance::out_bound(image.kind, image.describe_cached().unwrap_or_default());
        if declared_out < OUT_MAX {
            return Err(refuse(format!(
                "native journal admission refused: CommitBoundTooSmall: store declares {declared_out} bytes; at least {OUT_MAX} required"
            )));
        }
        let (_, facts) = image.masks();
        if facts & s::FB_ATOMIC_COMMIT == 0 {
            return Err(refuse(format!(
                "BUSBAR-3180: store (module {}) is a store that does not declare FB_ATOMIC_COMMIT: it has not \
                 promised that one commit applies whole or not at all, so busbar refuses it before any read or \
                 write. Install a store release that declares it.\n\
                 See https://getbusbar.com/docs/1.6/errors/BUSBAR-3180",
                image.name
            )));
        }
        let admission = Arc::new(StoreMigrationAdmission::new(recoverable_allowed));
        let (instance, frozen, settled_config) =
            image.open_store_settled::<s::Marker>("store", settings, opening, accept, admission)?;
        let bound = opening.map(|op| op.bound("store", frozen).accepting(accept));
        let proxy = s::Proxy::bind(instance)
            .ok_or_else(|| refuse(format!("plugin `{}` is not a store plugin", image.alias)))?;
        let mut buf = BufQueues::global().acquire(OUT_MAX);
        let info = proxy
            .info(&mut buf)
            .map_err(|e| refuse(format!("the store's `info` failed: {e:?}")))
            .and_then(|answer| {
                if answer.status != Status::OK {
                    return Err(refuse("the store's `info` was refused".to_owned()));
                }
                codec::decode_info(&answer)
                    .map_err(|e| refuse(format!("the store's `info` is malformed: {e:?}")))
            })?;
        let ephemeral = facts & s::FB_EPHEMERAL != 0;
        if ephemeral != (info.durability == Durability::Ephemeral) {
            return Err(refuse(
                "the store's `info` durability disagrees with its describe facts".to_owned(),
            ));
        }
        let max_out = proxy.instance().max_out.min(OUT_MAX);
        // A commit grows with the backlog, to a quarter of what the store reads back in one answer.
        let commit_out = (proxy.instance().max_out / 4).min(COMMIT_OUT).max(max_out);
        Ok(Arc::new(Self {
            proxy,
            info,
            max_out,
            commit_out,
            bound,
            settled_config,
            blocking: facts & s::F_BLOCKING_FILE != 0,
            turns: tokio::sync::Semaphore::new(CALLS_MAX),
        }))
    }

    impl_one! {
        pub fn info(&self) -> &Info { &self.info }
        /// Migrated/settled settings JSON emitted during `open`, if any.
        #[must_use]
        pub fn settled_config(&self) -> Option<&[u8]> { self.settled_config.as_deref() }
        /// The most bytes one commit's request holds.
        pub fn commit_out(&self) -> usize { self.commit_out }
    }

    impl_one! { fn caller(&self) -> Caller<'_> { caller_of(self.proxy.instance()) } }

    impl_one! { fn request(max_out: usize, encode: impl FnOnce(&mut HostOut) -> Result<(), busbar_plugin_sdk::records::Full>) -> Result<HostOut, Failure> { Self::request_sized(0, max_out, encode) } fn request_sized(initial: usize, max_out: usize, encode: impl FnOnce(&mut HostOut) -> Result<(), busbar_plugin_sdk::records::Full>) -> Result<HostOut, Failure> { let mut req = if initial > 0 { BufQueues::global().acquire_sized(initial, max_out) } else { BufQueues::global().acquire(max_out) }; encode(&mut req).map_err(|_| Failure::Refused(busbar_plugin_sdk::fail::refused::R_INVALID))?; Ok(req) } fn estimate_commit_bytes(predicates: &[Condition<'_>], mutations: &[Mutation<'_>]) -> usize { let mut n = 128usize; for p in predicates { n = n.saturating_add(48).saturating_add(p.key.len()).saturating_add(p.expected.map_or(0, <[u8]>::len)); } for m in mutations { let (k, v) = match *m { Mutation::Put { key, value, .. } => (key.len(), value.len()), Mutation::Delete { key, .. } => (key.len(), 0), Mutation::DeleteRange { prefix, .. } => (prefix.len(), 0) }; n = n.saturating_add(56).saturating_add(k).saturating_add(v); } n } }

    fn judged(
        answer: Result<OwnedAnswer, busbar_plugin_sdk::fail::CallError>,
    ) -> Result<OwnedAnswer, Failure> {
        let owned = answer.map_err(|e| Failure::Unknown(format!("{e:?}")))?;
        let status = owned.answer().status;
        if status == Status::OK {
            return Ok(owned);
        }
        let answer = owned.answer();
        Err(match (status == Status::REFUSED, answer.fail()) {
            (true, Some((code, _))) => Failure::Refused(code),
            (true, None) => Failure::Refused(busbar_plugin_sdk::fail::refused::R_DENIED),
            (false, failed) => Failure::Unknown(format!(
                "the store failed the call (status {}, code {})",
                status.0,
                failed.map_or(0, |(code, _)| code)
            )),
        })
    }

    /// Coherent multi-key read returning values in request order.
    pub async fn read(
        &self,
        addresses: &[([u8; 16], &[u8])],
        time: Option<TimeGuard>,
    ) -> Result<ReadOut, Failure> {
        let _turn = self
            .turns
            .acquire()
            .await
            .map_err(|_| Failure::Unknown("the store is closed".to_owned()))?;
        let dataset = self.info.dataset;
        let req = Self::request(self.max_out, |w| {
            codec::encode_read(w, dataset, time, addresses.iter().map(|(n, k)| (*n, *k)))
        })?;
        let owned = store_call!(self, read, req);
        codec::decode_read(&owned.answer(), addresses.len()).map_err(|_| Failure::Corrupt)
    }

    impl_one! {
        /// Ordered range scan over a namespace.
        pub async fn scan(&self, request: &ScanRequest<'_>) -> Result<ScanOut, Failure> { let _turn = self.turns.acquire().await.map_err(|_| Failure::Unknown("the store is closed".to_owned()))?; let req = Self::request(self.max_out, |w| codec::encode_scan(w, request))?; let owned = store_call!(self, scan, req); codec::decode_scan(&owned.answer(), request).map_err(|_| Failure::Corrupt) }
        /// Atomic conditional commit of `predicates` and `mutations`.
        pub async fn commit(&self, head: &CandidateHead, predicates: &[Condition<'_>], mutations: &[Mutation<'_>]) -> Result<Verdict, Failure> { let _turn = self.turns.acquire().await.map_err(|_| Failure::Unknown("the store is closed".to_owned()))?; let est = Self::estimate_commit_bytes(predicates, mutations); let req = Self::request_sized(est, self.commit_out, |w| codec::encode_candidate(w, head, std::iter::empty(), predicates.iter().copied(), mutations.iter().copied(), &[]))?; let owned = store_call!(self, commit, req); codec::decode_commit_verdict(&owned.answer()).map_err(|_| Failure::Corrupt) }
    }

    /// Reads the store's authoritative UTC clock.
    pub async fn clock(&self) -> Result<Observed, Failure> {
        let _turn = self
            .turns
            .acquire()
            .await
            .map_err(|_| Failure::Unknown("the store is closed".to_owned()))?;
        let dataset = self.info.dataset;
        let mut req = BufQueues::global().acquire(self.max_out);
        codec::encode_dataset(&mut req, &dataset)
            .map_err(|_| Failure::Refused(busbar_plugin_sdk::fail::refused::R_INVALID))?;
        let owned = store_call!(self, clock, req);
        let observed = codec::decode_clock(&owned.answer()).map_err(|_| Failure::Corrupt)?;
        if observed.authority != self.info.clock_authority {
            return Err(Failure::Corrupt);
        }
        Ok(observed)
    }
}
