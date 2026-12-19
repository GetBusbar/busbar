// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The store kind (RC3-DESIGN §1.1 `kinds.rs`, the store's typed calls): the configured `store:` image opened as the
//! node's one store instance, its `info` read once, and its `read`, `scan`, `commit` and `clock` driven through the
//! SDK's `Driver` and judged by the SDK's own store codec. Only a store whose describe states `FB_ATOMIC_COMMIT` is
//! opened (rc1's BUSBAR-3180), and its `info` durability must agree with its describe (`FB_EPHEMERAL`). A store
//! that does blocking file I/O (`F_BLOCKING_FILE`) runs every call on the store lane (`spawn_blocking`).

use std::sync::Arc;
use std::time::{Duration, Instant};

use busbar_errors::Refusal;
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

/// One store call's deadline.
const CALL_DEADLINE: Duration = Duration::from_secs(30);

/// Why a store call has no answer: the store failed it (unevaluated or unknown: a commit is resolved by readback),
/// or its answer is not one the codec admits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// FAILED, a transport error, a deadline or a fault: whether a commit applied is unknown.
    Unknown(String),
    /// REFUSED: the store judged the request and applied nothing.
    Refused(u32),
    /// The answer is malformed.
    Corrupt,
}

/// The node's store instance.
pub struct Store {
    proxy: s::Proxy,
    info: Info,
    /// The store's `max_out`: the largest request it accepts.
    max_out: usize,
    /// Bound NEED answers for network stores; `None` falls back to `Host`.
    bound: Option<Bound>,
    /// Migrated/settled settings JSON emitted by `OPEN` (`tag::CONFIG`), if any.
    settled_config: Option<Vec<u8>>,
    /// F_BLOCKING_FILE: its calls run on the store lane (`spawn_blocking`).
    blocking: bool,
}

impl std::fmt::Debug for Store {
    impl_one! { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.debug_struct("Store").field("info", &self.info).finish() } }
}

macro_rules! store_call {
    ($self:expr, $op:ident, $req:expr) => {
        match &$self.bound {
            // F_BLOCKING_FILE: the call runs on a blocking-worker thread (the store lane), never a tokio worker.
            _ if $self.blocking => {
                let (inst, req, rt) = (Arc::clone($self.proxy.instance()), $req, tokio::runtime::Handle::current());
                let lane = move || s::Proxy::bind(Arc::clone(&inst)).map(|proxy| rt.block_on(async { proxy.$op(&mut Driver::new(&Host, caller_of(&inst)), req).await }));
                let ran = tokio::task::spawn_blocking(lane).await.ok().flatten();
                Self::judged(ran.ok_or_else(|| Failure::Unknown("the store lane failed".into()))?)?
            }
            Some(bound) => {
                let mut driver = Driver::new(bound, $self.caller());
                Self::judged(Box::pin($self.proxy.$op(&mut driver, $req)).await)?
            }
            None => {
                let mut driver = Driver::new(&Host, $self.caller());
                Self::judged(Box::pin($self.proxy.$op(&mut driver, $req)).await)?
            }
        }
    };
}

/// The root caller of one store call on `inst`.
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
        /// `--validate`'s open of `image` as the store (rc1's DRY_RUN check): its CHECK alone.
        pub fn check(image: &Image, settings: &[u8], accept: Accept) -> Result<Vec<String>, Refusal> { image.check::<s::Marker>("store", settings, accept) }
        /// Opens `image` as the store instance `store` with `settings` (the `store:` section's settings, JSON) and reads
        /// its facts; its declared endpoints are judged under `accept` (`store.insecure_transport`).
        pub fn open(image: &Image, settings: &[u8], accept: Accept) -> Result<Arc<Self>, Refusal> { Self::open_with(image, settings, None, accept, false) }
    }

    /// Like [`Store::open`], answering NEEDs through `opening` and wiring `StoreMigrationAdmission`.
    pub fn open_with(
        image: &Image,
        settings: &[u8],
        opening: Option<&Opening>,
        accept: Accept,
        recoverable_allowed: bool,
    ) -> Result<Arc<Self>, Refusal> {
        let refuse = |why: String| Refusal::new(PLUGIN_REFUSED, why);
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
        Ok(Arc::new(Self {
            proxy,
            info,
            max_out,
            bound,
            settled_config,
            blocking: facts & s::F_BLOCKING_FILE != 0,
        }))
    }

    impl_one! {
        /// The facts `info` answered at open.
        pub fn info(&self) -> &Info { &self.info }
        /// Migrated/settled settings JSON emitted by the store plugin during `open`, if any.
        #[must_use]
        pub fn settled_config(&self) -> Option<&[u8]> { self.settled_config.as_deref() }
        /// The largest request the store accepts.
        pub fn max_out(&self) -> usize { self.max_out }
    }

    impl_one! { fn caller(&self) -> Caller<'_> { caller_of(self.proxy.instance()) } }

    /// A request buffer, `encode` written into it.
    fn request(
        &self,
        encode: impl FnOnce(&mut HostOut) -> Result<(), busbar_plugin_sdk::records::Full>,
    ) -> Result<HostOut, Failure> {
        let mut req = BufQueues::global().acquire(self.max_out);
        encode(&mut req)
            .map_err(|_| Failure::Refused(busbar_plugin_sdk::fail::refused::R_INVALID))?;
        Ok(req)
    }

    /// An OK answer, else why not.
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

    /// One coherent read of `addresses` (namespace, key): each value or `None`, in order.
    pub async fn read(
        &self,
        addresses: &[([u8; 16], &[u8])],
        time: Option<TimeGuard>,
    ) -> Result<ReadOut, Failure> {
        let dataset = self.info.dataset;
        let req = self.request(|w| {
            codec::encode_read(w, dataset, time, addresses.iter().map(|(n, k)| (*n, *k)))
        })?;
        let owned = store_call!(self, read, req);
        codec::decode_read(&owned.answer(), addresses.len()).map_err(|_| Failure::Corrupt)
    }

    /// One ordered page of a namespace.
    pub async fn scan(&self, request: &ScanRequest<'_>) -> Result<ScanOut, Failure> {
        let req = self.request(|w| codec::encode_scan(w, request))?;
        let owned = store_call!(self, scan, req);
        codec::decode_scan(&owned.answer(), request).map_err(|_| Failure::Corrupt)
    }

    /// One atomic commit: the candidate's head, its predicates and its mutations (no fences, no result bytes).
    pub async fn commit(
        &self,
        head: &CandidateHead,
        predicates: &[Condition<'_>],
        mutations: &[Mutation<'_>],
    ) -> Result<Verdict, Failure> {
        let req = self.request(|w| {
            codec::encode_candidate(
                w,
                head,
                std::iter::empty(),
                predicates.iter().copied(),
                mutations.iter().copied(),
                &[],
            )
        })?;
        let owned = store_call!(self, commit, req);
        codec::decode_commit_verdict(&owned.answer()).map_err(|_| Failure::Corrupt)
    }

    /// The store's authoritative UTC.
    pub async fn clock(&self) -> Result<Observed, Failure> {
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
