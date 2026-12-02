// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! [`StoreRecords`]: the plugin-records namespace over the configured store, through CoreStore (IF §12.5).
//!
//! Layout. One host-private scope per (stamp name, configured instance name), framed so no two pairs share it;
//! under it, three schemas: [`RECORDS`] (plain records), [`CHAINS`] (host chains, chain.rs) and the retention
//! order of LK_RETAIN records (retain.rs). Every key starts with its [`Scope`]: `0` for the instance's own
//! records, `1 ‖ subject` for one caller's, so a caller-bound record is never reachable from another subject
//! or from the unscoped namespace. A record's stored value is `1 ‖ expires_at (u64 BE, UNIX seconds, 0 =
//! never) ‖ value`, or for a REC_SEALED record (H-OUTBOUND-AUTHZ N1) `2 ‖ expires_at ‖ sealed`, `sealed` being
//! [`crate::row_seal::RowSeal`]'s `iv ‖ AES-256-CTR(value) ‖ HMAC-SHA256` under keys derived from core's at-rest
//! key (label [`SEALED_LABEL`]) and bound to (plugin, instance, scope, key). The expiry stays in the clear so
//! every read and the sweep judge liveness without the key. A sealed read of a plain record, or a plain read
//! (GET, LIST, EQUALS) of a sealed one, is `Invalid`; ABSENT, PRESENT, CLAIM and DEL judge presence only.
//!
//! Time. `ttl_s` 0 = no expiry; a non-zero TTL is clamped to `1..=MAX_TTL_S` (round 12). A record is live
//! while `expires_at == 0 || now < expires_at`, `now` and every stamp read from the store's clock, the
//! one every node shares (DES-345 §1), never a node's wall clock; an expired record reads as absent
//! everywhere (GET, LIST, the commit predicates, `claim`) and [`StoreRecords::sweep_expired`] deletes it under an exact predicate.
//!
//! Atomicity. A commit reads its predicates' keys in one coherent read, judges them against the live values,
//! then submits ONE CoreStore commit whose native predicates pin exactly the bytes it judged (absent or exact)
//! and whose mutations are the ops. A concurrent writer turns that into a native conflict and the commit is
//! judged again from a fresh read (bounded), so two conflicting commits never both apply. An in-doubt write is
//! driven again a bounded number of times, then retained by its CoreStore domain for maintenance
//! ([`StoreRecords::settle`]). Cancellation cannot lose the owner's pending membership.

use core::future::Future;
use std::sync::Arc;

use busbar_contract::Secret;
use busbar_plugin_sdk::host_side::caller::Caller;
use busbar_plugin_sdk::records::commit::MAX_OPS;

use crate::persistence::facade::{CoreStore, DomainOwner, SETTLE_PER_TICK};
use crate::persistence::scoped::{self, Expected, Mutation, Predicate, Request, ScopedStore};
use crate::row_seal::{framed, RowSeal};

use super::{
    ChainRead, CommitOp, CommitOutcome, PluginRecords, RecordsDenied, Scope, MAX_KEY, MAX_TTL_S,
    MAX_VALUE,
};

/// Plain records.
pub(super) const RECORDS: &str = "busbar.plugin-records.v1";
/// Host chains: one head row and one row per entry (chain.rs).
pub(super) const CHAINS: &str = "busbar.plugin-chains.v1";
/// How many times an in-doubt write is driven before foreground ownership ends.
const IN_DOUBT_RETRIES: usize = 2;
/// The most expired records one sweep deletes (one CoreStore commit).
const SWEEP_BATCH: usize = 32;
/// The most store pages one sweep reads looking for expired records.
const SWEEP_PAGES: usize = 64;
/// The stored-value version byte.
const ENVELOPE: u8 = 1;
/// The stored-value version byte of a REC_SEALED record.
const SEALED_ENVELOPE: u8 = 2;
/// The HKDF label a REC_SEALED record's keys are derived under from core's at-rest key.
pub(crate) const SEALED_LABEL: &[u8] = b"busbar.records.sealed.v1";

/// The plugin-records namespace over CoreStore. One per process, shared (`Arc`) by every consumer.
pub struct StoreRecords {
    store: Arc<CoreStore>,
    /// `None`: the store's own clock (production). `Some`: a stated clock, for a single-clock rig.
    clock: Option<fn() -> u64>,
    in_doubt: InDoubt,
    /// REC_SEALED's seal, from core's at-rest key; `None`: no key, every sealed Need is `Refused`.
    seal: Option<RowSeal>,
    /// The config names no `store:` (UD-09): this is core's process table, and every sealed Need is `Refused`.
    storeless: bool,
}

impl StoreRecords {
    /// Records over `store`, timed by the store's clock: a record is shared by every node of the
    /// cluster, so its TTL is stamped and judged on the one clock they share, never a node's wall
    /// clock (DES-345 §1). A node running fast neither takes a peer's live claim nor sweeps it.
    #[must_use]
    pub fn new(store: Arc<CoreStore>) -> Self {
        Self {
            in_doubt: InDoubt::new(Arc::clone(&store)),
            store,
            clock: None,
            seal: None,
            storeless: false,
        }
    }

    /// Records over `store`; `clock` answers UNIX seconds (TTLs are judged against it). For a rig
    /// whose every node shares `clock`; production uses [`Self::new`].
    #[must_use]
    pub fn with_clock(store: Arc<CoreStore>, clock: fn() -> u64) -> Self {
        Self {
            in_doubt: InDoubt::new(Arc::clone(&store)),
            store,
            clock: Some(clock),
            seal: None,
            storeless: false,
        }
    }

    /// REC_SEALED records sealed under keys derived from `at_rest_key` (core's at-rest key: `auth.signing_key`,
    /// as caller connections). `None`, or a key shorter than 32 bytes: no seal, and every sealed Need answers
    /// `Refused` and writes nothing. Every node sharing the store must state the same key.
    #[must_use]
    pub fn with_at_rest_key(mut self, at_rest_key: Option<&[u8]>) -> Self {
        self.seal = at_rest_key.and_then(|key| RowSeal::new(SEALED_LABEL, key));
        self
    }

    /// `true`: the config names no `store:` (UD-09) and these records live on core's process table. Plain
    /// records keep working for the life of the process; every REC_SEALED Need answers `Refused` (the plugin's
    /// DENIED): a sealed record is kept for later, which a store-less deployment cannot do.
    #[must_use]
    pub fn with_storeless(mut self, storeless: bool) -> Self {
        self.storeless = storeless;
        self
    }

    /// REC_SEALED's seal; `Refused` (permanent) with no `store:` or no at-rest key, never `Unavailable`.
    fn sealing(&self) -> Result<&RowSeal, RecordsDenied> {
        if self.storeless {
            return Err(RecordsDenied::Refused);
        }
        self.seal.as_ref().ok_or(RecordsDenied::Refused)
    }

    /// Collect a bounded pass of this owner's retained writes, including canceled
    /// first submissions. A nonzero answer also preserves unknown maintenance failure.
    pub async fn settle(&self) -> usize {
        self.in_doubt.settle(SETTLE_PER_TICK).await
    }

    /// Delete expired records of `who`'s namespace (every scope), at most one batch, each under an exact
    /// predicate so a record rewritten meanwhile stays. Ok(n) = deleted. Reads never see expired records;
    /// this only returns their space.
    pub async fn sweep_expired(&self, who: &Caller<'_>) -> Result<u32, RecordsDenied> {
        let records = self.scoped(who)?;
        sweep(
            &self.store,
            &self.in_doubt,
            &records,
            RECORDS,
            self.now().await?,
        )
        .await
    }

    #[cfg(test)]
    pub(super) fn store_for_tests(&self) -> &Arc<CoreStore> {
        &self.store
    }

    /// A commit of one bare deferred write (no predicate), through the same [`Self::run`] as
    /// `claim_until`: the one path whose clock is a read of its own, not a predicate read's.
    #[cfg(test)]
    pub(super) async fn put_until_bare_for_tests(
        &self,
        who: &Caller<'_>,
        scope: Scope,
        key: &[u8],
        value: &[u8],
        expires_at_s: u64,
    ) -> Result<CommitOutcome, RecordsDenied> {
        let ops = [Op {
            kind: Kind::PutUntil(value, expires_at_s),
            key: scoped_key(scope, key),
        }];
        self.run(who, &ops).await
    }

    /// How many times a write is judged again after a concurrent writer changed what it judged: CoreStore's
    /// configured `conflict_retries`, the bound every host owner of the store keeps.
    pub(super) fn retries(&self) -> usize {
        self.store.limits().conflict_retries
    }

    /// UNIX seconds on the clock every TTL of this namespace is stamped and judged with, read on its own:
    /// only where no record read answers it ([`Self::judged`]).
    pub(super) async fn now(&self) -> Result<u64, RecordsDenied> {
        match self.clock {
            Some(clock) => Ok(clock()),
            None => scoped::store_now(&self.store).await.map_err(denied),
        }
    }

    /// The same clock, as `observed` (the store's clock answered by the read the judgement is over, in that
    /// read, DES-345 §1): no round trip of its own. A stated clock (a single-clock rig) is its own answer.
    pub(super) fn judged(&self, observed: u64) -> u64 {
        match self.clock {
            Some(clock) => clock(),
            None => observed,
        }
    }

    pub(super) fn scoped(&self, who: &Caller<'_>) -> Result<ScopedStore, RecordsDenied> {
        ScopedStore::host_private(
            Arc::clone(&self.store),
            &label(who),
            [
                RECORDS.to_string(),
                CHAINS.to_string(),
                super::retain::RETAINED.to_string(),
            ],
        )
        .and_then(|records| self.in_doubt.bind(records))
        .map_err(denied)
    }

    pub(super) async fn operation(&self) -> Result<scoped::Op, RecordsDenied> {
        operation(&self.store).await
    }

    /// Ok(true) = applied, Ok(false) = a native predicate failed and nothing applied.
    pub(super) async fn decided(
        &self,
        records: &ScopedStore,
        first: Result<scoped::Outcome, scoped::Error>,
    ) -> Result<bool, RecordsDenied> {
        self.in_doubt.decided(records, first).await
    }

    pub(super) async fn collect_one(&self) {
        self.in_doubt.settle_one().await;
    }

    /// One commit over resolved ops (keys already in their scope).
    async fn run(&self, who: &Caller<'_>, ops: &[Op<'_>]) -> Result<CommitOutcome, RecordsDenied> {
        let mut seen = Vec::new();
        for (i, a) in ops.iter().enumerate() {
            if !a.kind.is_predicate()
                && ops[..i]
                    .iter()
                    .any(|b| !b.kind.is_predicate() && b.key == a.key)
            {
                // Two mutations of one key in one commit: neither order is the plugin's to choose.
                return Err(RecordsDenied::Invalid);
            }
        }
        // The distinct predicate keys, read together; `slot[i]` = op i's index into them.
        let mut slot = Vec::with_capacity(ops.len());
        for op in ops {
            if op.kind.is_predicate() {
                let at = match seen.iter().position(|k: &&[u8]| *k == op.key.as_slice()) {
                    Some(at) => at,
                    None => {
                        seen.push(op.key.as_slice());
                        seen.len() - 1
                    }
                };
                slot.push(Some(at));
            } else {
                slot.push(None);
            }
        }
        let writes = ops.iter().any(|op| !op.kind.is_predicate());
        let records = self.scoped(who)?;
        for _ in 0..=self.retries() {
            // The predicates' read answers the store's clock with their values; only a commit of
            // bare mutations reads it on its own.
            let (observed, now) = if seen.is_empty() {
                (Vec::new(), self.now().await?)
            } else {
                let read: Vec<(&str, &[u8])> = seen.iter().map(|k| (RECORDS, *k)).collect();
                let (observed, at) = records.read_at(&read).await.map_err(denied)?;
                (observed, self.judged(at))
            };
            if observed.len() != seen.len() {
                return Err(RecordsDenied::Unavailable);
            }
            // A deferred window is bounded on the same clock (`claim_until`).
            if ops.iter().any(|op| {
                matches!(op.kind, Kind::PutUntil(_, until) if until.saturating_sub(now) > MAX_TTL_S)
            }) {
                return Err(RecordsDenied::Invalid);
            }
            if let Some(failed) = ops
                .iter()
                .position(|op| matches!(op.kind, Kind::PutUntil(_, until) if now >= until))
            {
                return Ok(CommitOutcome::Conflict {
                    failed: u32::try_from(failed).unwrap_or(u32::MAX),
                });
            }
            let request = {
                let seal = crate::seal::lend();
                for (i, (op, at)) in ops.iter().zip(&slot).enumerate() {
                    let Some(at) = at else { continue };
                    let raw = observed[*at]
                        .as_ref()
                        .map(|raw| raw.expose(&seal).as_slice());
                    let record = live_record(raw, now)?;
                    let holds = match op.kind {
                        Kind::Absent => record.is_none(),
                        Kind::Present => record.is_some(),
                        // An EQUALS reads the value: never a sealed one.
                        Kind::Equals(expected) => match record {
                            Some((true, _)) => return Err(RecordsDenied::Invalid),
                            Some((false, value)) => value == expected,
                            None => false,
                        },
                        Kind::Put(..) | Kind::PutUntil(..) | Kind::Del => true,
                    };
                    if !holds {
                        return Ok(CommitOutcome::Conflict {
                            failed: u32::try_from(i).unwrap_or(u32::MAX),
                        });
                    }
                }
                if !writes {
                    return Ok(CommitOutcome::Applied);
                }
                // A relative TTL is stamped from a store clock read taken after the judgement, not
                // from the predicate read's clock, which is older by a round trip and by whatever
                // the commit waited: a replay claim must not expire that much early. The commit
                // path carries no clock guard of its own, so this keeps dev's stamp age exactly
                // (RECORDS-CLOCK binding 1); a bare commit's clock already is such a read.
                let stamp = if !seen.is_empty()
                    && ops
                        .iter()
                        .any(|op| matches!(op.kind, Kind::Put(_, ttl_s, _) if ttl_s != 0))
                {
                    self.now().await?
                } else {
                    now
                };
                Request {
                    op: self.operation().await?,
                    predicates: seen
                        .iter()
                        .zip(&observed)
                        .map(|(key, raw)| Predicate {
                            schema: RECORDS.to_string(),
                            key: key.to_vec(),
                            expected: raw.clone().map_or(Expected::Absent, Expected::Exact),
                        })
                        .collect(),
                    mutations: ops
                        .iter()
                        .filter_map(|op| match op.kind {
                            Kind::Put(value, ttl_s, sealed) => Some(
                                self.put_form(value, expiry(stamp, ttl_s), sealed)
                                    .map(|value| Mutation::Put {
                                        schema: RECORDS.to_string(),
                                        key: op.key.clone(),
                                        value,
                                    }),
                            ),
                            Kind::PutUntil(value, until) => Some(Ok(Mutation::Put {
                                schema: RECORDS.to_string(),
                                key: op.key.clone(),
                                value: envelope(until, value),
                            })),
                            Kind::Del => Some(Ok(Mutation::Delete {
                                schema: RECORDS.to_string(),
                                key: op.key.clone(),
                            })),
                            Kind::Absent | Kind::Present | Kind::Equals(_) => None,
                        })
                        .collect::<Result<_, RecordsDenied>>()?,
                }
            };
            // Preparing the immutable conditional request must not renew a deferred window.
            if ops.iter().any(|op| matches!(op.kind, Kind::PutUntil(..))) {
                let late = self.now().await?;
                if ops
                    .iter()
                    .any(|op| matches!(op.kind, Kind::PutUntil(_, until) if late >= until))
                {
                    return Ok(CommitOutcome::Conflict { failed: 0 });
                }
            }
            if self
                .decided(&records, records.conditional_native(&request).await)
                .await?
            {
                return Ok(CommitOutcome::Applied);
            }
        }
        // Writers kept changing what this commit judged: it applied nothing.
        Err(RecordsDenied::Unavailable)
    }
}

impl StoreRecords {
    async fn get_one(
        &self,
        who: &Caller<'_>,
        scope: Scope,
        key: &[u8],
        sink: &mut (dyn FnMut(&[u8]) + Send),
    ) -> Result<bool, RecordsDenied> {
        sized(key, &[])?;
        let records = self.scoped(who)?;
        let (found, at) = records
            .get_at(RECORDS, &scoped_key(scope, key))
            .await
            .map_err(denied)?;
        let now = self.judged(at);
        let seal = crate::seal::lend();
        match live_value(found.as_ref().map(|raw| raw.expose(&seal).as_slice()), now)? {
            Some(value) => {
                sink(value);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    async fn put_one(
        &self,
        who: &Caller<'_>,
        scope: Scope,
        key: &[u8],
        value: &[u8],
        ttl_s: u64,
    ) -> Result<(), RecordsDenied> {
        sized(key, value)?;
        let records = self.scoped(who)?;
        self.collect_one().await;
        let stored = envelope(expiry(self.now().await?, ttl_s), value);
        let first = records.put(RECORDS, &scoped_key(scope, key), stored).await;
        if self.decided(&records, first).await? {
            Ok(())
        } else {
            // A plain write carries no predicate; a conflict is not an answer it can have.
            Err(RecordsDenied::Unavailable)
        }
    }

    async fn claim_one(
        &self,
        who: &Caller<'_>,
        scope: Scope,
        key: &[u8],
        value: &[u8],
        ttl_s: u64,
    ) -> Result<bool, RecordsDenied> {
        sized(key, value)?;
        self.collect_one().await;
        let at = scoped_key(scope, key);
        let ops = [
            Op {
                kind: Kind::Absent,
                key: at.clone(),
            },
            Op {
                kind: Kind::Put(value, ttl_s, None),
                key: at,
            },
        ];
        Ok(self.run(who, &ops).await? == CommitOutcome::Applied)
    }

    async fn claim_until_one(
        &self,
        who: &Caller<'_>,
        scope: Scope,
        key: &[u8],
        value: &[u8],
        expires_at_s: u64,
    ) -> Result<bool, RecordsDenied> {
        sized(key, value)?;
        // Its window is bounded against the store clock its predicate read observes ([`Self::run`]).
        self.collect_one().await;
        let at = scoped_key(scope, key);
        let ops = [
            Op {
                kind: Kind::Absent,
                key: at.clone(),
            },
            Op {
                kind: Kind::PutUntil(value, expires_at_s),
                key: at,
            },
        ];
        Ok(self.run(who, &ops).await? == CommitOutcome::Applied)
    }

    /// A DELETE of a key drops its plain record and its chain (IF §8.6 StoreRec), in one commit when a chain
    /// is there.
    async fn del_key(
        &self,
        who: &Caller<'_>,
        scope: Scope,
        key: &[u8],
    ) -> Result<(), RecordsDenied> {
        sized(key, &[])?;
        let records = self.scoped(who)?;
        self.collect_one().await;
        let record = scoped_key(scope, key);
        let head = super::chain::head_key(scope, key);
        for _ in 0..=self.retries() {
            let first = match records.get(CHAINS, &head).await.map_err(denied)? {
                None => records.delete(RECORDS, &record).await,
                Some(raw) => {
                    let entries = super::chain::entries_prefix(scope, key);
                    let request = Request {
                        op: self.operation().await?,
                        predicates: vec![Predicate {
                            schema: CHAINS.to_string(),
                            key: head.clone(),
                            expected: Expected::Exact(raw),
                        }],
                        mutations: vec![
                            Mutation::Delete {
                                schema: RECORDS.to_string(),
                                key: record.clone(),
                            },
                            Mutation::Delete {
                                schema: CHAINS.to_string(),
                                key: head.clone(),
                            },
                            Mutation::DeleteRange {
                                schema: CHAINS.to_string(),
                                exact_key_length: (entries.len() + 8) as u64,
                                prefix: entries,
                            },
                        ],
                    };
                    records.conditional_native(&request).await
                }
            };
            if self.decided(&records, first).await? {
                return Ok(());
            }
        }
        Err(RecordsDenied::Unavailable)
    }

    async fn list_prefix(
        &self,
        who: &Caller<'_>,
        scope: Scope,
        prefix: &[u8],
        limit: u32,
        sink: &mut (dyn FnMut(&[u8], &[u8]) + Send),
    ) -> Result<u32, RecordsDenied> {
        sized(prefix, &[])?;
        if limit == 0 {
            return Ok(0);
        }
        let records = self.scoped(who)?;
        let at = scoped_key(scope, prefix);
        let skip = at.len() - prefix.len();
        let mut cursor = None;
        let mut hits = 0u32;
        loop {
            let page = records
                .page(RECORDS, &at, cursor.as_ref())
                .await
                .map_err(denied)?;
            let now = self.now().await?;
            {
                let seal = crate::seal::lend();
                for (key, raw) in &page.rows {
                    let Some(value) = live_value(Some(raw.expose(&seal).as_slice()), now)? else {
                        continue;
                    };
                    let key = key.get(skip..).ok_or(RecordsDenied::Unavailable)?;
                    sink(key, value);
                    hits += 1;
                    if hits == limit {
                        return Ok(hits);
                    }
                }
            }
            match page.next {
                Some(next) => cursor = Some(next),
                None => return Ok(hits),
            }
        }
    }

    async fn commit_ops(
        &self,
        who: &Caller<'_>,
        scope: Scope,
        ops: &[CommitOp<'_>],
    ) -> Result<CommitOutcome, RecordsDenied> {
        let ops = resolve(scope, ops)?;
        self.collect_one().await;
        self.run(who, &ops).await
    }

    /// The stored form of a PUT: plain, or (`sealed` = the row's [`sealed_binding`]) `value` sealed under
    /// REC_SEALED's seal with `expires_at` bound into its MAC ([`bound_at`]).
    fn put_form(
        &self,
        value: &[u8],
        expires_at: u64,
        sealed: Option<&[u8]>,
    ) -> Result<Secret<Vec<u8>>, RecordsDenied> {
        let Some(binding) = sealed else {
            return Ok(envelope(expires_at, value));
        };
        let sealed = self
            .sealing()?
            .seal(&bound_at(binding, expires_at), value)
            .ok_or(RecordsDenied::Unavailable)?;
        Ok(sealed_envelope(expires_at, &sealed))
    }

    async fn put_sealed_one(
        &self,
        who: &Caller<'_>,
        scope: Scope,
        key: &[u8],
        value: &[u8],
        ttl_s: u64,
    ) -> Result<(), RecordsDenied> {
        sized(key, value)?;
        self.sealing()?;
        let binding = sealed_binding(who, scope, key).ok_or(RecordsDenied::TooLarge)?;
        let records = self.scoped(who)?;
        self.collect_one().await;
        // Sealed once the expiry is known: the MAC binds it (F9).
        let stored = self.put_form(value, expiry(self.now().await?, ttl_s), Some(&binding))?;
        let first = records.put(RECORDS, &scoped_key(scope, key), stored).await;
        if self.decided(&records, first).await? {
            Ok(())
        } else {
            Err(RecordsDenied::Unavailable)
        }
    }

    async fn claim_sealed_one(
        &self,
        who: &Caller<'_>,
        scope: Scope,
        key: &[u8],
        value: &[u8],
        ttl_s: u64,
    ) -> Result<bool, RecordsDenied> {
        sized(key, value)?;
        self.sealing()?;
        let binding = sealed_binding(who, scope, key).ok_or(RecordsDenied::TooLarge)?;
        self.collect_one().await;
        let at = scoped_key(scope, key);
        let ops = [
            Op {
                kind: Kind::Absent,
                key: at.clone(),
            },
            Op {
                // Sealed inside the commit, once its store clock stamps the expiry the MAC binds (F9).
                kind: Kind::Put(value, ttl_s, Some(&binding)),
                key: at,
            },
        ];
        Ok(self.run(who, &ops).await? == CommitOutcome::Applied)
    }

    async fn get_sealed_one(
        &self,
        who: &Caller<'_>,
        scope: Scope,
        key: &[u8],
        sink: &mut (dyn FnMut(&[u8]) + Send),
    ) -> Result<bool, RecordsDenied> {
        sized(key, &[])?;
        let seal = self.sealing()?;
        let binding = sealed_binding(who, scope, key).ok_or(RecordsDenied::TooLarge)?;
        let records = self.scoped(who)?;
        let (found, at) = records
            .get_at(RECORDS, &scoped_key(scope, key))
            .await
            .map_err(denied)?;
        let now = self.judged(at);
        let plain = {
            let lent = crate::seal::lend();
            let raw = found.as_ref().map(|raw| raw.expose(&lent).as_slice());
            match live_record(raw, now)? {
                None => return Ok(false),
                // A sealed read of a plain record.
                Some((false, _)) => return Err(RecordsDenied::Invalid),
                // A row that does not open here (copied, altered, another key, another expiry) is a store
                // fault, never data.
                Some((true, body)) => {
                    let (expires_at, _, _) =
                        raw.and_then(opened).ok_or(RecordsDenied::Unavailable)?;
                    seal.open(&bound_at(&binding, expires_at), body)
                        .ok_or(RecordsDenied::Unavailable)?
                }
            }
        };
        sink(plain.as_slice());
        Ok(true)
    }
}

impl PluginRecords for StoreRecords {
    fn claim_until(
        &self,
        who: &Caller<'_>,
        scope: Scope,
        key: &[u8],
        value: &[u8],
        expires_at_s: u64,
    ) -> impl Future<Output = Result<bool, RecordsDenied>> + Send {
        self.claim_until_one(who, scope, key, value, expires_at_s)
    }
    fn get(
        &self,
        who: &Caller<'_>,
        scope: Scope,
        key: &[u8],
        sink: &mut (dyn FnMut(&[u8]) + Send),
    ) -> impl Future<Output = Result<bool, RecordsDenied>> + Send {
        self.get_one(who, scope, key, sink)
    }

    fn put(
        &self,
        who: &Caller<'_>,
        scope: Scope,
        key: &[u8],
        value: &[u8],
        ttl_s: u64,
    ) -> impl Future<Output = Result<(), RecordsDenied>> + Send {
        self.put_one(who, scope, key, value, ttl_s)
    }

    fn put_retained(
        &self,
        who: &Caller<'_>,
        scope: Scope,
        key: &[u8],
        value: &[u8],
        ttl_s: u64,
        max: u64,
    ) -> impl Future<Output = Result<(), RecordsDenied>> + Send {
        self.put_retained_one(who, scope, key, value, ttl_s, max)
    }

    fn claim(
        &self,
        who: &Caller<'_>,
        scope: Scope,
        key: &[u8],
        value: &[u8],
        ttl_s: u64,
    ) -> impl Future<Output = Result<bool, RecordsDenied>> + Send {
        self.claim_one(who, scope, key, value, ttl_s)
    }

    fn del(
        &self,
        who: &Caller<'_>,
        scope: Scope,
        key: &[u8],
    ) -> impl Future<Output = Result<(), RecordsDenied>> + Send {
        self.del_key(who, scope, key)
    }

    fn list(
        &self,
        who: &Caller<'_>,
        scope: Scope,
        prefix: &[u8],
        limit: u32,
        sink: &mut (dyn FnMut(&[u8], &[u8]) + Send),
    ) -> impl Future<Output = Result<u32, RecordsDenied>> + Send {
        self.list_prefix(who, scope, prefix, limit, sink)
    }

    fn commit(
        &self,
        who: &Caller<'_>,
        scope: Scope,
        ops: &[CommitOp<'_>],
    ) -> impl Future<Output = Result<CommitOutcome, RecordsDenied>> + Send {
        self.commit_ops(who, scope, ops)
    }

    fn append(
        &self,
        who: &Caller<'_>,
        scope: Scope,
        chain: &[u8],
        entry: &[u8],
    ) -> impl Future<Output = Result<u64, RecordsDenied>> + Send {
        self.append_entry(who, scope, chain, entry)
    }

    fn chain(
        &self,
        who: &Caller<'_>,
        scope: Scope,
        chain: &[u8],
        after: u64,
        limit: u32,
        sink: &mut (dyn FnMut(u64, &[u8]) + Send),
    ) -> impl Future<Output = Result<ChainRead, RecordsDenied>> + Send {
        self.read_chain(who, scope, chain, after, limit, sink)
    }

    fn put_sealed(
        &self,
        who: &Caller<'_>,
        scope: Scope,
        key: &[u8],
        value: &[u8],
        ttl_s: u64,
    ) -> impl Future<Output = Result<(), RecordsDenied>> + Send {
        self.put_sealed_one(who, scope, key, value, ttl_s)
    }

    fn claim_sealed(
        &self,
        who: &Caller<'_>,
        scope: Scope,
        key: &[u8],
        value: &[u8],
        ttl_s: u64,
    ) -> impl Future<Output = Result<bool, RecordsDenied>> + Send {
        self.claim_sealed_one(who, scope, key, value, ttl_s)
    }

    fn get_sealed(
        &self,
        who: &Caller<'_>,
        scope: Scope,
        key: &[u8],
        sink: &mut (dyn FnMut(&[u8]) + Send),
    ) -> impl Future<Output = Result<bool, RecordsDenied>> + Send {
        self.get_sealed_one(who, scope, key, sink)
    }
}

/// One commit op with its key in its scope.
struct Op<'a> {
    kind: Kind<'a>,
    key: Vec<u8>,
}

#[derive(Clone, Copy)]
enum Kind<'a> {
    Absent,
    Present,
    Equals(&'a [u8]),
    /// (value, ttl_s, sealed): `sealed` = the row's [`sealed_binding`]: `value` is plaintext, sealed with the
    /// stamped expiry bound into its MAC ([`bound_at`]) and stored as [`sealed_envelope`].
    Put(&'a [u8], u64, Option<&'a [u8]>),
    PutUntil(&'a [u8], u64),
    Del,
}

impl Kind<'_> {
    fn is_predicate(self) -> bool {
        matches!(self, Kind::Absent | Kind::Present | Kind::Equals(_))
    }
}

/// Bound and scope a commit's ops. `caller` ops take the commit's subject scope (REC_CALLER, plane only); a
/// `caller` op in a commit without a subject is Invalid. The rest take the instance's own scope.
fn resolve<'a>(scope: Scope, ops: &[CommitOp<'a>]) -> Result<Vec<Op<'a>>, RecordsDenied> {
    if ops.len() > MAX_OPS as usize {
        return Err(RecordsDenied::Invalid);
    }
    let mut out = Vec::with_capacity(ops.len());
    for op in ops {
        let (kind, key, caller) = match *op {
            CommitOp::Absent { key, caller } => (Kind::Absent, key, caller),
            CommitOp::Present { key, caller } => (Kind::Present, key, caller),
            CommitOp::Equals { key, value, caller } => (Kind::Equals(value), key, caller),
            CommitOp::Put {
                key,
                value,
                ttl_s,
                caller,
            } => (Kind::Put(value, ttl_s, None), key, caller),
            CommitOp::Del { key, caller } => (Kind::Del, key, caller),
        };
        let value = match kind {
            Kind::Equals(value) | Kind::Put(value, _, _) | Kind::PutUntil(value, _) => value,
            Kind::Absent | Kind::Present | Kind::Del => &[],
        };
        sized(key, value)?;
        let scope = if caller {
            if scope.subject.is_none() {
                return Err(RecordsDenied::Invalid);
            }
            scope
        } else {
            Scope::default()
        };
        out.push(Op {
            kind,
            key: scoped_key(scope, key),
        });
    }
    Ok(out)
}

/// The host-private scope of one instance: (stamp name, configured instance name), length-framed so no two
/// pairs share it. Never the runtime id and never a config hash; never shown to the plugin.
pub(crate) fn label(who: &Caller<'_>) -> String {
    format!("{}:{}/{}", who.plugin.len(), who.plugin, who.name)
}

/// `key` in `scope`: `0 ‖ key` for the instance's own records, `1 ‖ subject ‖ key` for one caller's.
pub(super) fn scoped_key(scope: Scope, key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(33 + key.len());
    match scope.subject {
        None => out.push(0),
        Some(subject) => {
            out.push(1);
            out.extend_from_slice(&subject);
        }
    }
    out.extend_from_slice(key);
    out
}

pub(super) fn sized(key: &[u8], value: &[u8]) -> Result<(), RecordsDenied> {
    if key.len() > MAX_KEY || value.len() > MAX_VALUE {
        Err(RecordsDenied::TooLarge)
    } else {
        Ok(())
    }
}

/// When a record written at `now` with `ttl_s` expires: 0 = never; else `now + min(ttl_s, MAX_TTL_S)`.
pub(crate) fn expiry(now: u64, ttl_s: u64) -> u64 {
    if ttl_s == 0 {
        0
    } else {
        now.saturating_add(ttl_s.min(MAX_TTL_S))
    }
}

pub(crate) fn live(expires_at: u64, now: u64) -> bool {
    expires_at == 0 || now < expires_at
}

/// The stored form: `1 ‖ expires_at (u64 BE) ‖ value`.
pub(crate) fn envelope(expires_at: u64, value: &[u8]) -> Secret<Vec<u8>> {
    stored_form(ENVELOPE, expires_at, value)
}

/// The stored form of a REC_SEALED record: `2 ‖ expires_at (u64 BE) ‖ sealed` (`sealed` from [`RowSeal::seal`]).
fn sealed_envelope(expires_at: u64, sealed: &[u8]) -> Secret<Vec<u8>> {
    stored_form(SEALED_ENVELOPE, expires_at, sealed)
}

fn stored_form(version: u8, expires_at: u64, body: &[u8]) -> Secret<Vec<u8>> {
    let mut out = Vec::with_capacity(9 + body.len());
    out.push(version);
    out.extend_from_slice(&expires_at.to_be_bytes());
    out.extend_from_slice(body);
    Secret::new(out)
}

/// `(expires_at, sealed, body)` of a stored record (`sealed`: a REC_SEALED record, `body` its sealed bytes);
/// None = bytes this owner never wrote.
pub(crate) fn opened(raw: &[u8]) -> Option<(u64, bool, &[u8])> {
    let (&version, rest) = raw.split_first()?;
    let sealed = match version {
        ENVELOPE => false,
        SEALED_ENVELOPE => true,
        _ => return None,
    };
    if rest.len() < 8 {
        return None;
    }
    let (expires_at, body) = rest.split_at(8);
    Some((
        u64::from_be_bytes(expires_at.try_into().ok()?),
        sealed,
        body,
    ))
}

/// The live record at `now`, `(sealed, body)`: Ok(None) = absent or expired; bytes this owner never wrote are a
/// store fault, never read as data.
fn live_record(raw: Option<&[u8]>, now: u64) -> Result<Option<(bool, &[u8])>, RecordsDenied> {
    let Some(raw) = raw else { return Ok(None) };
    let (expires_at, sealed, body) = opened(raw).ok_or(RecordsDenied::Unavailable)?;
    Ok(live(expires_at, now).then_some((sealed, body)))
}

/// The live plain value at `now` (GET, LIST): a sealed record is never read as plain data (`Invalid`).
fn live_value(raw: Option<&[u8]>, now: u64) -> Result<Option<&[u8]>, RecordsDenied> {
    match live_record(raw, now)? {
        Some((true, _)) => Err(RecordsDenied::Invalid),
        Some((false, value)) => Ok(Some(value)),
        None => Ok(None),
    }
}

/// What a REC_SEALED record's MAC binds: (plugin, instance, scope, key), length-framed. The scope is its key
/// prefix (`0`, or `1 ‖ subject`), so a row copied to another scope, key or namespace does not open.
fn sealed_binding(who: &Caller<'_>, scope: Scope, key: &[u8]) -> Option<Vec<u8>> {
    framed(&[
        b"record".as_slice(),
        who.plugin.as_bytes(),
        who.name.as_bytes(),
        &scoped_key(scope, &[]),
        key,
    ])
}

/// The full MAC binding of a sealed row stored with `expires_at`: its [`sealed_binding`], then the expiry as one more
/// length-framed field (8, then u64 BE), so a row whose envelope expiry is rewritten (later, to 0 = never, or from
/// 0) does not open (F9). Rolling a row back to an older sealed value under the same key, with that value's own
/// expiry, is not caught here: the store is trusted against rollback (H-OUTBOUND-AUTHZ, Known limits).
fn bound_at(binding: &[u8], expires_at: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(binding.len() + 12);
    out.extend_from_slice(binding);
    out.extend_from_slice(&8u32.to_be_bytes());
    out.extend_from_slice(&expires_at.to_be_bytes());
    out
}

pub(crate) fn denied(error: scoped::Error) -> RecordsDenied {
    match error {
        scoped::Error::Unauthorized | scoped::Error::Invalid => RecordsDenied::Invalid,
        scoped::Error::Corrupt | scoped::Error::Access(_) | scoped::Error::Backend(_) => {
            RecordsDenied::Unavailable
        }
    }
}

/// One request's receipt identity: held by the request until it drops (DES-264).
pub(crate) async fn operation(store: &CoreStore) -> Result<scoped::Op, RecordsDenied> {
    store
        .record_op()
        .await
        .map(scoped::Op::from)
        .map_err(|_| RecordsDenied::Unavailable)
}

/// Delete up to [`SWEEP_BATCH`] expired rows of `schema` in `records`' scope, under exact predicates.
pub(crate) async fn sweep(
    store: &CoreStore,
    in_doubt: &InDoubt,
    records: &ScopedStore,
    schema: &str,
    now: u64,
) -> Result<u32, RecordsDenied> {
    let mut expired: Vec<(Vec<u8>, Secret<Vec<u8>>)> = Vec::new();
    let mut cursor = None;
    for _ in 0..SWEEP_PAGES {
        let Ok(page) = records.page(schema, &[], cursor.as_ref()).await else {
            // A namespace that changed under a continued scan: sweep what was found.
            break;
        };
        {
            let seal = crate::seal::lend();
            for (key, raw) in page.rows {
                if expired.len() == SWEEP_BATCH {
                    break;
                }
                if opened(raw.expose(&seal)).is_some_and(|(at, _, _)| !live(at, now)) {
                    expired.push((key, raw));
                }
            }
        }
        match page.next {
            Some(next) if expired.len() < SWEEP_BATCH => cursor = Some(next),
            _ => break,
        }
    }
    if expired.is_empty() {
        return Ok(0);
    }
    let deleted = u32::try_from(expired.len()).unwrap_or(u32::MAX);
    let request = Request {
        op: operation(store).await?,
        predicates: expired
            .iter()
            .map(|(key, raw)| Predicate {
                schema: schema.to_string(),
                key: key.clone(),
                expected: Expected::Exact(raw.clone()),
            })
            .collect(),
        mutations: expired
            .into_iter()
            .map(|(key, _)| Mutation::Delete {
                schema: schema.to_string(),
                key,
            })
            .collect(),
    };
    let applied = in_doubt
        .decided(records, records.conditional_native(&request).await)
        .await?;
    // A conflict means one of them was rewritten meanwhile: nothing was deleted; the next sweep retries.
    Ok(if applied { deleted } else { 0 })
}

/// Decode Record outcomes over a shared cancellation-safe persistence domain.
/// Pending membership belongs only to CoreStore, never a Record-local queue.
pub(crate) struct InDoubt {
    owner: DomainOwner,
}

impl InDoubt {
    pub(crate) fn new(store: Arc<CoreStore>) -> Self {
        Self {
            owner: DomainOwner::new(store),
        }
    }

    pub(crate) fn bind(&self, records: ScopedStore) -> Result<ScopedStore, scoped::Error> {
        records.in_domain(&self.owner)
    }

    async fn settle(&self, limit: usize) -> usize {
        match self.owner.settle(limit).await {
            Ok(left) => left,
            Err(error) => {
                tracing::warn!(?error, "record maintenance retains unresolved ownership");
                self.owner.pending().unwrap_or(usize::MAX).max(1)
            }
        }
    }

    pub(crate) async fn settle_one(&self) {
        self.settle(1).await;
    }

    /// Ok(true) = applied, Ok(false) = a native predicate failed and nothing applied.
    pub(crate) async fn decided(
        &self,
        records: &ScopedStore,
        first: Result<scoped::Outcome, scoped::Error>,
    ) -> Result<bool, RecordsDenied> {
        let mut outcome = first.map_err(denied)?;
        let mut tries = 0;
        loop {
            match outcome {
                scoped::Outcome::Applied => return Ok(true),
                scoped::Outcome::ConditionConflict => return Ok(false),
                scoped::Outcome::Pending(id) | scoped::Outcome::Busy(Some(id))
                    if tries < IN_DOUBT_RETRIES =>
                {
                    tries += 1;
                    match records.retry(id).await {
                        Ok(next) => outcome = next,
                        Err(_) => {
                            return Err(RecordsDenied::Unavailable);
                        }
                    }
                }
                scoped::Outcome::Pending(_)
                | scoped::Outcome::Reconcile(_)
                | scoped::Outcome::Busy(Some(_)) => return Err(RecordsDenied::Unavailable),
                scoped::Outcome::OpIdConflict
                | scoped::Outcome::Busy(None)
                | scoped::Outcome::NoEffect(_) => return Err(RecordsDenied::Unavailable),
            }
        }
    }
}
