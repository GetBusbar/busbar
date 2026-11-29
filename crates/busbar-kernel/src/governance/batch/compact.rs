// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! COMPACTION OF PROVEN-DEAD NODES' ROWS (M10 step CMP; the designer's condition for turning the
//! switch on). Every restart is a fresh journal node (`BootIdentity::take_node`), so without this
//! a cell's per-node rows grow by one row per restart and per replaced node, forever for the
//! lifetime window. Dark: nothing in production calls it until the SW commit.
//!
//! PROVEN DEAD (a stored fact, never a timeout; a node that is merely silent is NOT dead). Node
//! `n` is dead when the store holds, all at once:
//! 1. its assignment row `id:<n>` (`busbar.boot` / `busbar.node.v1`, written ONCE by `take_node`
//!    with an `Absent` predicate and never deleted) naming the writer `(epoch, writer)` that
//!    registered it; every row of node `n` is written by a candidate stamped by that writer (the
//!    process that took node `n` writes as `n` only under its own authority);
//! 2. its journal owner row `O@0` (`busbar.journal4`, node partition) is absent or names that same
//!    `(epoch, writer)` (a cold custody transfer that moved the journal to another writer would
//!    change it: such a node is not proven dead);
//! 3. EITHER that writer's control row `w‖writer` is PERMANENTLY CLOSED
//!    (`Writer { retired_through: u64::MAX, admitted_through: u64::MAX }`, written by the one
//!    closer `WriterRetirements::retire_after`, boot_identity.rs:280-330, and by the predecessor
//!    fence): `Writer::admits(e)` is false for every epoch, `permits_successor` admits only the
//!    same row again, and its epoch rows are deleted, so the store's own fence
//!    (`control::fences`: the stamping writer's epoch row must be present) refuses every
//!    candidate that writer will ever stamp; OR the dataset root's `writer_epoch` is above the
//!    writer's `epoch` (the root never decreases and every candidate is fenced on the root at its
//!    own epoch).
//!
//! Every row of that proof is a predicate of the compaction candidate (`Exact` on the bytes read,
//! `Absent` for an absent owner row), so the death is re-checked atomically with the fold. The
//! predecessor SEAL row (`sealed:<n>`) is written only after fact 3 was applied; it is evidence for
//! the audit chain, not needed here, and not required (a node no host scan reached is still dead
//! by fact 3).
//!
//! THE CANDIDATE (its OWN candidate, never a node's money batch; stamped by the compacting
//! node's writer). For one partition time (a usage window or a metering day) and a LIST of row
//! families with one key layout (today the per-node usage rows; step C2 adds the correction rows:
//! one compaction folds both kinds of a dead node in the same candidate), per (family, cell) with
//! at least two proven-dead rows: the ANCHOR is the dead row of the lowest node id; every other
//! dead row is DELETED and its total added to the anchor (a Put of the exact sum, or a Delete when
//! the sum is zero). Predicates: `Exact` on every dead row read (anchor included), plus every proof
//! row of every node involved. The anchor is a dead node's own row: by the same proof no money
//! batch can ever write it again (a live node's row would be overwritten by that node's next blind
//! absolute Put and lose the fold), and every reader already sums it as just another node; the
//! frozen migrated base (`busbar.usage.v1`) is never written. A family folds into its own anchor,
//! never into another family, so a reader of any one family stays exact.
//!
//! EXACTNESS: each candidate moves whole totals from rows it deletes into a row it guards, so the
//! sum of every (family, cell) is unchanged by it; it applies all or nothing; two compactors, or a
//! compactor and a prune, built on the same rows cannot both apply (the loser's `Exact` predicate
//! fails); readers scan one family's time namespace generation-pinned, so they see every row before
//! or every row after. A definite conflict re-reads and plans afresh; an UNCERTAIN outcome
//! re-drives the IDENTICAL retained candidate (`CoreStore::retry`) before anything else is built.
//!
//! BOUND: a candidate never exceeds the store's request bound (the declared `max_out`, 16 MiB
//! today, capped by the host's `scan_bytes`, as the money part does). A chunk is whole cells, or
//! one cell's anchor with as many of its other dead rows as fit; each chunk is exact on its own and
//! is planned from a fresh read, so a crash between chunks leaves an exact state and a re-run
//! completes.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use busbar_contract::persistence::{
    control, Address, Candidate, Decision, ExpectedValue, Failure, Mutation, NamespaceId,
    Predicate, PreparedCandidate, Read, ReadResult, CANDIDATE_VERSION,
};
use busbar_contract::Secret;

use crate::off_path::governance::persistence::node_cells::{
    self, MeterCell, NodeCell, StoredRow, UsageCell, NODE_METERING,
};
use crate::persistence::{
    boot_identity, candidate_codec,
    commit::SubmitResult,
    facade::{CoreStore, PendingId},
    partition, scoped,
};

/// The request bound stores declare today (`max_out`); the effective bound is also capped by the
/// host's `scan_bytes`.
pub const STORE_REQUEST_BOUND: usize = 16 * 1024 * 1024;

/// `boot_identity.rs` `ASSIGNMENT_MAGIC` (the `id:<n>` row: magic, id, epoch, writer).
const ASSIGNMENT_MAGIC: &[u8; 8] = b"BBNODE01";
/// `journal.rs` `JOURNAL` and `OWNER_MAGIC` (the `O@0` row: magic, epoch LE, writer).
const JOURNAL: NamespaceId = NamespaceId(*b"busbar.journal4\0");
const OWNER_MAGIC: &[u8; 8] = b"BBJOWN01";
/// Estimate allowance per predicate or mutation (framing beside its address and value).
const FRAME: usize = 64;
/// Estimate allowance for the candidate header. `candidate_codec`'s fixed part is magic 8, version
/// 4, fingerprint 32, codec 4, attempt id 64, time guard at most 19, the two counts 16 and the
/// one-byte result payload 9: 156 bytes. A larger allowance refused, as `TooLarge`, a move of one
/// cell that does fit a small bound (1024 left only 1024 of a 2048-byte bound for rows whose real
/// encoding needs about 1150 with the header). The encoded candidate is still checked against the
/// bound ([`plan`]), so this only decides where selection starts.
const HEADER: usize = 256;
/// How often a chunk is halved before a candidate that will not fit is an error.
const HALVINGS: u32 = 24;

/// Why a compaction stopped. Nothing it reports leaves a count doubled or lost.
#[derive(Debug)]
pub enum CompactError {
    /// A store read, scan or submission failed (nothing applied by this call, or the retained
    /// candidate's outcome is still decided by [`CompactError::Unresolved`]).
    Store(String),
    /// A stored row the proof or the fold reads does not decode.
    Corrupt(&'static str),
    /// The sum of one cell's dead rows leaves the exact count range.
    Overflow,
    /// Not even one move of one cell fits the request bound.
    TooLarge,
    /// The candidate's outcome is still unknown; the next run re-drives this identical attempt.
    Unresolved(PendingId),
}

/// What one run did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Compacted {
    /// Candidates applied.
    pub chunks: u64,
    /// Rows deleted (other dead rows, and anchors whose sum was zero).
    pub rows_deleted: u64,
    /// A chunk lost its conflict retries to concurrent writers; the next run continues.
    pub contended: bool,
}

/// The proof rows of one dead node: each address with the bytes read (`None`: absent, and it must
/// stay absent). Each becomes one predicate of the candidate.
struct Proof {
    rows: Vec<(Address, Option<Secret<Vec<u8>>>)>,
}

/// One planned chunk.
struct Plan {
    candidate: PreparedCandidate,
    deleted: u64,
}

enum Selection {
    Nothing,
    TooSmall,
    Chunk {
        predicates: Vec<Predicate>,
        mutations: Vec<Mutation>,
        deleted: u64,
    },
}

/// The compactor of one process: its effective request bound and the candidate it still retains.
pub struct Compactor {
    bound: usize,
    retained: Option<(PendingId, u64)>,
    /// Test hook: stop after this many applied chunks (a crash between chunks).
    max_chunks: Option<u64>,
}

impl Compactor {
    /// A compactor whose candidates fit `declared` (the store's declared request bound, e.g.
    /// `CoreStore::request_bound()`; [`STORE_REQUEST_BOUND`] when it declares none), capped by the
    /// host's `scan_bytes`.
    #[must_use]
    pub fn new(store: &CoreStore, declared: Option<usize>) -> Self {
        let bound = declared
            .unwrap_or(STORE_REQUEST_BOUND)
            .min(STORE_REQUEST_BOUND)
            .min(store.limits().scan_bytes);
        Self {
            bound,
            retained: None,
            max_chunks: None,
        }
    }

    /// Compact every usage-layout family in `families` (the per-node usage rows, and the
    /// correction rows once step C2 adds them) at every time in their partition indexes.
    pub async fn compact_usage(
        &mut self,
        store: &CoreStore,
        families: &[NamespaceId],
    ) -> Result<Compacted, CompactError> {
        if families.contains(&NODE_METERING) {
            return Err(CompactError::Corrupt(
                "metering rows are not usage-layout rows",
            ));
        }
        let mut times = BTreeSet::new();
        for family in families {
            times.extend(
                node_cells::family_times(store, *family)
                    .await
                    .map_err(store_error)?,
            );
        }
        let mut out = Compacted::default();
        for window in times {
            self.run::<UsageCell>(store, families, window, &mut out)
                .await?;
        }
        self.settle(store, &mut out).await?;
        Ok(out)
    }

    /// Compact one usage window (the lifetime window is `0`) of every family in `families`.
    pub async fn compact_usage_window(
        &mut self,
        store: &CoreStore,
        families: &[NamespaceId],
        window: u64,
    ) -> Result<Compacted, CompactError> {
        if families.contains(&NODE_METERING) {
            return Err(CompactError::Corrupt(
                "metering rows are not usage-layout rows",
            ));
        }
        let mut out = Compacted::default();
        self.run::<UsageCell>(store, families, window, &mut out)
            .await?;
        self.settle(store, &mut out).await?;
        Ok(out)
    }

    /// Compact every day of the per-node metering rows.
    pub async fn compact_metering(&mut self, store: &CoreStore) -> Result<Compacted, CompactError> {
        let families = [NODE_METERING];
        let mut out = Compacted::default();
        for day in node_cells::family_times(store, NODE_METERING)
            .await
            .map_err(store_error)?
        {
            self.run::<MeterCell>(store, &families, day, &mut out)
                .await?;
        }
        self.settle(store, &mut out).await?;
        Ok(out)
    }

    /// Chunks at one time until nothing is left to fold, a chunk is contended past the store's
    /// conflict retries, or the test hook stops it.
    async fn run<K: NodeCell>(
        &mut self,
        store: &CoreStore,
        families: &[NamespaceId],
        time: u64,
        out: &mut Compacted,
    ) -> Result<(), CompactError> {
        let retries = store.limits().conflict_retries;
        let mut conflicts = 0usize;
        loop {
            self.settle(store, out).await?;
            if self.max_chunks.is_some_and(|most| out.chunks >= most) {
                return Ok(());
            }
            let (rows, proofs) = observe::<K>(store, families, time).await?;
            let Some(plan) = plan(store, &rows, &proofs, self.bound)? else {
                return Ok(());
            };
            if !self.submit(store, plan, out).await? {
                conflicts += 1;
                if conflicts > retries {
                    out.contended = true;
                    return Ok(());
                }
            }
        }
    }

    /// Submit one planned chunk. `Ok(true)` applied, `Ok(false)` a definite conflict (nothing
    /// applied). An uncertain outcome is retained and re-driven, identical, until decided.
    async fn submit(
        &mut self,
        store: &CoreStore,
        plan: Plan,
        out: &mut Compacted,
    ) -> Result<bool, CompactError> {
        let submission = store.submit(plan.candidate).await.map_err(access_error)?;
        match submission.result {
            SubmitResult::Decided(decision) => decided(&decision, plan.deleted, out),
            SubmitResult::NoEffect(Failure::StaleScan) => Ok(false),
            SubmitResult::NoEffect(_) => Err(CompactError::Store(
                "compaction candidate refused with no effect".into(),
            )),
            SubmitResult::Uncertain | SubmitResult::Busy => {
                self.retained = Some((submission.id, plan.deleted));
                let before = out.chunks;
                self.settle(store, out).await?;
                Ok(out.chunks > before)
            }
            SubmitResult::Reconcile => Err(CompactError::Store(
                "compaction outcome needs reconciliation".into(),
            )),
        }
    }

    /// Re-drive the retained candidate, identical, until it is decided.
    async fn settle(&mut self, store: &CoreStore, out: &mut Compacted) -> Result<(), CompactError> {
        let Some((id, deleted)) = self.retained else {
            return Ok(());
        };
        let retries = store.limits().conflict_retries;
        for _ in 0..=retries {
            let submission = store.retry(id).await.map_err(access_error)?;
            match submission.result {
                SubmitResult::Decided(decision) => {
                    self.retained = None;
                    decided(&decision, deleted, out)?;
                    return Ok(());
                }
                SubmitResult::NoEffect(_) => {
                    self.retained = None;
                    return Ok(());
                }
                SubmitResult::Uncertain | SubmitResult::Busy => {}
                SubmitResult::Reconcile => {
                    return Err(CompactError::Store(
                        "compaction outcome needs reconciliation".into(),
                    ))
                }
            }
        }
        Err(CompactError::Unresolved(id))
    }
}

fn decided(decision: &Decision, deleted: u64, out: &mut Compacted) -> Result<bool, CompactError> {
    match decision {
        Decision::Applied(_) => {
            out.chunks += 1;
            out.rows_deleted += deleted;
            Ok(true)
        }
        Decision::ConditionConflict => Ok(false),
        _ => Err(CompactError::Store(
            "compaction candidate refused by the store".into(),
        )),
    }
}

fn store_error(error: busbar_contract::records::RecordStoreError) -> CompactError {
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "compaction pass only (Compactor, no production caller yet; never per request): one owned error text per failed store read"
        )
    )]
    CompactError::Store(error.0.into_owned())
}
fn access_error(error: impl std::fmt::Debug) -> CompactError {
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_macros,
            reason = "compaction pass only (Compactor, no production caller yet; never per request): one owned error text per failed store access"
        )
    )]
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "compaction pass only (Compactor, no production caller yet; never per request): one owned error text per failed store access"
        )
    )]
    CompactError::Store(format!("compaction store access: {error:?}"))
}

/// Every row of `families` at `time`, and the proof of every node that holds a row in a
/// (family, cell) with at least two rows (only there can a fold happen).
async fn observe<K: NodeCell>(
    store: &CoreStore,
    families: &[NamespaceId],
    time: u64,
) -> Result<(Vec<(NamespaceId, StoredRow<K>)>, BTreeMap<u64, Proof>), CompactError> {
    let mut rows = Vec::new();
    for family in families {
        for row in node_cells::family_rows::<K>(store, *family, time)
            .await
            .map_err(store_error)?
        {
            rows.push((*family, row));
        }
    }
    let candidates: BTreeSet<u64> = {
        let mut per_cell: BTreeMap<([u8; 16], &K), usize> = BTreeMap::new();
        for (family, row) in &rows {
            *per_cell.entry((family.0, &row.cell)).or_default() += 1;
        }
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "compaction pass only (Compactor, no production caller yet; never per request): one node id per node holding a row of a multi-row cell, from one pass's observed rows"
            )
        )]
        rows.iter()
            .filter(|(family, row)| per_cell[&(family.0, &row.cell)] >= 2)
            .map(|(_, row)| row.node)
            .collect()
    };
    let mut proofs = BTreeMap::new();
    for node in candidates {
        if let Some(proof) = prove(store, node).await? {
            proofs.insert(node, proof);
        }
    }
    Ok((rows, proofs))
}

/// The address of node `n`'s assignment row (`boot_identity.rs` `id_key`, written by
/// `take_node` through the private boot records of `busbar.boot` / `busbar.node.v1`).
fn id_address(node: u64) -> Result<Address, CompactError> {
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "compaction pass only (Compactor, no production caller yet; never per request): one 11-byte key per proof address"
        )
    )]
    let key = [b"id:".as_slice(), &node.to_be_bytes()].concat();
    scoped::migration_address(
        true,
        boot_identity::INSTANCE,
        boot_identity::NODE_SCHEMA,
        &key,
    )
    .map_err(|_| CompactError::Corrupt("node assignment address"))
}
fn root_address() -> Address {
    Address {
        namespace: control::NAMESPACE.0,
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "compaction pass only (Compactor, no production caller yet; never per request): one fixed key per proof address"
            )
        )]
        key: control::DATASET_KEY.to_vec(),
    }
}
fn writer_address(writer: [u8; 16]) -> Address {
    Address {
        namespace: control::NAMESPACE.0,
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "compaction pass only (Compactor, no production caller yet; never per request): one fixed-size key per proof address"
            )
        )]
        key: control::writer_key(writer).to_vec(),
    }
}
/// Node `n`'s journal owner row `O@0` (`StoreJournal::address(b'O', 0)`).
fn owner_address(node: u64) -> Address {
    let mut key = Vec::with_capacity(33);
    key.extend_from_slice(&JOURNAL.0);
    key.extend_from_slice(&node.to_be_bytes());
    key.push(b'O');
    key.extend_from_slice(&0u64.to_be_bytes());
    Address {
        namespace: partition::namespace(JOURNAL, &[&node.to_be_bytes()]).0,
        key,
    }
}

fn exact(address: Address, value: Secret<Vec<u8>>) -> Predicate {
    Predicate {
        address,
        expected: ExpectedValue::Exact(value),
    }
}

async fn read(
    store: &CoreStore,
    addresses: Vec<Address>,
) -> Result<Vec<Option<Secret<Vec<u8>>>>, CompactError> {
    let count = addresses.len();
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_macros,
            reason = "compaction pass only (Compactor, no production caller yet; never per request): one owned error text per failed proof read"
        )
    )]
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "compaction pass only (Compactor, no production caller yet; never per request): one owned error text per failed proof read"
        )
    )]
    let result = store
        .backend()
        .read(Arc::new(Read {
            dataset: store.info().dataset,
            addresses,
            time: None,
        }))
        .await
        .map_err(|failure| CompactError::Store(format!("compaction proof read: {failure:?}")))?;
    let ReadResult::Values {
        observed_at,
        values,
    } = result
    else {
        return Err(CompactError::Corrupt(
            "compaction proof read answered no values",
        ));
    };
    if values.len() != count || observed_at.authority != store.info().clock_authority {
        return Err(CompactError::Corrupt("compaction proof read"));
    }
    Ok(values)
}

/// The stored proof that node `node` can never write again, or `None` (not proven: never
/// compacted). See the module documentation for the three facts.
async fn prove(store: &CoreStore, node: u64) -> Result<Option<Proof>, CompactError> {
    let id_at = id_address(node)?;
    let owner_at = owner_address(node);
    let mut values = read(store, vec![id_at.clone(), root_address(), owner_at.clone()])
        .await?
        .into_iter();
    let (Some(assignment), Some(root), Some(owner)) = (values.next(), values.next(), values.next())
    else {
        return Err(CompactError::Corrupt("compaction proof read"));
    };
    // An unregistered node, or an assignment that does not decode, is never proven dead.
    let Some(assignment) = assignment else {
        return Ok(None);
    };
    let Some((epoch, writer)) = parse_assignment(node, assignment.expose(&crate::seal::lend()))
    else {
        return Ok(None);
    };
    let root = root.ok_or(CompactError::Corrupt("the dataset root is missing"))?;
    let decoded = control::Dataset::decode(root.expose(&crate::seal::lend()))
        .filter(|dataset| dataset.id == store.info().dataset)
        .ok_or(CompactError::Corrupt("the dataset root does not decode"))?;
    if owner
        .as_ref()
        .is_some_and(|value| !owner_names(value.expose(&crate::seal::lend()), epoch, writer))
    {
        return Ok(None);
    }
    let mut rows = vec![(id_at, Some(assignment)), (owner_at, owner)];
    if decoded.writer_epoch > epoch {
        rows.push((root_address(), Some(root)));
        return Ok(Some(Proof { rows }));
    }
    if decoded.writer_epoch < epoch {
        return Err(CompactError::Corrupt(
            "a node assignment names a writer epoch above the dataset root",
        ));
    }
    let writer_at = writer_address(writer);
    let Some(Some(row)) = read(store, vec![writer_at.clone()]).await?.pop() else {
        return Ok(None);
    };
    let closed = control::Writer {
        retired_through: u64::MAX,
        admitted_through: u64::MAX,
    };
    if control::Writer::decode(row.expose(&crate::seal::lend())) != Some(closed) {
        return Ok(None);
    }
    rows.push((writer_at, Some(row)));
    Ok(Some(Proof { rows }))
}

/// `(epoch, writer)` of a well-formed assignment of `node` (`boot_identity.rs` `Assignment`).
fn parse_assignment(node: u64, bytes: &[u8]) -> Option<(u64, [u8; 16])> {
    if bytes.len() != 40 || &bytes[..8] != ASSIGNMENT_MAGIC {
        return None;
    }
    let id = u64::from_be_bytes(bytes[8..16].try_into().ok()?);
    let epoch = u64::from_be_bytes(bytes[16..24].try_into().ok()?);
    let writer: [u8; 16] = bytes[24..40].try_into().ok()?;
    (id == node && epoch != 0 && writer != [0; 16]).then_some((epoch, writer))
}

/// Whether an `O@0` row names `(epoch, writer)` (`journal.rs` `owner_bytes`).
fn owner_names(bytes: &[u8], epoch: u64, writer: [u8; 16]) -> bool {
    bytes.len() == 32
        && &bytes[..8] == OWNER_MAGIC
        && bytes[8..16] == epoch.to_le_bytes()
        && bytes[16..32] == writer
}

/// The next chunk, verified against the bound by the candidate's own encoding; `None` when no
/// (family, cell) holds two proven-dead rows.
fn plan<K: NodeCell>(
    store: &CoreStore,
    rows: &[(NamespaceId, StoredRow<K>)],
    proofs: &BTreeMap<u64, Proof>,
    bound: usize,
) -> Result<Option<Plan>, CompactError> {
    let mut budget = bound.saturating_sub(HEADER);
    for _ in 0..HALVINGS {
        let (predicates, mutations, deleted) = match select(rows, proofs, budget)? {
            Selection::Nothing => return Ok(None),
            Selection::TooSmall => return Err(CompactError::TooLarge),
            Selection::Chunk {
                predicates,
                mutations,
                deleted,
            } => (predicates, mutations, deleted),
        };
        let candidate = PreparedCandidate::new(Candidate {
            id: store.next_id().map_err(access_error)?,
            codec: CANDIDATE_VERSION,
            predicates,
            mutations,
            time: None,
            result: Secret::new(vec![0]),
        })
        .map_err(|_| CompactError::Corrupt("compaction candidate"))?;
        match candidate_codec::encode(&candidate, bound, &crate::seal::lend()) {
            Ok(_) => return Ok(Some(Plan { candidate, deleted })),
            Err(candidate_codec::CodecError::Budget) => budget /= 2,
            Err(_) => return Err(CompactError::Corrupt("compaction candidate encoding")),
        }
    }
    Err(CompactError::TooLarge)
}

fn cost(address: &Address, value: usize) -> usize {
    16 + address.key.len() + value + FRAME
}
fn proof_row_cost((address, value): &(Address, Option<Secret<Vec<u8>>>)) -> usize {
    cost(
        address,
        value
            .as_ref()
            .map_or(0, |bytes| bytes.expose(&crate::seal::lend()).len()),
    )
}
/// The predicate of one proof row.
fn proof_predicate(address: Address, value: Option<Secret<Vec<u8>>>) -> Predicate {
    Predicate {
        address,
        expected: value.map_or(ExpectedValue::Absent, ExpectedValue::Exact),
    }
}

/// Pick whole (family, cell) folds in key order while the estimate fits `budget`; a fold that
/// does not fit whole takes its anchor and as many other dead rows as fit, and ends the chunk.
fn select<K: NodeCell>(
    rows: &[(NamespaceId, StoredRow<K>)],
    proofs: &BTreeMap<u64, Proof>,
    budget: usize,
) -> Result<Selection, CompactError> {
    let mut folds: BTreeMap<([u8; 16], &K), Vec<&StoredRow<K>>> = BTreeMap::new();
    for (family, row) in rows {
        if proofs.contains_key(&row.node) {
            folds.entry((family.0, &row.cell)).or_default().push(row);
        }
    }
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "compaction pass only (Compactor, no production caller yet; never per request): one sweep over the observed rows of a pass, each candidate capped by STORE_REQUEST_BOUND"
        )
    )]
    folds.retain(|_, dead| dead.len() >= 2);
    if folds.is_empty() {
        return Ok(Selection::Nothing);
    }
    let mut spent = 0usize;
    let mut proven: BTreeMap<Address, Option<Secret<Vec<u8>>>> = BTreeMap::new();
    let mut guards = Vec::new();
    let mut mutations = Vec::new();
    let mut deleted = 0u64;
    // The proof cost of `node` if its rows are not yet in the chunk.
    let proof_cost = |proven: &BTreeMap<Address, Option<Secret<Vec<u8>>>>, node: u64| -> usize {
        proofs[&node]
            .rows
            .iter()
            .filter(|(address, _)| !proven.contains_key(address))
            .map(proof_row_cost)
            .sum()
    };
    let take_proof = |proven: &mut BTreeMap<Address, Option<Secret<Vec<u8>>>>, node: u64| {
        for (address, value) in &proofs[&node].rows {
            proven
                .entry(address.clone())
                .or_insert_with(|| value.clone());
        }
    };
    for ((family, cell), mut dead) in folds {
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "compaction pass only (Compactor, no production caller yet; never per request): one sweep over the observed rows of a pass, each candidate capped by STORE_REQUEST_BOUND"
            )
        )]
        dead.sort_by_key(|row| row.node);
        let (anchor, others) = dead
            .split_first()
            .ok_or(CompactError::Corrupt("an empty fold"))?;
        let anchor_cost = cost(
            &anchor.address,
            anchor.value.expose(&crate::seal::lend()).len(),
        ) + cost(&anchor.address, 18)
            + proof_cost(&proven, anchor.node);
        if spent + anchor_cost > budget {
            break;
        }
        let mut fold_spent = anchor_cost;
        let mut fold_proven = proven.clone();
        take_proof(&mut fold_proven, anchor.node);
        let mut taken = Vec::new();
        for other in others {
            let other_cost = cost(
                &other.address,
                other.value.expose(&crate::seal::lend()).len(),
            ) + cost(&other.address, 0)
                + proof_cost(&fold_proven, other.node);
            if spent + fold_spent + other_cost > budget {
                break;
            }
            fold_spent += other_cost;
            take_proof(&mut fold_proven, other.node);
            taken.push(*other);
        }
        if taken.is_empty() {
            break;
        }
        spent += fold_spent;
        proven = fold_proven;
        let mut total = anchor.total;
        guards.push(exact(anchor.address.clone(), anchor.value.clone()));
        for other in &taken {
            total = total
                .checked_add(other.total)
                .ok_or(CompactError::Overflow)?;
            guards.push(exact(other.address.clone(), other.value.clone()));
            mutations.push(Mutation::Delete(other.address.clone()));
            deleted += 1;
        }
        if total == 0 {
            mutations.push(Mutation::Delete(anchor.address.clone()));
            deleted += 1;
        } else {
            mutations.push(
                node_cells::family_put(NamespaceId(family), cell, anchor.node, total)
                    .map_err(store_error)?,
            );
        }
        if taken.len() < others.len() {
            break;
        }
    }
    if mutations.is_empty() {
        return Ok(Selection::TooSmall);
    }
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "compaction pass only (Compactor, no production caller yet; never per request): one sweep over the observed rows of a pass, each candidate capped by STORE_REQUEST_BOUND"
        )
    )]
    let mut predicates: Vec<Predicate> = proven
        .into_iter()
        .map(|(address, value)| proof_predicate(address, value))
        .collect();
    predicates.extend(guards);
    Ok(Selection::Chunk {
        predicates,
        mutations,
        deleted,
    })
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
#[path = "tests/compact_tests.rs"]
mod tests;
