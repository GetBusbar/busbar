// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Boot-owned node allocation and deployment keys. A host lease never transfers a
//! journal: a new owner receives a fresh node even when a previous lease expired.
//!
//! Two node facts live here, never one in place of the other (NODE-IDENTITY-STABLE): the
//! INCARNATION, the fresh journal node [`BootIdentity::take_node`] allocates at every boot (money
//! keys on it: a restart is a fresh node), and the STABLE node identity
//! ([`super::node_identity`]) the boot declares first, recorded beside each incarnation it boots
//! (`stable:<incarnation>`) and claimed by one live incarnation at a time (`claim:<stable>`).
use std::sync::{Arc, Mutex};

use busbar_contract::Secret;

use super::{
    facade::CoreStore,
    restore::{self, RestoreBand, RestoreCheck, RESTORE_SCHEMA},
    scoped::{Expected, Mutation, Outcome, Predicate, Request, ScopedStore},
};

pub const INSTANCE: &str = "busbar.boot";
pub const NODE_SCHEMA: &str = "busbar.node.v1";
pub const KEYSET_SCHEMA: &str = "busbar.keyset.v1";
const KEYSET_KEY: &[u8] = b"deployment";
/// A sealed deployment keyset on a node with no at-rest key (SECRETS-AUDIT SA-1).
const KEYSET_NO_AT_REST_KEY: &str = "the deployment keyset is sealed under the at-rest key \
     derived from auth.signing_key, and this node has no auth.signing_key: set the same \
     auth.signing_key on every node that shares the store";
/// A sealed deployment keyset that does not open under this node's at-rest key.
const KEYSET_UNOPENABLE: &str = "the deployment keyset does not open under the at-rest key derived \
     from this node's auth.signing_key: it was sealed under a different auth.signing_key. Every node \
     that shares the store must use the same auth.signing_key";
/// A plain deployment keyset row on a node whose at-rest boot pass decided to refuse plain (SA-16,
/// F3 SECAUDIT U1): the pass sealed every row it could, so this one was written by someone else.
const KEYSET_PLAIN_REFUSED: &str = "the deployment keyset is stored in the clear, but the at-rest \
     re-seal pass has completed over this store, so it is refused (BUSBAR-8039): treat it as written \
     by someone with write access to the store and restore the row from a backup";

/// The deployment keyset row's associated data under the at-rest envelope (`governance::at_rest`, the
/// one sealing mechanism): bound to this row, so no sealed credential can stand in for it.
fn keyset_meta() -> busbar_contract::records::CredentialMeta {
    busbar_contract::records::CredentialMeta {
        id: "deployment".into(),
        key_id: String::new(),
        kind: KEYSET_SCHEMA.into(),
        slot: 0,
        public_id: String::new(),
        secret_form: busbar_contract::records::SecretForm::Recoverable,
        created_at: 0,
        updated_at: 0,
        expires_at: None,
        revoked_at: None,
        revoke_reason: None,
        revision: 0,
    }
}
/// The keep-once deployment identity row (ADMIN-API-1.6 4.1): not the secret keyset row.
pub const DEPLOYMENT_SCHEMA: &str = "busbar.deployment.v1";
const DEPLOYMENT_KEY: &[u8] = b"id";
/// The durable config generation row (ADMIN-API-1.6 6.1): an 8-byte big-endian counter.
pub const GENERATION_SCHEMA: &str = "busbar.config.generation.v1";
const GENERATION_KEY: &[u8] = b"generation";
const ASSIGNMENT_MAGIC: &[u8; 8] = b"BBNODE01";
const ID_ATTEMPTS: usize = 16;
const JOURNAL_INVENTORY_PREFIX: &[u8] = b"journal:";

pub const LEASE_TTL_MS: u64 = 9_000;

pub(crate) enum WriterRetirement {
    Live { retry_at_ms: u64 },
    Pending,
    Retired(Vec<busbar_contract::persistence::Predicate>),
}

pub use super::undrained::{
    undrained_records, ObservedBy, RecordLedger, UndrainedWriter, UNDRAINED_RECORDS,
};

type Target = super::undrained::Target;

/// This instance's own attempts and its own observed closes of open writers.
#[derive(Default)]
struct RetireState {
    /// `Some(seen)` iff the close was built from a control row that still admitted the epoch
    /// (an open writer): its decision is the one moment its record is offered.
    pending: std::collections::BTreeMap<
        Target,
        (
            busbar_contract::persistence::PreparedCandidate,
            Option<UndrainedWriter>,
        ),
    >,
    closed_open: std::collections::BTreeSet<Target>,
}

/// Domain custody survives cancellation and Unknown. The CoreStore retains the
/// native Attempt, while this owner retains its exact target and candidate.
#[derive(Default)]
pub struct WriterRetirements {
    gate: tokio::sync::Mutex<()>,
    state: Mutex<RetireState>,
    #[cfg(test)]
    hooks: RetireHooks,
}

/// Test-only: one held step. `reached` is notified when the step is reached; `release` lets it go.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct TestHold {
    pub(crate) reached: tokio::sync::Notify,
    pub(crate) release: tokio::sync::Notify,
}

#[cfg(test)]
impl TestHold {
    pub(crate) async fn pass(&self) {
        self.reached.notify_one();
        self.release.notified().await;
    }
}

/// Test-only: what one `settle` retry answered (SHUTDOWN-HANG 8.15).
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SettleAnswer {
    Decided,
    NoEffect,
    Busy,
    Unresolved,
    /// The retry was refused (`UnknownOperation`: another driver collected the decision).
    Unknown,
    /// After `Unknown`, `gate` was free: the entry was removed as lost.
    Lost,
}

#[cfg(test)]
impl SettleAnswer {
    fn of(result: &super::commit::SubmitResult) -> Self {
        use super::commit::SubmitResult as R;
        match result {
            R::Decided(_) => Self::Decided,
            R::NoEffect(_) => Self::NoEffect,
            R::Busy => Self::Busy,
            R::Uncertain | R::Reconcile => Self::Unresolved,
        }
    }
}

#[cfg(test)]
#[derive(Default)]
struct RetireHooks {
    decision: Mutex<Option<Arc<TestHold>>>,
    settle: Mutex<Vec<SettleAnswer>>,
}

#[cfg(test)]
impl WriterRetirements {
    /// Holds the next `retire_after` whose submit returns, after the CoreStore's decision and
    /// before `take_decided`.
    pub(crate) fn hold_decision(&self, hold: Arc<TestHold>) {
        *self
            .hooks
            .decision
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(hold);
    }

    fn armed_decision(&self) -> Option<Arc<TestHold>> {
        self.hooks
            .decision
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
    }

    async fn decision_reached(&self) {
        if let Some(hold) = self.armed_decision() {
            hold.pass().await;
        }
    }

    fn note(&self, answer: SettleAnswer) {
        self.hooks
            .settle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(answer);
    }

    /// Every `settle` retry answer so far, in order.
    pub(crate) fn settle_answers(&self) -> Vec<SettleAnswer> {
        self.hooks
            .settle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}
impl WriterRetirements {
    fn state(&self) -> std::sync::MutexGuard<'_, RetireState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// `retire_after` with no margin and no record (the recovery tests' shape).
    #[cfg(test)]
    pub(crate) async fn retire(
        &self,
        core: &CoreStore,
        epoch: u64,
        writer: [u8; 16],
    ) -> Result<WriterRetirement, RetireError> {
        self.retire_after(core, epoch, writer, 0, None).await
    }

    /// The one closer of a writer that is not this process's (SHUTDOWN-HANG F5 "The close").
    /// `grace_ms` moves exactly two expressions: the liveness check and the store's own time
    /// guard. With `seen`, an applied close of an open writer offers its
    /// `shutdown.drain_incomplete` record the moment this instance observes the decision.
    pub(crate) async fn retire_after(
        &self,
        core: &CoreStore,
        epoch: u64,
        writer: [u8; 16],
        grace_ms: u64,
        seen: Option<UndrainedWriter>,
    ) -> Result<WriterRetirement, RetireError> {
        use super::{commit::SubmitResult, facade::PendingId};
        use busbar_contract::persistence::{self as native, control};
        let _gate = self.gate.lock().await;
        let target = (epoch, writer);
        let retained = self
            .state()
            .pending
            .get(&target)
            .map(|(candidate, _)| candidate.clone());
        if let Some(candidate) = retained {
            let submission = core
                .retry(PendingId(candidate.candidate().id.operation))
                .await
                .map_err(RetireError::from)?;
            match submission.result {
                SubmitResult::Decided(decision) => {
                    self.take_decided(target, matches!(*decision, native::Decision::Applied(_)));
                }
                SubmitResult::NoEffect(_) => self.take_decided(target, false),
                SubmitResult::Uncertain | SubmitResult::Busy => {
                    return Ok(WriterRetirement::Pending);
                }
                SubmitResult::Reconcile => {
                    return Err("writer retirement retains unresolved original attempt".into());
                }
            }
        }
        let root_address = native::Address {
            namespace: control::NAMESPACE.0,
            key: control::DATASET_KEY.to_vec(),
        };
        let control_address = native::Address {
            namespace: control::NAMESPACE.0,
            key: control::writer_key(writer).to_vec(),
        };
        let lease_address = super::scoped::migration_address(
            true,
            INSTANCE,
            NODE_SCHEMA,
            &writer_lease_key(epoch, writer),
        )
        .map_err(error)?;
        let observed = core
            .backend()
            .read(Arc::new(native::Read {
                dataset: core.info().dataset,
                addresses: vec![
                    root_address.clone(),
                    control_address.clone(),
                    lease_address.clone(),
                ],
                time: None,
            }))
            .await
            .map_err(RetireError::from)?;
        let native::ReadResult::Values {
            observed_at,
            mut values,
        } = observed
        else {
            return Err("unexpected writer retirement observation".into());
        };
        if values.len() != 3 || observed_at.authority != core.info().clock_authority {
            return Err("invalid writer retirement observation".into());
        }
        let lease = values.pop().flatten();
        let control_raw = values.pop().flatten();
        let root_raw = values
            .pop()
            .flatten()
            .ok_or("writer retirement dataset missing")?;
        let root = control::Dataset::decode(root_raw.expose(&crate::seal::lend()))
            .ok_or("invalid writer retirement dataset")?;
        if epoch == 0
            || writer == [0; 16]
            || root.id != core.info().dataset
            || root.writer_epoch < epoch
        {
            return Err("writer retirement identity differs".into());
        }
        let root_guard = native::Predicate {
            address: root_address,
            expected: native::ExpectedValue::Exact(root_raw),
        };
        if root.writer_epoch > epoch {
            return Ok(WriterRetirement::Retired(vec![root_guard]));
        }
        let control_raw = control_raw.ok_or("writer retirement control missing")?;
        let old = control::Writer::decode(control_raw.expose(&crate::seal::lend()))
            .ok_or("invalid writer retirement control")?;
        let permanently_closed = control::Writer {
            retired_through: u64::MAX,
            admitted_through: u64::MAX,
        };
        if old == permanently_closed {
            return Ok(WriterRetirement::Retired(vec![
                root_guard,
                native::Predicate {
                    address: control_address,
                    expected: native::ExpectedValue::Exact(control_raw),
                },
            ]));
        }
        if core.authority().map_err(error)?.writer == writer {
            return Err("cannot retire current writer".into());
        }
        let lease = lease.ok_or("current journal owner has no durable writer lease")?;
        let lease_row = LeaseRow::parse(lease.expose(&crate::seal::lend()))?;
        let now_ms = observed_at
            .unix_seconds
            .checked_mul(1000)
            .ok_or("writer retirement clock overflow")?;
        let closable_ms = lease_row
            .expires_ms
            .checked_add(grace_ms)
            .ok_or("writer retirement grace overflow")?;
        if now_ms < closable_ms {
            return Ok(WriterRetirement::Live {
                retry_at_ms: closable_ms,
            });
        }
        let mark_address = super::scoped::migration_address(
            true,
            INSTANCE,
            NODE_SCHEMA,
            &predecessor_seal::fenced_key(epoch, writer),
        )
        .map_err(error)?;
        let fence = super::fences::writer(
            core.next_id().map_err(error)?,
            writer,
            Some(old),
            permanently_closed,
        )
        .map_err(error)?;
        let body = fence.candidate();
        // Preserve the shared writer transition's epoch and slot cleanup, and retain
        // the predecessor mark in that same exact candidate through every retry.
        let mut mutations = control::writer_put(writer, Some(old), permanently_closed)
            .ok_or("invalid writer retirement transition")?;
        mutations.push(native::Mutation::Put {
            address: mark_address,
            value: Secret::new(
                FenceMark {
                    lease_expires_ms: lease_row.expires_ms,
                    sealed: Vec::new(),
                }
                .bytes(),
            ),
        });
        let candidate = native::PreparedCandidate::new(native::Candidate {
            id: body.id,
            codec: body.codec,
            predicates: vec![
                root_guard,
                native::Predicate {
                    address: control_address.clone(),
                    expected: native::ExpectedValue::Exact(control_raw),
                },
                native::Predicate {
                    address: lease_address,
                    expected: native::ExpectedValue::Exact(lease),
                },
            ],
            mutations,
            time: Some(native::TimeGuard {
                not_before: Some(closable_ms.div_ceil(1000)),
                before: None,
            }),
            result: Secret::default(),
        })
        .map_err(error)?;
        // A record is owed only for a writer that never retired: its row still has a live
        // execution epoch. `epoch` is the dataset's writer epoch, not one of the row's execution
        // epochs, so `admits(epoch)` would miss a writer that rolled its epoch and died (#258).
        let seen = seen.filter(|_| !old.live().is_empty());
        {
            let mut state = self.state();
            if let Some(seen) = &seen {
                undrained_records().retain(seen);
            }
            state.pending.insert(target, (candidate.clone(), seen));
        }
        let submission = match core.submit(candidate).await {
            Ok(submission) => submission,
            Err(cause) => {
                // Nothing crossed: drop the target with no record.
                self.take_decided(target, false);
                return Err(cause.into());
            }
        };
        #[cfg(test)]
        self.decision_reached().await;
        match submission.result {
            SubmitResult::Decided(decision) => {
                self.take_decided(target, matches!(*decision, native::Decision::Applied(_)));
                // Only a subsequent coherent permanent-fence read grants proof.
                Ok(WriterRetirement::Pending)
            }
            SubmitResult::NoEffect(_) => {
                self.take_decided(target, false);
                Ok(WriterRetirement::Pending)
            }
            SubmitResult::Uncertain | SubmitResult::Busy => Ok(WriterRetirement::Pending),
            SubmitResult::Reconcile => {
                Err("writer retirement retains unresolved original attempt".into())
            }
        }
    }

    /// The only place a decided attempt leaves `pending`: one removal under `state`, so a
    /// decision is offered to the record ledger at most once whoever reaches it.
    fn take_decided(&self, target: Target, applied: bool) {
        let refused = {
            let mut state = self.state();
            let Some((_, seen)) = state.pending.remove(&target) else {
                return;
            };
            let Some(seen) = seen else {
                return;
            };
            if applied {
                state.closed_open.insert(target);
            }
            undrained_records()
                .decided(&seen, applied)
                .map(|error| (seen, error))
        };
        if let Some((seen, error)) = refused {
            crate::diag_error!(crate::diagnostics::SHUTDOWN_DRAIN_INCOMPLETE_UNRECORDED,
                epoch = seen.epoch, writer = %hex::encode(seen.writer),
                node = ?seen.node, host = seen.host.as_deref().unwrap_or("none"),
                observed_by = seen.observed_by.as_str(), %error,
                "the close of a writer that never retired applied, but its shutdown.drain_incomplete record could not be queued; retried, and listed at exit");
            undrained_records().ensure_retry_task();
        }
    }

    /// Whether this instance's close of an open writer applied since the last call (the
    /// caller's in-RAM follow-ups only; the record is already offered).
    pub fn take_closed_open(&self, epoch: u64, writer: [u8; 16]) -> bool {
        self.state().closed_open.remove(&(epoch, writer))
    }

    /// Targets this instance still retains.
    #[must_use]
    pub fn retained(&self) -> usize {
        self.state().pending.len()
    }

    /// The shutdown seal phase's fence settle: re-drives retained attempts and submits nothing
    /// new. It never awaits `gate`: a `Busy` retry (another drive in flight) waits 50 ms; an
    /// `UnknownOperation` leaves the entry to the driver that holds the decision, unless no
    /// driver is in flight (`gate` free), when the decision is lost to this process and the
    /// target is listed at exit, unrecorded. Returns when nothing is retained.
    pub async fn settle(&self, core: &CoreStore) {
        use super::{commit::SubmitResult, facade::PendingId};
        use busbar_contract::persistence as native;
        loop {
            let retained: Vec<(Target, busbar_contract::persistence::PreparedCandidate)> = self
                .state()
                .pending
                .iter()
                .map(|(t, (c, _))| (*t, c.clone()))
                .collect();
            if retained.is_empty() {
                return;
            }
            for (target, candidate) in retained {
                match core
                    .retry(PendingId(candidate.candidate().id.operation))
                    .await
                {
                    Ok(submission) => {
                        #[cfg(test)]
                        self.note(SettleAnswer::of(&submission.result));
                        match submission.result {
                            SubmitResult::Decided(decision) => self.take_decided(
                                target,
                                matches!(*decision, native::Decision::Applied(_)),
                            ),
                            SubmitResult::NoEffect(_) => self.take_decided(target, false),
                            SubmitResult::Uncertain
                            | SubmitResult::Busy
                            | SubmitResult::Reconcile => {}
                        }
                    }
                    Err(_) => {
                        #[cfg(test)]
                        self.note(SettleAnswer::Unknown);
                        // Decided by another driver. If none is in flight, nobody holds it.
                        if let Ok(_free) = self.gate.try_lock() {
                            #[cfg(test)]
                            self.note(SettleAnswer::Lost);
                            let lost = self.state().pending.remove(&target);
                            if let Some((_, Some(seen))) = lost {
                                undrained_records().lost(&seen);
                            }
                        }
                    }
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }
}

pub(crate) fn error(error: impl std::fmt::Debug) -> String {
    format!("boot persistence: {error:?}")
}

/// The policy owner retains the exact logical request before its first crossing.
/// Cancellation releases the async gate, but cannot discard an uncertain body.
pub(crate) struct BootRecords {
    pub(crate) records: ScopedStore,
    pub(crate) gate: tokio::sync::Mutex<()>,
    pending: Mutex<Option<Arc<Request>>>,
}
impl BootRecords {
    pub(crate) fn new(core: Arc<CoreStore>, schemas: &[&str]) -> Result<Self, String> {
        Ok(Self {
            records: ScopedStore::host_private(
                core,
                INSTANCE,
                schemas.iter().map(|s| (*s).to_owned()),
            )
            .map_err(error)?,
            gate: tokio::sync::Mutex::new(()),
            pending: Mutex::new(None),
        })
    }

    pub(crate) async fn resume(&self) -> Result<Option<bool>, String> {
        let request = self
            .pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let Some(request) = request else {
            return Ok(None);
        };
        loop {
            let outcome = match self.records.conditional_native(&request).await {
                Ok(outcome) => outcome,
                Err(super::host_records::Error::Backend(
                    busbar_contract::persistence::Failure::Unavailable
                    | busbar_contract::persistence::Failure::Overloaded,
                ))
                | Err(super::host_records::Error::Access(super::facade::AccessError::Overloaded))
                | Err(super::host_records::Error::Access(super::facade::AccessError::Backend(
                    busbar_contract::persistence::Failure::Unavailable
                    | busbar_contract::persistence::Failure::Overloaded,
                ))) => {
                    // The original request remains owned, including the allocated node
                    // and lease result in the suspended caller. Never reenter allocation.
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    continue;
                }
                Err(cause) => return Err(error(cause)),
            };
            match outcome {
                outcome @ (Outcome::Applied | Outcome::ConditionConflict) => {
                    *self.pending.lock().unwrap_or_else(|p| p.into_inner()) = None;
                    return Ok(Some(matches!(outcome, Outcome::Applied)));
                }
                Outcome::Pending(_) | Outcome::Busy(_) => {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                outcome => return Err(format!("boot mutation remains retained: {outcome:?}")),
            }
        }
    }

    pub(crate) async fn decide(
        &self,
        predicates: Vec<Predicate>,
        mutations: Vec<Mutation>,
    ) -> Result<bool, String> {
        let request = Arc::new(Request {
            op: self.records.record_op().await.map_err(error)?,
            predicates,
            mutations,
        });
        {
            let mut pending = self.pending.lock().unwrap_or_else(|p| p.into_inner());
            if pending.is_some() {
                return Err("a prior boot mutation is still unresolved".into());
            }
            *pending = Some(request);
        }
        self.resume()
            .await?
            .ok_or_else(|| "boot mutation disappeared".into())
    }
}

fn expected(value: Option<Secret<Vec<u8>>>) -> Expected {
    value.map_or(Expected::Absent, Expected::Exact)
}
fn predicate(schema: &str, key: Vec<u8>, value: Option<Secret<Vec<u8>>>) -> Predicate {
    Predicate {
        schema: schema.into(),
        key,
        expected: expected(value),
    }
}
fn put(schema: &str, key: Vec<u8>, bytes: Vec<u8>) -> Mutation {
    Mutation::Put {
        schema: schema.into(),
        key,
        value: Secret::new(bytes),
    }
}
fn host_key(host: &str) -> Vec<u8> {
    [b"host:".as_slice(), host.as_bytes()].concat()
}
fn lease_key(host: &str) -> Vec<u8> {
    [b"lease:".as_slice(), host.as_bytes()].concat()
}
fn writer_lease_key(epoch: u64, writer: [u8; 16]) -> Vec<u8> {
    [b"writer:".as_slice(), &epoch.to_be_bytes(), &writer].concat()
}
fn archive_key(host: &str, id: u64) -> Vec<u8> {
    let mut key = host_key(host);
    key.push(0);
    key.extend_from_slice(format!("{id:016x}").as_bytes());
    key
}
fn id_key(id: u64) -> Vec<u8> {
    [b"id:".as_slice(), &id.to_be_bytes()].concat()
}
/// The start time (unix ms) of the node `id`, written once with its assignment.
fn born_key(id: u64) -> Vec<u8> {
    [b"born:".as_slice(), &id.to_be_bytes()].concat()
}
/// The time (unix ms) the node `id` released its lease: written once, on a clean stop.
fn stop_key(id: u64) -> Vec<u8> {
    [b"stop:".as_slice(), &id.to_be_bytes()].concat()
}
/// The stable node identity the node `id` booted as: written once, with its assignment.
fn stable_key(id: u64) -> Vec<u8> {
    [b"stable:".as_slice(), &id.to_be_bytes()].concat()
}
/// The one live incarnation of a stable node identity: its assignment, replaced only when that
/// incarnation can no longer write (NODE-IDENTITY-STABLE: two live incarnations are a fork).
fn claim_key(stable: &super::node_identity::StableNodeId) -> Vec<u8> {
    [b"claim:".as_slice(), stable.as_str().as_bytes()].concat()
}
fn random<const N: usize>() -> Result<[u8; N], String> {
    let mut bytes = [0; N];
    busbar_contract::crypto::fill(&mut bytes).map_err(error)?;
    Ok(bytes)
}

#[derive(Clone, Copy)]
struct Assignment {
    id: u64,
    epoch: u64,
    writer: [u8; 16],
}
impl Assignment {
    fn bytes(self) -> Vec<u8> {
        [
            ASSIGNMENT_MAGIC.as_slice(),
            &self.id.to_be_bytes(),
            &self.epoch.to_be_bytes(),
            &self.writer,
        ]
        .concat()
    }
    fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != 40 || &bytes[..8] != ASSIGNMENT_MAGIC {
            return Err("malformed node assignment".into());
        }
        let value = Self {
            id: u64::from_be_bytes(bytes[8..16].try_into().map_err(error)?),
            epoch: u64::from_be_bytes(bytes[16..24].try_into().map_err(error)?),
            writer: bytes[24..].try_into().map_err(error)?,
        };
        if value.id == 0 || value.epoch == 0 || value.writer == [0; 16] {
            return Err("invalid node assignment".into());
        }
        Ok(value)
    }
}
fn node_id(bytes: &[u8]) -> Result<u64, String> {
    let id = if bytes.len() == 8 {
        u64::from_be_bytes(bytes.try_into().map_err(error)?)
    } else {
        Assignment::parse(bytes)?.id
    };
    if id == 0 {
        Err("zero node identity".into())
    } else {
        Ok(id)
    }
}
#[derive(Clone, Copy)]
struct LeaseRow {
    holder: [u8; 16],
    expires_ms: u64,
}
impl LeaseRow {
    fn bytes(self) -> Vec<u8> {
        [&self.holder[..], &self.expires_ms.to_be_bytes()].concat()
    }
    fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != 24 {
            return Err("malformed node lease".into());
        }
        Ok(Self {
            holder: bytes[..16].try_into().map_err(error)?,
            expires_ms: u64::from_be_bytes(bytes[16..].try_into().map_err(error)?),
        })
    }
}

pub struct BootIdentity {
    core: Arc<CoreStore>,
    records: BootRecords,
    holder: [u8; 16],
    /// What this identity's first node allocation found when it compared the Store with the
    /// node's restore witness (#331).
    restore: std::sync::OnceLock<RestoreCheck>,
    /// The node-local restore witness, when the node was started with one.
    witness: std::sync::OnceLock<Arc<restore::Witness>>,
    /// The at-rest key (derived from `auth.signing_key`) the deployment keyset row is sealed under
    /// (SECRETS-AUDIT SA-1). `None` on a node with no `auth.signing_key`.
    keyset_seal: Option<Arc<crate::governance::at_rest::AtRestKeys>>,
    /// This boot's stable node identity, declared once before its node is taken.
    stable: std::sync::OnceLock<super::node_identity::StableNodeId>,
}
impl BootIdentity {
    /// Seal the deployment keyset row under `keys`: it is written sealed, read only by opening it,
    /// and a plain row left by an earlier build is re-written sealed on its first read.
    #[must_use]
    pub fn sealing_keyset_under(
        mut self,
        keys: Option<Arc<crate::governance::at_rest::AtRestKeys>>,
    ) -> Self {
        self.keyset_seal = keys;
        self
    }

    /// [`Self::sealing_keyset_under`] the at-rest key `governance` holds for `auth.signing_key`.
    #[must_use]
    pub fn sealing_keyset_with(self, governance: &crate::governance::GovState) -> Self {
        self.sealing_keyset_under(governance.at_rest_keys())
    }

    pub fn new(core: Arc<CoreStore>) -> Result<Self, String> {
        Ok(Self {
            records: BootRecords::new(
                core.clone(),
                &[
                    NODE_SCHEMA,
                    KEYSET_SCHEMA,
                    DEPLOYMENT_SCHEMA,
                    GENERATION_SCHEMA,
                    RESTORE_SCHEMA,
                ],
            )?,
            core,
            holder: random()?,
            restore: std::sync::OnceLock::new(),
            witness: std::sync::OnceLock::new(),
            keyset_seal: None,
            stable: std::sync::OnceLock::new(),
        })
    }

    /// Declare this boot's stable node identity before its node is taken (NODE-IDENTITY-STABLE):
    /// decided once; a second, different declaration is refused.
    pub fn declare_stable(&self, stable: super::node_identity::StableNodeId) -> Result<(), String> {
        let held = self.stable.get_or_init(|| stable.clone());
        if *held != stable {
            return Err("this boot already declared another stable node identity".into());
        }
        Ok(())
    }

    /// This boot's declared stable node identity, `None` before the boot declared it.
    #[must_use]
    pub fn stable(&self) -> Option<&super::node_identity::StableNodeId> {
        self.stable.get()
    }

    /// Whether the incarnation that holds a stable identity's claim can still write: it has not
    /// stopped and its writer lease is unexpired by the store's clock.
    async fn claim_held(&self, holder: Assignment, now_ms: u64) -> Result<bool, String> {
        let stopped = self
            .records
            .records
            .get(NODE_SCHEMA, &stop_key(holder.id))
            .await
            .map_err(error)?;
        if stopped.is_some() {
            return Ok(false);
        }
        let lease = self
            .records
            .records
            .get(NODE_SCHEMA, &writer_lease_key(holder.epoch, holder.writer))
            .await
            .map_err(error)?;
        Ok(lease
            .as_ref()
            .map(|value| LeaseRow::parse(value.expose(&crate::seal::lend())))
            .transpose()?
            .is_some_and(|lease| lease.expires_ms > now_ms))
    }

    /// Compare the Store with this node's restore witness, once per identity (the caller holds the
    /// records gate). A Store behind the witness was restored to an older backup: the dataset's
    /// restore epoch is bumped (or another node's bump adopted), the witness mark advances in the
    /// Store and then in the file, and the band is handed to the core store's claims.
    async fn restore_locked(&self) -> Result<RestoreCheck, String> {
        if let Some(check) = self.restore.get() {
            return Ok(*check);
        }
        let dataset = self.core.info().dataset.0;
        let path = restore::witness_path();
        let band_key = restore::band_key();
        loop {
            let file = match &path {
                Some(path) => restore::load(path)?,
                None => None,
            }
            // A witness of another dataset says nothing about this one: it starts a new baseline.
            .filter(|row| row.dataset == dataset);
            let id = match file {
                Some(row) => row.id,
                None => random()?,
            };
            let mark_key = restore::mark_key(&id);
            let mut observed = self
                .records
                .records
                .read(&[(RESTORE_SCHEMA, &band_key), (RESTORE_SCHEMA, &mark_key)])
                .await
                .map_err(error)?
                .into_iter();
            let band_raw = observed.next().ok_or("restore band observation missing")?;
            let mark_raw = observed.next().ok_or("restore mark observation missing")?;
            let stored = RestoreBand::of(band_raw.as_ref())?;
            let mark = restore::mark_of(mark_raw.as_ref())?;
            let now_s = self.now_ms().await? / 1_000;
            let (band, rewind) = restore::judge(file, mark, stored, now_s);
            let check = RestoreCheck { band, rewind };
            let Some(path) = &path else {
                // No witness: this node reads the band other nodes recorded and keeps no mark.
                self.core.note_restore(band);
                return Ok(*self.restore.get_or_init(|| check));
            };
            let seq = mark
                .unwrap_or(0)
                .max(file.map_or(0, |row| row.seq))
                .checked_add(1)
                .ok_or("restore witness sequence exhausted")?;
            let mut mutations = vec![put(
                RESTORE_SCHEMA,
                mark_key.clone(),
                seq.to_be_bytes().to_vec(),
            )];
            if band != stored {
                mutations.push(put(RESTORE_SCHEMA, band_key.clone(), band.bytes()));
            }
            let predicates = vec![
                predicate(RESTORE_SCHEMA, mark_key, mark_raw),
                predicate(RESTORE_SCHEMA, band_key.clone(), band_raw),
            ];
            if !self.records.decide(predicates, mutations).await? {
                continue;
            }
            let row = restore::WitnessRow {
                dataset,
                id,
                seq,
                epoch: band.epoch,
            };
            // The operator asked for the witness: a start that cannot write it is refused.
            restore::save(path, row)?;
            let _ = self.witness.set(Arc::new(restore::Witness {
                path: path.clone(),
                row: Mutex::new(row),
            }));
            self.core.note_restore(band);
            return Ok(*self.restore.get_or_init(|| check));
        }
    }

    /// The restore check this identity's node allocation made, `None` before it ran.
    #[must_use]
    pub fn restore_check(&self) -> Option<RestoreCheck> {
        self.restore.get().copied()
    }
    async fn now_ms(&self) -> Result<u64, String> {
        let now = self
            .core
            .backend()
            .clock(self.core.info().dataset)
            .await
            .map_err(error)?;
        if now.authority != self.core.info().clock_authority {
            return Err("node lease clock authority changed".into());
        }
        now.unix_seconds
            .checked_mul(1_000)
            .ok_or_else(|| "node lease clock overflow".into())
    }
    pub async fn registered(&self) -> Result<Vec<(String, u64)>, String> {
        let _gate = self.records.gate.lock().await;
        self.records.resume().await?;
        self.registered_locked().await
    }

    async fn registered_locked(&self) -> Result<Vec<(String, u64)>, String> {
        let mut cursor = None;
        let mut nodes = Vec::new();
        loop {
            // One generation-checked scan covers both assignments and readonly
            // imports; two prefix scans could observe different inventories.
            let page = self
                .records
                .records
                .page(NODE_SCHEMA, b"", cursor.as_ref())
                .await
                .map_err(error)?;
            for (key, value) in page.rows {
                if let Some(host) = key.strip_prefix(b"host:") {
                    let host = std::str::from_utf8(host).map_err(error)?.to_string();
                    let id = node_id(value.expose(&crate::seal::lend()))?;
                    nodes.push((host, id));
                } else if key.starts_with(JOURNAL_INVENTORY_PREFIX) {
                    return Err(
                        "store carries a journal inventory written by an unreleased \
                         1.6.0-dev import; upgrade from 1.5.5"
                            .into(),
                    );
                }
            }
            match page.next {
                Some(next) => cursor = Some(next),
                None => return Ok(nodes),
            }
        }
    }
    /// Allocate this boot's INCARNATION: a fresh journal node, never one an earlier boot held (a
    /// restart is a fresh node; money keys on it). When the boot declared its stable node identity
    /// ([`Self::declare_stable`]), the same commit records it beside the incarnation and claims
    /// it; a claim held by an incarnation that can still write refuses the boot (BUSBAR-1056).
    pub async fn take_node(self: &Arc<Self>, host: &str) -> Result<TakenNode, String> {
        let _gate = self.records.gate.lock().await;
        self.records.resume().await?;
        let restore = self.restore_locked().await?;
        for _ in 0..ID_ATTEMPTS {
            let key = host_key(host);
            let lease_at = lease_key(host);
            let mut observation = self
                .records
                .records
                .read(&[(NODE_SCHEMA, &key), (NODE_SCHEMA, &lease_at)])
                .await
                .map_err(error)?
                .into_iter();
            let previous = observation.next().ok_or("node observation missing")?;
            let lease = observation.next().ok_or("lease observation missing")?;
            let now = self.now_ms().await?;
            let lease_row = lease
                .as_ref()
                .map(|v| LeaseRow::parse(v.expose(&crate::seal::lend())))
                .transpose()?;
            let authority = self.core.authority().map_err(error)?;
            let writer_key = writer_lease_key(authority.writer_epoch, authority.writer);
            let writer_lease = self
                .records
                .records
                .get(NODE_SCHEMA, &writer_key)
                .await
                .map_err(error)?;
            let writer_row = writer_lease
                .as_ref()
                .map(|value| LeaseRow::parse(value.expose(&crate::seal::lend())))
                .transpose()?;
            let previous_id = previous
                .as_ref()
                .map(|v| node_id(v.expose(&crate::seal::lend())))
                .transpose()?;
            if let Some(bytes) = previous.as_ref() {
                if let Ok(assignment) = Assignment::parse(bytes.expose(&crate::seal::lend())) {
                    if assignment.epoch == authority.writer_epoch
                        && assignment.writer == authority.writer
                        && lease_row.is_some_and(|lease| {
                            lease.holder == self.holder && lease.expires_ms != 0
                        })
                    {
                        return Ok(TakenNode {
                            id: assignment.id,
                            taken_at_ms: now,
                            restore,
                            lease: Some(NodeLease {
                                owner: self.clone(),
                                host: host.into(),
                                id: assignment.id,
                                assignment_key: key,
                                primary: true,
                                released: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                                // The parsed assignment re-encodes to the stored row byte for
                                // byte (`parse` takes exactly the 40 bytes `bytes` writes), so
                                // the claim keeps no copy of the exposed value.
                                claim: self
                                    .stable
                                    .get()
                                    .map(|stable| (stable.clone(), assignment.bytes())),
                            }),
                        });
                    }
                }
            }
            let taken = self.registered_locked().await?;
            let id = u64::from_be_bytes(random()?);
            if id == 0 || taken.iter().any(|(_, taken)| *taken == id) {
                continue;
            }
            let assignment = Assignment {
                id,
                epoch: authority.writer_epoch,
                writer: authority.writer,
            }
            .bytes();
            let primary = lease_row.is_none_or(|lease| lease.expires_ms <= now);
            let target = if primary {
                key.clone()
            } else {
                archive_key(host, id)
            };
            let reservation = id_key(id);
            let mut predicates = vec![predicate(NODE_SCHEMA, reservation.clone(), None)];
            let mut mutations = vec![put(NODE_SCHEMA, reservation, assignment.clone())];
            mutations.push(put(NODE_SCHEMA, born_key(id), now.to_be_bytes().to_vec()));
            if let Some(stable) = self.stable.get() {
                // The incarnation claims its stable identity in the commit that allocates it: a
                // claim held by an incarnation that can still write refuses this boot.
                let claim = claim_key(stable);
                let held = self
                    .records
                    .records
                    .get(NODE_SCHEMA, &claim)
                    .await
                    .map_err(error)?;
                if let Some(value) = held.as_ref() {
                    let holder = Assignment::parse(value.expose(&crate::seal::lend()))?;
                    if self.claim_held(holder, now).await? {
                        return Err(crate::diagnostics::coded(
                            &crate::diagnostics::NODE_IDENTITY_FORKED,
                            format_args!(
                                "node identity {stable} is held by live incarnation \
                                 node_{:016x}; a copied data directory starts a second node \
                                 with the same identity: give this node its own data directory",
                                holder.id
                            ),
                        ));
                    }
                }
                predicates.push(predicate(NODE_SCHEMA, claim.clone(), held));
                mutations.push(put(NODE_SCHEMA, claim, assignment.clone()));
                predicates.push(predicate(NODE_SCHEMA, stable_key(id), None));
                mutations.push(put(
                    NODE_SCHEMA,
                    stable_key(id),
                    stable.as_str().as_bytes().to_vec(),
                ));
            }
            predicates.push(predicate(NODE_SCHEMA, writer_key.clone(), writer_lease));
            mutations.push(put(
                NODE_SCHEMA,
                writer_key,
                LeaseRow {
                    holder: writer_row.map_or(self.holder, |row| row.holder),
                    expires_ms: now
                        .checked_add(LEASE_TTL_MS)
                        .ok_or("writer lease expiry overflow")?,
                }
                .bytes(),
            ));
            if primary {
                predicates.push(predicate(NODE_SCHEMA, key, previous.clone()));
                predicates.push(predicate(NODE_SCHEMA, lease_at.clone(), lease));
                if let Some(old) = previous_id {
                    let archive = archive_key(host, old);
                    let held = self
                        .records
                        .records
                        .get(NODE_SCHEMA, &archive)
                        .await
                        .map_err(error)?;
                    if let Some(value) = held.as_ref() {
                        if node_id(value.expose(&crate::seal::lend()))? != old {
                            return Err("archived node identity conflict".into());
                        }
                    } else {
                        predicates.push(predicate(NODE_SCHEMA, archive.clone(), None));
                        mutations.push(Mutation::Put {
                            schema: NODE_SCHEMA.into(),
                            key: archive,
                            value: previous.clone().ok_or("archived identity missing")?,
                        });
                    }
                }
                mutations.push(put(
                    NODE_SCHEMA,
                    lease_at,
                    LeaseRow {
                        holder: self.holder,
                        expires_ms: now
                            .checked_add(LEASE_TTL_MS)
                            .ok_or("node lease expiry overflow")?,
                    }
                    .bytes(),
                ));
            } else {
                predicates.push(predicate(NODE_SCHEMA, target.clone(), None));
            }
            mutations.push(put(NODE_SCHEMA, target.clone(), assignment.clone()));
            if self.records.decide(predicates, mutations).await? {
                return Ok(TakenNode {
                    id,
                    taken_at_ms: now,
                    restore,
                    lease: Some(NodeLease {
                        owner: self.clone(),
                        host: host.into(),
                        id,
                        assignment_key: target,
                        primary,
                        released: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                        claim: self.stable.get().map(|stable| (stable.clone(), assignment)),
                    }),
                });
            }
        }
        Err("node allocation exhausted its conflict/randomness budget".into())
    }
    pub async fn stored_keyset(&self) -> Result<Option<String>, String> {
        let _gate = self.records.gate.lock().await;
        self.records.resume().await?;
        Ok(self.keyset_locked(false).await?.map(|(seed, _)| seed))
    }

    /// The at-rest rewrap pass's step for the deployment keyset row (`GovState::rewrap_credentials_async`,
    /// the one rewrap mechanism): a row that opens only under the previous at-rest key, or a plain
    /// row, is re-sealed under the current key. `true` when this call re-wrote the row.
    pub async fn rewrap_keyset(&self) -> Result<bool, String> {
        if self.keyset_seal.is_none() {
            return Ok(false);
        }
        let _gate = self.records.gate.lock().await;
        self.records.resume().await?;
        Ok(self
            .keyset_locked(true)
            .await?
            .is_some_and(|(_, rewritten)| rewritten))
    }

    /// Whether the deployment keyset row is sealed: a keyed boot ran over this store before (F3
    /// SECAUDIT U1). Its envelope only, nothing opened.
    pub async fn keyset_sealed(&self) -> Result<bool, String> {
        let _gate = self.records.gate.lock().await;
        self.records.resume().await?;
        let row = self.records.records.get(KEYSET_SCHEMA, KEYSET_KEY).await;
        Ok(row.map_err(error)?.is_some_and(|row| {
            std::str::from_utf8(row.expose(&crate::seal::lend()))
                .is_ok_and(|text| crate::governance::at_rest::sealed_kid(text).is_some())
        }))
    }

    /// The deployment keyset seed (hex), opened from its sealed row (under the current at-rest key
    /// or its previous), and whether this call re-wrote the row. A plain row an earlier build kept
    /// is read this once and re-written sealed; with `rewrap`, so is a row sealed under the previous
    /// key. Every re-write is recorded (`credential.at_rest.rewrap`).
    async fn keyset_locked(&self, rewrap: bool) -> Result<Option<(String, bool)>, String> {
        use crate::governance::at_rest;
        for _ in 0..ID_ATTEMPTS {
            let Some(row) = self
                .records
                .records
                .get(KEYSET_SCHEMA, KEYSET_KEY)
                .await
                .map_err(error)?
            else {
                return Ok(None);
            };
            let text = busbar_contract::secure::SecureString::from(
                String::from_utf8(row.into_exposed(&crate::seal::lend()))
                    .map_err(|_| "the deployment keyset row is malformed".to_string())?,
            );
            let seed = if at_rest::sealed_kid(&text).is_some() {
                let keys = self.keyset_seal.as_deref().ok_or(KEYSET_NO_AT_REST_KEY)?;
                match at_rest::stale(keys, &keyset_meta(), &text).filter(|_| rewrap) {
                    Some(seed) => seed,
                    None => {
                        let seed = at_rest::open(Some(keys), &keyset_meta(), &text)
                            .ok_or(KEYSET_UNOPENABLE)?;
                        return Ok(Some((seed.as_str().to_owned(), false)));
                    }
                }
            } else {
                // A plain row (kept before SA-1). A node with no at-rest key has nothing to seal with.
                if self.keyset_seal.is_none() {
                    return Ok(Some((text.as_str().to_owned(), false)));
                }
                // Once the boot's re-seal pass decided (SA-16, F3 SECAUDIT U1), a plain row was
                // written by someone else: sealing it would adopt a seed a store writer chose.
                if self
                    .keyset_seal
                    .as_deref()
                    .is_some_and(at_rest::AtRestKeys::refuses_plain)
                {
                    at_rest::plain_refused(&keyset_meta());
                    return Err(KEYSET_PLAIN_REFUSED.into());
                }
                text.clone()
            };
            let keys = self.keyset_seal.as_deref().ok_or(KEYSET_NO_AT_REST_KEY)?;
            let sealed = keys.seal(&keyset_meta(), seed.as_bytes())?;
            if self
                .records
                .decide(
                    vec![predicate(
                        KEYSET_SCHEMA,
                        KEYSET_KEY.into(),
                        Some(Secret::new(text.as_bytes().to_vec())),
                    )],
                    vec![put(KEYSET_SCHEMA, KEYSET_KEY.into(), sealed.into_bytes())],
                )
                .await?
            {
                crate::audit_ring::AUDIT.record_by(
                    "credential.at_rest.rewrap",
                    &format!("kid:{} keyset:deployment", keys.kid()),
                    crate::audit_ring::OUTCOME_APPLIED,
                    "busbar",
                );
                return Ok(Some((seed.as_str().to_owned(), true)));
            }
            // Another node changed the row first: read what it kept.
        }
        Err("the deployment keyset row kept changing under its re-seal".into())
    }
    pub async fn keep_keyset(&self, seed_hex: &str) -> Result<String, String> {
        let _gate = self.records.gate.lock().await;
        self.records.resume().await?;
        if let Some((held, _)) = self.keyset_locked(false).await? {
            return Ok(held);
        }
        let value = match self.keyset_seal.as_deref() {
            Some(keys) => keys.seal(&keyset_meta(), seed_hex.as_bytes())?.into_bytes(),
            None => seed_hex.as_bytes().to_vec(),
        };
        self.records
            .decide(
                vec![predicate(KEYSET_SCHEMA, KEYSET_KEY.into(), None)],
                vec![put(KEYSET_SCHEMA, KEYSET_KEY.into(), value)],
            )
            .await?;
        self.keyset_locked(false)
            .await?
            .map(|(held, _)| held)
            .ok_or_else(|| "deployment keyset was not kept".into())
    }

    /// The deployment identity (`dep_` + 32 hex): the same 16 random bytes for the life of the
    /// store. Kept once, by the first process that asks, in its own row (not the secret keyset
    /// row), so every node and every restart reads the one value.
    pub async fn keep_deployment_id(&self) -> Result<String, String> {
        let _gate = self.records.gate.lock().await;
        self.records.resume().await?;
        loop {
            if let Some(held) = self
                .records
                .records
                .get(DEPLOYMENT_SCHEMA, DEPLOYMENT_KEY)
                .await
                .map_err(error)?
            {
                let bytes = held.expose(&crate::seal::lend());
                return match <[u8; 16]>::try_from(bytes.as_slice()) {
                    Ok(id) => Ok(format!("dep_{}", hex::encode(id))),
                    Err(_) => Err("malformed deployment identity row".into()),
                };
            }
            let id: [u8; 16] = random()?;
            self.records
                .decide(
                    vec![predicate(DEPLOYMENT_SCHEMA, DEPLOYMENT_KEY.into(), None)],
                    vec![put(DEPLOYMENT_SCHEMA, DEPLOYMENT_KEY.into(), id.to_vec())],
                )
                .await?;
        }
    }

    /// Compare-and-sets the durable config generation to
    /// `max(max(stored, prior) + 1, restore_epoch << 40)` and returns it (ADMIN-API-1.6 6.1,
    /// DES-331 §B3.4: a restored Store's generation rewound with it, so the restore epoch bands it
    /// above every number served before the restore). The caller publishes only after this returns;
    /// an error refuses the publication. Another node's concurrent advance makes the compare fail
    /// and the loop re-reads.
    pub async fn advance_generation(&self, prior: u64) -> Result<u64, String> {
        let _gate = self.records.gate.lock().await;
        self.records.resume().await?;
        let band_key = restore::band_key();
        loop {
            let mut observed = self
                .records
                .records
                .read(&[
                    (GENERATION_SCHEMA, GENERATION_KEY),
                    (RESTORE_SCHEMA, &band_key),
                ])
                .await
                .map_err(error)?
                .into_iter();
            let held = observed
                .next()
                .ok_or("config generation observation missing")?;
            let band = RestoreBand::of(
                observed
                    .next()
                    .ok_or("restore band observation missing")?
                    .as_ref(),
            )?;
            let stored = match &held {
                None => 0,
                Some(row) => <[u8; 8]>::try_from(row.expose(&crate::seal::lend()).as_slice())
                    .map(u64::from_be_bytes)
                    .map_err(|_| "malformed config generation row".to_string())?,
            };
            let next = stored
                .max(prior)
                .checked_add(1)
                .ok_or_else(|| "config generation exhausted".to_string())?
                .max(band.generation_floor());
            let applied = self
                .records
                .decide(
                    vec![predicate(
                        GENERATION_SCHEMA,
                        GENERATION_KEY.into(),
                        // The row read stays in its custody as the expected value: no bare copy.
                        held,
                    )],
                    vec![put(
                        GENERATION_SCHEMA,
                        GENERATION_KEY.into(),
                        next.to_be_bytes().to_vec(),
                    )],
                )
                .await?;
            if applied {
                return Ok(next);
            }
        }
    }

    /// Every node the store holds a lease row for, lowest id first: the `/info.nodes` read.
    /// `live`: its lease is unexpired by the store's clock; `lost`: it expired without release;
    /// `stopped`: it was released, or its writer's lease row was closed. `writer` marks the node
    /// this store's current writer authority runs; every other node is a `replica`.
    pub async fn nodes(&self) -> Result<Vec<NodeRow>, String> {
        use std::collections::BTreeMap;
        let now_ms = self.now_ms().await?;
        let own = self.core.authority().map_err(error)?;
        let mut assignments: Vec<(bool, String, Assignment)> = Vec::new();
        let mut host_leases: BTreeMap<String, LeaseRow> = BTreeMap::new();
        let mut writer_leases: BTreeMap<(u64, [u8; 16]), LeaseRow> = BTreeMap::new();
        let mut born: BTreeMap<u64, u64> = BTreeMap::new();
        let mut stopped: BTreeMap<u64, u64> = BTreeMap::new();
        let mut stable: BTreeMap<u64, String> = BTreeMap::new();
        let mut cursor = None;
        loop {
            let page = {
                let _gate = self.records.gate.lock().await;
                self.records.resume().await?;
                self.records
                    .records
                    .page(NODE_SCHEMA, b"", cursor.as_ref())
                    .await
                    .map_err(error)?
            };
            for (key, value) in page.rows {
                let bytes = value.expose(&crate::seal::lend());
                if let Some(rest) = key.strip_prefix(b"host:") {
                    if bytes.len() != 40 {
                        // A 1.5.5-shaped node id names no writer and holds no lease.
                        continue;
                    }
                    let primary = !rest.contains(&0);
                    let host = rest.split(|b| *b == 0).next().unwrap_or_default();
                    let host = String::from_utf8_lossy(host).into_owned();
                    assignments.push((primary, host, Assignment::parse(bytes)?));
                } else if let Some(host) = key.strip_prefix(b"lease:") {
                    let host = String::from_utf8_lossy(host).into_owned();
                    host_leases.insert(host, LeaseRow::parse(bytes)?);
                } else if let Some(rest) = key.strip_prefix(b"writer:") {
                    if rest.len() == 24 {
                        let epoch = u64::from_be_bytes(rest[..8].try_into().map_err(error)?);
                        let writer: [u8; 16] = rest[8..].try_into().map_err(error)?;
                        writer_leases.insert((epoch, writer), LeaseRow::parse(bytes)?);
                    }
                } else if let Some(id) = key.strip_prefix(b"stop:") {
                    if let (Ok(id), Ok(at)) = (
                        <[u8; 8]>::try_from(id),
                        <[u8; 8]>::try_from(bytes.as_slice()),
                    ) {
                        stopped.insert(u64::from_be_bytes(id), u64::from_be_bytes(at));
                    }
                } else if let Some(id) = key.strip_prefix(b"stable:") {
                    if let (Ok(id), Some(identity)) = (
                        <[u8; 8]>::try_from(id),
                        super::node_identity::StableNodeId::from_row(bytes),
                    ) {
                        stable.insert(u64::from_be_bytes(id), identity.to_string());
                    }
                } else if let Some(id) = key.strip_prefix(b"born:") {
                    if let (Ok(id), Ok(at)) = (
                        <[u8; 8]>::try_from(id),
                        <[u8; 8]>::try_from(bytes.as_slice()),
                    ) {
                        born.insert(u64::from_be_bytes(id), u64::from_be_bytes(at));
                    }
                }
            }
            match page.next {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        let mut nodes = Vec::new();
        for (primary, host, assignment) in assignments {
            let lease = if primary {
                host_leases.get(&host)
            } else {
                writer_leases.get(&(assignment.epoch, assignment.writer))
            };
            let expires_ms = lease.map_or(0, |row| row.expires_ms);
            let released_ms = stopped.get(&assignment.id).copied();
            let state = if released_ms.is_some() || expires_ms == 0 {
                "stopped"
            } else if expires_ms > now_ms {
                "live"
            } else {
                "lost"
            };
            let last_seen_ms = if let Some(released) = released_ms {
                released
            } else if expires_ms == 0 {
                born.get(&assignment.id).copied().unwrap_or(0)
            } else {
                expires_ms.saturating_sub(LEASE_TTL_MS)
            };
            let started_ms = born.get(&assignment.id).copied().unwrap_or(last_seen_ms);
            let runs_here = assignment.epoch == own.writer_epoch && assignment.writer == own.writer;
            nodes.push((
                assignment.id,
                NodeRow {
                    node_id: format!("node_{:016x}", assignment.id),
                    stable_id: stable.get(&assignment.id).cloned(),
                    started_at: started_ms / 1_000,
                    last_seen_at: last_seen_ms.max(started_ms) / 1_000,
                    state,
                    role: if runs_here && state == "live" {
                        "writer"
                    } else {
                        "replica"
                    },
                },
            ));
        }
        nodes.sort_by_key(|(id, _)| *id);
        nodes.dedup_by_key(|(id, _)| *id);
        Ok(nodes.into_iter().map(|(_, row)| row).collect())
    }
}

/// One node lease row: a row of the `core/process` view `nodes`. Times are epoch seconds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeRow {
    pub node_id: String,
    /// The stable node identity this incarnation booted as, `None` for a node that recorded none.
    pub stable_id: Option<String>,
    pub started_at: u64,
    pub last_seen_at: u64,
    pub state: &'static str,
    pub role: &'static str,
}

/// This process's identity as the admin surface serves it: published once at boot.
pub struct LiveIdentity {
    owner: Arc<BootIdentity>,
    identity: super::node_identity::NodeIdentity,
    deployment_id: String,
}
impl LiveIdentity {
    /// This process's node number (what `node_id` names), for the node-owned money rows: this
    /// boot's incarnation.
    pub fn node(&self) -> u64 {
        self.identity.incarnation
    }
    /// THE ONE ACCESSOR of this process's node identity: the stable identity and this boot's
    /// incarnation, decided once at boot (NODE-IDENTITY-STABLE).
    #[must_use]
    pub fn identity(&self) -> &super::node_identity::NodeIdentity {
        &self.identity
    }
    /// This boot's incarnation as the admin surface names it (`node_` + 16 lowercase hex).
    pub fn node_id(&self) -> String {
        self.identity.incarnation_id()
    }
    pub fn deployment_id(&self) -> &str {
        &self.deployment_id
    }
    pub async fn nodes(&self) -> Result<Vec<NodeRow>, String> {
        self.owner.nodes().await
    }
    /// The durable generation step for a publication; see [`BootIdentity::advance_generation`].
    pub async fn advance_generation(&self, prior: u64) -> Result<u64, String> {
        self.owner.advance_generation(prior).await
    }
}
static LIVE: std::sync::OnceLock<LiveIdentity> = std::sync::OnceLock::new();
/// Publishes this process's node and deployment identity (boot, once).
pub fn publish_live(
    owner: Arc<BootIdentity>,
    identity: super::node_identity::NodeIdentity,
    deployment_id: String,
) {
    let _ = LIVE.set(LiveIdentity {
        owner,
        identity,
        deployment_id,
    });
}
/// The published identity, `None` before boot has taken a node.
pub fn live() -> Option<&'static LiveIdentity> {
    LIVE.get()
}

/// A scanned writer lease: its target, key, exact bytes and expiry.
type ScannedLease = (Target, Vec<u8>, Secret<Vec<u8>>, u64);

/// One writer whose lease expired at least the grace ago (SHUTDOWN-HANG F5 "The scan").
#[derive(Clone, Debug)]
pub(crate) struct ExpiredWriter {
    pub epoch: u64,
    pub writer: [u8; 16],
    /// `(host, node)` assignments under this writer, lowest node first.
    pub nodes: Vec<(String, u64)>,
    lease_key: Vec<u8>,
    lease: Secret<Vec<u8>>,
}

/// One scan's inventory: up to `max` rows, the count left beyond it, and the rows that did not
/// decode (never closed, reported once per start).
#[derive(Debug, Default)]
pub(crate) struct ExpiredWriters {
    pub rows: Vec<ExpiredWriter>,
    pub remaining: usize,
    pub invalid: usize,
    /// Other writers' leases not yet expired for the grace: live, never closed, reported as
    /// F5's `skipped_live`.
    pub live: usize,
}

impl BootIdentity {
    /// Every writer lease that expired at least `grace_ms` ago by the store's clock, oldest
    /// epoch first, excluding this process's own writer. The gate is taken once per page, so
    /// this process's own lease refresh waits at most one page. The scan is an inventory, not
    /// a proof: every close is re-checked by the store.
    pub(crate) async fn expired_writers(
        &self,
        grace_ms: u64,
        max: usize,
    ) -> Result<ExpiredWriters, String> {
        let now_ms = self.now_ms().await?;
        let own = self.core.authority().map_err(error)?;
        let mut assignments: std::collections::BTreeMap<Target, Vec<(String, u64)>> =
            std::collections::BTreeMap::new();
        let mut leases: Vec<ScannedLease> = Vec::new();
        let mut invalid = 0;
        let mut cursor = None;
        loop {
            let page = {
                let _gate = self.records.gate.lock().await;
                self.records.resume().await?;
                self.records
                    .records
                    .page(NODE_SCHEMA, b"", cursor.as_ref())
                    .await
                    .map_err(error)?
            };
            for (key, value) in page.rows {
                let bytes = value.expose(&crate::seal::lend());
                if let Some(rest) = key.strip_prefix(b"writer:") {
                    let parsed = (rest.len() == 24)
                        .then(|| {
                            let epoch = u64::from_be_bytes(rest[..8].try_into().ok()?);
                            let writer: [u8; 16] = rest[8..].try_into().ok()?;
                            Some((epoch, writer))
                        })
                        .flatten();
                    match (parsed, LeaseRow::parse(bytes)) {
                        (Some(target), Ok(row)) => {
                            leases.push((target, key.clone(), value.clone(), row.expires_ms));
                        }
                        _ => {
                            invalid += 1;
                            crate::diag_warn!(crate::diagnostics::EXPIRED_WRITER_ROW_INVALID,
                                key_hex = %hex::encode(&key),
                                "a writer lease row does not decode; it is never closed");
                        }
                    }
                } else if let Some(rest) = key.strip_prefix(b"host:") {
                    let host = rest.split(|b| *b == 0).next().unwrap_or_default();
                    let host = String::from_utf8_lossy(host).into_owned();
                    if bytes.len() == 8 {
                        // A 1.5.5-shaped node id names no writer.
                        continue;
                    }
                    match Assignment::parse(bytes) {
                        Ok(assignment) => {
                            let nodes = assignments
                                .entry((assignment.epoch, assignment.writer))
                                .or_default();
                            if !nodes.iter().any(|(_, id)| *id == assignment.id) {
                                nodes.push((host, assignment.id));
                            }
                        }
                        Err(_) => {
                            invalid += 1;
                            crate::diag_warn!(crate::diagnostics::EXPIRED_WRITER_ROW_INVALID,
                                key_hex = %hex::encode(&key),
                                "a host assignment row does not decode; it is never closed");
                        }
                    }
                }
            }
            match page.next {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        let mut out = ExpiredWriters {
            invalid,
            ..ExpiredWriters::default()
        };
        for (target, lease_key, lease, expires_ms) in leases {
            if target == (own.writer_epoch, own.writer) {
                continue;
            }
            if now_ms < expires_ms.saturating_add(grace_ms) {
                out.live += 1;
                continue;
            }
            if out.rows.len() >= max {
                out.remaining += 1;
                continue;
            }
            let mut nodes = assignments.remove(&target).unwrap_or_default();
            nodes.sort_by_key(|(_, id)| *id);
            out.rows.push(ExpiredWriter {
                epoch: target.0,
                writer: target.1,
                nodes,
                lease_key,
                lease,
            });
        }
        Ok(out)
    }

    /// Deletes a closed writer's lease row, guarded by the exact bytes scanned. A row another
    /// process deleted or changed first makes this a no-op.
    pub(crate) async fn delete_writer_lease(&self, row: &ExpiredWriter) -> Result<bool, String> {
        let _gate = self.records.gate.lock().await;
        self.records.resume().await?;
        self.records
            .decide(
                vec![predicate(
                    NODE_SCHEMA,
                    row.lease_key.clone(),
                    Some(row.lease.clone()),
                )],
                vec![Mutation::Delete {
                    schema: NODE_SCHEMA.into(),
                    key: row.lease_key.clone(),
                }],
            )
            .await
    }
}

/// At most this many writers closed per start; the next start continues.
pub(crate) const EXPIRED_PASS_MAX: usize = 256;

/// The start-up predecessor task's owner (SEALING-FIX §3.6.2; this design ships its F5 step and
/// its fence settle). Its own `WriterRetirements` records into the process-wide ledger.
pub struct PredecessorFence {
    core: Arc<CoreStore>,
    identity: Arc<BootIdentity>,
    host: String,
    retirements: WriterRetirements,
    /// Its own seal-row owner: a seal write never takes the node lease's gate or retained slot.
    seals: BootRecords,
}

/// What one F5 pass did, for its Info line.
#[derive(Clone, Debug, Default)]
pub struct ExpiredPass {
    pub closed: usize,
    pub skipped_live: usize,
    pub invalid: usize,
    pub remaining: usize,
    pub records: super::undrained::PassCounts,
    /// Receipt generations of closed writers swept by the owner-row step (DES-264 §3.5).
    pub swept: usize,
}

impl PredecessorFence {
    pub fn new(core: Arc<CoreStore>, host: &str) -> Result<Arc<Self>, String> {
        Ok(Arc::new(Self {
            identity: Arc::new(BootIdentity::new(core.clone())?),
            seals: predecessor_seal::seal_records(core.clone())?,
            core,
            host: host.into(),
            retirements: WriterRetirements::default(),
        }))
    }

    /// SHUTDOWN-HANG F5: close every writer whose lease expired at least one TTL ago, on any
    /// host, through the one closer; delete each closed writer's lease row; then one bounded
    /// "Records" pass on the ledger, the Info line, and no loop. `stop` (the first shutdown
    /// broadcast) ends it at the next step boundary.
    pub async fn run(&self, stop: tokio::sync::watch::Receiver<bool>) -> ExpiredPass {
        let stopped = || *stop.borrow();
        let mut pass = ExpiredPass::default();
        let scan = match self
            .identity
            .expired_writers(LEASE_TTL_MS, EXPIRED_PASS_MAX)
            .await
        {
            Ok(scan) => scan,
            Err(error) => {
                crate::diag_warn!(crate::diagnostics::EXPIRED_WRITER_CLOSE_FAILED,
                    %error, "the expired-writer scan failed; the next start retries");
                return pass;
            }
        };
        pass.invalid = scan.invalid;
        pass.remaining = scan.remaining;
        pass.skipped_live = scan.live;
        'writers: for row in &scan.rows {
            if stopped() {
                break;
            }
            let (node, host) = row
                .nodes
                .first()
                .map_or((None, None), |(host, id)| (Some(*id), Some(host.clone())));
            let seen = UndrainedWriter {
                node,
                other_nodes: row.nodes.iter().skip(1).map(|(_, id)| *id).collect(),
                epoch: row.epoch,
                writer: row.writer,
                observed_by: if host.as_deref() == Some(self.host.as_str()) {
                    ObservedBy::Successor
                } else {
                    ObservedBy::ExpiredLeasePass
                },
                host,
            };
            loop {
                match self
                    .retirements
                    .retire_after(
                        &self.core,
                        row.epoch,
                        row.writer,
                        LEASE_TTL_MS,
                        Some(seen.clone()),
                    )
                    .await
                {
                    Ok(WriterRetirement::Live { .. }) => {
                        pass.skipped_live += 1;
                        continue 'writers;
                    }
                    Ok(WriterRetirement::Pending) => {
                        if stopped() {
                            break 'writers;
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                    Ok(WriterRetirement::Retired(_)) => {
                        if self.retirements.take_closed_open(row.epoch, row.writer) {
                            tracing::info!(
                                writer = %hex::encode(row.writer),
                                epoch = row.epoch,
                                "closed a writer that never retired; its shutdown.drain_incomplete record is offered"
                            );
                        }
                        pass.closed += 1;
                        if let Err(error) = self.identity.delete_writer_lease(row).await {
                            crate::diag_warn!(crate::diagnostics::EXPIRED_WRITER_CLOSE_FAILED,
                                epoch = row.epoch, writer = %hex::encode(row.writer), %error,
                                "a closed writer's lease row was not deleted; the next start retries");
                        }
                        continue 'writers;
                    }
                    Err(error) => {
                        crate::diag_warn!(crate::diagnostics::EXPIRED_WRITER_CLOSE_FAILED,
                            epoch = row.epoch, writer = %hex::encode(row.writer), %error,
                            "an expired writer was not closed; the next start retries");
                        continue 'writers;
                    }
                }
            }
        }
        // DES-264 §3.5: the crash sweep, driven by owner rows, at most EXPIRED_PASS_MAX of them.
        // A separate candidate per generation, only for writers whose close is decided.
        if !stopped() {
            match self.core.sweep_owner_rows(EXPIRED_PASS_MAX).await {
                Ok((swept, _)) => pass.swept = swept,
                Err(error) => tracing::warn!(
                    ?error,
                    "the receipt crash sweep did not finish; the next pass continues"
                ),
            }
        }
        if pass.remaining > 0 {
            crate::diag_warn!(
                crate::diagnostics::EXPIRED_WRITERS_REMAINING,
                n = pass.remaining,
                "more expired writers remain than one start closes; the next start continues"
            );
        }
        if !stopped() {
            pass.records = undrained_records()
                .settle_pass(super::undrained::Retrier::Owner)
                .await;
            if !pass.records.clean() {
                undrained_records().ensure_retry_task();
            }
        }
        let refused: Vec<String> = pass
            .records
            .record_failed
            .iter()
            .map(UndrainedWriter::resource)
            .collect();
        tracing::info!(
            closed = pass.closed,
            recorded = pass.records.recorded,
            record_failed = pass.records.record_failed.len(),
            flush_failed = pass.records.flush_failed,
            skipped_live = pass.skipped_live,
            invalid = pass.invalid,
            remaining = pass.remaining,
            swept = pass.swept,
            refused = %refused.join("; "),
            "expired_writers"
        );
        pass
    }

    /// The seal phase's fence settle: re-drives what this task left retained, submits nothing.
    pub async fn settle(&self) {
        self.retirements.settle(&self.core).await;
        if let Err(error) = self.seals.resume().await {
            crate::diag_warn!(crate::diagnostics::AUDIT_PREDECESSOR_SEAL_FAILED,
                %error, "a retained predecessor seal remains unresolved");
        }
    }

    /// Attempts this task still retains.
    #[must_use]
    pub fn retained(&self) -> usize {
        self.retirements.retained()
            + usize::from(
                self.seals
                    .pending
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .is_some(),
            )
    }
}

#[path = "predecessor_seal.rs"]
mod predecessor_seal;
#[path = "retire_error.rs"]
mod retire_error;
pub use predecessor_seal::{
    read_seal_row, FenceMark, HostNode, HostNodes, PredecessorRetire, RefusedNode, SealOutcome,
    SealRow, SealState, TailView,
};
pub use retire_error::RetireError;

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
#[path = "tests/predecessor_seal_tests.rs"]
mod predecessor_seal_tests;

pub struct TakenNode {
    /// This boot's incarnation (NODE-IDENTITY-STABLE): fresh at every boot, never the stable
    /// node identity.
    pub id: u64,
    /// The store clock (ms) `take_node` read: a predecessor renewed no later than this (SEALING-FIX
    /// §3.6.2 "Dead at start").
    pub taken_at_ms: u64,
    /// What the boot found when it compared the Store with this node's restore witness (#331).
    pub restore: RestoreCheck,
    pub lease: Option<NodeLease>,
}
#[derive(Clone)]
pub struct NodeLease {
    owner: Arc<BootIdentity>,
    host: String,
    id: u64,
    assignment_key: Vec<u8>,
    primary: bool,
    released: Arc<std::sync::atomic::AtomicBool>,
    /// The stable identity's claim this incarnation holds, as `(claim key, its own assignment)`:
    /// every renewal predicates the claim on still being its own (N3: a fork is refused, not
    /// detected later). `None` when the boot declared no stable identity.
    claim: Option<(super::node_identity::StableNodeId, Vec<u8>)>,
}
impl NodeLease {
    pub async fn refresh(&self) -> Result<bool, String> {
        self.change(false).await
    }
    pub async fn release(&self) -> Result<(), String> {
        self.change(true).await.map(|_| ())
    }
    /// The assignment, host-lease and writer-lease rows in one backend read, in that order.
    async fn observe(
        &self,
        host: &[u8],
        key: &[u8],
        writer_key: &[u8],
    ) -> Result<Vec<Option<Secret<Vec<u8>>>>, String> {
        use busbar_contract::persistence::{Read, ReadResult};
        let core = &self.owner.core;
        let mut addresses = Vec::with_capacity(3);
        for row in [host, key, writer_key] {
            addresses.push(
                super::scoped::migration_address(true, INSTANCE, NODE_SCHEMA, row)
                    .map_err(error)?,
            );
        }
        let info = core.info();
        let result = core
            .backend()
            .read(Arc::new(Read {
                dataset: info.dataset,
                addresses,
                time: None,
            }))
            .await
            .map_err(error)?;
        let ReadResult::Values {
            observed_at,
            values,
        } = result
        else {
            return Err("node lease observation was not coherent".into());
        };
        if observed_at.authority != info.clock_authority || values.len() != 3 {
            return Err("node lease observation authority changed".into());
        }
        Ok(values)
    }
    async fn change(&self, release: bool) -> Result<bool, String> {
        use std::sync::atomic::Ordering;
        if self.released.load(Ordering::SeqCst) {
            return Ok(false);
        }
        let owner = &self.owner;
        let _gate = owner.records.gate.lock().await;
        owner.records.resume().await?;
        loop {
            let host = self.assignment_key.clone();
            let key = lease_key(&self.host);
            let authority = owner.core.authority().map_err(error)?;
            let writer_key = writer_lease_key(authority.writer_epoch, authority.writer);
            // One backend read of the three lease rows: the
            // scoped store cannot address the control namespace, so the read is native.
            let mut values = self.observe(&host, &key, &writer_key).await?.into_iter();
            let assignment = values.next().ok_or("node observation missing")?;
            let lease = values.next().ok_or("lease observation missing")?;
            let writer_lease = values.next().ok_or("writer lease observation missing")?;
            let Some(bytes) = assignment.as_ref() else {
                return Ok(false);
            };
            let assignment_row = Assignment::parse(bytes.expose(&crate::seal::lend()))?;
            if assignment_row.id != self.id
                || assignment_row.epoch != authority.writer_epoch
                || assignment_row.writer != authority.writer
            {
                return Ok(false);
            }
            if self.primary {
                let Some(bytes) = lease.as_ref() else {
                    return Ok(false);
                };
                let row = LeaseRow::parse(bytes.expose(&crate::seal::lend()))?;
                if row.holder != owner.holder || row.expires_ms == 0 {
                    return Ok(false);
                }
            }
            let Some(writer_bytes) = writer_lease.as_ref() else {
                return Ok(false);
            };
            let writer_row = LeaseRow::parse(writer_bytes.expose(&crate::seal::lend()))?;
            // N3 (NODE-IDENTITY-STABLE point 3): every renewal holds the stable identity's claim.
            // A claim another incarnation took while this one could not renew fences this node:
            // two live incarnations of one identity never both renew. A clean stop needs no claim.
            let claim = match (&self.claim, release) {
                (Some((stable, own)), false) => {
                    let claim = claim_key(stable);
                    let held = owner
                        .records
                        .records
                        .get(NODE_SCHEMA, &claim)
                        .await
                        .map_err(error)?;
                    if held
                        .as_ref()
                        .map(|value| value.expose(&crate::seal::lend()))
                        != Some(own)
                    {
                        return Err(crate::diagnostics::coded(
                            &crate::diagnostics::NODE_IDENTITY_FORKED,
                            format_args!(
                                "incarnation node_{:016x} no longer holds node identity {stable}: \
                                 another incarnation claimed it while this one could not renew; \
                                 this node stops as fenced",
                                self.id
                            ),
                        ));
                    }
                    Some((claim, held))
                }
                _ => None,
            };
            // Every renewal and the clean stop advance the restore witness in the same commit, so
            // the witness is never more than one renewal behind the Store it watches.
            let witness = match owner.witness.get() {
                Some(witness) => Some((witness, owner.witness_step(witness).await?)),
                None => None,
            };
            let stopped_ms = if release { owner.now_ms().await? } else { 0 };
            let expires_ms = if release {
                0
            } else {
                owner
                    .now_ms()
                    .await?
                    .checked_add(LEASE_TTL_MS)
                    .ok_or("node lease expiry overflow")?
            };
            let mut predicates = vec![
                predicate(NODE_SCHEMA, host, assignment),
                predicate(NODE_SCHEMA, writer_key.clone(), writer_lease),
            ];
            if let Some((claim, held)) = claim {
                predicates.push(predicate(NODE_SCHEMA, claim, held));
            }
            let mut mutations = Vec::new();
            if self.primary {
                predicates.push(predicate(NODE_SCHEMA, key.clone(), lease));
                mutations.push(put(
                    NODE_SCHEMA,
                    key,
                    LeaseRow {
                        holder: owner.holder,
                        expires_ms,
                    }
                    .bytes(),
                ));
                if release {
                    mutations.push(put(
                        NODE_SCHEMA,
                        stop_key(self.id),
                        stopped_ms.to_be_bytes().to_vec(),
                    ));
                }
            }
            if !release {
                mutations.push(put(
                    NODE_SCHEMA,
                    writer_key,
                    LeaseRow {
                        holder: writer_row.holder,
                        expires_ms,
                    }
                    .bytes(),
                ));
            } else if !self.primary {
                // Keep the shared lease live for other nodes. A secondary has
                // no host lease to release; its assignment is immutable history.
                self.released.store(true, Ordering::SeqCst);
                return Ok(true);
            }
            if let Some((_, (held, next))) = &witness {
                predicates.push(predicate(
                    RESTORE_SCHEMA,
                    restore::mark_key(&next.id),
                    held.clone(),
                ));
                mutations.push(put(
                    RESTORE_SCHEMA,
                    restore::mark_key(&next.id),
                    next.seq.to_be_bytes().to_vec(),
                ));
            }
            if owner.records.decide(predicates, mutations).await? {
                if release {
                    self.released.store(true, Ordering::SeqCst);
                }
                if let Some((witness, (_, next))) = witness {
                    witness.advanced(next).await;
                }
                return Ok(true);
            }
        }
    }
}

impl BootIdentity {
    /// The next restore witness step: the Store's mark, checked to be the one this node last
    /// wrote (the renewal's predicate expects it), and the row one sequence on. A mark that moved under a running node means
    /// the Store was restored or changed beneath it, and the renewal is refused.
    async fn witness_step(
        &self,
        witness: &restore::Witness,
    ) -> Result<(Option<Secret<Vec<u8>>>, restore::WitnessRow), String> {
        let row = witness.row();
        let key = restore::mark_key(&row.id);
        let held = self
            .records
            .records
            .get(RESTORE_SCHEMA, &key)
            .await
            .map_err(error)?;
        if restore::mark_of(held.as_ref())? != Some(row.seq) {
            return Err(format!(
                "the Store's restore witness mark is not the one this node wrote (sequence {}): \
                 the Store was restored or changed beneath a running node",
                row.seq
            ));
        }
        let next = restore::WitnessRow {
            seq: row
                .seq
                .checked_add(1)
                .ok_or("restore witness sequence exhausted")?,
            ..row
        };
        Ok((held, next))
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
#[path = "tests/boot_identity_tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
#[path = "tests/expired_writers_tests.rs"]
mod expired_writers_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
#[path = "tests/fence_settle_tests.rs"]
mod fence_settle_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
#[path = "tests/record_ops_tests.rs"]
mod record_ops_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
#[path = "tests/ported_writer_retirement.rs"]
mod ported_writer_retirement;
