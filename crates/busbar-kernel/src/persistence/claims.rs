// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Core-owned single-use claims. Expiry is checked at native serialization, not
//! against a caller's clock before a queued database command executes.

use crate::hashing::Sha256;
use std::sync::Arc;

use busbar_contract::{
    persistence::{
        Address, Candidate, Decision, ExpectedValue, Failure, Mutation, NamespaceId, Predicate,
        PreparedCandidate, Read, ReadResult, Scan, TimeGuard, CANDIDATE_VERSION,
    },
    Secret,
};

use super::{
    commit::SubmitResult,
    facade::{AccessError, CoreStore, LogicalClaim, LogicalId, PendingId, Submission},
    keys, partition,
};

const OWNER: NamespaceId = NamespaceId(*b"busbar.claims1\0\0");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Corrupt,
    Invalid,
    Contended,
    Access(AccessError),
    Backend(Failure),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Claimed,
    AlreadyClaimed,
    Expired,
    Pending(PendingClaim),
    Reconcile(PendingClaim),
    Busy(PendingClaim),
}

/// The original expiry travels with custody; a retry cannot supply a new deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingClaim {
    id: PendingId,
    expires_at: u64,
}

fn claim_address(owner: &str, kind: &str, token: &str) -> Result<Address, Error> {
    Ok(Address {
        namespace: partition::namespace(OWNER, &[owner.as_bytes(), kind.as_bytes()]).0,
        key: keys::framed(
            b'C',
            &[
                &OWNER.0,
                owner.as_bytes(),
                kind.as_bytes(),
                token.as_bytes(),
            ],
        )
        .map_err(|_| Error::Invalid)?,
    })
}
fn claim_value(expires_at: u64) -> Secret<Vec<u8>> {
    let mut value = vec![1];
    value.extend_from_slice(&expires_at.to_be_bytes());
    Secret::new(value)
}

/// Host-only authority binding. The caller authorizes the owner and claim kind;
/// neither strings nor physical keys are accepted directly from plugin input.
pub(crate) struct Claims<'a> {
    store: &'a CoreStore,
    owner: &'a str,
    kind: &'a str,
}

impl<'a> Claims<'a> {
    pub(crate) fn authorized(store: &'a CoreStore, owner: &'a str, kind: &'a str) -> Self {
        Self { store, owner, kind }
    }

    #[cfg(test)]
    /// Start a fresh maintenance pass at the beginning of this authorized scope.
    /// The owner schedules calls;
    /// this cursor does no background work and is not an authorization decision.
    pub(crate) fn sweep(&self) -> Result<Sweep<'a>, Error> {
        build_sweep(self.store, self.owner, self.kind)
    }

    fn address(&self, token: &str) -> Result<Address, Error> {
        claim_address(self.owner, self.kind, token)
    }

    /// The existing expiry boundary is inclusive: expiry == native now is live.
    /// A lapsed claim may be replaced, but only while both old and new temporal
    /// conditions still hold in the same transaction as the replacement.
    ///
    /// For a claim whose effect lives in the Store with it (an idempotency row, a counter slot): a
    /// restore rewinds the claim and its effect together. A claim that guards something outside the
    /// Store (a credential's single use) is [`Self::redeem_since`].
    pub(crate) async fn redeem(&self, token: &str, expires_at: u64) -> Result<Outcome, Error> {
        self.redeem_as(token, expires_at, &[]).await
    }

    /// [`Self::redeem`] for a SINGLE-USE claim guarding something outside the Store. `issued_at`
    /// (store seconds) is the earliest instant an earlier spend of the token could still bind this
    /// one: a token's issue time, or `now - window` for a claim that stands for a window from its
    /// use. After a detected Store restore (#331) a claim binding back to before the restore was
    /// detected may have been spent in the window the restore lost, so it is answered as
    /// [`Outcome::AlreadyClaimed`] and nothing is written.
    pub(crate) async fn redeem_since(
        &self,
        token: &str,
        issued_at: u64,
        expires_at: u64,
    ) -> Result<Outcome, Error> {
        self.redeem_as_since(token, issued_at, expires_at, &[])
            .await
    }

    /// [`Self::redeem_since`] as one distinct attempt (see [`Self::redeem_as`]).
    pub(crate) async fn redeem_as_since(
        &self,
        token: &str,
        issued_at: u64,
        expires_at: u64,
        attempt: &[u8],
    ) -> Result<Outcome, Error> {
        if self.store.restore_may_have_spent(issued_at) {
            return Ok(Outcome::AlreadyClaimed);
        }
        self.redeem_as(token, expires_at, attempt).await
    }

    /// [`Self::redeem`] as ONE DISTINCT ATTEMPT: `attempt` (random per caller) joins the logical
    /// identity, so two concurrent callers claiming the same token with the same expiry are two
    /// attempts — one wins, the other sees it claimed — instead of one rediscovering the other's
    /// custody and both believing they won. An empty `attempt` is exactly [`Self::redeem`].
    pub(crate) async fn redeem_as(
        &self,
        token: &str,
        expires_at: u64,
        attempt: &[u8],
    ) -> Result<Outcome, Error> {
        let at = self.address(token)?;
        let mut hash = Sha256::new();
        hash.update(b"busbar.claim-attempt.v1");
        for part in [
            self.owner.as_bytes(),
            self.kind.as_bytes(),
            token.as_bytes(),
        ] {
            hash.update((part.len() as u64).to_be_bytes());
            hash.update(part);
        }
        hash.update(expires_at.to_be_bytes());
        if !attempt.is_empty() {
            hash.update((attempt.len() as u64).to_be_bytes());
            hash.update(attempt);
        }
        let digest: [u8; 32] = hash.finalize();
        let operation = digest[..16].try_into().map_err(|_| Error::Invalid)?;
        for _ in 0..=self.store.limits().conflict_retries {
            // Bind planning to the logical claim before any native crossing. A
            // cancelled submit is rediscovered by the same owner/kind/token/expiry.
            let permit = match self
                .store
                .claim_logical(
                    LogicalId {
                        namespace: OWNER.0,
                        operation,
                    },
                    digest,
                )
                .map_err(Error::Access)?
            {
                LogicalClaim::Prepare(permit) => permit,
                LogicalClaim::Retained(id) => {
                    return self.retry(PendingClaim { id, expires_at }).await
                }
                LogicalClaim::Busy => return Err(Error::Contended),
            };
            let time = TimeGuard {
                not_before: None,
                before: expires_at.checked_add(1),
            };
            let observed = self
                .store
                .backend()
                .read(Arc::new(Read {
                    dataset: self.store.info().dataset,
                    addresses: vec![at.clone()],
                    time: Some(time),
                }))
                .await
                .map_err(Error::Backend)?;
            let (observed_at, mut values) = match observed {
                ReadResult::Values {
                    observed_at,
                    values,
                } => (observed_at, values),
                ReadResult::TimeGuardFailed { observed_at } => {
                    if observed_at.authority != self.store.info().clock_authority
                        || time.permits(observed_at.unix_seconds)
                    {
                        return Err(Error::Corrupt);
                    }
                    return Ok(Outcome::Expired);
                }
            };
            if observed_at.authority != self.store.info().clock_authority
                || !time.permits(observed_at.unix_seconds)
                || values.len() != 1
            {
                return Err(Error::Corrupt);
            }
            let previous = values.pop().ok_or(Error::Corrupt)?;
            let lower = if let Some(value) = &previous {
                let bytes = value.expose(&crate::seal::lend());
                if bytes.len() != 9 || bytes[0] != 1 {
                    return Err(Error::Corrupt);
                }
                let expiry = u64::from_be_bytes(bytes[1..].try_into().map_err(|_| Error::Corrupt)?);
                if expiry >= observed_at.unix_seconds {
                    return Ok(Outcome::AlreadyClaimed);
                }
                Some(expiry.checked_add(1).ok_or(Error::Corrupt)?)
            } else {
                None
            };
            let candidate = PreparedCandidate::new(Candidate {
                id: self.store.next_id().map_err(Error::Access)?,
                codec: CANDIDATE_VERSION,
                predicates: vec![Predicate {
                    address: at.clone(),
                    expected: previous.map_or(ExpectedValue::Absent, ExpectedValue::Exact),
                }],
                mutations: vec![Mutation::Put {
                    address: at.clone(),
                    value: claim_value(expires_at),
                }],
                time: Some(TimeGuard {
                    not_before: lower,
                    ..time
                }),
                result: Secret::new(vec![1]),
            })
            .map_err(|_| Error::Invalid)?;
            if let Some(outcome) = outcome(
                permit.submit(candidate).await.map_err(Error::Access)?,
                expires_at,
            )? {
                return Ok(outcome);
            }
        }
        Err(Error::Contended)
    }

    /// Give a held claim back: delete it if it is still the value this scope wrote and still
    /// live at the native clock. `Ok(true)` when it was deleted, `Ok(false)` when there was nothing
    /// live to release (never held, lapsed, or already released). The delete carries an exact
    /// predicate, so a concurrent re-claim of a lapsed slot is never released by mistake.
    pub(crate) async fn release(&self, token: &str) -> Result<bool, Error> {
        let at = self.address(token)?;
        let mut nonce = [0u8; 16];
        busbar_contract::crypto::fill(&mut nonce).map_err(|_| Error::Invalid)?;
        let mut hash = Sha256::new();
        hash.update(b"busbar.claim-release.v1");
        for part in [
            self.owner.as_bytes(),
            self.kind.as_bytes(),
            token.as_bytes(),
            &nonce[..],
        ] {
            hash.update((part.len() as u64).to_be_bytes());
            hash.update(part);
        }
        let digest: [u8; 32] = hash.finalize();
        let operation = digest[..16].try_into().map_err(|_| Error::Invalid)?;
        for _ in 0..=self.store.limits().conflict_retries {
            let permit = match self
                .store
                .claim_logical(
                    LogicalId {
                        namespace: OWNER.0,
                        operation,
                    },
                    digest,
                )
                .map_err(Error::Access)?
            {
                LogicalClaim::Prepare(permit) => permit,
                LogicalClaim::Retained(_) | LogicalClaim::Busy => return Err(Error::Contended),
            };
            let observed = self
                .store
                .backend()
                .read(Arc::new(Read {
                    dataset: self.store.info().dataset,
                    addresses: vec![at.clone()],
                    time: None,
                }))
                .await
                .map_err(Error::Backend)?;
            let ReadResult::Values {
                observed_at,
                mut values,
            } = observed
            else {
                return Err(Error::Corrupt);
            };
            if observed_at.authority != self.store.info().clock_authority || values.len() != 1 {
                return Err(Error::Corrupt);
            }
            let Some(value) = values.pop().ok_or(Error::Corrupt)? else {
                return Ok(false);
            };
            let bytes = value.expose(&crate::seal::lend());
            if bytes.len() != 9 || bytes[0] != 1 {
                return Err(Error::Corrupt);
            }
            let expiry = u64::from_be_bytes(bytes[1..].try_into().map_err(|_| Error::Corrupt)?);
            if expiry < observed_at.unix_seconds {
                return Ok(false);
            }
            let candidate = PreparedCandidate::new(Candidate {
                id: self.store.next_id().map_err(Error::Access)?,
                codec: CANDIDATE_VERSION,
                predicates: vec![Predicate {
                    address: at.clone(),
                    expected: ExpectedValue::Exact(value),
                }],
                mutations: vec![Mutation::Delete(at.clone())],
                time: Some(TimeGuard {
                    not_before: Some(observed_at.unix_seconds),
                    before: None,
                }),
                result: Secret::new(vec![1]),
            })
            .map_err(|_| Error::Invalid)?;
            let submission = permit.submit(candidate).await.map_err(Error::Access)?;
            match submission.result {
                SubmitResult::Decided(decision) => match decision.as_ref() {
                    Decision::Applied(_) => return Ok(true),
                    Decision::ConditionConflict => continue,
                    Decision::TimeGuardFailed { .. } => return Ok(false),
                    Decision::Fenced | Decision::Stale | Decision::OpIdConflict => {
                        return Err(Error::Contended)
                    }
                },
                SubmitResult::NoEffect(failure) => return Err(Error::Backend(failure)),
                SubmitResult::Uncertain | SubmitResult::Reconcile | SubmitResult::Busy => {
                    return Err(Error::Contended)
                }
            }
        }
        Err(Error::Contended)
    }

    /// Resolves only the original attempt. A failed guard after an earlier unknown
    /// is reconciliation, not proof that the token was never consumed.
    pub(crate) async fn retry(&self, claim: PendingClaim) -> Result<Outcome, Error> {
        outcome(
            self.store.retry(claim.id).await.map_err(Error::Access)?,
            claim.expires_at,
        )?
        .ok_or(Error::Contended)
    }
}

const CLAIM_SWEEP_MAX_REST: std::time::Duration =
    std::time::Duration::from_secs(crate::config::limits::DEFAULT_CLAIM_SWEEP_MAX_REST_SECS);
const _: () = assert!(
    crate::config::limits::DEFAULT_CLAIM_SWEEP_MAX_REST_SECS >= 1
        && crate::config::limits::DEFAULT_CLAIM_SWEEP_MAX_REST_SECS <= 3600,
    "claim sweep rest must stay within [1 s, 1 h]"
);

#[cfg(test)]
/// One pass uses advancing keys, not a pinned scan generation: deleting a page
/// itself changes membership. Inserts behind the cursor belong to the next pass.
/// Live rows cannot repeatedly hide expired rows farther along the key range.
pub struct Sweep<'a> {
    store: &'a CoreStore,
    state: SweepState,
}

pub(super) struct SweepState {
    namespace: NamespaceId,
    prefix: Vec<u8>,
    after: Option<Vec<u8>>,
    complete: bool,
    pending: Option<SweepPage>,
    /// Smallest surviving expiry seen this pass, with the store time (unix
    /// seconds) of the coherent read that observed it.
    min_live: Option<(u64, u64)>,
    /// Local monotonic scheduling hint: the scope is not scanned before this.
    /// The store clock stays the only expiry authority.
    rest_until: Option<tokio::time::Instant>,
}
impl SweepState {
    fn new(owner: &str, kind: &str) -> Result<Self, Error> {
        Ok(Self {
            namespace: partition::namespace(OWNER, &[owner.as_bytes(), kind.as_bytes()]),
            prefix: keys::framed(b'C', &[&OWNER.0, owner.as_bytes(), kind.as_bytes()])
                .map_err(|_| Error::Invalid)?,
            after: None,
            complete: false,
            pending: None,
            min_live: None,
            rest_until: None,
        })
    }

    /// The fresh state for the next pass, resting until the earliest surviving
    /// expiry (as a duration of store seconds) or the maximum rest.
    fn rested(&self, owner: &str, kind: &str) -> Result<Self, Error> {
        let max = CLAIM_SWEEP_MAX_REST;
        let rest = self.min_live.map_or(max, |(expiry, observed)| {
            std::time::Duration::from_secs(expiry.saturating_sub(observed).saturating_add(1))
                .min(max)
        });
        let mut next = Self::new(owner, kind)?;
        next.rest_until = Some(tokio::time::Instant::now() + rest);
        Ok(next)
    }

    fn due(&self, now: tokio::time::Instant) -> bool {
        self.rest_until.is_none_or(|until| until <= now)
    }
}

#[cfg(test)]
fn build_sweep<'a>(store: &'a CoreStore, owner: &str, kind: &str) -> Result<Sweep<'a>, Error> {
    Ok(Sweep {
        store,
        state: SweepState::new(owner, kind)?,
    })
}

struct SweepPage {
    candidate: PreparedCandidate,
    registered: bool,
    next: Option<Vec<u8>>,
    scanned: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SweepOutcome {
    Page {
        scanned: usize,
        deleted: usize,
        complete: bool,
    },
    Complete,
    /// The page changed concurrently; it will be reconsidered on the next pass.
    Contended,
    ClockRewound,
    Pending(PendingId),
    Reconcile(PendingId),
    Busy(PendingId),
}

#[cfg(test)]
impl Sweep<'_> {
    /// Advance one bounded page while retaining original pending custody.
    pub async fn advance(&mut self) -> Result<SweepOutcome, Error> {
        self.state.advance(self.store).await
    }
}

impl SweepState {
    /// At most one bounded SCAN, one coherent READ and one COMMIT per call.
    /// An unresolved page is retained before the crossing (including cancellation)
    /// and subsequent calls submit only its exact original candidate.
    async fn advance(&mut self, store: &CoreStore) -> Result<SweepOutcome, Error> {
        if self.complete {
            return Ok(SweepOutcome::Complete);
        }
        if self.pending.is_none() {
            let limits = store.limits();
            let page = store
                .backend()
                .scan(Arc::new(Scan {
                    dataset: store.info().dataset,
                    namespace: self.namespace,
                    prefix: self.prefix.clone(),
                    after: self.after.clone(),
                    generation: None,
                    // Discovery only: the subsequent coherent read and exact
                    // delete predicates establish authority, not scan membership.
                    allow_change: true,
                    max_items: limits.scan_items,
                    max_bytes: limits.scan_bytes,
                }))
                .await
                .map_err(Error::Backend)?;
            if page.rows.len() > limits.scan_items {
                return Err(Error::Corrupt);
            }
            let mut previous = self.after.as_ref();
            let mut bytes = 0usize;
            for (address, value) in &page.rows {
                bytes = bytes
                    .checked_add(address.key.len())
                    .and_then(|n| n.checked_add(value.expose(&crate::seal::lend()).len()))
                    .ok_or(Error::Corrupt)?;
                if bytes > limits.scan_bytes {
                    return Err(Error::Corrupt);
                }
                if address.namespace != self.namespace.0
                    || !address.key.starts_with(&self.prefix)
                    || previous.is_some_and(|previous| previous >= &address.key)
                    || keys::components(&address.key, b'C')
                        .map_err(|_| Error::Corrupt)?
                        .len()
                        != 4
                {
                    return Err(Error::Corrupt);
                }
                previous = Some(&address.key);
            }
            if page
                .next
                .as_ref()
                .is_some_and(|next| page.rows.last().map(|(address, _)| &address.key) != Some(next))
            {
                return Err(Error::Corrupt);
            }
            let scanned = page.rows.len();
            if scanned == 0 {
                self.complete = true;
                return Ok(SweepOutcome::Complete);
            }
            // SCAN has no time observation. Re-read this bounded address group
            // so expiry and current values share the native serialization clock.
            let addresses: Vec<_> = page.rows.into_iter().map(|(address, _)| address).collect();
            let read = store
                .backend()
                .read(Arc::new(Read {
                    dataset: store.info().dataset,
                    addresses: addresses.clone(),
                    time: None,
                }))
                .await
                .map_err(Error::Backend)?;
            let ReadResult::Values {
                observed_at,
                values,
            } = read
            else {
                return Err(Error::Corrupt);
            };
            if observed_at.authority != store.info().clock_authority || values.len() != scanned {
                return Err(Error::Corrupt);
            }
            let mut predicates = Vec::new();
            let mut mutations = Vec::new();
            for (address, value) in addresses.into_iter().zip(values) {
                let Some(value) = value else { continue };
                let encoded = value.expose(&crate::seal::lend());
                if encoded.len() != 9 || encoded[0] != 1 {
                    return Err(Error::Corrupt);
                }
                let expiry =
                    u64::from_be_bytes(encoded[1..].try_into().map_err(|_| Error::Corrupt)?);
                if expiry < observed_at.unix_seconds {
                    predicates.push(Predicate {
                        address: address.clone(),
                        expected: ExpectedValue::Exact(value),
                    });
                    mutations.push(Mutation::Delete(address));
                } else if self.min_live.is_none_or(|(held, held_at)| {
                    expiry.saturating_sub(observed_at.unix_seconds) < held.saturating_sub(held_at)
                }) {
                    self.min_live = Some((expiry, observed_at.unix_seconds));
                }
            }
            if mutations.is_empty() {
                self.complete = page.next.is_none();
                self.after = page.next;
                return Ok(SweepOutcome::Page {
                    scanned,
                    deleted: 0,
                    complete: self.complete,
                });
            }
            self.pending = Some(SweepPage {
                candidate: PreparedCandidate::new(Candidate {
                    id: store.next_id().map_err(Error::Access)?,
                    codec: CANDIDATE_VERSION,
                    predicates,
                    mutations,
                    // Every selected expiry is strictly less than this native
                    // observation. Refuse any rewind before deleting live bytes.
                    time: Some(TimeGuard {
                        not_before: Some(observed_at.unix_seconds),
                        before: None,
                    }),
                    result: Secret::new(vec![1]),
                })
                .map_err(|_| Error::Invalid)?,
                next: page.next,
                scanned,
                registered: false,
            });
        }
        let pending = self.pending.as_mut().ok_or(Error::Corrupt)?;
        let submission = if pending.registered {
            store
                .retry(PendingId(pending.candidate.candidate().id.operation))
                .await
                .map_err(Error::Access)?
        } else {
            // Registration is synchronous before submit's first native await.
            // Set custody first so a cancelled waiter resumes through retry,
            // which remains available after shutdown closes new admission.
            pending.registered = true;
            match store.submit(pending.candidate.clone()).await {
                Ok(submission) => submission,
                Err(error) => {
                    if matches!(error, AccessError::Closed | AccessError::Authority) {
                        // Registration refused before a crossing. A promoted
                        // execution epoch cannot admit this old preparation;
                        // reconsider the page under current authority next tick.
                        self.pending = None;
                    } else if error == AccessError::Overloaded {
                        pending.registered = false;
                    }
                    return Err(Error::Access(error));
                }
            }
        };
        match submission.result {
            SubmitResult::Uncertain => Ok(SweepOutcome::Pending(submission.id)),
            SubmitResult::Reconcile => Ok(SweepOutcome::Reconcile(submission.id)),
            SubmitResult::Busy => Ok(SweepOutcome::Busy(submission.id)),
            SubmitResult::NoEffect(failure) => {
                self.pending = None;
                Err(Error::Backend(failure))
            }
            SubmitResult::Decided(decision) => {
                let pending = self.pending.take().ok_or(Error::Corrupt)?;
                match decision.as_ref() {
                    Decision::Applied(_) | Decision::ConditionConflict => {
                        self.complete = pending.next.is_none();
                        self.after = pending.next;
                        if matches!(decision.as_ref(), Decision::ConditionConflict) {
                            Ok(SweepOutcome::Contended)
                        } else {
                            Ok(SweepOutcome::Page {
                                scanned: pending.scanned,
                                deleted: pending.candidate.candidate().mutations.len(),
                                complete: self.complete,
                            })
                        }
                    }
                    Decision::TimeGuardFailed { .. } => Ok(SweepOutcome::ClockRewound),
                    Decision::Fenced | Decision::Stale => {
                        self.pending = Some(pending);
                        Ok(SweepOutcome::Reconcile(submission.id))
                    }
                    Decision::OpIdConflict => Err(Error::Access(AccessError::OperationConflict)),
                }
            }
        }
    }
}

#[derive(Default)]
pub(super) struct Maintenance {
    scopes: std::collections::HashSet<(String, String)>,
    queue: std::collections::VecDeque<((String, String), SweepState)>,
}

struct MaintenancePass<'a> {
    store: &'a CoreStore,
    scope: (String, String),
    state: Option<SweepState>,
}
impl Drop for MaintenancePass<'_> {
    fn drop(&mut self) {
        if let Some(state) = self.state.take() {
            self.store
                .claim_maintenance
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .queue
                .push_back((self.scope.clone(), state));
        }
    }
}
impl CoreStore {
    /// Register a trusted claim namespace for shared bounded maintenance. This
    /// declares ownership only; it performs no native call or background work.
    pub fn register_claim_scope(&self, owner: &str, kind: &str) -> Result<(), Error> {
        let mut maintenance = self
            .claim_maintenance
            .lock()
            .map_err(|_| Error::Access(AccessError::Corrupt))?;
        let scope = (owner.to_string(), kind.to_string());
        if maintenance.scopes.contains(&scope) {
            return Ok(());
        }
        let state = SweepState::new(owner, kind)?;
        maintenance.scopes.insert(scope.clone());
        maintenance.queue.push_back((scope, state));
        Ok(())
    }
    /// Advance one registered scope in round-robin order. The same state machine
    /// backs explicit owned cursors; no CoreStore Arc is retained by its registry.
    /// Cancellation returns the original cursor and pending candidate to custody.
    pub async fn sweep_claim_scope(&self) -> Result<Option<SweepOutcome>, Error> {
        let selected = {
            let mut maintenance = self
                .claim_maintenance
                .lock()
                .map_err(|_| Error::Access(AccessError::Corrupt))?;
            let now = tokio::time::Instant::now();
            // A resting scope costs no store call; the first due scope runs.
            maintenance
                .queue
                .iter()
                .position(|(_, state)| state.due(now))
                .and_then(|due| maintenance.queue.remove(due))
        };
        let Some((scope, state)) = selected else {
            return Ok(None);
        };
        let mut pass = MaintenancePass {
            store: self,
            scope,
            state: Some(state),
        };
        let result = pass
            .state
            .as_mut()
            .ok_or(Error::Corrupt)?
            .advance(self)
            .await?;
        if matches!(
            result,
            SweepOutcome::Complete | SweepOutcome::Page { complete: true, .. }
        ) {
            let next = pass
                .state
                .as_ref()
                .ok_or(Error::Corrupt)?
                .rested(&pass.scope.0, &pass.scope.1)?;
            pass.state = Some(next);
        }
        Ok(Some(result))
    }
}

fn outcome(submission: Submission, expires_at: u64) -> Result<Option<Outcome>, Error> {
    let claim = PendingClaim {
        id: submission.id,
        expires_at,
    };
    Ok(Some(match submission.result {
        SubmitResult::Decided(decision) => match decision.as_ref() {
            Decision::Applied(_) => Outcome::Claimed,
            Decision::ConditionConflict => return Ok(None),
            Decision::TimeGuardFailed { observed_at } => {
                if observed_at.unix_seconds > expires_at {
                    Outcome::Expired
                } else {
                    Outcome::AlreadyClaimed
                }
            }
            Decision::Fenced | Decision::Stale => Outcome::Reconcile(claim),
            Decision::OpIdConflict => return Err(Error::Access(AccessError::OperationConflict)),
        },
        SubmitResult::NoEffect(failure) => return Err(Error::Backend(failure)),
        SubmitResult::Uncertain => Outcome::Pending(claim),
        SubmitResult::Reconcile => Outcome::Reconcile(claim),
        SubmitResult::Busy => Outcome::Busy(claim),
    }))
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
#[path = "claims_tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
mod limit_bounds {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn default_claim_sweep_max_rest_secs_holds_at_its_boundary() {
        assert_eq!(crate::config::limits::DEFAULT_CLAIM_SWEEP_MAX_REST_SECS, 60);
        assert_eq!(CLAIM_SWEEP_MAX_REST, std::time::Duration::from_secs(60));
        let start = tokio::time::Instant::now();
        let secs = std::time::Duration::from_secs;

        // A complete pass that saw no live claim rests exactly the maximum.
        let idle = SweepState::new("owner", "kind")
            .expect("a scope")
            .rested("owner", "kind")
            .expect("rests");
        assert_eq!(idle.rest_until, Some(start + secs(60)));
        assert!(!idle.due(start + secs(59)), "not due before 60 s");
        assert!(idle.due(start + secs(60)), "due at 60 s");

        // A live claim lapsing far later is not waited for past the maximum.
        let mut far = SweepState::new("owner", "kind").expect("a scope");
        far.min_live = Some((1_000_000 + 3_600, 1_000_000));
        let far = far.rested("owner", "kind").expect("rests");
        assert_eq!(far.rest_until, Some(start + secs(60)));

        // One lapsing sooner sets a shorter rest: 58 s to its expiry plus one is 59 s, under the cap.
        let mut near = SweepState::new("owner", "kind").expect("a scope");
        near.min_live = Some((1_000_000 + 58, 1_000_000));
        let near = near.rested("owner", "kind").expect("rests");
        assert_eq!(near.rest_until, Some(start + secs(59)));
        // 59 s to its expiry plus one is exactly the cap; 60 s plus one is held to it.
        let mut at = SweepState::new("owner", "kind").expect("a scope");
        at.min_live = Some((1_000_000 + 59, 1_000_000));
        assert_eq!(
            at.rested("owner", "kind").expect("rests").rest_until,
            Some(start + secs(60))
        );
        let mut over = SweepState::new("owner", "kind").expect("a scope");
        over.min_live = Some((1_000_000 + 60, 1_000_000));
        assert_eq!(
            over.rested("owner", "kind").expect("rests").rest_until,
            Some(start + secs(60))
        );
    }
}
