// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Cold adoption of a retired native writer's recovery heads. Each adoption
//! fixes one immutable child descriptor; original selected heads and journal
//! frames remain unchanged.
use super::*;
use crate::governance::recovery::MigratedChildContext;
use crate::governance::{recovery::RecoveryKind, GovState};
use crate::hashing::Sha256;
use crate::off_path::governance::raw_recovery::LedgerEvidence;
use crate::persistence::facade::{LogicalClaim, LogicalId};
use busbar_contract::persistence::{
    Candidate as NativeCandidate, Mutation, PreparedCandidate, CANDIDATE_VERSION,
};

const IMPORTED: NamespaceId = NamespaceId(*b"busbar.recimp1\0\0");
const CHILD_CONTEXT: NamespaceId = NamespaceId(*b"busbar.recctx1\0\0");

pub(super) fn guards_digest(guards: &[Predicate]) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"busbar.recovery.adoption-guards/1\0");
    for guard in guards {
        digest.update(guard.address.namespace);
        digest.update((guard.address.key.len() as u64).to_be_bytes());
        digest.update(&guard.address.key);
        match &guard.expected {
            ExpectedValue::Absent => digest.update([0]),
            ExpectedValue::Exact(value) => {
                digest.update([1]);
                digest.update((value.expose(&crate::seal::lend()).len() as u64).to_be_bytes());
                digest.update(value.expose(&crate::seal::lend()));
            }
        }
    }
    digest.finalize()
}
pub(super) fn copy_guards(guards: &[Predicate]) -> Arc<[Predicate]> {
    guards
        .iter()
        .map(|guard| Predicate {
            address: guard.address.clone(),
            expected: match &guard.expected {
                ExpectedValue::Absent => ExpectedValue::Absent,
                ExpectedValue::Exact(value) => ExpectedValue::Exact(value.clone()),
            },
        })
        .collect()
}

fn imported_address(operation: &[u8; 16]) -> Address {
    Address {
        namespace: IMPORTED.0,
        key: operation.to_vec(),
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChildDescriptor {
    version: u8,
    disposition: [u8; 32],
    context: MigratedChildContext,
}
impl ChildDescriptor {
    fn new(disposition: [u8; 32], created_at_ms: u64) -> Self {
        let mut digest = Sha256::new();
        digest.update(b"busbar.recovery.imported-child-seed/1\0");
        digest.update(disposition);
        Self {
            version: 1,
            disposition,
            context: MigratedChildContext {
                seed: digest.finalize(),
                created_at_ms,
            },
        }
    }
    fn decode(bytes: &Secret<Vec<u8>>, disposition: [u8; 32]) -> Result<Self, RecoveryError> {
        let descriptor: Self =
            json::parse(bytes.expose(&crate::seal::lend())).map_err(|e| invalid_from(&e))?;
        if descriptor != Self::new(disposition, descriptor.context.created_at_ms) {
            return Err(invalid(
                "migrated child descriptor differs from disposition",
            ));
        }
        Ok(descriptor)
    }
}

impl StoreRecovery {
    /// Fix native birth time once before planning any children. An Unknown
    /// retains the original native attempt; the next call retries it before
    /// obtaining another clock observation. Competing processes always read
    /// the winning immutable descriptor rather than retaining their proposal.
    async fn context_for(
        &self,
        provenance: [u8; 32],
        operation: [u8; 16],
        selected_head: &Secret<Vec<u8>>,
        guards: &[Predicate],
    ) -> Result<(ChildDescriptor, Predicate), RecoveryError> {
        let context_address = Address {
            namespace: CHILD_CONTEXT.0,
            key: operation.to_vec(),
        };
        let claim = self
            .store
            .claim_logical(
                LogicalId {
                    namespace: CHILD_CONTEXT.0,
                    operation,
                },
                provenance,
            )
            .map_err(unavailable)?;
        let permit = match claim {
            LogicalClaim::Prepare(permit) => Some(permit),
            LogicalClaim::Retained(id) => {
                applied(WriteResult::Submitted(
                    self.store.retry(id).await.map_err(unavailable)?,
                ))?;
                None
            }
            LogicalClaim::Busy => {
                return Err(unavailable("migrated child descriptor has an active owner"));
            }
        };
        let existing = read(&self.store, vec![context_address.clone()])
            .await?
            .pop()
            .flatten();
        if existing.is_none() {
            let permit = permit.ok_or_else(|| {
                unavailable("migrated child descriptor retry requires reconciliation")
            })?;
            let clock = self
                .store
                .backend()
                .clock(self.store.info().dataset)
                .await
                .map_err(unavailable)?;
            if clock.authority != self.store.info().clock_authority {
                return Err(invalid("migrated child descriptor clock authority differs"));
            }
            let timestamp = clock
                .unix_seconds
                .checked_mul(1000)
                .ok_or_else(|| invalid("migrated child clock overflow"))?;
            let descriptor = ChildDescriptor::new(provenance, timestamp);
            let mut predicates = vec![
                Predicate {
                    address: context_address.clone(),
                    expected: ExpectedValue::Absent,
                },
                Predicate {
                    address: super::address(&operation),
                    expected: ExpectedValue::Exact(selected_head.clone()),
                },
            ];
            predicates.extend(guards.iter().map(|guard| Predicate {
                address: guard.address.clone(),
                expected: match &guard.expected {
                    ExpectedValue::Absent => ExpectedValue::Absent,
                    ExpectedValue::Exact(value) => ExpectedValue::Exact(value.clone()),
                },
            }));
            let candidate = PreparedCandidate::new(NativeCandidate {
                id: self.store.next_id().map_err(unavailable)?,
                codec: CANDIDATE_VERSION,
                predicates,
                mutations: vec![Mutation::Put {
                    address: context_address.clone(),
                    value: Secret::new(json::to_vec(&descriptor).map_err(|e| invalid_from(&e))?),
                }],
                time: None,
                result: Secret::default(),
            })
            .map_err(|_| invalid("invalid migrated child descriptor candidate"))?;
            applied(WriteResult::Submitted(
                permit.submit(candidate).await.map_err(unavailable)?,
            ))?;
        }
        let winner = read(&self.store, vec![context_address.clone()])
            .await?
            .pop()
            .flatten()
            .ok_or_else(|| {
                RecoveryError::Conflict("migrated child descriptor not selected".into())
            })?;
        let descriptor = ChildDescriptor::decode(&winner, provenance)?;
        Ok((
            descriptor,
            Predicate {
                address: context_address,
                expected: ExpectedValue::Exact(winner),
            },
        ))
    }

    pub(super) async fn adopt_pending(&self) -> Result<(), RecoveryError> {
        let retained = self
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .adoptions
            .values()
            .cloned()
            .collect::<Vec<_>>();
        for pending in retained {
            let proof = &pending.proof;
            let resolution = RecoveryResolution {
                operation_id: proof.operation_id,
                body_fingerprint: proof.body_fingerprint,
                expected_revision: proof.foreign_head.revision,
                verdict: if proof.landed {
                    RecoveryVerdict::Landed
                } else {
                    RecoveryVerdict::NotLanded
                },
                sender_quiesced: proof.sender_quiesced,
                backend_quiesced: proof.backend_quiesced,
                actor: proof.actor.clone(),
                reason: proof.reason.clone(),
            };
            self.adopt_at_with(&resolution, &pending.transitions, &pending.guards)
                .await?;
        }
        // Only an unreleased 1.6.0-dev importer wrote these rows. Refuse rather
        // than adopt such an operation natively without its native receipt.
        for (operation, _) in heads(&self.store).await? {
            if read(&self.store, vec![imported_address(&operation)])
                .await?
                .pop()
                .flatten()
                .is_some()
            {
                return Err(RecoveryError::Invalid(
                    "store carries a recovery disposition written by an unreleased 1.6.0-dev \
                     import; upgrade from 1.5.5"
                        .into(),
                ));
            }
        }
        self.adopt_native_foreign().await
    }

    /// Permanently retire the native writer that owns `node`'s journal: its fence guards and the
    /// retired writer identity.
    async fn retire_native_owner(
        &self,
        node: u64,
    ) -> Result<(Vec<Predicate>, [u8; 16]), RecoveryError> {
        use crate::persistence::boot_identity::WriterRetirement;
        loop {
            let mut history = History::observing(&self.store, &self.journal);
            let proof = history.proof(node).await?;
            let (epoch, writer) = proof.owner_identity().ok_or_else(|| {
                unavailable("current recovery journal has no native owner identity")
            })?;
            // An adopter that closes a writer which never retired records it (SHUTDOWN-HANG §5).
            let seen = crate::persistence::boot_identity::UndrainedWriter {
                node: Some(node),
                other_nodes: Vec::new(),
                epoch,
                writer,
                host: None,
                observed_by: crate::persistence::boot_identity::ObservedBy::Adopter,
            };
            match self
                .retirements
                .retire_after(&self.store, epoch, writer, 0, Some(seen))
                .await
                .map_err(unavailable)?
            {
                WriterRetirement::Retired(mut guards) => {
                    if self.retirements.take_closed_open(epoch, writer) {
                        tracing::info!(
                            node,
                            writer = %hex::encode(writer),
                            epoch,
                            "recovery adoption closed a writer that never retired; its shutdown.drain_incomplete record is offered"
                        );
                    }
                    // Re-read after closure: a live writer may have appended or
                    // transferred custody while its lease was still running.
                    let mut closed = History::observing(&self.store, &self.journal);
                    let current = closed.proof(node).await?;
                    if current.owner_identity() != Some((epoch, writer)) {
                        continue;
                    }
                    guards.extend(
                        self.journal
                            .foreign(node)
                            .map_err(unavailable)?
                            .predicates(&current)
                            .map_err(unavailable)?,
                    );
                    closed.finish().await?;
                    return Ok((guards, writer));
                }
                WriterRetirement::Live { retry_at_ms } => {
                    let clock = self
                        .store
                        .backend()
                        .clock(self.store.info().dataset)
                        .await
                        .map_err(unavailable)?;
                    if clock.authority != self.store.info().clock_authority {
                        return Err(invalid("writer retirement clock authority changed"));
                    }
                    let delay = retry_at_ms
                        .saturating_sub(clock.unix_seconds.saturating_mul(1000))
                        .clamp(50, 1000);
                    tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                }
                WriterRetirement::Pending => {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await
                }
            }
        }
    }

    /// RESOLVE-EVIDENCE: publish the operations this pass held: the held set and its gauge.
    fn publish_held(&self, held: BTreeSet<[u8; 16]>) {
        let count = held.len();
        *self.held.lock().unwrap_or_else(|p| p.into_inner()) = held;
        metrics::gauge!(crate::snapshot::RECOVERY_ADOPTION_HELD_OPERATIONS).set(count as f64);
    }

    /// RESOLVE-EVIDENCE: `operation` was handed over to this node: it is no longer held.
    pub(super) fn release_held(&self, operation: [u8; 16]) {
        let mut held = self.held.lock().unwrap_or_else(|p| p.into_inner());
        if held.remove(&operation) {
            metrics::gauge!(crate::snapshot::RECOVERY_ADOPTION_HELD_OPERATIONS)
                .set(held.len() as f64);
        }
    }

    async fn adopt_native_foreign(&self) -> Result<(), RecoveryError> {
        use busbar_contract::records::{dedupe::Dedupe, OpId};
        let mut held = BTreeSet::new();
        for (operation, scanned_tip) in heads(&self.store).await? {
            if scanned_tip.node == self.node {
                continue;
            }
            let preliminary = self.selection(&operation, &scanned_tip).await?;
            if preliminary.selected.state == RecoveryState::Settled {
                continue;
            }
            let (mut guards, writer) = self.retire_native_owner(scanned_tip.node).await?;
            let (tip, raw_head) = head(&self.store, &operation)
                .await?
                .ok_or_else(|| invalid("native recovery selection disappeared"))?;
            if tip.node == self.node {
                continue;
            }
            if tip.node != scanned_tip.node {
                return Err(RecoveryError::Conflict(
                    "native recovery ownership changed during retirement".into(),
                ));
            }
            let selection = self.selection(&operation, &tip).await?;
            let event = &selection.selected;
            let digest = match event.kind {
                RecoveryKind::Usage => {
                    let cells =
                        GovState::legacy_usage_values(event).map_err(|e| invalid_from(&e))?;
                    let cells = cells
                        .iter()
                        .map(|(bucket, window, delta)| (bucket.as_str(), *window, delta.clone()))
                        .collect::<Vec<_>>();
                    *Dedupe::usage(&cells).body()
                }
                RecoveryKind::Metering => *Dedupe::metering(
                    &GovState::legacy_metering_values(event).map_err(|e| invalid_from(&e))?,
                )
                .body(),
                RecoveryKind::Correction => GovState::canonical_correction_receipt_digest(event)
                    .map_err(|e| invalid_from(&e))?,
            };
            let (receipt, receipt_guard) = self
                .store
                .ledger()
                .recovery_receipt(OpId(operation), digest)
                .await
                .map_err(|e| invalid_from(&e))?;
            let known = match event.state {
                RecoveryState::Applied | RecoveryState::VerdictLanded => Some(true),
                RecoveryState::ConditionConflict | RecoveryState::VerdictNotLanded => Some(false),
                RecoveryState::Intent | RecoveryState::LandedUnknown => None,
                RecoveryState::Settled => continue,
            };
            let from_receipt = receipt.map(|result| result == 0);
            if event.kind != RecoveryKind::Correction && receipt == Some(1) {
                return Err(invalid(
                    "raw recovery receipt has an unsupported conditional result",
                ));
            }
            if known
                .zip(from_receipt)
                .is_some_and(|(known, receipt)| known != receipt)
            {
                return Err(invalid(
                    "native selected verdict contradicts its canonical receipt",
                ));
            }
            // The empty proof cells a ledger-decided not_landed rests on: the adoption commits under
            // their absence (RESOLVE-EVIDENCE), and a write that lands first fails it.
            let mut empty_cells = Vec::new();
            let landed = match known.or(from_receipt) {
                Some(landed) => landed,
                // A correction keeps its receipt (removal never retires one): absent, it never
                // applied.
                None if event.kind == RecoveryKind::Correction => false,
                // RESOLVE-EVIDENCE: a removal deletes a usage or metering operation's receipt with
                // no tombstone, so its absence is not evidence. The resolve verb's one ledger rule
                // decides; only a cell the operation writes with no row proves it never applied.
                None => match GovState::raw_ledger_evidence(&self.store, event)
                    .await
                    .map_err(unavailable)?
                {
                    Some(judged) if judged.evidence == LedgerEvidence::NeverApplied => {
                        empty_cells = judged.empty_cells;
                        false
                    }
                    // Its receipt appeared after the read above; that read's guard fails the
                    // adoption and the next replay settles it landed.
                    Some(judged) if judged.evidence == LedgerEvidence::Applied => true,
                    Some(_) | None => {
                        // Held, not adopted: the operation stays selected under its retired owner,
                        // unresolved, in the admin recovery listing, where the resolve verb
                        // decides it under the same ledger rule. Nothing is posted.
                        metrics::counter!(crate::snapshot::RECOVERY_ADOPTION_HELD_TOTAL)
                            .increment(1);
                        tracing::error!(
                            operation = %hex::encode(operation),
                            origin_node = tip.node,
                            origin_writer = %hex::encode(writer),
                            state = ?event.state,
                            "recovery adoption held an operation of a permanently retired writer \
                             and did not post it: its ledger receipt is absent (a removal deletes \
                             it), and every ledger cell it writes already holds a row, so the \
                             ledger cannot tell whether it landed. Resolve it with the admin \
                             recovery verb: landed when its cells hold its effect"
                        );
                        held.insert(operation);
                        continue;
                    }
                },
            };
            guards.push(receipt_guard);
            let by_ledger = !empty_cells.is_empty();
            guards.extend(empty_cells);
            let resolution = RecoveryResolution {
                operation_id: operation,
                body_fingerprint: event.body_fingerprint,
                expected_revision: event.revision,
                verdict: if landed {
                    RecoveryVerdict::Landed
                } else {
                    RecoveryVerdict::NotLanded
                },
                sender_quiesced: true,
                backend_quiesced: true,
                actor: "core cold recovery".into(),
                reason: "native writer permanently retired; canonical operation receipt checked"
                    .into(),
            };
            let mut hash = Sha256::new();
            hash.update(b"busbar.recovery.native-child-custody/1\0");
            hash.update(self.store.info().dataset.0);
            hash.update(selection.initial.fingerprint()?);
            let provenance: [u8; 32] = hash.finalize();
            let lost = |reason: &str| {
                tracing::warn!(
                    operation = %hex::encode(operation),
                    origin_node = tip.node,
                    reason,
                    "recovery adoption of a never-applied operation did not commit: a ledger cell \
                     it read empty, or its receipt, changed before the adoption committed. Nothing \
                     was posted; the next recovery replay judges it again"
                );
            };
            let (descriptor, context_guard) = match self
                .context_for(provenance, operation, &raw_head, &guards)
                .await
            {
                Err(RecoveryError::Conflict(reason)) if by_ledger => {
                    lost(&reason);
                    continue;
                }
                other => other?,
            };
            guards.push(context_guard);
            let transitions = match event.kind {
                RecoveryKind::Correction => {
                    GovState::stage_foreign_correction_verdict(event, &resolution)?
                }
                RecoveryKind::Usage | RecoveryKind::Metering => {
                    GovState::stage_imported_raw_verdict(event, &resolution, &descriptor.context)?
                }
            };
            match self.adopt_at_with(&resolution, &transitions, &guards).await {
                Err(RecoveryError::Conflict(reason)) if by_ledger => lost(&reason),
                other => {
                    other?;
                }
            }
        }
        self.publish_held(held);
        Ok(())
    }
}
