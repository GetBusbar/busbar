// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Trusted kernel recovery-owner hooks. These do not interpret accounting
//! events, ancestry, adoption attestations, or business recovery verdicts.

use super::*;
use busbar_contract::persistence::control;
use busbar_kernel_wal::{Entry, QuarantineNote, RecordClass};

pub(crate) struct Selection {
    pub(crate) operation_id: [u8; 16],
    pub(crate) address: Address,
    pub(crate) expected: ExpectedValue,
    pub(crate) value: Secret<Vec<u8>>,
}

/// One row of a multi-row change (SHUTDOWN-HANG F3.1): the originals of this node it names and
/// its own CAS. `value` puts the row; `None` deletes it.
pub(crate) struct RowChange<'a> {
    pub(crate) records: &'a [Record],
    pub(crate) address: Address,
    pub(crate) expected: ExpectedValue,
    pub(crate) value: Option<Secret<Vec<u8>>>,
}

fn same_expected(expected: &ExpectedValue) -> ExpectedValue {
    match expected {
        ExpectedValue::Absent => ExpectedValue::Absent,
        ExpectedValue::Exact(value) => ExpectedValue::Exact(value.clone()),
    }
}

impl<'a> StoreJournal<'a> {
    /// Historical verifier with constant retained state. A gap searches original
    /// frames for its existing quarantine authority; later ChainBreak records
    /// remain usable without buffering the whole history. Only finish grants a
    /// complete proof. No historical hash or sequence is reconstructed.
    pub(super) async fn historical_replay(&self) -> Result<Replay<'_, 'a>> {
        let mut replay = self.replay().await?;
        replay.historical = true;
        Ok(replay)
    }

    /// The historical verifier continued from `base`, a completed proof of this
    /// node: only the originals after it up to the currently selected head are
    /// read, under the same rules, and its seal is extended. The first must
    /// link to `base`'s head, so a forked or rewritten journal fails; a changed
    /// dataset or owner, or a selected head before `base`, refuses before any
    /// original is read. An empty unclaimed `base` is a whole replay.
    pub(super) async fn historical_replay_after(
        &self,
        base: &VerifiedHead,
    ) -> Result<Replay<'_, 'a>> {
        let mut replay = self.historical_replay().await?;
        if base.owner.is_none() && base.head == Head::default() {
            return Ok(replay);
        }
        if base.dataset != replay.target.dataset
            || base.node != self.node
            || base.owner.is_none()
            || base.owner != replay.target.owner
            || base.head.count > replay.target.head.count
        {
            return Err(Error::Authority);
        }
        // A replay base newer than `base` (an Ephemeral cut, SEALING-FIX §3.9) is written only by
        // this journal's owner, trusted as `H@0` is: continue from it, never from cut rows.
        if base.head.count > replay.floor {
            replay.observed = base.head;
            replay.records_seal = base.records_seal;
        }
        Ok(replay)
    }

    /// Prove the selected-head proof `current` extends the completed proof
    /// `prior` of this node by reading only the originals after `prior`: each
    /// must link to the one before, and together they must reproduce
    /// `current`'s head and original-byte seal exactly. A forked, rewritten or
    /// damaged original after `prior` fails. Custody and admission of
    /// `current` remain the caller's check.
    pub(super) async fn confirm_extends(
        &self,
        prior: &VerifiedHead,
        current: &VerifiedHead,
    ) -> Result<()> {
        if prior.dataset != current.dataset
            || prior.node != self.node
            || current.node != self.node
            || prior.head.count > current.head.count
        {
            return Err(Error::Authority);
        }
        let (mut from, mut seal) = (prior.head, prior.records_seal);
        let mut restarts = 0u32;
        loop {
            let replay = Replay {
                journal: self,
                target: VerifiedHead {
                    dataset: current.dataset,
                    node: current.node,
                    head: current.head,
                    selected: current.selected.clone(),
                    owner: current.owner.clone(),
                    records_seal: current.records_seal,
                },
                observed: from,
                failed: false,
                // The live owner appends contiguous originals only.
                historical: false,
                records_seal: seal,
                ahead: Default::default(),
                floor: from.count,
                kept: Vec::new(),
                base_tail: None,
            };
            match replay.read_through().await {
                Ok(proof) if proof.records_seal == current.records_seal => return Ok(()),
                Ok(_) => return Err(Error::Corrupt),
                // A cut moved the base past `from` while the tail was read (SEALING-FIX §3.9): the
                // base is written only by this owner and trusted as `H@0` is, so the tail is
                // re-read from it.
                Err(Error::Rebased) if restarts < super::base::WALK_RESTART_LIMIT => {
                    restarts += 1;
                    super::base::count_walk_restart();
                    let base = self.base().await?.ok_or(Error::Corrupt)?;
                    if base.head.count > current.head.count {
                        return Err(Error::Corrupt);
                    }
                    (from, seal) = (base.head, base.records_seal);
                }
                Err(Error::Rebased) => return Err(Error::Busy),
                Err(error) => return Err(error),
            }
        }
    }

    pub(super) fn selected_predicates(&self, proof: &VerifiedHead) -> Result<Vec<Predicate>> {
        Ok(vec![
            self.selected_head_predicate(proof)?,
            Predicate {
                address: self.address(b'O', 0),
                expected: proof.owner.as_ref().map_or(ExpectedValue::Absent, |value| {
                    ExpectedValue::Exact(value.clone())
                }),
            },
        ])
    }

    pub(super) fn owned_predicates(&self, proof: &VerifiedHead) -> Result<Vec<Predicate>> {
        let owner = owner_bytes(self.store.authority()?);
        let empty_unclaimed =
            proof.owner.is_none() && proof.selected.is_none() && proof.head == Head::default();
        if !empty_unclaimed && proof.owner.as_ref() != Some(&owner) {
            return Err(Error::Authority);
        }
        self.selected_predicates(proof)
    }

    #[cfg(test)]
    /// Recheck a read-only complete prefix proof without granting append or
    /// replay ownership. A later append changes H and requires a fresh proof.
    pub(super) async fn confirm_selected(&self, proof: &VerifiedHead) -> Result<()> {
        let predicates = self.selected_predicates(proof)?;
        let values = self
            .read(
                predicates
                    .iter()
                    .map(|predicate| predicate.address.clone())
                    .collect(),
            )
            .await?;
        if predicates
            .iter()
            .zip(values)
            .any(|(predicate, value)| !matches_value(&predicate.expected, &value))
        {
            return Err(Error::Authority);
        }
        Ok(())
    }

    /// Read-only owned confirmation requires native live execution admission;
    /// equality to a cached local writer identity cannot prove that an old
    /// dataset epoch is still open after a cold cutover.
    pub(super) async fn confirm_owned(&self, proof: &VerifiedHead) -> Result<()> {
        self.confirm_owned_with(proof, &[]).await
    }

    /// Include the recovery owner's selected row or scan-generation guards in
    /// the same authoritative observation as journal custody and admission.
    pub(super) async fn confirm_owned_with(
        &self,
        proof: &VerifiedHead,
        extra: &[Predicate],
    ) -> Result<()> {
        let (predicates, values) = self.owned_read(proof, extra).await?;
        if predicates
            .iter()
            .zip(values)
            .any(|(predicate, value)| !matches_value(&predicate.expected, &value))
        {
            return Err(Error::Authority);
        }
        Ok(())
    }

    /// `confirm_owned_with`'s one authoritative read, except that the selected head `H` is
    /// returned as observed instead of compared: O, admission and every `extra` must match, and
    /// the caller accepts `H` only if it is a head it knows (SHUTDOWN-HANG F1 `confirm_with`).
    pub(super) async fn observe_owned_with(
        &self,
        proof: &VerifiedHead,
        extra: &[Predicate],
    ) -> Result<Option<Secret<Vec<u8>>>> {
        let (predicates, values) = self.owned_read(proof, extra).await?;
        let mut values = values.into_iter();
        // `owned_predicates` puts the selected head first.
        let observed = values.next().ok_or(Error::Corrupt)?;
        if predicates
            .iter()
            .skip(1)
            .zip(values)
            .any(|(predicate, value)| !matches_value(&predicate.expected, &value))
        {
            return Err(Error::Authority);
        }
        Ok(observed)
    }

    /// Whether `observed` is the selected head `proof` names: `selected_head_predicate`'s expected
    /// value (absent when `proof` selects nothing) compared in place, never built.
    pub(super) fn names_head(
        &self,
        proof: &VerifiedHead,
        observed: &Option<Secret<Vec<u8>>>,
    ) -> Result<bool> {
        self.names_proof(proof)?;
        Ok(observed.as_ref() == proof.selected.as_ref())
    }

    /// The check `selected_head_predicate` makes before it builds its predicate (the proof is of
    /// this dataset and this node), without building it: a caller that needs only the check
    /// allocates nothing (XRAY2 DEC).
    pub(super) fn names_proof(&self, proof: &VerifiedHead) -> Result<()> {
        if proof.dataset != self.store.info().dataset || proof.node != self.node {
            return Err(Error::Authority);
        }
        Ok(())
    }

    /// One read of `proof`'s owned predicates, `extra`, the dataset root and this writer's control
    /// row; root and admission are checked here, the predicates' values are returned in order.
    async fn owned_read(
        &self,
        proof: &VerifiedHead,
        extra: &[Predicate],
    ) -> Result<(Vec<Predicate>, Vec<Option<Secret<Vec<u8>>>>)> {
        let mut predicates = self.owned_predicates(proof)?;
        predicates
            .try_reserve_exact(extra.len())
            .map_err(|_| Error::Budget)?;
        predicates.extend(extra.iter().map(|predicate| Predicate {
            address: predicate.address.clone(),
            expected: match &predicate.expected {
                ExpectedValue::Absent => ExpectedValue::Absent,
                ExpectedValue::Exact(value) => ExpectedValue::Exact(value.clone()),
            },
        }));
        let authority = self.store.authority()?;
        let mut addresses: Vec<_> = predicates
            .iter()
            .map(|predicate| predicate.address.clone())
            .collect();
        addresses.push(Address {
            namespace: control::NAMESPACE.0,
            key: control::DATASET_KEY.to_vec(),
        });
        addresses.push(Address {
            namespace: control::NAMESPACE.0,
            key: control::writer_key(authority.writer).to_vec(),
        });
        let mut values = self.read(addresses).await?;
        let writer = values.pop().flatten().ok_or(Error::Authority)?;
        let root = values.pop().flatten().ok_or(Error::Authority)?;
        let writer =
            control::Writer::decode(writer.expose(&crate::seal::lend())).ok_or(Error::Corrupt)?;
        let root =
            control::Dataset::decode(root.expose(&crate::seal::lend())).ok_or(Error::Corrupt)?;
        if root.id != proof.dataset
            || root.writer_epoch != authority.writer_epoch
            || !writer.admits(authority.execution_epoch)
            || self.store.authority()? != authority
            || values.len() != predicates.len()
        {
            return Err(Error::Authority);
        }
        Ok((predicates, values))
    }

    pub(super) async fn original_at(
        &self,
        ordinal: u64,
        expected_bytes: Option<usize>,
    ) -> Result<(JournalRecord, Secret<Vec<u8>>)> {
        let Some(value) = self
            .read(vec![self.address(b'R', ordinal)])
            .await?
            .pop()
            .flatten()
        else {
            // A row at or below the replay base was cut (SEALING-FIX §3.9), never corrupt.
            return Err(match self.missing(ordinal).await {
                Error::Rebased => Error::Truncated,
                other => other,
            });
        };
        let bytes = value.expose(&crate::seal::lend());
        if expected_bytes.is_some_and(|expected| bytes.len() != expected) {
            return Err(Error::Corrupt);
        }
        if bytes.len() > self.store.limits().scan_bytes {
            return Err(Error::Budget);
        }
        Ok((decode_record(self.node, bytes)?, value))
    }

    /// `floor` is the replay base's count: rows at or below it were cut (only on an Ephemeral
    /// store, which never holds a bridge), so the search starts above it.
    pub(super) async fn bridge_covers(
        &self,
        proof: &VerifiedHead,
        floor: u64,
        previous: Head,
        current: &JournalRecord,
    ) -> Result<bool> {
        if current.node_seq <= previous.sequence {
            return Ok(false);
        }
        for ordinal in floor.saturating_add(1)..=proof.head.count {
            let (record, _) = self.original_at(ordinal, None).await?;
            if record.class != RecordClass::ChainBreak {
                continue;
            }
            let Some(bridge) = QuarantineNote::read(&record.body).and_then(|note| note.bridge)
            else {
                continue;
            };
            if bridge.before.0 != self.node || current.node_seq <= bridge.before.1 {
                continue;
            }
            let named_after = bridge.after == Some(current.identity());
            if named_after && bridge.before == (self.node, previous.sequence) {
                return Ok(true);
            }
            if !(named_after || bridge.after.is_none()) || bridge.before.1 > previous.sequence {
                continue;
            }
            for anchor_ordinal in floor.saturating_add(1)..=previous.count {
                let (anchor, _) = self.original_at(anchor_ordinal, None).await?;
                if anchor.identity() == bridge.before && anchor.hash == current.prev_hash {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    pub(super) async fn locate_verified_record(
        &self,
        proof: &VerifiedHead,
        sequence: u64,
    ) -> Result<(u64, Record)> {
        self.names_proof(proof)?;
        if sequence == 0 || sequence > proof.head.sequence {
            return Err(Error::Invalid);
        }
        let mut restarts = 0u32;
        loop {
            match self.locate_once(proof, sequence).await {
                Err(Error::Rebased) if restarts < super::base::WALK_RESTART_LIMIT => {
                    restarts += 1;
                    super::base::count_walk_restart();
                }
                Err(Error::Rebased) => return Err(Error::Busy),
                done => return done,
            }
        }
    }

    /// One pass of [`Self::locate_verified_record`], from the replay base (SEALING-FIX §3.9): a
    /// sequence at or below the base is `Truncated`.
    async fn locate_once(&self, proof: &VerifiedHead, sequence: u64) -> Result<(u64, Record)> {
        super::count_replay();
        let base = self.base().await?;
        let (observed, records_seal) = match &base {
            Some(base) if base.head.count > proof.head.count || sequence <= base.head.sequence => {
                return Err(Error::Truncated)
            }
            Some(base) => (base.head, base.records_seal),
            None => (Head::default(), [0; 32]),
        };
        // The proof fixes one immutable prefix, not the journal's future tip.
        // Replaying a later selected head here would mistake a valid concurrent
        // append for changed original evidence. Read exactly the proven prefix;
        // confirmation and native selection still compare its H/O guards.
        let mut replay = Replay {
            journal: self,
            target: VerifiedHead {
                dataset: proof.dataset,
                node: proof.node,
                head: proof.head,
                selected: proof.selected.clone(),
                owner: proof.owner.clone(),
                records_seal: proof.records_seal,
            },
            observed,
            failed: false,
            historical: true,
            records_seal,
            ahead: Default::default(),
            floor: observed.count,
            kept: Vec::new(),
            base_tail: base.as_ref().map(Base::tail),
        };
        let mut found = None;
        let mut ordinal = observed.count;
        while let Some(record) = replay.next().await? {
            ordinal = ordinal.checked_add(1).ok_or(Error::Overflow)?;
            if record.node_seq == sequence {
                found = Some((ordinal, record));
            }
        }
        let current = replay.finish()?;
        if current.dataset != proof.dataset
            || current.node != proof.node
            || current.head != proof.head
            || current.selected != proof.selected
            || current.owner != proof.owner
            || current.records_seal != proof.records_seal
        {
            return Err(Error::Corrupt);
        }
        found.ok_or(Error::Corrupt)
    }

    /// Lookup is scoped to a completed whole-node proof. The original ordinal
    /// and sealed identity must agree; an equivalent frame at another sequence
    /// is never accepted as evidence of this original record.
    pub(super) async fn read_verified_record(
        &self,
        proof: &VerifiedHead,
        sequence: u64,
    ) -> Result<Record> {
        self.locate_verified_record(proof, sequence)
            .await
            .map(|(_, record)| record)
    }

    /// One point read of the frame a runtime-located ordinal names (W1 step 2), checked against
    /// the expected sequence and the proven prefix. A mismatch is `Corrupt`: a wrong ordinal fails
    /// closed instead of naming another frame.
    pub(super) async fn read_verified_record_at(
        &self,
        proof: &VerifiedHead,
        sequence: u64,
        ordinal: u64,
    ) -> Result<Record> {
        self.read_original_at(proof, sequence, ordinal, None).await
    }

    /// [`Self::read_verified_record_at`], and when `carried` is `Some`, the chain hash this
    /// process carried from its append (`RuntimeJournal::record`) checked against the decoding
    /// `original_at` already made: a different hash is `Corrupt`, and the caller never decodes the
    /// original a second time (XRAY2 DEC; the decoding it would repeat is the same verifier over
    /// the same bytes, so it could only agree).
    pub(super) async fn read_original_at(
        &self,
        proof: &VerifiedHead,
        sequence: u64,
        ordinal: u64,
        carried: Option<&[u8; 32]>,
    ) -> Result<Record> {
        self.names_proof(proof)?;
        if sequence == 0
            || sequence > proof.head.sequence
            || ordinal == 0
            || ordinal > proof.head.count
        {
            return Err(Error::Invalid);
        }
        let (record, value) = self.original_at(ordinal, None).await?;
        if record.node_seq != sequence || carried.is_some_and(|hash| record.hash != *hash) {
            return Err(Error::Corrupt);
        }
        Ok(Record::new(
            self.node,
            sequence,
            value.into_exposed(&crate::seal::lend()),
        ))
    }

    /// Recheck the exact original at an ordinal retained by a completed replay.
    /// This only confirms unchanged bytes; it grants no prefix membership or
    /// selection authority. The caller still holds its complete prefix proof.
    pub(super) async fn confirm_original_record(
        &self,
        proof: &VerifiedHead,
        ordinal: u64,
        original: &Record,
    ) -> Result<()> {
        self.names_proof(proof)?;
        if ordinal == 0 || ordinal > proof.head.count || original.node != self.node {
            return Err(Error::Invalid);
        }
        let (current, bytes) = self.original_at(ordinal, None).await?;
        if current.identity() != original.identity()
            || bytes.expose(&crate::seal::lend()) != &original.body
        {
            return Err(Error::Corrupt);
        }
        Ok(())
    }

    #[cfg(test)]
    /// Use the unchanged WAL framing and digest recipe for a new host entry.
    /// The caller retains this exact original before awaiting append; sealing
    /// alone conveys no durability or permission to select a recovery verdict.
    pub(crate) fn seal(&self, proof: &VerifiedHead, entry: Entry) -> Result<Record> {
        self.names_proof(proof)?;
        let owner = owner_bytes(self.store.authority()?);
        if proof.owner.as_ref().is_some_and(|old| old != &owner) {
            return Err(Error::Authority);
        }
        if entry
            .body
            .len()
            .checked_add(busbar_kernel_wal::journal::JOURNAL_HEADER_BYTES)
            .ok_or(Error::Overflow)?
            > self.store.limits().scan_bytes
        {
            return Err(Error::Budget);
        }
        seal_record(self.node, proof.head, entry)
    }

    #[cfg(test)]
    /// Seal and retain an entire adoption run before the caller first awaits.
    /// Its second record follows the first original frame, without advancing
    /// the selected journal head or claiming either frame has been persisted.
    pub(crate) fn seal_run(&self, proof: &VerifiedHead, entries: &[Entry]) -> Result<Vec<Record>> {
        self.names_proof(proof)?;
        let owner = owner_bytes(self.store.authority()?);
        if proof.owner.as_ref().is_some_and(|old| old != &owner) {
            return Err(Error::Authority);
        }
        if entries.is_empty() || entries.len() > self.store.limits().scan_items {
            return Err(Error::Budget);
        }
        let mut bytes = 0usize;
        for entry in entries {
            bytes = bytes
                .checked_add(entry.body.len())
                .and_then(|value| {
                    value.checked_add(busbar_kernel_wal::journal::JOURNAL_HEADER_BYTES)
                })
                .ok_or(Error::Overflow)?;
            if bytes > self.store.limits().scan_bytes {
                return Err(Error::Budget);
            }
        }
        let mut records = Vec::new();
        records
            .try_reserve_exact(entries.len())
            .map_err(|_| Error::Budget)?;
        let mut head = proof.head;
        for entry in entries {
            let record = seal_record(self.node, head, entry.clone())?;
            let decoded = decode_record(self.node, &record.body)?;
            head = advance(head, &decoded)?;
            records.push(record);
        }
        Ok(records)
    }

    /// Select already durable original candidates, including final-only
    /// selection of a two-record adoption. Domain ancestry/verdict validation
    /// remains the recovery owner's responsibility. One immutable candidate
    /// compares the full journal selection, custody and every original frame.
    /// Live domain owners select through `RuntimeJournal::change_live`.
    #[cfg(test)]
    pub(in crate::persistence::journal) async fn select_verified(
        &self,
        proof: &VerifiedHead,
        records: &[Record],
        selection: Selection,
    ) -> Result<WriteResult> {
        self.change_selection(proof, records, selection, false, &[])
            .await
    }

    /// (Production removes through `RuntimeJournal::change_live`; this replaying form stays for
    /// the journal tests.)
    /// Preserve a domain's exact selected-row deletion after audit confirmation;
    /// it has the same original-frame/custody guards and retained exact attempt
    /// as selection. This does not introduce a replacement tombstone schema.
    #[cfg(test)]
    pub(in crate::persistence::journal) async fn delete_verified(
        &self,
        proof: &VerifiedHead,
        records: &[Record],
        operation_id: [u8; 16],
        address: Address,
        expected: ExpectedValue,
    ) -> Result<WriteResult> {
        self.change_selection(
            proof,
            records,
            Selection {
                operation_id,
                address,
                expected,
                value: Secret::default(),
            },
            true,
            &[],
        )
        .await
    }

    /// Locate each original by replaying the proven prefix, after the logical
    /// claim, exactly as before `change_selection_at` existed.
    #[cfg(test)]
    async fn change_selection(
        &self,
        proof: &VerifiedHead,
        records: &[Record],
        selection: Selection,
        delete: bool,
        guards: &[Predicate],
    ) -> Result<WriteResult> {
        self.change_selection_at(proof, records, None, selection, delete, guards)
            .await
    }

    /// `located` carries runtime-located ordinals (`RuntimeJournal::change_live`); each record must
    /// be this node's, inside the proof, and decode to its own identity. `None` locates each by
    /// replay (journal tests only).
    pub(in crate::persistence::journal) async fn change_selection_at(
        &self,
        proof: &VerifiedHead,
        records: &[Record],
        located: Option<&[u64]>,
        selection: Selection,
        delete: bool,
        guards: &[Predicate],
    ) -> Result<WriteResult> {
        self.names_proof(proof)?;
        if records.is_empty()
            || records.len() > self.store.limits().scan_items
            || selection.operation_id == [0; 16]
            || selection.address.namespace == self.namespace.0
            || selection.address.namespace == busbar_contract::persistence::control::NAMESPACE.0
        {
            return Err(Error::Invalid);
        }
        let mut digest = Sha256::new();
        digest.update(b"busbar.journal.recovery-selection/1\0");
        digest.update([u8::from(delete)]);
        digest.update(self.node.to_be_bytes());
        digest.update(proof.head.encode().expose(&crate::seal::lend()));
        if let Some(owner) = &proof.owner {
            digest.update(owner.expose(&crate::seal::lend()));
        }
        digest.update(selection.address.namespace);
        digest.update((selection.address.key.len() as u64).to_be_bytes());
        digest.update(&selection.address.key);
        match &selection.expected {
            ExpectedValue::Absent => digest.update([0]),
            ExpectedValue::Exact(value) => {
                digest.update([1]);
                digest.update((value.expose(&crate::seal::lend()).len() as u64).to_be_bytes());
                digest.update(value.expose(&crate::seal::lend()));
            }
        }
        digest.update((selection.value.expose(&crate::seal::lend()).len() as u64).to_be_bytes());
        digest.update(selection.value.expose(&crate::seal::lend()));
        if !guards.is_empty() {
            digest.update(b"guarded-selection/1\0");
            for guard in guards {
                digest.update(guard.address.namespace);
                digest.update((guard.address.key.len() as u64).to_be_bytes());
                digest.update(&guard.address.key);
                match &guard.expected {
                    ExpectedValue::Absent => digest.update([0]),
                    ExpectedValue::Exact(value) => {
                        digest.update([1]);
                        digest.update(
                            (value.expose(&crate::seal::lend()).len() as u64).to_be_bytes(),
                        );
                        digest.update(value.expose(&crate::seal::lend()));
                    }
                }
            }
        }
        for record in records {
            digest.update(record.node.to_be_bytes());
            digest.update(record.node_seq.to_be_bytes());
            digest.update((record.body.len() as u64).to_be_bytes());
            digest.update(&record.body);
        }
        let permit = match self.store.claim_logical(
            LogicalId {
                namespace: selection.address.namespace,
                operation: selection.operation_id,
            },
            digest.finish(),
        )? {
            LogicalClaim::Prepare(permit) => permit,
            LogicalClaim::Retained(id) => {
                return Ok(WriteResult::Submitted(self.store.retry(id).await?));
            }
            LogicalClaim::Busy => return Ok(WriteResult::Busy),
        };
        let mut predicates = self.owned_predicates(proof)?;
        predicates.extend(guards.iter().map(|guard| Predicate {
            address: guard.address.clone(),
            expected: match &guard.expected {
                ExpectedValue::Absent => ExpectedValue::Absent,
                ExpectedValue::Exact(value) => ExpectedValue::Exact(value.clone()),
            },
        }));
        predicates
            .try_reserve_exact(records.len() + 1)
            .map_err(|_| Error::Budget)?;
        for (index, record) in records.iter().enumerate() {
            let ordinal = match located {
                Some(ordinals) => {
                    let ordinal = *ordinals.get(index).ok_or(Error::Invalid)?;
                    if ordinal == 0 || ordinal > proof.head.count {
                        return Err(Error::Invalid);
                    }
                    if record.node != self.node
                        || record.node_seq > proof.head.sequence
                        || decode_record(self.node, &record.body)?.identity() != record.identity()
                    {
                        return Err(Error::Corrupt);
                    }
                    ordinal
                }
                None => {
                    let (ordinal, original) =
                        self.locate_verified_record(proof, record.node_seq).await?;
                    if original.identity() != record.identity() || original.body != record.body {
                        return Err(Error::Corrupt);
                    }
                    ordinal
                }
            };
            predicates.push(Predicate {
                address: self.address(b'R', ordinal),
                expected: ExpectedValue::Exact(Secret::new(record.body.clone())),
            });
        }
        predicates.push(Predicate {
            address: selection.address.clone(),
            expected: selection.expected,
        });
        let candidate = PreparedCandidate::new(Candidate {
            id: self.store.next_id()?,
            codec: CANDIDATE_VERSION,
            predicates,
            mutations: vec![if delete {
                Mutation::Delete(selection.address)
            } else {
                Mutation::Put {
                    address: selection.address,
                    value: selection.value,
                }
            }],
            time: None,
            result: Secret::default(),
        })
        .map_err(|_| Error::Invalid)?;
        Ok(WriteResult::Submitted(permit.submit(candidate).await?))
    }
}

impl StoreJournal<'_> {
    /// Change several selected rows in one CAS against this node's originals (SHUTDOWN-HANG F3):
    /// every row's originals are pinned at their `located` ordinals (row by row, in order) and
    /// every row's expected value is a predicate, so the rows apply together or not at all. The
    /// rows may lie in different namespaces (a recovery batch selects operations whose rows are
    /// partitioned by operation id): one dataset is one atomicity domain over all its namespaces
    /// (`BackendInfo::atomic_domain`). No row may lie in this journal's or the control namespace,
    /// and no two rows share a key. One row is exactly `change_selection_at` with no guards, so a
    /// single selection and a batch of one are the same attempt.
    pub(in crate::persistence::journal) async fn change_rows_at(
        &self,
        proof: &VerifiedHead,
        operation_id: [u8; 16],
        rows: &[RowChange<'_>],
        located: &[u64],
    ) -> Result<WriteResult> {
        if let [row] = rows {
            return self
                .change_selection_at(
                    proof,
                    row.records,
                    Some(located),
                    Selection {
                        operation_id,
                        address: row.address.clone(),
                        expected: same_expected(&row.expected),
                        value: row.value.clone().unwrap_or_default(),
                    },
                    row.value.is_none(),
                    &[],
                )
                .await;
        }
        self.names_proof(proof)?;
        let Some(first) = rows.first() else {
            return Err(Error::Invalid);
        };
        let namespace = first.address.namespace;
        let total = rows.iter().map(|row| row.records.len()).sum::<usize>();
        if total == 0
            || total > self.store.limits().scan_items
            || located.len() != total
            || operation_id == [0; 16]
            || rows.iter().any(|row| {
                row.records.is_empty()
                    || row.address.namespace == self.namespace.0
                    || row.address.namespace == control::NAMESPACE.0
            })
        {
            return Err(Error::Invalid);
        }
        for (at, row) in rows.iter().enumerate() {
            if rows[..at]
                .iter()
                .any(|earlier| earlier.address.key == row.address.key)
            {
                return Err(Error::Invalid);
            }
        }
        for (record, ordinal) in rows.iter().flat_map(|row| row.records).zip(located) {
            if *ordinal == 0 || *ordinal > proof.head.count {
                return Err(Error::Invalid);
            }
            if record.node != self.node
                || record.node_seq > proof.head.sequence
                || decode_record(self.node, &record.body)?.identity() != record.identity()
            {
                return Err(Error::Corrupt);
            }
        }
        let mut digest = Sha256::new();
        digest.update(b"busbar.journal.selection-rows/1\0");
        digest.update(self.node.to_be_bytes());
        digest.update(proof.head.encode().expose(&crate::seal::lend()));
        if let Some(owner) = &proof.owner {
            digest.update(owner.expose(&crate::seal::lend()));
        }
        digest.update((rows.len() as u64).to_be_bytes());
        for row in rows {
            // A row outside the first row's namespace names its own; a one-namespace change
            // digests exactly as before.
            if row.address.namespace != namespace {
                digest.update(b"namespace/1\0");
                digest.update(row.address.namespace);
            }
            digest.update((row.address.key.len() as u64).to_be_bytes());
            digest.update(&row.address.key);
            match &row.expected {
                ExpectedValue::Absent => digest.update([0]),
                ExpectedValue::Exact(value) => {
                    digest.update([1]);
                    digest.update((value.expose(&crate::seal::lend()).len() as u64).to_be_bytes());
                    digest.update(value.expose(&crate::seal::lend()));
                }
            }
            match &row.value {
                None => digest.update([0]),
                Some(value) => {
                    digest.update([1]);
                    digest.update((value.expose(&crate::seal::lend()).len() as u64).to_be_bytes());
                    digest.update(value.expose(&crate::seal::lend()));
                }
            }
            digest.update((row.records.len() as u64).to_be_bytes());
            for record in row.records {
                digest.update(record.node.to_be_bytes());
                digest.update(record.node_seq.to_be_bytes());
                digest.update((record.body.len() as u64).to_be_bytes());
                digest.update(&record.body);
            }
        }
        let permit = match self.store.claim_logical(
            LogicalId {
                namespace,
                operation: operation_id,
            },
            digest.finish(),
        )? {
            LogicalClaim::Prepare(permit) => permit,
            LogicalClaim::Retained(id) => {
                return Ok(WriteResult::Submitted(self.store.retry(id).await?));
            }
            LogicalClaim::Busy => return Ok(WriteResult::Busy),
        };
        let mut predicates = self.owned_predicates(proof)?;
        predicates
            .try_reserve_exact(total + rows.len())
            .map_err(|_| Error::Budget)?;
        let mut mutations = Vec::new();
        mutations
            .try_reserve_exact(rows.len())
            .map_err(|_| Error::Budget)?;
        let mut ordinals = located.iter();
        // A checkpoint's retirement also deletes its exclusively owned terminal receipts.
        // Each deletion carries the same checkpoint original: validate every reference above,
        // then put its exact-byte predicate in the candidate only once.
        let mut originals = std::collections::BTreeMap::<u64, &[u8]>::new();
        for row in rows {
            for record in row.records {
                let ordinal = *ordinals.next().ok_or(Error::Invalid)?;
                match originals.entry(ordinal) {
                    std::collections::btree_map::Entry::Occupied(previous) => {
                        if *previous.get() != record.body.as_slice() {
                            return Err(Error::Corrupt);
                        }
                    }
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        entry.insert(&record.body);
                        predicates.push(Predicate {
                            address: self.address(b'R', ordinal),
                            expected: ExpectedValue::Exact(Secret::new(record.body.clone())),
                        });
                    }
                }
            }
            predicates.push(Predicate {
                address: row.address.clone(),
                expected: same_expected(&row.expected),
            });
            mutations.push(match &row.value {
                Some(value) => Mutation::Put {
                    address: row.address.clone(),
                    value: value.clone(),
                },
                None => Mutation::Delete(row.address.clone()),
            });
        }
        let candidate = PreparedCandidate::new(Candidate {
            id: self.store.next_id()?,
            codec: CANDIDATE_VERSION,
            predicates,
            mutations,
            time: None,
            result: Secret::default(),
        })
        .map_err(|_| Error::Invalid)?;
        Ok(WriteResult::Submitted(permit.submit(candidate).await?))
    }
}

fn matches_value(expected: &ExpectedValue, value: &Option<Secret<Vec<u8>>>) -> bool {
    match expected {
        ExpectedValue::Absent => value.is_none(),
        ExpectedValue::Exact(expected) => value.as_ref() == Some(expected),
    }
}

pub(super) fn seal_record(node: u64, previous: Head, entry: Entry) -> Result<Record> {
    JournalRecord::check_body_len(entry.body.len()).map_err(|_| Error::Overflow)?;
    let mut record = JournalRecord {
        class: entry.class,
        node,
        node_seq: previous.sequence.checked_add(1).ok_or(Error::Overflow)?,
        lease_epoch: entry.lease_epoch,
        policy_epoch: entry.policy_epoch,
        wall: entry.wall,
        mono: entry.mono,
        body_hash: busbar_kernel_wal::journal::body_digest(&entry.body),
        body: entry.body,
        prev_hash: previous.hash,
        hash: [0; 32],
    };
    record.hash = record.digest_of_chain();
    let bytes = record.try_encode().map_err(|_| Error::Overflow)?;
    Ok(Record::new(node, record.node_seq, bytes))
}

// The kernel test binary's allocation counter is jemalloc's, absent on msvc.
#[cfg(all(test, not(target_env = "msvc")))]
#[path = "recovery_hooks_tests.rs"]
mod tests;
