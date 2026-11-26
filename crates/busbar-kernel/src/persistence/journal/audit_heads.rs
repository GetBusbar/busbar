// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE RETAINED AUDIT HEADS (audit-chain-digest-v4 §6, Decision 82): a node's permanent hourly
//! head samples and its current tip, kept in the Store under the `busbar.audit.heads.v1` schema,
//! apart from the journal records they were taken from.
//!
//! - The live append commits the new tip checkpoint, and any new sample, in the same conditional
//!   candidate as the journal rows that carry the audit lines ([`Fold`], [`Advance`]). A refused
//!   candidate publishes neither; a retained attempt replays both.
//! - Open verifies the stored series against the complete journal it replays, and backfills an
//!   existing deployment that has no checkpoint yet, samples first and the checkpoint last, so an
//!   interrupted backfill resumes from the samples already written ([`open`]).
//! - Boot reads the anchors back from the Store ([`load`]), never from the records: a record the
//!   current build cannot decode, or one cut from the journal, keeps its anchor.
//!
//! The sampling rule is the head history's own (`HeadHistory::observe`): the first head is a
//! sample, and a later head is one when its wall clock is at least [`HEAD_SAMPLE_SECONDS`] past
//! the last sample's. The checkpoint keeps that last sample's clock, so a restart or a backward
//! wall clock never moves an existing sample. There is no pruning operation.

use busbar_contract::digest::Sha256Stream as Sha256;
use busbar_contract::persistence::{
    Address, Candidate, Decision, ExpectedValue, Mutation, NamespaceId, Predicate,
    PreparedCandidate, CANDIDATE_VERSION,
};
use busbar_contract::Secret;
use busbar_kernel_audit::heads::{HeadHistory, SignedHead, HEAD_SAMPLE_SECONDS};
use busbar_kernel_wal::{JournalRecord, RecordClass};

use super::{Error, Result, StoreJournal, VerifiedHead};
use crate::persistence::commit::SubmitResult;
use crate::persistence::facade::{CoreStore, LogicalClaim, LogicalId};
use crate::persistence::partition;

/// The schema every retained head row is keyed under.
pub const SCHEMA: &str = "busbar.audit.heads.v1";
const HEADS: NamespaceId = NamespaceId(*b"busbar.audhead1\0");
const TIP_MAGIC: &[u8; 8] = b"BBAHTIP1";
const SAMPLE_MAGIC: &[u8; 8] = b"BBAHSMP1";
const TIP_TAG: u8 = b'T';
const SAMPLE_TAG: u8 = b'S';
/// The widest head fields a row carries: a 32-byte digest, a 64-byte signature and an 8-byte key
/// identifier, each in lowercase hex.
const HASH_TEXT: usize = 64;
const SIGNATURE_TEXT: usize = 128;
const KEY_TEXT: usize = 16;
/// Backfilled samples per candidate.
const BACKFILL_CHUNK: usize = 256;

/// A node's retained tip and the bookkeeping of its sample series.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Checkpoint {
    tip: SignedHead,
    last_sample_seq: u64,
    last_sample_wall: u64,
    samples: u64,
}

/// The current checkpoint of a node, decoded, with the exact bytes the next append expects.
#[derive(Clone)]
pub(crate) struct Current {
    checkpoint: Checkpoint,
    raw: Secret<Vec<u8>>,
}

/// The anchor a journal record carries: its audit head, when it is a line of this node's chain
/// whose head fields fit a retained row. Any other record anchors nothing; a damaged audit body
/// is the restart walk's to report.
fn head_of(node: u64, record: &JournalRecord) -> Option<SignedHead> {
    if record.class != RecordClass::Transaction {
        return None;
    }
    let head = busbar_kernel_audit::journal::head_from_journal_body(&record.body).ok()??;
    let fits = head.head.seq != 0
        && !head.head.hash.is_empty()
        && head.head.hash.len() <= HASH_TEXT
        && head
            .head
            .signature
            .as_ref()
            .is_none_or(|s| s.len() <= SIGNATURE_TEXT)
        && head
            .head
            .key_id
            .as_ref()
            .is_none_or(|k| k.len() <= KEY_TEXT);
    (head.node == node && fits).then_some(head.head)
}

/// The head-history sampler over journal records, in journal order.
pub(crate) struct Fold {
    node: u64,
    current: Option<Checkpoint>,
    /// The samples this fold added, oldest first.
    samples: Vec<SignedHead>,
    moved: bool,
}

impl Fold {
    pub(crate) fn new(node: u64, current: Option<&Current>) -> Self {
        Self {
            node,
            current: current.map(|current| current.checkpoint.clone()),
            samples: Vec::new(),
            moved: false,
        }
    }

    /// Fold one record. A head at or below the tip anchors nothing (the restart walk reports a
    /// fork); a later one becomes the tip, and a sample when an hour has passed since the last.
    pub(crate) fn record(&mut self, record: &JournalRecord) -> Result<()> {
        let Some(head) = head_of(self.node, record) else {
            return Ok(());
        };
        let sampled = match &mut self.current {
            None => {
                self.current = Some(Checkpoint {
                    last_sample_seq: head.seq,
                    last_sample_wall: head.wall,
                    samples: 1,
                    tip: head.clone(),
                });
                true
            }
            Some(checkpoint) => {
                if head.seq <= checkpoint.tip.seq {
                    return Ok(());
                }
                let due =
                    head.wall.saturating_sub(checkpoint.last_sample_wall) >= HEAD_SAMPLE_SECONDS;
                if due {
                    checkpoint.last_sample_seq = head.seq;
                    checkpoint.last_sample_wall = head.wall;
                    checkpoint.samples =
                        checkpoint.samples.checked_add(1).ok_or(Error::Overflow)?;
                }
                checkpoint.tip = head.clone();
                due
            }
        };
        if sampled {
            self.samples.try_reserve(1).map_err(|_| Error::Budget)?;
            self.samples.push(head);
        }
        self.moved = true;
        Ok(())
    }

    /// What the folded records commit: `None` when they carried no new head.
    pub(crate) fn finish(self, previous: Option<&Current>) -> Result<Option<Advance>> {
        if !self.moved {
            return Ok(None);
        }
        let next = self.current.ok_or(Error::Corrupt)?;
        Ok(Some(Advance {
            node: self.node,
            previous: previous.map(|current| current.raw.clone()),
            raw: encode_checkpoint(&next)?,
            next,
            samples: self.samples,
        }))
    }
}

/// One append's head change: the checkpoint it replaces (exactly), the one it writes, and the new
/// immutable samples.
pub(crate) struct Advance {
    node: u64,
    previous: Option<Secret<Vec<u8>>>,
    next: Checkpoint,
    raw: Secret<Vec<u8>>,
    samples: Vec<SignedHead>,
}

impl Advance {
    /// The rows this change adds to its append candidate.
    pub(crate) fn parts(&self) -> Result<(Vec<Predicate>, Vec<Mutation>)> {
        let mut predicates = Vec::new();
        let mut mutations = Vec::new();
        predicates
            .try_reserve_exact(1 + self.samples.len())
            .map_err(|_| Error::Budget)?;
        mutations
            .try_reserve_exact(1 + self.samples.len())
            .map_err(|_| Error::Budget)?;
        predicates.push(Predicate {
            address: tip_address(self.node),
            expected: self
                .previous
                .clone()
                .map_or(ExpectedValue::Absent, ExpectedValue::Exact),
        });
        mutations.push(Mutation::Put {
            address: tip_address(self.node),
            value: self.raw.clone(),
        });
        for sample in &self.samples {
            let address = sample_address(self.node, sample.seq);
            predicates.push(Predicate {
                address: address.clone(),
                expected: ExpectedValue::Absent,
            });
            mutations.push(Mutation::Put {
                address,
                value: encode_sample(sample)?,
            });
        }
        Ok((predicates, mutations))
    }

    /// The checkpoint once this change is Applied.
    pub(crate) fn applied(&self) -> Current {
        Current {
            checkpoint: self.next.clone(),
            raw: self.raw.clone(),
        }
    }
}

fn namespace(node: u64) -> NamespaceId {
    partition::namespace(HEADS, &[&node.to_be_bytes()])
}

fn key(node: u64, tag: u8) -> Vec<u8> {
    let mut key = Vec::with_capacity(SCHEMA.len() + 8 + 1 + 8);
    key.extend_from_slice(SCHEMA.as_bytes());
    key.extend_from_slice(&node.to_be_bytes());
    key.push(tag);
    key
}

fn tip_address(node: u64) -> Address {
    Address {
        namespace: namespace(node).0,
        key: key(node, TIP_TAG),
    }
}

fn sample_address(node: u64, seq: u64) -> Address {
    let mut key = key(node, SAMPLE_TAG);
    key.extend_from_slice(&seq.to_be_bytes());
    Address {
        namespace: namespace(node).0,
        key,
    }
}

fn put_text(bytes: &mut Vec<u8>, text: Option<&str>, bound: usize) -> Result<()> {
    match text {
        None => bytes.push(0),
        Some(text) => {
            if text.is_empty() || text.len() > bound {
                return Err(Error::Invalid);
            }
            bytes.push(1);
            bytes.push(u8::try_from(text.len()).map_err(|_| Error::Invalid)?);
            bytes.extend_from_slice(text.as_bytes());
        }
    }
    Ok(())
}

fn put_head(bytes: &mut Vec<u8>, head: &SignedHead) -> Result<()> {
    bytes.extend_from_slice(&head.seq.to_le_bytes());
    bytes.extend_from_slice(&head.wall.to_le_bytes());
    put_text(bytes, Some(&head.hash), HASH_TEXT)?;
    put_text(bytes, head.signature.as_deref(), SIGNATURE_TEXT)?;
    put_text(bytes, head.key_id.as_deref(), KEY_TEXT)
}

fn encode_sample(head: &SignedHead) -> Result<Secret<Vec<u8>>> {
    let mut bytes = Vec::with_capacity(8 + 16 + 3 * 2 + HASH_TEXT + SIGNATURE_TEXT + KEY_TEXT);
    bytes.extend_from_slice(SAMPLE_MAGIC);
    put_head(&mut bytes, head)?;
    Ok(Secret::new(bytes))
}

fn encode_checkpoint(checkpoint: &Checkpoint) -> Result<Secret<Vec<u8>>> {
    let mut bytes = Vec::with_capacity(8 + 16 + 3 * 2 + HASH_TEXT + SIGNATURE_TEXT + KEY_TEXT + 24);
    bytes.extend_from_slice(TIP_MAGIC);
    put_head(&mut bytes, &checkpoint.tip)?;
    bytes.extend_from_slice(&checkpoint.last_sample_seq.to_le_bytes());
    bytes.extend_from_slice(&checkpoint.last_sample_wall.to_le_bytes());
    bytes.extend_from_slice(&checkpoint.samples.to_le_bytes());
    Ok(Secret::new(bytes))
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8]> {
        let end = self.at.checked_add(n).ok_or(Error::Corrupt)?;
        let out = self.bytes.get(self.at..end).ok_or(Error::Corrupt)?;
        self.at = end;
        Ok(out)
    }

    fn num(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().map_err(|_| Error::Corrupt)?,
        ))
    }

    fn text(&mut self, bound: usize) -> Result<Option<String>> {
        match self.take(1)? {
            [0] => Ok(None),
            [1] => {
                let len = usize::from(self.take(1)?[0]);
                if len == 0 || len > bound {
                    return Err(Error::Corrupt);
                }
                let text = std::str::from_utf8(self.take(len)?).map_err(|_| Error::Corrupt)?;
                Ok(Some(text.to_string()))
            }
            _ => Err(Error::Corrupt),
        }
    }

    fn head(&mut self) -> Result<SignedHead> {
        let seq = self.num()?;
        let wall = self.num()?;
        let hash = self.text(HASH_TEXT)?.ok_or(Error::Corrupt)?;
        let signature = self.text(SIGNATURE_TEXT)?;
        let key_id = self.text(KEY_TEXT)?.map(std::sync::Arc::<str>::from);
        if seq == 0 {
            return Err(Error::Corrupt);
        }
        Ok(SignedHead {
            seq,
            hash,
            signature,
            key_id,
            wall,
        })
    }

    fn end(&self) -> Result<()> {
        (self.at == self.bytes.len())
            .then_some(())
            .ok_or(Error::Corrupt)
    }
}

fn decode_sample(raw: &Secret<Vec<u8>>) -> Result<SignedHead> {
    let mut reader = Reader {
        bytes: raw.expose(&crate::seal::lend()),
        at: 0,
    };
    if reader.take(8)? != SAMPLE_MAGIC {
        return Err(Error::Corrupt);
    }
    let head = reader.head()?;
    reader.end()?;
    Ok(head)
}

fn decode_checkpoint(raw: &Secret<Vec<u8>>) -> Result<Checkpoint> {
    let mut reader = Reader {
        bytes: raw.expose(&crate::seal::lend()),
        at: 0,
    };
    if reader.take(8)? != TIP_MAGIC {
        return Err(Error::Corrupt);
    }
    let checkpoint = Checkpoint {
        tip: reader.head()?,
        last_sample_seq: reader.num()?,
        last_sample_wall: reader.num()?,
        samples: reader.num()?,
    };
    reader.end()?;
    if checkpoint.samples == 0
        || checkpoint.last_sample_seq == 0
        || checkpoint.last_sample_seq > checkpoint.tip.seq
        || (checkpoint.last_sample_seq == checkpoint.tip.seq
            && checkpoint.last_sample_wall != checkpoint.tip.wall)
    {
        return Err(Error::Corrupt);
    }
    Ok(checkpoint)
}

/// Every stored sample of `node`, oldest first, each checked against its key.
async fn stored_samples(store: &CoreStore, node: u64) -> Result<Vec<SignedHead>> {
    let rows = store
        .scan(namespace(node), key(node, SAMPLE_TAG), None)
        .await
        .map_err(Error::Backend)?
        .rows;
    let mut samples = Vec::new();
    samples
        .try_reserve_exact(rows.len())
        .map_err(|_| Error::Budget)?;
    for (address, raw) in rows {
        let head = decode_sample(&raw)?;
        if address != sample_address(node, head.seq) {
            return Err(Error::Corrupt);
        }
        samples.push(head);
    }
    Ok(samples)
}

/// A stored series is whole: as many samples as its checkpoint counts, the last one the
/// checkpoint's, strictly increasing and an hour apart.
fn whole(checkpoint: &Checkpoint, samples: &[SignedHead]) -> Result<()> {
    let last = samples.last().ok_or(Error::Corrupt)?;
    if samples.len() as u64 != checkpoint.samples
        || last.seq != checkpoint.last_sample_seq
        || last.wall != checkpoint.last_sample_wall
        || (last.seq == checkpoint.tip.seq && *last != checkpoint.tip)
        || samples.windows(2).any(|pair| {
            pair[1].seq <= pair[0].seq
                || pair[1].wall.saturating_sub(pair[0].wall) < HEAD_SAMPLE_SECONDS
        })
    {
        return Err(Error::Corrupt);
    }
    Ok(())
}

/// Open's half (§6 "Boot restores the retained anchors"): `expected` is the fold of the complete
/// journal `proof` covers. A stored checkpoint must equal it, sample for sample; a missing one is
/// backfilled under the owner's custody of `proof`. A malformed or contradicting checkpoint is
/// refused, never treated as an old deployment.
pub(super) async fn open(
    journal: &StoreJournal<'_>,
    proof: &VerifiedHead,
    expected: Fold,
) -> Result<Option<Current>> {
    let node = journal.node;
    let stored = journal.read(vec![tip_address(node)]).await?;
    let stored = stored.into_iter().next().ok_or(Error::Corrupt)?;
    let present = stored_samples(journal.store, node).await?;
    let Fold {
        current, samples, ..
    } = expected;
    if let Some(raw) = stored {
        let checkpoint = decode_checkpoint(&raw)?;
        whole(&checkpoint, &present)?;
        if current.as_ref() != Some(&checkpoint) || present != samples {
            return Err(Error::Corrupt);
        }
        return Ok(Some(Current { checkpoint, raw }));
    }
    let Some(checkpoint) = current else {
        return if present.is_empty() {
            Ok(None)
        } else {
            Err(Error::Corrupt)
        };
    };
    if !samples.starts_with(&present) {
        return Err(Error::Corrupt);
    }
    let raw = encode_checkpoint(&checkpoint)?;
    let missing = &samples[present.len()..];
    let mut chunks = missing.chunks(BACKFILL_CHUNK).peekable();
    if chunks.peek().is_none() {
        backfill(journal, proof, &[], Some(&raw)).await?;
    }
    while let Some(chunk) = chunks.next() {
        let last = chunks.peek().is_none();
        backfill(journal, proof, chunk, last.then_some(&raw)).await?;
    }
    Ok(Some(Current { checkpoint, raw }))
}

/// Write one backfill chunk: its samples and, last, the checkpoint, each over an absent row and
/// under the owner's exact journal custody, so a concurrent append or another writer refuses it.
async fn backfill(
    journal: &StoreJournal<'_>,
    proof: &VerifiedHead,
    samples: &[SignedHead],
    checkpoint: Option<&Secret<Vec<u8>>>,
) -> Result<()> {
    let node = journal.node;
    let mut predicates = journal.owned_predicates(proof)?;
    let mut mutations = Vec::new();
    let mut digest = Sha256::new();
    digest.update(b"busbar.audit.heads.backfill/1\0");
    digest.update(node.to_be_bytes());
    let mut rows = Vec::new();
    for sample in samples {
        rows.push((sample_address(node, sample.seq), encode_sample(sample)?));
    }
    if let Some(raw) = checkpoint {
        rows.push((tip_address(node), raw.clone()));
    }
    for (address, value) in rows {
        let bytes = value.expose(&crate::seal::lend());
        digest.update((address.key.len() as u64).to_be_bytes());
        digest.update(&address.key);
        digest.update((bytes.len() as u64).to_be_bytes());
        digest.update(bytes);
        predicates.push(Predicate {
            address: address.clone(),
            expected: ExpectedValue::Absent,
        });
        mutations.push(Mutation::Put { address, value });
    }
    let digest = digest.finish();
    let mut operation = [0u8; 16];
    operation[..8].copy_from_slice(&node.to_be_bytes());
    operation[8..13].copy_from_slice(b"heads");
    let id = LogicalId {
        namespace: namespace(node).0,
        operation,
    };
    let mut candidate = Some(
        PreparedCandidate::new(Candidate {
            id: journal.store.next_id()?,
            codec: CANDIDATE_VERSION,
            predicates,
            mutations,
            time: None,
            result: Secret::default(),
        })
        .map_err(|_| Error::Invalid)?,
    );
    for _ in 0..=journal.store.limits().conflict_retries {
        let submission = match journal.store.claim_logical(id, digest)? {
            LogicalClaim::Prepare(permit) => {
                permit
                    .submit(candidate.take().ok_or(Error::Corrupt)?)
                    .await?
            }
            LogicalClaim::Retained(pending) => journal.store.retry(pending).await?,
            LogicalClaim::Busy => continue,
        };
        match submission.result {
            SubmitResult::Decided(decision) => {
                return match &*decision {
                    Decision::Applied(_) => Ok(()),
                    _ => Err(Error::Corrupt),
                };
            }
            SubmitResult::NoEffect(failure) => return Err(Error::Backend(failure)),
            SubmitResult::Reconcile => return Err(Error::Corrupt),
            SubmitResult::Uncertain | SubmitResult::Busy => {}
        }
    }
    Err(Error::Busy)
}

/// Boot's read (§6): the anchors as the Store keeps them for `current`, whole and in order.
pub(super) async fn load(
    store: &CoreStore,
    node: u64,
    current: Option<&Current>,
) -> Result<HeadHistory> {
    let Some(current) = current else {
        return Ok(HeadHistory::new());
    };
    let samples = stored_samples(store, node).await?;
    whole(&current.checkpoint, &samples)?;
    HeadHistory::from_retained(samples, Some(current.checkpoint.tip.clone()))
        .map_err(|_| Error::Corrupt)
}

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
mod tests {
    use super::*;

    fn head(seq: u64, wall: u64) -> SignedHead {
        SignedHead {
            seq,
            hash: format!("{seq:064x}"),
            signature: None,
            key_id: None,
            wall,
        }
    }

    #[test]
    fn rows_round_trip_and_refuse_trailing_or_foreign_bytes() {
        let signed = SignedHead {
            signature: Some("ab".repeat(64)),
            key_id: Some("0123456789abcdef".into()),
            ..head(7, 1_700_000_000)
        };
        assert_eq!(
            decode_sample(&encode_sample(&signed).unwrap()).unwrap(),
            signed
        );
        let checkpoint = Checkpoint {
            tip: signed,
            last_sample_seq: 3,
            last_sample_wall: 1_699_990_000,
            samples: 2,
        };
        let raw = encode_checkpoint(&checkpoint).unwrap();
        assert!(raw.expose(&crate::seal::lend()).len() <= 512);
        assert_eq!(decode_checkpoint(&raw).unwrap(), checkpoint);
        let mut longer = raw.expose(&crate::seal::lend()).clone();
        longer.push(0);
        assert!(decode_checkpoint(&Secret::new(longer)).is_err());
        assert!(decode_sample(&raw).is_err(), "a checkpoint is not a sample");
    }

    #[test]
    fn a_retained_series_must_be_whole() {
        let samples = vec![head(1, 0), head(5, HEAD_SAMPLE_SECONDS)];
        let checkpoint = Checkpoint {
            tip: head(9, HEAD_SAMPLE_SECONDS + 10),
            last_sample_seq: 5,
            last_sample_wall: HEAD_SAMPLE_SECONDS,
            samples: 2,
        };
        assert!(whole(&checkpoint, &samples).is_ok());
        assert!(whole(&checkpoint, &samples[1..]).is_err(), "a lost sample");
        let close = vec![head(1, 0), head(5, HEAD_SAMPLE_SECONDS - 1)];
        assert!(whole(
            &Checkpoint {
                last_sample_wall: HEAD_SAMPLE_SECONDS - 1,
                ..checkpoint
            },
            &close
        )
        .is_err());
    }
}
