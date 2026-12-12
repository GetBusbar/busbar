// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The retained audit heads (rc1's `persistence/journal/audit_heads.rs`, schema `busbar.audit.heads.v1`): a node's
//! permanent hourly head samples and its current tip, kept in the store apart from the journal frames they were
//! taken from, so a frame cut from the journal keeps its anchor.
//!
//! The group commit that journals audit lines commits the new tip, and any new sample, in the same commit
//! ([`Advance::rows`]). The bind checks the stored series against its fold of the whole journal, and backfills a
//! journal that has none yet, samples first and the tip last ([`open`]). The first head is a sample, and a later one
//! is when its wall clock is at least [`SAMPLE_SECONDS`] past the last sample's. Nothing is pruned.
//!
//! Rows, at namespace `busbar.audhead1` partitioned by the node (BE), key `busbar.audit.heads.v1 ‖ node (BE) ‖ T` (the
//! tip) or `‖ S ‖ seq (BE)` (a sample): `BBAHTIP1 ‖ head ‖ last sample seq ‖ its wall ‖ samples` and `BBAHSMP1 ‖ head`,
//! a head being seq ‖ wall (LE) and the hash, signature and key id as (0 | 1 ‖ length byte ‖ text).

use super::body::{self, hex, Reader};
use crate::journal::{Class, Frame, Journal, Row};
use crate::store::{partition, CoreStore};

/// A later head is a sample when its wall clock is at least this far past the last sample's.
pub(super) const SAMPLE_SECONDS: u64 = 3_600;
const SCHEMA: &str = "busbar.audit.heads.v1";
const NAMESPACE: [u8; 16] = *b"busbar.audhead1\0";
const TIP_MAGIC: &[u8; 8] = b"BBAHTIP1";
const SAMPLE_MAGIC: &[u8; 8] = b"BBAHSMP1";
/// The widest hash, signature and key id a row carries (lowercase hex).
const WIDTHS: [usize; 3] = [64, 128, 16];
/// Backfilled rows per commit.
const BACKFILL_CHUNK: usize = 256;

/// One retained head (rc1's `SignedHead`): the line's chain seq, its fingerprint, its signature and key (a link line
/// has none) and the wall clock it carried, in seconds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Anchor {
    pub(super) seq: u64,
    pub(super) hash: String,
    pub(super) signature: Option<String>,
    pub(super) key_id: Option<String>,
    pub(super) wall: u64,
}

/// A node's retained tip and its sample series' bookkeeping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Checkpoint {
    pub(super) tip: Anchor,
    pub(super) last_sample_seq: u64,
    pub(super) last_sample_wall: u64,
    pub(super) samples: u64,
}

/// The current checkpoint and its stored bytes (the next commit's condition).
#[derive(Clone, Debug)]
pub(super) struct Current {
    checkpoint: Checkpoint,
    raw: Vec<u8>,
}

/// The head a journaled audit body carries, with the node whose chain it is (rc1's `head_from_journal_body`): a unit
/// line under any of rc1's three line recipes, or the notary certificate. `None` for any other body, or a head too
/// wide for a row.
pub(super) fn head_of(bytes: &[u8]) -> Option<(u64, Anchor)> {
    let mut r = Reader::new(bytes);
    let tag = r.text()?;
    let recipe = r.text()?;
    let seq = r.num()?;
    let (anchor, node) = if tag == body::CERT_TAG {
        r.bytes()?;
        let hash = hex(&r.bytes32()?);
        let wall = r.num()? / 1000;
        (anchor(seq, hash, None, None, wall), r.num()?)
    } else {
        let (hash, signature, key_id) = match (tag, recipe) {
            ("audit.v7", "busbar.audit.digest.v7") => {
                r.text()?;
                let hash = r.text()?.to_owned();
                (
                    hash,
                    r.opt_text()?.map(str::to_owned),
                    r.opt_text()?.map(str::to_owned),
                )
            }
            (body::LINK_TAG, "busbar.audit.link.v1")
            | ("audit.billing_line.v1", "busbar.audit.billing_link.v1") => {
                r.bytes32()?;
                let hash = hex(&r.bytes32()?);
                r.num()?;
                (hash, None, None)
            }
            _ => return None,
        };
        // The subject, op class, destination, parent and hook heads, then the wall, mono and node.
        r.text()?;
        r.text()?;
        r.num()?;
        r.num()?;
        r.text()?;
        r.opt_text()?;
        r.opt_num()?;
        r.opt_text()?;
        r.opt_text()?;
        let wall = r.num()?;
        r.num()?;
        (anchor(seq, hash, signature, key_id, wall), r.num()?)
    };
    let widths = [
        Some(anchor.hash.len()),
        anchor.signature.as_ref().map(String::len),
        anchor.key_id.as_ref().map(String::len),
    ];
    let fits = !anchor.hash.is_empty()
        && widths
            .iter()
            .zip(WIDTHS)
            .all(|(width, most)| width.is_none_or(|width| width <= most));
    (anchor.seq != 0 && fits).then_some((node, anchor))
}

fn anchor(
    seq: u64,
    hash: String,
    signature: Option<String>,
    key_id: Option<String>,
    wall: u64,
) -> Anchor {
    Anchor {
        seq,
        hash,
        signature,
        key_id,
        wall,
    }
}

/// The head-history sampler over a node's journaled heads, in journal order.
#[derive(Debug)]
pub(super) struct Fold {
    pub(super) current: Option<Checkpoint>,
    /// The samples this fold added, oldest first.
    pub(super) samples: Vec<Anchor>,
    moved: bool,
}

impl Fold {
    pub(super) fn new(current: Option<&Current>) -> Self {
        Self {
            current: current.map(|current| current.checkpoint.clone()),
            samples: Vec::new(),
            moved: false,
        }
    }

    /// Folds one head: one at or below the tip anchors nothing; a later one is the tip, and a sample when an hour
    /// passed since the last.
    pub(super) fn record(&mut self, head: Anchor) {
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
            Some(checkpoint) if head.seq > checkpoint.tip.seq => {
                let due = head.wall.saturating_sub(checkpoint.last_sample_wall) >= SAMPLE_SECONDS;
                if due {
                    checkpoint.last_sample_seq = head.seq;
                    checkpoint.last_sample_wall = head.wall;
                    checkpoint.samples = checkpoint.samples.saturating_add(1);
                }
                checkpoint.tip = head.clone();
                due
            }
            Some(_) => return,
        };
        if sampled {
            self.samples.push(head);
        }
        self.moved = true;
    }

    /// Folds the heads of node `node`'s `frames`.
    pub(super) fn frames<'a>(
        &mut self,
        node: u64,
        frames: impl IntoIterator<Item = (Class, &'a [u8])>,
    ) {
        for (class, bytes) in frames {
            if class == Class::Transaction {
                if let Some((_, head)) = head_of(bytes).filter(|(of, _)| *of == node) {
                    self.record(head);
                }
            }
        }
    }

    /// What the folded heads commit beside their frames, replacing `previous` exactly: `None` when they carried
    /// no new head.
    pub(super) fn finish(
        self,
        node: u64,
        previous: Option<&Current>,
    ) -> Option<(Vec<Row>, Current)> {
        if !self.moved {
            return None;
        }
        let checkpoint = self.current?;
        let raw = encode_checkpoint(&checkpoint)?;
        let mut rows = vec![Row {
            namespace: namespace(node),
            key: key(node, b'T'),
            expected: Some(previous.map(|current| current.raw.clone())),
            value: Some(raw.clone()),
        }];
        for sample in &self.samples {
            rows.push(Row {
                namespace: namespace(node),
                key: sample_key(node, sample.seq),
                expected: Some(None),
                value: Some(encode_sample(sample)?),
            });
        }
        Some((rows, Current { checkpoint, raw }))
    }
}

fn namespace(node: u64) -> [u8; 16] {
    partition(&NAMESPACE, &[&node.to_be_bytes()])
}

fn key(node: u64, tag: u8) -> Vec<u8> {
    let mut key = Vec::with_capacity(SCHEMA.len() + 17);
    key.extend_from_slice(SCHEMA.as_bytes());
    key.extend_from_slice(&node.to_be_bytes());
    key.push(tag);
    key
}

fn sample_key(node: u64, seq: u64) -> Vec<u8> {
    let mut key = key(node, b'S');
    key.extend_from_slice(&seq.to_be_bytes());
    key
}

fn put_head(out: &mut Vec<u8>, head: &Anchor) -> Option<()> {
    out.extend_from_slice(&head.seq.to_le_bytes());
    out.extend_from_slice(&head.wall.to_le_bytes());
    let texts = [
        Some(&head.hash),
        head.signature.as_ref(),
        head.key_id.as_ref(),
    ];
    for (text, most) in texts.into_iter().zip(WIDTHS) {
        match text {
            None => out.push(0),
            Some(text) if !text.is_empty() && text.len() <= most => {
                out.extend_from_slice(&[1, u8::try_from(text.len()).ok()?]);
                out.extend_from_slice(text.as_bytes());
            }
            Some(_) => return None,
        }
    }
    Some(())
}

pub(super) fn encode_sample(head: &Anchor) -> Option<Vec<u8>> {
    let mut out = SAMPLE_MAGIC.to_vec();
    put_head(&mut out, head)?;
    Some(out)
}

pub(super) fn encode_checkpoint(checkpoint: &Checkpoint) -> Option<Vec<u8>> {
    let mut out = TIP_MAGIC.to_vec();
    put_head(&mut out, &checkpoint.tip)?;
    for n in [
        checkpoint.last_sample_seq,
        checkpoint.last_sample_wall,
        checkpoint.samples,
    ] {
        out.extend_from_slice(&n.to_le_bytes());
    }
    Some(out)
}

/// A row's fields, read in order (`None`: short, malformed or too wide).
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }

    fn num(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    fn text(&mut self, most: usize) -> Option<Option<String>> {
        match self.take(1)? {
            [0] => Some(None),
            [1] => {
                let len = usize::from(*self.take(1)?.first()?);
                if len == 0 || len > most {
                    return None;
                }
                Some(Some(std::str::from_utf8(self.take(len)?).ok()?.to_owned()))
            }
            _ => None,
        }
    }

    fn head(&mut self, magic: &[u8; 8]) -> Option<Anchor> {
        if self.take(8)? != magic {
            return None;
        }
        let (seq, wall) = (self.num()?, self.num()?);
        let [hash, signature, key_id] = WIDTHS;
        let head = anchor(
            seq,
            self.text(hash)??,
            self.text(signature)?,
            self.text(key_id)?,
            wall,
        );
        (seq != 0).then_some(head)
    }
}

pub(super) fn decode_sample(bytes: &[u8]) -> Option<Anchor> {
    let mut fields = Fields(bytes);
    let head = fields.head(SAMPLE_MAGIC)?;
    fields.0.is_empty().then_some(head)
}

pub(super) fn decode_checkpoint(bytes: &[u8]) -> Option<Checkpoint> {
    let mut fields = Fields(bytes);
    let checkpoint = Checkpoint {
        tip: fields.head(TIP_MAGIC)?,
        last_sample_seq: fields.num()?,
        last_sample_wall: fields.num()?,
        samples: fields.num()?,
    };
    let sane = checkpoint.samples != 0
        && checkpoint.last_sample_seq != 0
        && checkpoint.last_sample_seq <= checkpoint.tip.seq
        && (checkpoint.last_sample_seq != checkpoint.tip.seq
            || checkpoint.last_sample_wall == checkpoint.tip.wall);
    (fields.0.is_empty() && sane).then_some(checkpoint)
}

/// A stored series is whole: as many samples as its checkpoint counts, the last one the checkpoint's, strictly
/// increasing and an hour apart.
pub(super) fn whole(checkpoint: &Checkpoint, samples: &[Anchor]) -> bool {
    let Some(last) = samples.last() else {
        return false;
    };
    u64::try_from(samples.len()).ok() == Some(checkpoint.samples)
        && last.seq == checkpoint.last_sample_seq
        && last.wall == checkpoint.last_sample_wall
        && (last.seq != checkpoint.tip.seq || *last == checkpoint.tip)
        && samples.windows(2).all(|pair| match pair {
            [a, b] => b.seq > a.seq && b.wall.saturating_sub(a.wall) >= SAMPLE_SECONDS,
            _ => false,
        })
}

/// The stored tip row of `node`, if any.
async fn stored_tip(store: &CoreStore, node: u64) -> Result<Option<Vec<u8>>, String> {
    let tip = key(node, b'T');
    let read = store
        .read_raw(&[(namespace(node), tip.as_slice())])
        .await
        .map_err(|e| format!("the audit heads: the store answered {e:?}"))?;
    Ok(read.into_iter().flatten().next().map(|row| row.into_vec()))
}

/// The tip as the store keeps it now: after a commit whose answer was lost, the next commit's condition.
pub(super) async fn reload(store: &CoreStore, node: u64) -> Result<Option<Current>, String> {
    let Some(raw) = stored_tip(store, node).await? else {
        return Ok(None);
    };
    let checkpoint = decode_checkpoint(&raw).ok_or("the audit heads: the tip row is corrupt")?;
    Ok(Some(Current { checkpoint, raw }))
}

/// Every stored sample of `node`, oldest first, each at its own key.
async fn stored_samples(store: &CoreStore, node: u64) -> Result<Vec<Anchor>, String> {
    let prefix = key(node, b'S');
    let (mut samples, mut after) = (Vec::new(), None::<Vec<u8>>);
    loop {
        let page = store
            .scan_raw(namespace(node), &prefix, after.as_deref())
            .await
            .map_err(|e| format!("the audit heads: the store answered {e:?}"))?;
        for (at, raw) in &page.rows {
            let head =
                decode_sample(raw.as_slice()).filter(|head| *at == sample_key(node, head.seq));
            samples.push(head.ok_or("the audit heads: a sample row is corrupt")?);
        }
        match page.next {
            Some(next) => after = Some(next),
            None => return Ok(samples),
        }
    }
}

/// The bind's half (rc1's `audit_heads::open`): `frames` is node `node`'s whole journal. A stored tip must equal its
/// fold, sample for sample; a journal with none is backfilled under this process's custody of the journal, samples
/// first and the tip last, so an interrupted backfill resumes. A malformed or contradicting series is refused.
pub(super) async fn open(
    journal: &Journal,
    store: &CoreStore,
    node: u64,
    frames: &[Frame],
) -> Result<Option<Current>, String> {
    let refused = || "the audit heads contradict the node's journal".to_owned();
    let mut fold = Fold::new(None);
    fold.frames(
        node,
        frames
            .iter()
            .map(|frame| (frame.class, frame.body.as_slice())),
    );
    let stored = stored_tip(store, node).await?;
    let present = stored_samples(store, node).await?;
    if let Some(raw) = stored {
        let checkpoint = decode_checkpoint(&raw)
            .filter(|c| whole(c, &present))
            .ok_or_else(refused)?;
        if fold.current.as_ref() != Some(&checkpoint) || present != fold.samples {
            return Err(refused());
        }
        return Ok(Some(Current { checkpoint, raw }));
    }
    let Some(checkpoint) = fold.current.clone() else {
        return if present.is_empty() {
            Ok(None)
        } else {
            Err(refused())
        };
    };
    let missing = fold
        .samples
        .get(present.len()..)
        .filter(|_| fold.samples.starts_with(&present));
    let missing = missing.ok_or_else(refused)?;
    let raw = encode_checkpoint(&checkpoint).ok_or_else(refused)?;
    let mut rows = Vec::with_capacity(missing.len() + 1);
    for sample in missing {
        rows.push(Row {
            namespace: namespace(node),
            key: sample_key(node, sample.seq),
            expected: Some(None),
            value: Some(encode_sample(sample).ok_or_else(refused)?),
        });
    }
    rows.push(Row {
        namespace: namespace(node),
        key: key(node, b'T'),
        expected: Some(None),
        value: Some(raw.clone()),
    });
    for chunk in rows.chunks(BACKFILL_CHUNK) {
        if !journal.guarded(chunk).await? {
            return Err("the journal moved under the audit heads' backfill".to_owned());
        }
    }
    Ok(Some(Current { checkpoint, raw }))
}

#[cfg(test)]
#[path = "heads_tests.rs"]
mod tests;
