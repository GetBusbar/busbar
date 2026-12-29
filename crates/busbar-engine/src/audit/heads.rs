// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Permanent hourly audit head samples and current tip (`busbar.audit.heads.v1`), stored separately from
//! journal frames so pruned frames retain their anchors.
//!
//! Namespace `busbar.audhead1` partitioned by node (BE); keys `busbar.audit.heads.v1 ‖ node (BE) ‖ T` (tip)
//! and `‖ S ‖ seq (BE)` (sample); values `BBAHTIP1 ‖ head ‖ last_sample_seq ‖ wall ‖ samples` and `BBAHSMP1 ‖ head`.

use super::body::{self, Reader};
use crate::journal::{Class, Frame, Journal, Row};
use crate::store::{partition, CoreStore};

pub(super) const SAMPLE_SECONDS: u64 = 3_600;
const SCHEMA: &str = "busbar.audit.heads.v1";
const NAMESPACE: [u8; 16] = *b"busbar.audhead1\0";
const TIP_MAGIC: &[u8; 8] = b"BBAHTIP1";
const SAMPLE_MAGIC: &[u8; 8] = b"BBAHSMP1";
const WIDTHS: [usize; 3] = [64, 128, 16];
const BACKFILL_CHUNK: usize = 256;

impl_one! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) struct Head { pub(super) node: u64, pub(super) seq: u64, pub(super) hash: [u8; 32], pub(super) wall: u64 }
    // Raw 32-byte digest until encoding/display; `Text` covers legacy `audit.v7` or non-32-byte-hex rows.
    #[derive(Clone, Debug)]
    pub(super) enum Hash { Digest([u8; 32]), Text(String) }
    fn hex32(bytes: &[u8; 32]) -> [u8; 64] { const D: &[u8; 16] = b"0123456789abcdef"; let mut out = [0u8; 64]; for (dst, &b) in out.as_chunks_mut::<2>().0.iter_mut().zip(bytes) { dst[0] = D[usize::from(b >> 4)]; dst[1] = D[usize::from(b & 0xf)]; } out }
    fn parse_hex32(bytes: &[u8]) -> Option<[u8; 32]> { if bytes.len() != 64 { return None; } let nib = |b: u8| match b { b'0'..=b'9' => Some(b - b'0'), b'a'..=b'f' => Some(b - b'a' + 10), _ => None }; let mut out = [0u8; 32]; for (slot, pair) in out.iter_mut().zip(bytes.as_chunks::<2>().0) { *slot = (nib(pair[0])? << 4) | nib(pair[1])?; } Some(out) }
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(super) struct Anchor { pub(super) seq: u64, pub(super) hash: Hash, pub(super) signature: Option<String>, pub(super) key_id: Option<String>, pub(super) wall: u64 }
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(super) struct Checkpoint { pub(super) tip: Anchor, pub(super) last_sample_seq: u64, pub(super) last_sample_wall: u64, pub(super) samples: u64 }
    #[derive(Clone, Debug)]
    pub(super) struct Current { checkpoint: Checkpoint, raw: Vec<u8> }
}

impl Hash {
    impl_one! {
        fn len(&self) -> usize { match self { Self::Digest(_) => 64, Self::Text(s) => s.len() } }
        fn is_empty(&self) -> bool { matches!(self, Self::Text(s) if s.is_empty()) }
    }
}

impl PartialEq for Hash {
    impl_one! { fn eq(&self, other: &Self) -> bool { match (self, other) { (Self::Digest(a), Self::Digest(b)) => a == b, (Self::Text(a), Self::Text(b)) => a == b, (Self::Digest(d), Self::Text(t)) | (Self::Text(t), Self::Digest(d)) => t.as_bytes() == hex32(d).as_slice() } } }
}

impl Eq for Hash {}

pub(super) fn head_of(bytes: &[u8]) -> Option<(u64, Anchor)> {
    let mut r = Reader::new(bytes);
    let tag = r.text()?;
    let recipe = r.text()?;
    let seq = r.num()?;
    let (anchor, node) = if tag == body::CERT_TAG {
        r.bytes()?;
        let hash = Hash::Digest(r.bytes32()?);
        let wall = r.num()? / 1000;
        (anchor(seq, hash, None, None, wall), r.num()?)
    } else {
        let (hash, signature, key_id) = match (tag, recipe) {
            ("audit.v7", "busbar.audit.digest.v7") => {
                r.text()?;
                let text = r.text()?;
                let hash = parse_hex32(text.as_bytes())
                    .map_or_else(|| Hash::Text(text.to_owned()), Hash::Digest);
                (
                    hash,
                    r.opt_text()?.map(str::to_owned),
                    r.opt_text()?.map(str::to_owned),
                )
            }
            (body::LINK_TAG, "busbar.audit.link.v1")
            | ("audit.billing_line.v1", "busbar.audit.billing_link.v1") => {
                r.bytes32()?;
                let hash = Hash::Digest(r.bytes32()?);
                r.num()?;
                (hash, None, None)
            }
            _ => return None,
        };
        // Skip subject, op class, destination, parent, and hook heads before wall/mono/node.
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

impl_one! {
    fn anchor(seq: u64, hash: Hash, signature: Option<String>, key_id: Option<String>, wall: u64) -> Anchor { Anchor { seq, hash, signature, key_id, wall } }
}

#[derive(Debug)]
pub(super) struct Fold {
    pub(super) current: Option<Checkpoint>,
    pub(super) samples: Vec<Anchor>,
    moved: bool,
}

impl Fold {
    impl_one! {
        pub(super) fn new(current: Option<&Current>) -> Self { Self { current: current.map(|c| c.checkpoint.clone()), samples: Vec::new(), moved: false } }
        pub(super) fn record(&mut self, head: Anchor) { match &mut self.current { None => { self.samples.push(head.clone()); self.current = Some(Checkpoint { last_sample_seq: head.seq, last_sample_wall: head.wall, samples: 1, tip: head }); } Some(c) if head.seq > c.tip.seq => { if head.wall.saturating_sub(c.last_sample_wall) >= SAMPLE_SECONDS { (c.last_sample_seq, c.last_sample_wall, c.samples) = (head.seq, head.wall, c.samples.saturating_add(1)); self.samples.push(head.clone()); } c.tip = head; } Some(_) => return } self.moved = true; }
        pub(super) fn record_head(&mut self, node: u64, head: Head) { if head.node == node && head.seq != 0 { self.record(anchor(head.seq, Hash::Digest(head.hash), None, None, head.wall)); } }
        pub(super) fn frames<'a>(&mut self, node: u64, frames: impl IntoIterator<Item = (Class, &'a [u8])>) { for (class, bytes) in frames { if class == Class::Transaction { if let Some((_, head)) = head_of(bytes).filter(|(of, _)| *of == node) { self.record(head); } } } }
    }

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

impl_one! {
    fn namespace(node: u64) -> [u8; 16] { partition(&NAMESPACE, &[&node.to_be_bytes()]) }
    fn sample_key(node: u64, seq: u64) -> Vec<u8> { let mut key = key(node, b'S'); key.extend_from_slice(&seq.to_be_bytes()); key }
    fn key(node: u64, tag: u8) -> Vec<u8> { let mut key = Vec::with_capacity(SCHEMA.len() + 17); key.extend_from_slice(SCHEMA.as_bytes()); key.extend_from_slice(&node.to_be_bytes()); key.push(tag); key }
    pub(super) fn encode_sample(head: &Anchor) -> Option<Vec<u8>> { let mut out = Vec::with_capacity(92); out.extend_from_slice(SAMPLE_MAGIC); put_head(&mut out, head)?; Some(out) }
    pub(super) fn encode_checkpoint(checkpoint: &Checkpoint) -> Option<Vec<u8>> { let mut out = Vec::with_capacity(116); out.extend_from_slice(TIP_MAGIC); put_head(&mut out, &checkpoint.tip)?; for n in [checkpoint.last_sample_seq, checkpoint.last_sample_wall, checkpoint.samples] { out.extend_from_slice(&n.to_le_bytes()); } Some(out) }
    fn put_head(out: &mut Vec<u8>, head: &Anchor) -> Option<()> { out.extend_from_slice(&head.seq.to_le_bytes()); out.extend_from_slice(&head.wall.to_le_bytes()); match &head.hash { Hash::Digest(bytes) => { out.extend_from_slice(&[1, 64]); out.extend_from_slice(&hex32(bytes)); } Hash::Text(text) if !text.is_empty() && text.len() <= WIDTHS[0] => { out.extend_from_slice(&[1, u8::try_from(text.len()).ok()?]); out.extend_from_slice(text.as_bytes()); } Hash::Text(_) => return None } for (text, most) in [(head.signature.as_ref(), WIDTHS[1]), (head.key_id.as_ref(), WIDTHS[2])] { match text { None => out.push(0), Some(text) if !text.is_empty() && text.len() <= most => { out.extend_from_slice(&[1, u8::try_from(text.len()).ok()?]); out.extend_from_slice(text.as_bytes()); } Some(_) => return None } } Some(()) }
}

struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    impl_one! {
        fn take(&mut self, n: usize) -> Option<&'a [u8]> { let (head, rest) = self.0.split_at_checked(n)?; self.0 = rest; Some(head) }
        fn num(&mut self) -> Option<u64> { Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?)) }
        fn text(&mut self, most: usize) -> Option<Option<String>> { match self.take(1)? { [0] => Some(None), [1] => { let len = usize::from(*self.take(1)?.first()?); if len == 0 || len > most { return None; } Some(Some(std::str::from_utf8(self.take(len)?).ok()?.to_owned())) } _ => None } }
        fn hash(&mut self) -> Option<Hash> { if self.take(1)? != [1] { return None; } let len = usize::from(*self.take(1)?.first()?); if len == 0 || len > WIDTHS[0] { return None; } let raw = self.take(len)?; match parse_hex32(raw) { Some(digest) => Some(Hash::Digest(digest)), None => Some(Hash::Text(std::str::from_utf8(raw).ok()?.to_owned())) } }
        fn head(&mut self, magic: &[u8; 8]) -> Option<Anchor> { if self.take(8)? != magic { return None; } let (seq, wall) = (self.num()?, self.num()?); let head = anchor(seq, self.hash()?, self.text(WIDTHS[1])?, self.text(WIDTHS[2])?, wall); (seq != 0).then_some(head) }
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

async fn stored_tip(store: &CoreStore, node: u64) -> Result<Option<Vec<u8>>, String> {
    let tip = key(node, b'T');
    let read = store
        .read_raw(&[(namespace(node), tip.as_slice())])
        .await
        .map_err(|e| format!("the audit heads: the store answered {e:?}"))?;
    Ok(read.into_iter().flatten().next().map(|row| row.into_vec()))
}

pub(super) async fn reload(store: &CoreStore, node: u64) -> Result<Option<Current>, String> {
    let Some(raw) = stored_tip(store, node).await? else {
        return Ok(None);
    };
    let checkpoint = decode_checkpoint(&raw).ok_or("the audit heads: the tip row is corrupt")?;
    Ok(Some(Current { checkpoint, raw }))
}

async fn stored_samples(store: &CoreStore, node: u64) -> Result<Vec<Anchor>, String> {
    let prefix = key(node, b'S');
    let page = store
        .scan_all_raw(namespace(node), &prefix)
        .await
        .map_err(|e| format!("the audit heads: the store answered {e:?}"))?;
    let mut samples = Vec::with_capacity(page.rows.len());
    for (at, raw) in &page.rows {
        let head = decode_sample(raw.as_slice()).filter(|head| *at == sample_key(node, head.seq));
        samples.push(head.ok_or("the audit heads: a sample row is corrupt")?);
    }
    Ok(samples)
}

// Verifies stored heads against the full journal fold, or backfills samples-first then tip so interrupted backfills resume.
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
