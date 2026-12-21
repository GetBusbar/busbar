// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Per-node hash-chained journal (`busbar.journal4`) and binary frame codec.
//!
//! Each frame is a 160-byte header (`BJRN` v1, class, node, seq, epochs, wall/mono, body len, body SHA-256,
//! prev hash, chain hash) plus body. Keys in `partition(busbar.journal4, node BE)`: `R<seq>`, `H@0` (`BBJHEAD1`),
//! `O@0` (`BBJOWN01`), `B@0` (`BBJBASE1`). Appends are single CAS commits guarded by head and owner.

use std::sync::{Arc, Mutex};

use crate::audit::lock;

use busbar_host::store::Durability;

use crate::store::{partition, CoreStore, Outcome, StoreError};

pub(crate) const HEADER: usize = 160;
const MAGIC: &[u8; 4] = b"BJRN";
const VERSION: u16 = 1;
const AT_HASH: usize = 128;
const NAMESPACE: [u8; 16] = *b"busbar.journal4\0";
const HEAD_MAGIC: &[u8; 8] = b"BBJHEAD1";
const OWNER_MAGIC: &[u8; 8] = b"BBJOWN01";
const APPEND_MAX: usize = 256;

/// On-disk journal frame record class (`#[repr(u8)]` wire discriminant).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Class {
    Transaction = 1,
    Access = 2,
    Slice = 3,
    Lease = 4,
    Policy = 5,
    Checkpoint = 6,
    Reconciliation = 7,
    Migration = 8,
    Bootstrap = 9,
    Purge = 10,
    Load = 11,
    ChainBreak = 12,
    StoreRestore = 13,
    FleetOutage = 14,
}

const CLASSES: [Class; 14] = [
    Class::Transaction,
    Class::Access,
    Class::Slice,
    Class::Lease,
    Class::Policy,
    Class::Checkpoint,
    Class::Reconciliation,
    Class::Migration,
    Class::Bootstrap,
    Class::Purge,
    Class::Load,
    Class::ChainBreak,
    Class::StoreRestore,
    Class::FleetOutage,
];

impl Class {
    fn of(code: u8) -> Option<Self> {
        CLASSES.get(usize::from(code).checked_sub(1)?).copied()
    }
}

/// One hash-chained journal frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub class: Class,
    pub node: u64,
    pub node_seq: u64,
    pub lease_epoch: u64,
    pub policy_epoch: u64,
    pub wall: u64,
    pub mono: u64,
    pub body: Vec<u8>,
    pub body_hash: [u8; 32],
    pub prev_hash: [u8; 32],
    pub hash: [u8; 32],
}

impl_one! {
    fn le8(bytes: &[u8], at: usize) -> Option<u64> { Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?)) }
    fn b32(bytes: &[u8], at: usize) -> Option<[u8; 32]> { bytes.get(at..at + 32)?.try_into().ok() }
}

fn header_bytes(c: Class, n: [u64; 6], len: u32, h: [&[u8; 32]; 3]) -> [u8; HEADER] {
    let mut b = [0u8; HEADER];
    b[0..4].copy_from_slice(MAGIC);
    b[4..6].copy_from_slice(&VERSION.to_le_bytes());
    b[6] = c as u8;
    for (i, v) in n.iter().enumerate() {
        b[8 + i * 8..16 + i * 8].copy_from_slice(&v.to_le_bytes());
    }
    b[56..60].copy_from_slice(&len.to_le_bytes());
    for (i, d) in h.iter().enumerate() {
        b[64 + i * 32..96 + i * 32].copy_from_slice(*d);
    }
    b
}

#[cfg(test)]
impl Frame {
    /// Builds and hashes a linked frame for `(node, node_seq)` after `prev`.
    pub fn link(
        class: Class,
        node: u64,
        node_seq: u64,
        wall: u64,
        body: Vec<u8>,
        prev: [u8; 32],
    ) -> Self {
        let mut frame = Self {
            class,
            node,
            node_seq,
            lease_epoch: 0,
            policy_epoch: 0,
            wall,
            mono: 0,
            body_hash: busbar_crypto::sha256(&body),
            body,
            prev_hash: prev,
            hash: [0; 32],
        };
        frame.hash = frame.chain_digest();
        frame
    }
}

impl Frame {
    fn header(&self) -> Option<[u8; HEADER]> {
        let s = self;
        let n = [
            s.node,
            s.node_seq,
            s.lease_epoch,
            s.policy_epoch,
            s.wall,
            s.mono,
        ];
        let h = [&s.body_hash, &s.prev_hash, &s.hash];
        Some(header_bytes(
            s.class,
            n,
            u32::try_from(s.body.len()).ok()?,
            h,
        ))
    }

    /// Encodes a linked frame directly from a borrowed `body` without cloning into [`Frame`].
    pub(crate) fn encode_linked(
        c: Class,
        n: [u64; 3],
        body: &[u8],
        prev: [u8; 32],
    ) -> Option<([u8; 32], Vec<u8>)> {
        let (bh, len) = (busbar_crypto::sha256(body), u32::try_from(body.len()).ok()?);
        let mut h = header_bytes(c, [n[0], n[1], 0, 0, n[2], 0], len, [&bh, &prev, &[0; 32]]);
        let hash = busbar_crypto::sha256(&h[..AT_HASH]);
        h[AT_HASH..HEADER].copy_from_slice(&hash);
        let mut out = Vec::with_capacity(HEADER + body.len());
        out.extend_from_slice(&h);
        out.extend_from_slice(body);
        Some((hash, out))
    }

    impl_one! {
        fn chain_digest(&self) -> [u8; 32] { let header = self.header().unwrap_or([0; HEADER]); busbar_crypto::sha256(header.get(..AT_HASH).unwrap_or_default()) }
        /// Encodes this frame to its on-disk bytes.
        pub fn encode(&self) -> Option<Vec<u8>> { let mut out = self.header()?.to_vec(); out.extend_from_slice(&self.body); Some(out) }
        /// Verifies body SHA-256 and header chain digest.
        pub fn verified(&self) -> bool { self.body_hash == busbar_crypto::sha256(&self.body) && self.hash == self.chain_digest() }
    }

    /// Decodes a frame header and body (digest verification is separate via [`Frame::verified`]).
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (header, body) = bytes.split_at_checked(HEADER)?;
        let reserved = header.get(7) == Some(&0) && header.get(60..64) == Some(&[0u8; 4][..]);
        let version = u16::from_le_bytes(header.get(4..6)?.try_into().ok()?);
        let body_len = u32::from_le_bytes(header.get(56..60)?.try_into().ok()?);
        if header.get(..4) != Some(&MAGIC[..])
            || version != VERSION
            || !reserved
            || usize::try_from(body_len).ok() != Some(body.len())
        {
            return None;
        }
        Some(Self {
            class: Class::of(*header.get(6)?)?,
            node: le8(header, 8)?,
            node_seq: le8(header, 16)?,
            lease_epoch: le8(header, 24)?,
            policy_epoch: le8(header, 32)?,
            wall: le8(header, 40)?,
            mono: le8(header, 48)?,
            body: body.to_vec(),
            body_hash: b32(header, 64)?,
            prev_hash: b32(header, 96)?,
            hash: b32(header, AT_HASH)?,
        })
    }
}

/// Length-framed binary body encoder (`LE = true` for journal bodies, `false` for BE audit bodies).
#[derive(Debug, Default)]
pub struct Framed<const LE: bool>(Vec<u8>);

pub type Body = Framed<true>;

impl<const LE: bool> Framed<LE> {
    pub fn bytes(&mut self, value: &[u8]) -> &mut Self {
        if LE {
            self.num(u64::try_from(value.len()).unwrap_or(u64::MAX));
        } else {
            let len = u32::try_from(value.len()).unwrap_or(u32::MAX);
            self.0.extend_from_slice(&len.to_be_bytes());
        }
        self.0.extend_from_slice(value);
        self
    }

    impl_one! {
        pub fn text(&mut self, value: &str) -> &mut Self { self.bytes(value.as_bytes()) }
        pub fn opt_text(&mut self, value: Option<&str>) -> &mut Self { match value { None => self.num(0), Some(value) => self.num(1).text(value) } }
        pub fn clear(&mut self) { self.0.clear(); }
        pub fn as_slice(&self) -> &[u8] { &self.0 }
        pub fn extend(&mut self, raw: &[u8]) { self.0.extend_from_slice(raw); }
        pub fn finish(self) -> Vec<u8> { self.0 }
    }

    pub fn num(&mut self, value: u64) -> &mut Self {
        let bytes = if LE {
            value.to_le_bytes()
        } else {
            value.to_be_bytes()
        };
        self.0.extend_from_slice(&bytes);
        self
    }
}

/// Length-framed binary body decoder corresponding to [`Framed`].
#[derive(Debug, Clone)]
pub struct Fields<'a, const LE: bool>(&'a [u8]);

pub type Reader<'a> = Fields<'a, true>;

impl<'a, const LE: bool> Fields<'a, LE> {
    impl_one! {
        pub fn new(body: &'a [u8]) -> Self { Self(body) }
        fn take(&mut self, n: usize) -> Option<&'a [u8]> { let (head, rest) = self.0.split_at_checked(n)?; self.0 = rest; Some(head) }
        pub fn text(&mut self) -> Option<&'a str> { std::str::from_utf8(self.bytes()?).ok() }
        pub fn bytes32(&mut self) -> Option<[u8; 32]> { self.bytes()?.try_into().ok() }
        pub fn peek_text(&self) -> Option<&'a str> { self.clone().text() }
        pub fn done(&self) -> bool { self.0.is_empty() }
        pub fn rest(&self) -> &'a [u8] { self.0 }
    }

    pub fn num(&mut self) -> Option<u64> {
        let bytes = self.take(8)?.try_into().ok()?;
        Some(if LE {
            u64::from_le_bytes(bytes)
        } else {
            u64::from_be_bytes(bytes)
        })
    }

    pub fn bytes(&mut self) -> Option<&'a [u8]> {
        let len = if LE {
            usize::try_from(self.num()?).ok()?
        } else {
            usize::try_from(u32::from_be_bytes(self.take(4)?.try_into().ok()?)).ok()?
        };
        self.take(len)
    }

    pub fn opt_text(&mut self) -> Option<Option<&'a str>> {
        match self.num()? {
            0 => Some(None),
            1 => Some(Some(self.text()?)),
            _ => None,
        }
    }

    pub fn opt_num(&mut self) -> Option<Option<u64>> {
        match self.num()? {
            0 => Some(None),
            1 => Some(Some(self.num()?)),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Head {
    count: u64,
    sequence: u64,
    hash: [u8; 32],
}

impl Head {
    fn encode(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(56);
        out.extend_from_slice(HEAD_MAGIC);
        out.extend_from_slice(&self.count.to_le_bytes());
        out.extend_from_slice(&self.sequence.to_le_bytes());
        out.extend_from_slice(&self.hash);
        out
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let head = Self {
            count: le8(bytes, 8)?,
            sequence: le8(bytes, 16)?,
            hash: b32(bytes, 24)?,
        };
        (bytes.len() == 56
            && bytes.get(..8) == Some(&HEAD_MAGIC[..])
            && head.count != 0
            && head.sequence != 0)
            .then_some(head)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Tail {
    pub(crate) chain_seq: u64,
    pub(crate) node_seq: u64,
    pub(crate) fp: [u8; 32],
}

// `B@0` retention base (`BBJBASE1` ‖ count ‖ seq ‖ hash ‖ seal ‖ chain_seq ‖ node_seq ‖ fp ‖ kept Bootstrap frames, LE).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Base {
    head: Head,
    tail: Tail,
    kept: Vec<Vec<u8>>,
}

const KEEP_MAX: usize = 4;
#[cfg(test)]
const KEEP_BYTES: usize = 8 * 1024;
const BASE_FIXED: usize = 140;

impl Base {
    fn encode(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(BASE_FIXED + self.kept.iter().map(|k| 4 + k.len()).sum::<usize>());
        out.extend_from_slice(b"BBJBASE1");
        for n in [self.head.count, self.head.sequence] {
            out.extend_from_slice(&n.to_le_bytes());
        }
        out.extend_from_slice(&self.head.hash);
        out.extend_from_slice(&[0; 32]);
        for n in [self.tail.chain_seq, self.tail.node_seq] {
            out.extend_from_slice(&n.to_le_bytes());
        }
        out.extend_from_slice(&self.tail.fp);
        out.extend_from_slice(
            &u32::try_from(self.kept.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        for kept in &self.kept {
            out.extend_from_slice(&u32::try_from(kept.len()).unwrap_or(u32::MAX).to_le_bytes());
            out.extend_from_slice(kept);
        }
        out
    }

    #[cfg(test)]
    fn decode(node: u64, bytes: &[u8]) -> Option<Self> {
        let le4 =
            |at: usize| Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?) as usize);
        let base = Self {
            head: Head {
                count: le8(bytes, 8)?,
                sequence: le8(bytes, 16)?,
                hash: b32(bytes, 24)?,
            },
            tail: Tail {
                chain_seq: le8(bytes, 88)?,
                node_seq: le8(bytes, 96)?,
                fp: b32(bytes, 104)?,
            },
            kept: Vec::new(),
        };
        let count = le4(136)?;
        if bytes.get(..8) != Some(b"BBJBASE1".as_slice())
            || base.head.count == 0
            || base.head.sequence == 0
            || base.tail.node_seq > base.head.sequence
            || count > KEEP_MAX
            || bytes.len() - BASE_FIXED > KEEP_BYTES
        {
            return None;
        }
        let (mut at, mut previous, mut kept) = (BASE_FIXED, 0, Vec::with_capacity(count));
        for _ in 0..count {
            let end = at.checked_add(4)?.checked_add(le4(at)?)?;
            let original = bytes.get(at + 4..end)?;
            let frame = Frame::decode(original).filter(|f| {
                f.verified() && f.node == node && f.encode().as_deref() == Some(original)
            })?;
            if frame.node_seq <= previous || frame.node_seq > base.head.sequence {
                return None;
            }
            (previous, at) = (frame.node_seq, end);
            kept.push(original.to_vec());
        }
        (at == bytes.len()).then_some(Self { kept, ..base })
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Row {
    pub(crate) namespace: [u8; 16],
    pub(crate) key: Vec<u8>,
    pub(crate) expected: Option<Option<Vec<u8>>>,
    pub(crate) value: Option<Vec<u8>>,
}

#[derive(Debug, Default)]
struct Selected {
    head: Head,
    stored: Option<Vec<u8>>,
    owner: Option<Vec<u8>>,
    base: Option<(Base, Vec<u8>)>,
    deleted: u64,
    originals: Vec<Vec<u8>>,
}

impl Selected {
    impl_one! { fn below(&self) -> u64 { self.base.as_ref().map_or(0, |(base, _)| base.head.count) } }
}

/// Per-node append-only journal backed by [`CoreStore`].
#[derive(Debug)]
pub struct Journal {
    store: Arc<CoreStore>,
    node: u64,
    namespace: [u8; 16],
    selected: Mutex<Selected>,
    // Serializes commits; bool tracks whether audit heads tip must be reloaded before the next commit.
    driver: tokio::sync::Mutex<bool>,
}

impl_one! { fn store_error(error: StoreError) -> String { format!("the journal: the store answered {error:?}") } }

impl Journal {
    /// Opens `node`'s journal in `store`, refusing rebased journals.
    pub async fn open(store: Arc<CoreStore>, node: u64) -> Result<Self, String> {
        if node == 0 {
            return Err("the journal: node 0 names no journal".to_owned());
        }
        let journal = Self {
            namespace: partition(&NAMESPACE, &[&node.to_be_bytes()]),
            store,
            node,
            selected: Mutex::default(),
            driver: tokio::sync::Mutex::default(),
        };
        let rows = [
            journal.key(b'H', 0),
            journal.key(b'O', 0),
            journal.key(b'B', 0),
        ];
        let at: Vec<([u8; 16], &[u8])> = rows
            .iter()
            .map(|key| (journal.namespace, key.as_slice()))
            .collect();
        let mut read = journal
            .store
            .read_raw(&at)
            .await
            .map_err(store_error)?
            .into_iter();
        let (head, owner, base) = (
            read.next().flatten(),
            read.next().flatten(),
            read.next().flatten(),
        );
        if base.is_some() {
            return Err(
                "the journal was rebased by a retention cut, which this build does not read yet"
                    .to_owned(),
            );
        }
        if head.is_some() != owner.is_some() {
            return Err("the journal's head and owner rows disagree".to_owned());
        }
        let stored = head.map(|head| head.into_vec());
        let selected = Selected {
            head: match &stored {
                Some(bytes) => Head::decode(bytes).ok_or("the journal's head row is corrupt")?,
                None => Head::default(),
            },
            stored,
            owner: owner.map(|owner| owner.into_vec()),
            ..Selected::default()
        };
        *lock(&journal.selected) = selected;
        Ok(journal)
    }

    impl_one! {
        fn key(&self, tag: u8, ordinal: u64) -> Vec<u8> { let mut key = Vec::with_capacity(33); key.extend_from_slice(&NAMESPACE); key.extend_from_slice(&self.node.to_be_bytes()); key.push(tag); key.extend_from_slice(&ordinal.to_be_bytes()); key }
        pub fn sequence(&self) -> u64 { lock(&self.selected).head.sequence }
        pub(crate) fn store(&self) -> &CoreStore { &self.store }
        pub(crate) fn limits(&self) -> (usize, usize) { let room = self.store.store().max_out().saturating_sub(64 * 1024); let frames = APPEND_MAX.min((room / 1024).max(1)); (frames, room.saturating_sub(frames * 512)) }
        pub(crate) fn ephemeral(&self) -> bool { self.store.store().info().durability == Durability::Ephemeral }
        pub(crate) fn base(&self) -> u64 { lock(&self.selected).below() }
        pub(crate) fn has_pending_deletes(&self) -> bool { let selected = lock(&self.selected); selected.deleted < selected.below() }
    }

    pub(crate) async fn driver(&self) -> tokio::sync::MutexGuard<'_, bool> {
        self.driver.lock().await
    }

    impl_one! {
        fn owner(&self) -> Vec<u8> { let (epoch, writer) = self.store.writer(); let mut out = Vec::with_capacity(32); out.extend_from_slice(OWNER_MAGIC); out.extend_from_slice(&epoch.to_le_bytes()); out.extend_from_slice(&writer); out }
    }

    /// Reads and verifies frames at `from..from + count` up to the selected head.
    pub async fn frames_at(&self, from: u64, count: u64) -> Result<Vec<Frame>, String> {
        let keys: Vec<Vec<u8>> = (from..from.saturating_add(count))
            .map(|at| self.key(b'R', at))
            .collect();
        let at: Vec<([u8; 16], &[u8])> = keys
            .iter()
            .map(|key| (self.namespace, key.as_slice()))
            .collect();
        let rows = self.store.read_raw(&at).await.map_err(store_error)?;
        let mut frames = Vec::new();
        for row in rows.into_iter().flatten() {
            let bytes = row.as_slice();
            let frame = Frame::decode(bytes)
                .filter(|frame| frame.verified() && frame.node == self.node)
                .filter(|frame| frame.encode().as_deref() == Some(bytes))
                .ok_or("a journal frame does not verify")?;
            frames.push(frame);
        }
        Ok(frames)
    }

    /// Reads and verifies all frames from 1 through the selected head (digests, links, sequence).
    pub async fn frames(&self) -> Result<Vec<Frame>, String> {
        let head = lock(&self.selected).head;
        let mut frames: Vec<Frame> = Vec::new();
        let (mut prev, mut sequence) = ([0u8; 32], None::<u64>);
        for ordinal in 1..=head.count {
            let key = self.key(b'R', ordinal);
            let row = self
                .store
                .read_raw(&[(self.namespace, key.as_slice())])
                .await
                .map_err(store_error)?
                .pop()
                .flatten()
                .ok_or_else(|| format!("the journal's frame {ordinal} is missing"))?;
            let bytes = row.as_slice();
            let frame = Frame::decode(bytes)
                .filter(|frame| frame.verified() && frame.node == self.node && frame.node_seq != 0)
                .filter(|frame| frame.encode().as_deref() == Some(bytes))
                .ok_or_else(|| format!("the journal's frame {ordinal} does not verify"))?;
            if frame.prev_hash != prev
                || sequence.is_some_and(|last| last.checked_add(1) != Some(frame.node_seq))
            {
                return Err(format!(
                    "the journal's frame {ordinal} does not link to the one before it"
                ));
            }
            (prev, sequence) = (frame.hash, Some(frame.node_seq));
            frames.push(frame);
        }
        if frames.last().map_or(Head::default(), |last| Head {
            count: head.count,
            sequence: last.node_seq,
            hash: last.hash,
        }) != head
        {
            return Err("the journal's frames do not end at its head".to_owned());
        }
        Ok(frames)
    }

    // Appends frames and `extra` rows in one CAS commit; reconciles unseen prior commits and returns count committed.
    pub(crate) async fn append<B: AsRef<[u8]>>(
        &self,
        entries: &[(Class, u64, B)],
        extra: &[Row],
    ) -> Result<usize, String> {
        if entries.is_empty() || entries.len() > APPEND_MAX {
            return Err("the journal: an append carries 1 to 256 frames".to_owned());
        }
        let owner = self.owner();
        let (previous, stored, held) = {
            let selected = lock(&self.selected);
            (
                selected.head,
                selected.stored.clone(),
                selected.owner.clone(),
            )
        };
        if held.as_ref().is_some_and(|held| *held != owner) {
            return Err("the journal is owned by another writer".to_owned());
        }
        let mut head = previous;
        let mut rows = Vec::with_capacity(entries.len() + extra.len() + 2);
        let (mut heads, mut originals) = (Vec::with_capacity(entries.len()), Vec::new());
        for (class, wall, body) in entries {
            let node_seq = head
                .sequence
                .checked_add(1)
                .ok_or("the journal's sequence overflowed")?;
            let hdr = Frame::encode_linked(
                *class,
                [self.node, node_seq, *wall],
                body.as_ref(),
                head.hash,
            );
            let (hash, bytes) = hdr.ok_or("the journal: a frame is too long")?;
            head = Head {
                count: head
                    .count
                    .checked_add(1)
                    .ok_or("the journal's count overflowed")?,
                sequence: node_seq,
                hash,
            };
            if *class == Class::Bootstrap {
                originals.push(bytes.clone());
            }
            rows.push(self.row(b'R', head.count, Some(None), Some(bytes)));
            heads.push(head);
        }
        if held.is_none() {
            rows.push(self.row(b'O', 0, None, Some(owner.clone())));
        }
        rows.extend_from_slice(extra);
        let head_bytes = head.encode();
        rows.push(self.row(b'H', 0, None, Some(head_bytes.clone())));
        if self.commit(&rows, stored, held).await? {
            let mut selected = lock(&self.selected);
            selected.head = head;
            selected.stored = Some(head_bytes);
            selected.owner = Some(owner);
            selected.originals.extend(originals);
            return Ok(entries.len());
        }
        // An earlier commit of this run's first frames may have applied unseen: the stored head is then the head
        // after them.
        let key = self.key(b'H', 0);
        let stored = self
            .store
            .read_raw(&[(self.namespace, key.as_slice())])
            .await
            .map_err(store_error)?
            .into_iter()
            .flatten()
            .next();
        let applied = stored.as_ref().and_then(|row| {
            heads
                .iter()
                .position(|head| head.encode().as_slice() == row.as_slice())
        });
        match (applied, stored) {
            (Some(at), Some(row)) => {
                let mut selected = lock(&self.selected);
                selected.head = heads.get(at).copied().unwrap_or(previous);
                selected.stored = Some(row.into_vec());
                selected.owner = Some(owner);
                Ok(at + 1)
            }
            _ => Err("the journal moved under this append: nothing was written".to_owned()),
        }
    }

    fn row(
        &self,
        tag: u8,
        ordinal: u64,
        expected: Option<Option<Vec<u8>>>,
        value: Option<Vec<u8>>,
    ) -> Row {
        Row {
            namespace: self.namespace,
            key: self.key(tag, ordinal),
            expected,
            value,
        }
    }

    async fn commit(
        &self,
        rows: &[Row],
        stored: Option<Vec<u8>>,
        owner: Option<Vec<u8>>,
    ) -> Result<bool, String> {
        let mut conditions = vec![
            (self.namespace, self.key(b'H', 0), stored.as_deref()),
            (self.namespace, self.key(b'O', 0), owner.as_deref()),
        ];
        let mut writes = Vec::with_capacity(rows.len());
        for row in rows {
            if let Some(expected) = &row.expected {
                conditions.push((row.namespace, row.key.clone(), expected.as_deref()));
            }
            writes.push((row.namespace, row.key.clone(), row.value.as_deref()));
        }
        match self
            .store
            .commit_raw(&conditions, &writes)
            .await
            .map_err(store_error)?
        {
            Outcome::Applied => Ok(true),
            Outcome::Conflict => Ok(false),
        }
    }

    pub(crate) async fn guarded(&self, rows: &[Row]) -> Result<bool, String> {
        let (stored, owner) = {
            let selected = lock(&self.selected);
            (selected.stored.clone(), selected.owner.clone())
        };
        if owner.is_none() {
            return Err("the journal has no owner yet".to_owned());
        }
        self.commit(rows, stored, owner).await
    }

    // Advances Ephemeral retention base to `through` (preserving Bootstrap originals) before deleting rows below it.
    pub(crate) async fn cut(&self, through: u64, tail: Tail) -> Result<bool, String> {
        let (count, previous, deleted, originals) = {
            let selected = lock(&self.selected);
            (
                selected.head.count,
                selected.base.clone(),
                selected.deleted,
                selected.originals.clone(),
            )
        };
        let below = previous.as_ref().map_or(0, |(base, _)| base.head.count);
        if !self.ephemeral() || through <= below || through > count || deleted < below {
            return self.delete_below().await.map(|()| false);
        }
        let frame = self
            .frames_at(through, 1)
            .await?
            .pop()
            .ok_or("the journal's cut position reads nothing")?;
        let base = Base {
            head: Head {
                count: through,
                sequence: frame.node_seq,
                hash: frame.hash,
            },
            tail,
            kept: originals
                .into_iter()
                .filter(|original| {
                    Frame::decode(original).is_some_and(|f| f.node_seq <= frame.node_seq)
                })
                .take(KEEP_MAX)
                .collect(),
        };
        let encoded = base.encode();
        let moved = self.row(
            b'B',
            0,
            Some(previous.map(|(_, raw)| raw)),
            Some(encoded.clone()),
        );
        if !self.guarded(&[moved]).await? {
            return Err("the journal moved under its cut".to_owned());
        }
        lock(&self.selected).base = Some((base, encoded));
        self.delete_below().await.map(|()| true)
    }

    pub(crate) async fn delete_below(&self) -> Result<(), String> {
        loop {
            let (base, deleted) = {
                let selected = lock(&self.selected);
                (selected.below(), selected.deleted)
            };
            if deleted >= base {
                return Ok(());
            }
            let to = base.min(deleted.saturating_add(APPEND_MAX as u64));
            let rows: Vec<Row> = (deleted + 1..=to)
                .map(|at| self.row(b'R', at, None, None))
                .collect();
            if !self.guarded(&rows).await? {
                return Err("the journal moved under its cut".to_owned());
            }
            lock(&self.selected).deleted = to;
        }
    }
}

#[cfg(test)]
#[path = "journal_fixture_tests.rs"]
pub(crate) mod fixture;

#[cfg(test)]
#[path = "journal_tests.rs"]
mod tests;
