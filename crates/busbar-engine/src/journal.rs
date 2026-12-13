// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The node's journal (rc1's `busbar-kernel-wal` codec and `persistence/journal.rs` custody), byte for byte, so a
//! journal rc1 wrote reads here and one this writes reads on rc1.
//!
//! A frame is a fixed 160-byte header and its body: magic `BJRN`, layout version 1 (u16 LE), the class byte, a zero
//! byte, then node, node_seq, lease epoch, policy epoch, wall and mono (u64 LE each), the body length (u32 LE), four
//! zero bytes, the body's SHA-256, the predecessor's chain hash, and this frame's chain hash: SHA-256 over every
//! header byte before it. A body is built field by field: text and bytes carry a u64 LE length, a number is 8 bytes
//! LE, a ledger figure 16 bytes LE.
//!
//! The store keeps one node's journal in namespace `busbar.journal4` partitioned by the node (big-endian), at keys
//! `busbar.journal4\0 ‖ node (BE) ‖ tag ‖ ordinal (BE)`: `R`<ordinal> the frames from 1, `H`@0 the head
//! (`BBJHEAD1` ‖ count ‖ last node_seq ‖ last hash, LE), `O`@0 the owner (`BBJOWN01` ‖ writer epoch (LE) ‖ writer),
//! `B`@0 the retention base. An append is ONE commit guarded by the head and owner it extends: the frames' rows
//! (each absent before), the owner on the first, and the new head. A reader walks the frames from 1, verifying each
//! frame's digests, its link and its sequence, to the head the store selected.

use std::sync::{Arc, Mutex};

use crate::audit::lock;

use busbar_host::store::Durability;

use crate::store::{partition, CoreStore, Outcome, StoreError};

/// The fixed header's length, and where its fields sit.
pub(crate) const HEADER: usize = 160;
const MAGIC: &[u8; 4] = b"BJRN";
const VERSION: u16 = 1;
const AT_HASH: usize = 128;
/// The journal owner namespace, and the head and owner rows' magic.
const NAMESPACE: [u8; 16] = *b"busbar.journal4\0";
const HEAD_MAGIC: &[u8; 8] = b"BBJHEAD1";
const OWNER_MAGIC: &[u8; 8] = b"BBJOWN01";
/// The most frames one append carries.
const APPEND_MAX: usize = 256;

/// What a frame is about: rc1's `RecordClass`, one pinned byte on the medium.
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

/// Every class, by its byte less one.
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

/// One frame of the chain (rc1's `JournalRecord`).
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

fn le8(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

fn b32(bytes: &[u8], at: usize) -> Option<[u8; 32]> {
    bytes.get(at..at + 32)?.try_into().ok()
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

impl Frame {
    /// The frame of `class` carrying `body` as node `node`'s `node_seq`th, linked after `prev`, at `wall` seconds.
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

    /// The header, its chain hash field as the frame holds it.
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

    /// The chain hash this frame's header should carry: SHA-256 over every header byte before it.
    fn chain_digest(&self) -> [u8; 32] {
        let header = self.header().unwrap_or([0; HEADER]);
        busbar_crypto::sha256(header.get(..AT_HASH).unwrap_or_default())
    }

    /// The frame's bytes on the medium.
    pub fn encode(&self) -> Option<Vec<u8>> {
        let mut out = self.header()?.to_vec();
        out.extend_from_slice(&self.body);
        Some(out)
    }

    /// The frame `bytes` encode, when they are one (magic, version, class, length and reserved bytes checked; the
    /// digests are [`Frame::verified`]'s).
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

    /// Whether the body hashes to the digest the frame carries and the header to its chain hash.
    pub fn verified(&self) -> bool {
        self.body_hash == busbar_crypto::sha256(&self.body) && self.hash == self.chain_digest()
    }
}

/// A body built field by field, in one of rc1's two framings: the journal's (`LE`: numbers in 8 little-endian bytes,
/// text and bytes behind a u64 length; rc1's `BodyWriter`) or the audit bodies' (numbers big-endian, text and bytes
/// behind a u32 big-endian length, an optional field behind a 0/1 number; rc1's audit `journal::Writer`).
#[derive(Debug, Default)]
pub struct Framed<const LE: bool>(Vec<u8>);

/// The journal's framing.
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

    pub fn text(&mut self, value: &str) -> &mut Self {
        self.bytes(value.as_bytes())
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

    pub fn opt_text(&mut self, value: Option<&str>) -> &mut Self {
        match value {
            None => self.num(0),
            Some(value) => self.num(1).text(value),
        }
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
    pub fn extend(&mut self, raw: &[u8]) {
        self.0.extend_from_slice(raw);
    }
    pub fn finish(self) -> Vec<u8> {
        self.0
    }
}

/// The reading half of [`Framed`] (rc1's `BodyReader` and audit `Reader`): `None` on a body that is short or not what
/// was asked.
#[derive(Debug, Clone)]
pub struct Fields<'a, const LE: bool>(&'a [u8]);

/// The journal's framing read back.
pub type Reader<'a> = Fields<'a, true>;

impl<'a, const LE: bool> Fields<'a, LE> {
    pub fn new(body: &'a [u8]) -> Self {
        Self(body)
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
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

    pub fn text(&mut self) -> Option<&'a str> {
        std::str::from_utf8(self.bytes()?).ok()
    }

    pub fn bytes32(&mut self) -> Option<[u8; 32]> {
        self.bytes()?.try_into().ok()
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

    /// The next text, without taking it.
    pub fn peek_text(&self) -> Option<&'a str> {
        self.clone().text()
    }

    pub fn done(&self) -> bool {
        self.0.is_empty()
    }

    /// What is left to read.
    pub fn rest(&self) -> &'a [u8] {
        self.0
    }
}

/// The selected head: how many frames, the last one's node_seq and chain hash.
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

/// The newest audit line at or below a journal position (rc1's `AuditTail`): its chain seq, the node_seq of the
/// frame that carries it, and its fingerprint. All zero before the first line.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Tail {
    pub(crate) chain_seq: u64,
    pub(crate) node_seq: u64,
    pub(crate) fp: [u8; 32],
}

/// The retention base `B`@0 of a journal on an Ephemeral store (rc1's `Base`): the head at the cut, the audit tail
/// there, and the Bootstrap originals below it that readers above still name. `BBJBASE1` ‖ count ‖ sequence ‖ hash ‖
/// the original-byte seal (zero: no seal yet) ‖ chain_seq ‖ node_seq ‖ fp ‖ kept (u32) ‖ each (u32 length ‖ frame),
/// LE.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Base {
    head: Head,
    tail: Tail,
    kept: Vec<Vec<u8>>,
}

/// A base keeps at most this many originals, of at most this many bytes in all.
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

    /// A stored base of `node`'s journal: every kept original verifies as this node's, at or below the base, in
    /// increasing node_seq order.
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

/// One row a journal commit carries beside the journal's own: its condition (`None`: none; `Some(None)`: absent;
/// `Some(Some(bytes))`: exactly those bytes) and its write (`None`: delete).
#[derive(Clone, Debug)]
pub(crate) struct Row {
    pub(crate) namespace: [u8; 16],
    pub(crate) key: Vec<u8>,
    pub(crate) expected: Option<Option<Vec<u8>>>,
    pub(crate) value: Option<Vec<u8>>,
}

/// What this process last selected: the head and its stored bytes, the owner row, the base and its stored bytes,
/// how far below it the rows are deleted, and this process's Bootstrap originals (a future base keeps them).
#[derive(Debug, Default)]
struct Selected {
    head: Head,
    stored: Option<Vec<u8>>,
    owner: Option<Vec<u8>>,
    base: Option<(Base, Vec<u8>)>,
    deleted: u64,
    originals: Vec<Vec<u8>>,
}

/// One node's journal in the store.
#[derive(Debug)]
pub struct Journal {
    store: Arc<CoreStore>,
    node: u64,
    namespace: [u8; 16],
    selected: Mutex<Selected>,
    /// Held by the one task committing to the journal: whether the audit heads' tip must be read again first.
    driver: tokio::sync::Mutex<bool>,
}

fn store_error(error: StoreError) -> String {
    format!("the journal: the store answered {error:?}")
}

impl Journal {
    /// Node `node`'s journal in `store` (its head and owner read; a journal a retention cut has rebased is not read
    /// here yet, and is refused).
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

    fn key(&self, tag: u8, ordinal: u64) -> Vec<u8> {
        let mut key = Vec::with_capacity(33);
        key.extend_from_slice(&NAMESPACE);
        key.extend_from_slice(&self.node.to_be_bytes());
        key.push(tag);
        key.extend_from_slice(&ordinal.to_be_bytes());
        key
    }

    /// The last frame's node_seq (0 for an empty journal): the journal position the next frame takes is one more.
    pub fn sequence(&self) -> u64 {
        lock(&self.selected).head.sequence
    }

    /// The journal's one driver, waited for in turn (a waiter dropped leaves nothing behind).
    pub(crate) async fn driver(&self) -> tokio::sync::MutexGuard<'_, bool> {
        self.driver.lock().await
    }

    /// This process's owner row: the writer's epoch and identity.
    fn owner(&self) -> Vec<u8> {
        let (epoch, writer) = self.store.writer();
        let mut out = Vec::with_capacity(32);
        out.extend_from_slice(OWNER_MAGIC);
        out.extend_from_slice(&epoch.to_le_bytes());
        out.extend_from_slice(&writer);
        out
    }

    /// The frames at journal positions `from..from + count` that the store holds, each verified on its own (digests,
    /// node, exact encoding): a range read's scan. A position past the head reads nothing.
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

    /// Every frame, verified from the first to the selected head: digests, links and sequence.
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

    /// Appends one frame per `(class, wall, body)`, in order, with the rows `extra` (the audit heads), as ONE commit
    /// guarded by the head and owner this process selected; the new head is selected when it applies. A concurrent
    /// writer's commit wins and this one is refused, nothing applied. A refused commit whose stored head is the head
    /// after this run's first `k` frames (an earlier commit of them applied though its answer was lost) selects that
    /// head: `Ok(k)` is how many of the run the journal holds (`extra` then did not apply).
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

    /// A journal row of this node: `tag`@`ordinal`, its condition and its write.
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

    /// One commit of `rows` guarded by the head row being exactly `stored` and the owner row exactly `owner` (each
    /// absent for `None`): `Ok(false)` when another commit moved them.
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

    /// Commits `rows` under this process's custody of the journal (its selected head and owner, exactly), apart
    /// from any frame: the audit heads' backfill. `Ok(false)`: the journal moved, nothing applied.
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

    /// The store the journal is kept in.
    pub(crate) fn store(&self) -> &CoreStore {
        &self.store
    }

    /// The most frames, and bytes of them, one append carries under the store's request bound (rc1's
    /// `within_commit_bound`): 64 KiB for a candidate's fixed parts and 512 bytes a frame for its encoding.
    pub(crate) fn limits(&self) -> (usize, usize) {
        let room = self.store.store().max_out().saturating_sub(64 * 1024);
        let frames = APPEND_MAX.min((room / 1024).max(1));
        (frames, room.saturating_sub(frames * 512))
    }

    /// Whether the store's data ends with this process (`Ephemeral`): only such a journal is cut.
    pub(crate) fn ephemeral(&self) -> bool {
        self.store.store().info().durability == Durability::Ephemeral
    }

    /// The journal position of the newest row a cut deleted below (0: never cut).
    pub(crate) fn base(&self) -> u64 {
        let selected = lock(&self.selected);
        selected
            .base
            .as_ref()
            .map_or(0, |(base, _)| base.head.count)
    }

    /// Whether a previous cut moved the base past rows whose delete commits have not finished yet.
    pub(crate) fn has_pending_deletes(&self) -> bool {
        let selected = lock(&self.selected);
        let below = selected
            .base
            .as_ref()
            .map_or(0, |(base, _)| base.head.count);
        selected.deleted < below
    }

    /// Finishes any pending row deletes below the current retention base.
    pub(crate) async fn finish_deletes(&self) -> Result<(), String> {
        self.delete_below().await
    }

    /// THE CUT of an Ephemeral journal (rc1's `JournalCut`): moves the base to position `through` (whose audit tail
    /// is `tail`), keeping this process's Bootstrap originals at or below it, then deletes the rows below the base,
    /// [`APPEND_MAX`] a commit. Rows are deleted only once the base has moved past them; a cut interrupted between
    /// the two finishes the deletes first next time. `Ok(false)`: nothing moved (not Ephemeral, or `through` is not
    /// past the base and at or below the head).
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

    /// Deletes the rows still standing at or below the base.
    async fn delete_below(&self) -> Result<(), String> {
        loop {
            let (base, deleted) = {
                let selected = lock(&self.selected);
                (
                    selected
                        .base
                        .as_ref()
                        .map_or(0, |(base, _)| base.head.count),
                    selected.deleted,
                )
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
