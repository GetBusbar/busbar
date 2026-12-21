// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The audit chain (docs/audit-link-v1.md, rc1's audit book): every sealed unit links one line
//! (`busbar.audit.link.v1`) whose fingerprint is SHA-256 over its length-framed fields and the one before it; the
//! notary vouches for a whole page of lines at once with an Ed25519 page stamp over the newest line's fingerprint,
//! signed off the request path. Custody is rc1's on a memory store: the deployment (Bootstrap) key is minted from
//! the backend's CSPRNG at boot and lives for the process (the memory store's lifetime); it signs only the
//! certificate line (`notary_key`) that delegates this boot's fresh notary key, and the notary key signs the live
//! and final pages. Neither seed leaves the crypto backend: both keys are `busbar_crypto::DelegatedSigner`s,
//! approved by the linked backend before they sign. Every journal row (a line, the certificate, a stamp) takes the
//! next journal position (`node_seq`), so a stamp's `key_cert` names its certificate and is read after it. The
//! admin API reads the chain in rc1's `expose.rs` shapes: `GET /audit/keys`, `/audit/head` and `/audit/range`
//! (rc1's `audit_page.rs`: the ring, its retention, the cover and the evidence of each page).

use std::collections::{BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::sync::{atomic::Ordering, Arc};
use std::time::Duration;

use busbar_crypto::{approve_signer, DelegatedSigner, LocalSigner, Signer};
use busbar_errors::Refusal;
use busbar_host::carriers::{self, Running};

#[cfg(test)]
use super::{decimal, target};
use super::{delivery, lock, now_ms, quote, write_decimal, End, Ledger, Sealed, ADMIN, MICROS};
use crate::journal::{Class, Journal, Tail, HEADER};
use crate::pipeline::{warn, Node};

use super::body::{self, hex, Preimage, Reader, StampBody, Writer};

/// The link line's recipe.
pub(super) const LINK_V1: &str = "busbar.audit.link.v1";
/// The certificate line's record domain, and what a certificate's signature is over.
const NOTARY_RECORD: &str = "busbar.audit.notary_delegation.record.v1";
const NOTARY_SIGNED: &str = "busbar.audit.notary_delegation.v1";
/// What a page stamp's signature is over.
const STAMP_SIGNED: &str = "busbar.audit.stamp.v1";
/// The head and key-set reads' envelope (rc1's `DIGEST_RECIPE_V7`, `SIGNATURE_DOMAIN`, `SIGNATURE_ALGORITHM`).
const DIGEST_V7: &str = "busbar.audit.digest.v7";
const RECORD_SIGNED: &str = "busbar.audit.record.v1";
const ED25519: &str = "ed25519";
/// The most lines and stamps this node keeps; a line past it is cut, and the reads say so.
const LINES_MAX: usize = 1_024;
/// rc1's `AUDIT_RING`: the newest lines a range read serves whole; older ones are read [`SCAN_POSITIONS`] at a
/// time. Also rc1's `COVER_LINES`, the most lines a page's cover walks.
const RING: u64 = 1024;
/// rc1's `SCAN_POSITIONS`.
const SCAN_POSITIONS: u64 = 64;
/// rc1's cut rule (SEALING-FIX §3.9): a cut moves the base by at least `CUT_BATCH` positions and always leaves the
/// newest `RETAIN_TAIL`.
const CUT_BATCH: u64 = 512;
const RETAIN_TAIL: u64 = 1024;
/// rc1's `BufferBudget`: the most records, and bytes of them, this node holds uncommitted.
const HELD_MOST: (usize, usize) = (65_536, 64 * 1024 * 1024);
/// How often the notary renews this node's writer lease (a third of its time to live).
const RENEW_EVERY: Duration = Duration::from_millis(super::restart::LEASE_TTL_MS / 3);
/// rc1's BOOT_FATAL_ERROR.
const BOOT_FATAL: u16 = 9007;

/// One linked line: its position, its journal position, its fingerprint, its arrival in seconds (the head's `wall`)
/// and its published text (rc1's record JSON, computed lazily from `body` for unit lines on admin read).
#[derive(Debug)]
pub(super) struct Line {
    seq: u64,
    at: u64,
    hash: [u8; 32],
    wall: u64,
    text: Option<Arc<str>>,
    /// Its journal body (empty until linked): what `/verify` and lazy `/audit/range` render its published text from.
    body: Arc<[u8]>,
}

impl Line {
    impl_one! { fn rendered_text(&self) -> Arc<str> { self.text.as_ref().map_or_else(|| line_from_body(&self.body, self.at).and_then(|l| l.text).unwrap_or_else(|| Arc::from("")), Arc::clone) } }
}

/// One page stamp: its journal position, the lines it vouches for, its kind, when it was signed, its signature and
/// its published text. Its signed preimage is rebuilt from these and the notary's fields ([`Notary::preimage`]).
#[derive(Clone, Debug)]
struct Stamp {
    at: u64,
    from: u64,
    to: u64,
    fingerprint: [u8; 32],
    kind: &'static str,
    stamped_ms: u64,
    signature: Vec<u8>,
    text: Option<Arc<str>>,
}

impl Stamp {
    fn rendered_text(&self, node: u64, keys: Option<&Notary>) -> Arc<str> {
        if let Some(t) = &self.text {
            return Arc::clone(t);
        }
        keys.map_or_else(
            || Arc::from(""),
            |k| Arc::from(k.stamp_body(node, self).json(self.at)),
        )
    }
}

impl_one! {
    /// Typed head metadata paired with a pending journal frame so `confirm()` folds heads without reparsing frames.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum PendingHead { None, Known(super::heads::Head), Raw }
}

/// The chain: its lines and stamps, its tip, the newest line a stamp vouches for, the journal position counter,
/// the newest position retention cut (`0`: none), and whether the final page is stamped.
#[derive(Debug, Default)]
pub(super) struct Chain {
    lines: VecDeque<Line>,
    stamps: VecDeque<Stamp>,
    pub(super) seq: u64,
    head: [u8; 32],
    stamped: u64,
    /// Journal position (`node_seq`) of the newest stamped line; independent of `lines` ring eviction.
    stamped_at: u64,
    rows: u64,
    base: u64,
    sealed: bool,
    /// The journal frames linked and stamped but not yet committed, in journal order (rc1's staged runs).
    pub(super) pending: VecDeque<(Class, u64, Arc<[u8]>)>,
    /// Typed head metadata aligned 1:1 with `pending` (`Raw` for externally staged Transaction frames).
    pending_heads: VecDeque<PendingHead>,
    /// What `pending` weighs on the medium, kept as it goes.
    pending_bytes: usize,
    /// The pending positions committed with the next one: a staged run is never split.
    joined: BTreeSet<u64>,
    /// The most frames, and bytes of them, one commit carries ([`Journal::limits`]; zero without a journal).
    limits: (usize, usize),
    /// Whether the node's journal keeps the lines and stamps: the rings then hold only the newest [`RING`], the rest are
    /// read from the journal.
    durable: bool,
    /// Whether the journal is refusing lines for a full pending queue (one warning an episode).
    dropping: bool,
    /// Every stamp's journal position and the lines it vouches for (`at`, `from`, `to`), held or not, in order.
    spans: VecDeque<(u64, u64, u64)>,
    /// The journal position a cut deleted through (`0`: none).
    journal_base: u64,
    /// The retained audit heads' current tip (`busbar.audit.heads.v1`), once the bind read it.
    heads: Option<super::heads::Current>,
    /// Reused per-unit framing buffers (`link_unit` writes and hashes in one pass, no per-unit `Vec` allocs).
    scratch: Writer,
    frame: Writer,
    text_buf: String,
}

/// The certificate line, kept outside the chain's retention: every stamp it certifies names it.
#[derive(Debug)]
pub(super) struct Cert {
    at: u64,
    seq: u64,
    prev: [u8; 32],
    signature: Vec<u8>,
    text: Arc<str>,
}

/// This boot's keys: the deployment (Bootstrap) key, the notary key it certified, the certificate, the stamp
/// cadence (`audit.seal_every`, ms) and this host's identity (rc1's `host_identity`).
pub(super) struct Notary {
    deployment: LocalSigner,
    notary: DelegatedSigner,
    cert: Cert,
    every_ms: u64,
    host: String,
    /// This node's registration on its host, when it has a store.
    registry: Option<super::restart::Registry>,
}

impl std::fmt::Debug for Notary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Key ids only: never a key.
        f.debug_struct("Notary")
            .field("deployment", &self.deployment.public_key().key_id)
            .field("notary", &self.notary.public_key().key_id)
            .field("cert", &self.cert.seq)
            .finish_non_exhaustive()
    }
}

impl Notary {
    /// `stamp` of node `node` as rc1 journals, signs and publishes it: the notary's key, its certificate's journal
    /// position, this host, the cadence and the crypto backend.
    fn stamp_body(&self, node: u64, stamp: &Stamp) -> StampBody {
        StampBody {
            node,
            from: stamp.from,
            to: stamp.to,
            fingerprint: stamp.fingerprint,
            kind: stamp.kind.to_owned(),
            sealer: node,
            host: self.host.clone(),
            every: self.every_ms,
            stamped_ms: stamp.stamped_ms,
            down_from_ms: 0,
            down_to_ms: 0,
            crypto: busbar_crypto::BACKEND.to_owned(),
            sig_alg: ED25519.to_owned(),
            key_id: self.notary.public_key().key_id.to_string(),
            key_cert: self.cert.at,
            signature: stamp.signature.clone(),
        }
    }

    impl_one! {
        /// What `stamp` of node `node` is signed over (docs/audit-link-v1.md, "Page stamp"; rc1's `Stamp::preimage`).
        fn preimage(&self, node: u64, stamp: &Stamp) -> Vec<u8> { self.stamp_body(node, stamp).preimage() }
    }
}

/// rc1's `host_identity`: `HOSTNAME`, `COMPUTERNAME`, the kernel's or `/etc/hostname`'s name (macOS: `hostname`);
/// may be empty.
fn host_identity() -> String {
    let clean = |s: String| {
        let s = s.trim().to_owned();
        (!s.is_empty()).then_some(s)
    };
    let identity = ["HOSTNAME", "COMPUTERNAME"]
        .into_iter()
        .find_map(|k| std::env::var(k).ok().and_then(clean))
        .or_else(|| {
            ["/proc/sys/kernel/hostname", "/etc/hostname"]
                .into_iter()
                .find_map(|p| std::fs::read_to_string(p).ok().and_then(clean))
        });
    #[cfg(target_os = "macos")]
    let identity = identity.or_else(|| {
        let out = std::process::Command::new("/bin/hostname").output().ok()?;
        out.status
            .success()
            .then(|| String::from_utf8(out.stdout).ok().and_then(clean))
            .flatten()
    });
    identity.unwrap_or_default()
}

impl_one! {
    /// A 32-byte link as published: 64 lower-case hex digits, the empty text for 32 zero bytes.
    fn link_text(link: &[u8; 32]) -> String { if *link == [0; 32] { String::new() } else { hex(link) } }
}

impl_one! {
    /// A byte length as the u64 a frame states.
    fn length(bytes: &[u8]) -> [u8; 8] { u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_be_bytes() }
    /// Whether a journaled link or certificate body at journal position `at` recomputes to the fingerprint it states.
    pub(super) fn recomputes(body: &[u8], at: u64) -> bool { line_from_body(body, at).is_some() }
}

/// A signature preimage: the domain, a NUL, then each field framed by its big-endian u64 length.
/// What the certificate is signed over: node, seq, prev_hash, key_id, sig_alg, public_key (rc1's
/// `NotaryKeyCertificate::preimage`).
pub(super) fn cert_preimage(
    node: u64,
    seq: u64,
    prev: &[u8; 32],
    key_id: &str,
    public: &[u8],
) -> Vec<u8> {
    let mut p = Preimage::new(NOTARY_SIGNED);
    p.num(node)
        .num(seq)
        .bytes(prev)
        .bytes(key_id.as_bytes())
        .bytes(ED25519.as_bytes())
        .bytes(public);
    p.0
}

/// A line being framed: its fingerprint, field by field (each framed by its big-endian u64 length), and optionally
/// its published JSON (rc1's record JSON: every field as a JSON string, numbers as canonical decimal text, each
/// group's elements under its array after its count). Hot-path linking passes `with_json = false` to skip JSON
/// formatting; admin reads and `/verify` pass `true`.
struct Framer {
    hash: busbar_crypto::Sha256,
    json: Option<String>,
}

impl Framer {
    fn new(with_json: bool) -> Self {
        let json = with_json.then(|| {
            let mut s = String::with_capacity(896);
            s.push('{');
            s
        });
        Self {
            hash: busbar_crypto::Sha256::new(),
            json,
        }
    }

    impl_one! {
        fn frame(&mut self, bytes: &[u8]) { self.hash.update(&length(bytes)); self.hash.update(bytes); }
        fn text(&mut self, name: &str, value: &str) { self.frame(value.as_bytes()); if let Some(json) = &mut self.json { if json.len() > 1 { json.push(','); } let _ = write!(json, "{}:{}", quote(name), quote(value)); } }
        fn number(&mut self, name: &str, value: u64) { self.frame(&value.to_be_bytes()); if let Some(json) = &mut self.json { if json.len() > 1 { json.push(','); } let _ = write!(json, r#"{}:"{value}""#, quote(name)); } }
    }

    /// The link (positions 76 to 78), absorbed last, then the seal members rc1 prints after the fields: the line's
    /// fingerprint, no signature and no key (a link line is vouched for by its page), and its recipe.
    fn link(mut self, linked_ms: u64, seq: u64, prev: &[u8; 32], wall: u64) -> Line {
        self.number("linked_ms", linked_ms);
        self.number("seq", seq);
        self.frame(prev);
        let hash = self.hash.finish();
        let text = self.json.map(|mut json| {
            let _ = write!(json, r#","prev_hash":"{}""#, link_text(prev));
            let _ = write!(
                json,
                r#","hash":"{}","signature":null,"key_id":null,"recipe":"{LINK_V1}"}}"#,
                hex(&hash)
            );
            Arc::from(json)
        });
        Line {
            seq,
            at: 0,
            hash,
            wall,
            text,
            body: Arc::from([]),
        }
    }
}

impl Chain {
    /// The held line at `seq` as an [`crate::export::AuditEvent`] (`prev_hash`: its held predecessor's, else zero).
    pub(super) fn event(&self, seq: u64, node: [u8; 16]) -> Option<crate::export::AuditEvent> {
        let (line, prev) = (
            self.line(seq)?,
            seq.checked_sub(1).and_then(|p| self.line(p)),
        );
        Some(crate::export::AuditEvent {
            node,
            seq,
            prev_hash: prev.map_or([0u8; 32], |l| l.hash),
            hash: line.hash,
            line: line.rendered_text(),
        })
    }

    impl_one! {
        /// The next journal position.
        fn row(&mut self) -> u64 { self.rows += 1; self.rows }
        /// The first held stamp whose `to` is at or after `seq` (stamps are contiguous, in order).
        fn stamp_at(&self, seq: u64) -> usize { self.spans.partition_point(|(_, _, to)| *to < seq) }
    }

    impl_one! { fn retained(&self) -> usize { if self.durable { RING as usize } else { LINES_MAX } } }

    /// Appends `line` as the tip; the oldest line past the retention is cut.
    pub(super) fn push(&mut self, line: Line) {
        self.seq = line.seq;
        self.head = line.hash;
        // The journal keeps every line: the ring holds the newest. Without one, a line past the retention is cut.
        if self.lines.len() >= self.retained() {
            if let Some(cut) = self.lines.pop_front() {
                if !self.durable {
                    self.base = cut.seq;
                }
            }
        }
        self.lines.push_back(line);
    }

    impl_one! {
        /// The held line at position `seq`.
        fn line(&self, seq: u64) -> Option<&Line> { let first = self.lines.front()?.seq; let at = usize::try_from(seq.checked_sub(first)?).ok()?; self.lines.get(at) }
    }

    /// Links the line of the sealed unit `sealed` of node `node`, at `linked_ms`: encodes the journaled content
    /// (`audit.link_line.v1`) and frames the fingerprint in one pass with reused buffers, matching `publish` byte
    /// for byte. The frame waits in [`Chain::pending`] for the group commit. `None`: the journal refused it (full).
    pub(super) fn link_unit(
        &mut self,
        sealed: &Sealed,
        node: u64,
        linked_ms: u64,
    ) -> Option<(u64, [u8; 32])> {
        struct Both<'a>(&'a mut Writer, Framer);
        impl Both<'_> {
            impl_one! {
                fn text(&mut self, s: &str) { self.0.text(s); self.1.frame(s.as_bytes()); }
                fn num(&mut self, n: u64) { self.0.num(n); self.1.frame(&n.to_be_bytes()); }
            }
        }
        let unit = &sealed.unit;
        let (outcome, step, finish) = ended(unit.end);
        let (tag, val) = unit
            .key
            .as_deref()
            .map_or(("arrival", ""), |k| ("principal", k));
        let op_class = if unit.instance == ADMIN {
            "admin"
        } else {
            "data"
        };
        let wall = unit.arrived_ms / 1000;
        let step_lower = match step {
            Some("Approve") => "approve",
            Some("Route") => "route",
            Some("Admit") => "admit",
            _ => "",
        };
        self.scratch.clear();
        let mut b = Both(&mut self.scratch, Framer::new(false));
        let zero = 0u64.to_be_bytes();
        b.text(tag);
        b.text(val);
        b.num(unit.request_id);
        b.num(0);
        b.text(op_class);
        self.text_buf.clear();
        let has_dest = if let Some(member) = &unit.member {
            let _ = write!(self.text_buf, "{}\u{1f}{member}", unit.instance);
            true
        } else if !unit.instance.is_empty() && unit.attempts == 0 && unit.end == End::Completed {
            let _ = write!(self.text_buf, "{}\u{1f}", unit.instance);
            true
        } else {
            false
        };
        b.0.opt_text(has_dest.then_some(self.text_buf.as_str()));
        b.1.frame(self.text_buf.as_bytes());
        for _ in 0..3 {
            b.0.num(0);
        }
        for raw in [&zero[..], b"", b""] {
            b.1.frame(raw);
        }
        for n in [wall, 0, node] {
            b.num(n);
        }
        b.text("request");
        b.text(outcome);
        b.0.opt_text(step);
        b.1.frame(step_lower.as_bytes());
        b.text(finish);
        b.num(0);
        b.text("0");
        b.num(0);
        b.num(u64::try_from(unit.classes.len()).unwrap_or(u64::MAX));
        for (class, micros) in &unit.classes {
            b.text(class);
            self.text_buf.clear();
            write_decimal(&mut self.text_buf, u128::from(*micros), MICROS);
            b.text(&self.text_buf);
            b.0.num(0);
            b.1.frame(b"Count");
            b.num(0);
        }
        for n in [0, u64::from(sealed.fee_count), 0] {
            b.num(n);
        }
        b.1.frame(b"");
        b.text("");
        for _ in 0..10 {
            b.0.num(0);
        }
        for _ in 0..4 {
            b.1.frame(b"");
        }
        for _ in 0..5 {
            b.1.frame(&zero);
        }
        b.1.frame(b"");
        b.num(unit.arrived_ms);
        self.text_buf.clear();
        let _ = write!(
            self.text_buf,
            "{}\u{1f}{}\u{1f}{}",
            unit.group.as_deref().unwrap_or_default(),
            unit.named.as_deref().unwrap_or_default(),
            unit.provider.as_deref().unwrap_or_default(),
        );
        b.text(&self.text_buf);
        b.0.bytes(&[0; 16]);
        b.1.frame(b"00000000000000000000000000000000");
        for n in [
            u64::from(unit.status),
            0,
            unit.total_us,
            0,
            u64::from(unit.attempts),
        ] {
            b.num(n);
        }
        b.0.opt_text(None);
        b.0.num(0);
        let (state, reason) = delivery(unit);
        b.text(state);
        b.text(reason.unwrap_or_default());
        b.num(unit.body_bytes);
        let (seq, prev) = (self.seq + 1, self.head);
        let mut line = b.1.link(linked_ms, seq, &prev, wall);
        self.frame.clear();
        self.frame
            .text(body::LINK_TAG)
            .text(LINK_V1)
            .num(seq)
            .bytes(&prev)
            .bytes(&line.hash)
            .num(linked_ms);
        self.frame.extend(self.scratch.as_slice());
        let body: Arc<[u8]> = Arc::from(self.frame.as_slice());
        line.body = Arc::clone(&body);
        let head = PendingHead::Known(super::heads::Head {
            node,
            seq: line.seq,
            hash: line.hash,
            wall: line.wall,
        });
        line.at = self.journal(body, linked_ms, head);
        if line.at == 0 {
            return None;
        }
        let linked = (line.seq, line.hash);
        self.push(line);
        Some(linked)
    }

    impl_one! {
        /// Queues one Transaction frame (rc1 journals every audit row as one, at its date's seconds), taking the next journal position, bounded by [`HELD_MOST`] so an extended store outage cannot OOM the process.
        fn journal(&mut self, body: Arc<[u8]>, at_ms: u64, head: PendingHead) -> u64 { let add = body.len() + HEADER; while !self.durable && !self.pending.is_empty() && self.full(1, add) { self.unqueue(); } if self.durable && self.full(1, add) { crate::metrics::count("busbar_audit_pending_dropped_total", &[], 1); if !std::mem::replace(&mut self.dropping, true) { warn("audit: the uncommitted journal is full; audit lines are dropped until it commits"); } return 0; } self.dropping = false; self.pending_bytes += add; self.pending.push_back((Class::Transaction, at_ms / 1000, body)); self.pending_heads.push_back(head); self.row() }
        /// Whether `frames` more pending frames weighing `bytes` would be over [`HELD_MOST`].
        fn full(&self, frames: usize, bytes: usize) -> bool { self.pending.len() + frames > HELD_MOST.0 || self.pending_bytes.saturating_add(bytes) > HELD_MOST.1 }
        /// Drops the oldest pending frame (committed, or shed).
        fn unqueue(&mut self) { if let Some((_, _, body)) = self.pending.pop_front() { self.pending_bytes = self.pending_bytes.saturating_sub(body.len() + HEADER); self.pending_heads.pop_front(); } }
        /// Queues `run` (class, wall seconds, body) in order, to be committed whole (rc1's `stage`): the journal position of its last frame. `None`: refused, nothing queued.
        pub(super) fn stage(&mut self, run: Vec<(Class, u64, Vec<u8>)>) -> Option<u64> { let (frames, bytes) = (run.len(), bytes_of(&run)); if frames == 0 || self.sealed || frames > self.limits.0 || bytes > self.limits.1 || self.full(frames, bytes) { return None; } let last = self.rows + u64::try_from(frames).ok()?; self.joined.extend(self.rows + 1..last); self.rows = last; self.pending_bytes += bytes; for (c, w, b) in run { self.pending.push_back((c, w, Arc::from(b))); self.pending_heads.push_back(if c == Class::Transaction { PendingHead::Raw } else { PendingHead::None }); } Some(last) }
        /// The number of pending frames the next commit carries (rc1's `take_group`): whole runs, within the store's limits.
        fn group_len(&self) -> usize { let (mut bytes, mut whole) = (0, 0); let first = self.rows.saturating_sub(self.pending.len() as u64) + 1; for ((n, (_, _, body)), at) in self.pending.iter().enumerate().zip(first..) { bytes += body.len() + HEADER; if n > 0 && (n >= self.limits.0 || bytes > self.limits.1) { break; }; if !self.joined.contains(&at) { whole = n + 1; } } whole }
        /// Fills `run` with the next commit's frames and folds their audit heads without reparsing typed frames.
        fn group_with_heads(&self, node: u64, run: &mut Vec<(Class, u64, Arc<[u8]>)>) -> (Vec<crate::journal::Row>, Option<super::heads::Current>) { let whole = self.group_len(); run.clear(); run.reserve(whole); let mut fold = super::heads::Fold::new(self.heads.as_ref()); for (i, entry) in self.pending.iter().take(whole).enumerate() { match self.pending_heads.get(i).copied().unwrap_or(PendingHead::Raw) { PendingHead::None => {} PendingHead::Known(head) => fold.record_head(node, head), PendingHead::Raw => { if entry.0 == Class::Transaction { if let Some((_, head)) = super::heads::head_of(&entry.2).filter(|(of, _)| *of == node) { fold.record(head); } } } } run.push(entry.clone()); } fold.finish(node, self.heads.as_ref()).map_or((Vec::new(), None), |(rows, next)| (rows, Some(next))) }
    }

    #[cfg(test)]
    fn group(&self) -> Vec<(Class, u64, Arc<[u8]>)> {
        self.pending
            .iter()
            .take(self.group_len())
            .cloned()
            .collect()
    }

    /// Links the certificate line by which `deployment` delegates `notary` on node `node`, at `linked_ms` (rc1's
    /// `notary_key` line: a chain position and a journal position).
    pub(super) fn link_cert(
        &mut self,
        deployment: &LocalSigner,
        notary: &DelegatedSigner,
        node: u64,
        linked_ms: u64,
    ) -> Result<(Cert, Line), String> {
        let at = self.row();
        let (seq, prev) = (self.seq + 1, self.head);
        let public = notary.public_key();
        let signed_by = deployment.public_key().key_id.as_ref();
        let key_id = public.key_id.as_ref();
        let mut signature = Vec::with_capacity(64);
        deployment
            .sign(
                &cert_preimage(node, seq, &prev, key_id, &public.bytes),
                &mut signature,
            )
            .map_err(|e| format!("the audit notary certificate was not signed: {e}"))?;
        let (hash, text) = cert_published(
            at,
            node,
            seq,
            linked_ms,
            &prev,
            key_id,
            &public.bytes,
            signed_by,
            &signature,
        );
        // rc1's `notary_key_body`: the certificate row, journaled at its chain and journal positions.
        let mut w = Writer::default();
        w.text(body::CERT_TAG)
            .text(LINK_V1)
            .num(seq)
            .bytes(&prev)
            .bytes(&hash)
            .num(linked_ms)
            .num(node)
            .text(key_id)
            .text(ED25519)
            .bytes(&public.bytes)
            .text(signed_by)
            .bytes(&signature);
        let body: Arc<[u8]> = Arc::from(w.finish());
        self.pending_bytes += body.len() + HEADER;
        self.pending
            .push_back((Class::Transaction, linked_ms / 1000, Arc::clone(&body)));
        self.pending_heads
            .push_back(PendingHead::Known(super::heads::Head {
                node,
                seq,
                hash,
                wall: linked_ms / 1000,
            }));
        let text: Arc<str> = Arc::from(text);
        let cert = Cert {
            at,
            seq,
            prev,
            signature,
            text: Arc::clone(&text),
        };
        let line = Line {
            seq,
            at,
            hash,
            wall: linked_ms / 1000,
            text: Some(text),
            body,
        };
        Ok((cert, line))
    }
}

/// What `frames` weigh on the medium.
fn bytes_of<'a, B: AsRef<[u8]> + 'a>(
    frames: impl IntoIterator<Item = &'a (Class, u64, B)>,
) -> usize {
    frames
        .into_iter()
        .map(|(_, _, body)| body.as_ref().len() + HEADER)
        .sum()
}

/// One range page's plan: the pinned snapshot and journal end, where the walk is, the retention cut and the ring, and
/// the records read so far (`journal`: the page is scanned from the journal after the lock).
#[derive(Debug, Default)]
struct Plan {
    to: u64,
    snapshot_to: u64,
    journal_end: u64,
    next_journal: u64,
    next_audit: u64,
    page_end: u64,
    incomplete: bool,
    base: u64,
    ring: Option<(u64, u64)>,
    scan: bool,
    journal: bool,
    exhausted: bool,
    scanned: u64,
    records: Vec<(u64, Arc<str>)>,
    gaps: Vec<(u64, u64)>,
}

/// One range read's copy of the chain, taken under the ledger's lock and formatted outside it.
struct Page {
    plan: Plan,
    cover: Vec<Arc<str>>,
    stamps: Vec<Stamp>,
    anchor: Option<Stamp>,
    anchor_at: Option<u64>,
    missing: Vec<u64>,
}

impl_one! {
    pub(super) fn prune_live_use(live_use: &mut super::UseIndex, keep_a: &[u64], keep_b: &[u64], now: u64) { live_use.retain(|bucket, wins| { let period = bucket.split_once('@').map_or("", |(_, r)| r.split('#').next().unwrap_or("")); let span = match period { "minute" => 60, "hour" => 3600, "day" => 86_400, _ => 31 * 86_400 }; wins.retain(|w, _| *w == 0 || keep_a.contains(w) || keep_b.contains(w) || w.saturating_add(span) > now); !wins.is_empty() }); }
}

impl Ledger {
    /// Binds this boot's audit keys and starts the notary (rc1's `keyset::bind_split`, then its notary). The
    /// deployment key is the one the node's store keeps ([`super::keyset::deployment`]; minted for this process
    /// when the node has no store); a fresh notary key is certified under it on the chain. Both are approved by the
    /// backend; any failure refuses boot. The notary then stamps the newest lines every `every_ms` (rc1's
    /// `audit.seal_every`) off the request path until the node stops. `at_rest_key`: `auth.signing_key` bytes
    /// used to seal and open the deployment keyset row at rest.
    ///
    /// # Errors
    /// Returns a [`Refusal`] when keyset binding, backend approval, or notary startup fails.
    pub fn notarize(
        node: &Arc<Node>,
        every_ms: u64,
        at_rest_key: Option<busbar_plugin_sdk::secure::SecureVec>,
    ) -> Result<Running, Refusal> {
        let every_ms = every_ms.clamp(1, 1000);
        // The store is asked on the notary's own runtime; boot waits for the bind's answer before it serves.
        let (bound, answer) = std::sync::mpsc::channel();
        let (opened, opening) = std::sync::mpsc::channel();
        let (drained, finished) = std::sync::mpsc::channel();
        if !node.ledger().cursor_key_configured() {
            if let Some(k) = at_rest_key.as_deref() {
                let dk = busbar_crypto::sha256_parts(&[b"busbar.audit.cursor.v2\0", k]);
                node.ledger().set_cursor_keys(Some(&[dk]));
            }
        }
        *lock(&node.ledger().drained) = Some(finished);
        let node = Arc::clone(node);
        let running = carriers::background("busbar-notary", move || {
            // rc1: money is decoupled from audit: its own task commits it, and a slow audit flush never stalls it.
            let money = money_task(Arc::clone(&node), every_ms, opened, drained.clone());
            let task = async move {
                let bind = bind(&node, every_ms, at_rest_key.as_deref()).await;
                let ok = bind.is_ok();
                let _ = bound.send(bind);
                if !ok {
                    return;
                }
                node.ledger().notary_live.store(true, Ordering::Release);
                node.ledger().seal_predecessors().await;
                let (every, mut renewed, mut settled) = (
                    Duration::from_millis(every_ms),
                    std::time::Instant::now(),
                    false,
                );
                while !node.ledger().finishing.load(Ordering::Acquire) {
                    carriers::sleep(every).await;
                    let ledger = node.ledger();
                    if !settled || !ledger.notary_idle() {
                        ledger.drain_intake().await;
                        let stamped = ledger.seal_page("live");
                        let flushed = ledger.flush().await;
                        let cut_done = ledger.cut().await;
                        settled = stamped && flushed && cut_done;
                    }
                    if renewed.elapsed() >= RENEW_EVERY {
                        renewed = std::time::Instant::now();
                        ledger.registry_step(false).await;
                    }
                }
                // RH8 + P2-H7: drain ALL queued plane audit rows while progress continues; fail shutdown if evidence remains.
                let mut last_progress = std::time::Instant::now();
                let max_deadline = last_progress + Duration::from_secs(60);
                while !node.ledger().plane_rows_drained()
                    && last_progress.elapsed() < Duration::from_secs(8)
                    && std::time::Instant::now() < max_deadline
                {
                    let (ok, count) = node.ledger().drain_intake_step().await;
                    if count > 0 {
                        last_progress = std::time::Instant::now();
                    }
                    if !ok || count == 0 {
                        carriers::sleep(Duration::from_millis(50)).await;
                    }
                }
                let mut notary_res = Ok(());
                if !node.ledger().plane_rows_drained() {
                    let msg = "shutdown ended with unpersisted plane audit rows".to_owned();
                    warn(&msg);
                    notary_res = Err(msg);
                }
                let _ = node.ledger().flush().await;
                let stamped = node.ledger().stamp_final() || {
                    let _ = node.ledger().flush().await;
                    node.ledger().stamp_final()
                };
                if stamped && node.ledger().flush().await {
                    node.ledger().registry_step(true).await;
                } else if notary_res.is_ok() {
                    notary_res =
                        Err("shutdown ended with unpersisted audit chain frames".to_owned());
                }
                node.ledger().notary_live.store(false, Ordering::Release);
                let _ = drained.send(notary_res);
            };
            vec![
                Box::pin(task) as std::pin::Pin<Box<dyn std::future::Future<Output = ()>>>,
                Box::pin(money),
            ]
        })?;
        let ended = |what: &str| {
            Refusal::new(
                BOOT_FATAL,
                format!("{what}: its thread ended before it was ready"),
            )
        };
        let bound = answer
            .recv()
            .unwrap_or_else(|_| Err(ended("the audit notary")));
        let money = opening
            .recv()
            .unwrap_or_else(|_| Err(ended("the money writer")));
        match bound.and(money) {
            Ok(()) => Ok(running),
            Err(refusal) => {
                running.stop();
                Err(refusal)
            }
        }
    }

    impl_one! {
        /// Stamps the lines linked since the last stamp as one `live` page. Off the request path: the notary's thread
        /// and the admin reads call it.
        pub(super) fn stamp(&self) { let _ = self.seal_page("live"); }
        /// The final page (rc1's notary at shutdown): every line linked since the last stamp, as one `final` page,
        /// after which the notary key signs nothing. Called once, after the data plane drained.
        fn stamp_final(&self) -> bool { self.seal_page("final") }
    }

    impl_one! {
        fn notary_idle(&self) -> bool { if self.intake_len.load(Ordering::Acquire) != 0 || self.intake_draining.load(Ordering::Acquire) || self.plane_audit.2.load(Ordering::Acquire) != 0 { return false; } let chain = &self.state().chain; (chain.sealed || chain.seq <= chain.stamped) && chain.pending.is_empty() }
    }

    /// Commits the frames linked and stamped up to now to the node's journal ([`Ledger::confirm`]). A commit that fails
    /// is logged and its frames kept, ahead of any newer, for the next. Without a journal the frames are dropped.
    async fn flush(&self) -> bool {
        if self.wal.get().is_none() {
            let chain = &mut self.state().chain;
            chain.pending_bytes = 0;
            chain.pending.clear();
            chain.pending_heads.clear();
            return true;
        }
        let at = {
            let chain = &self.state().chain;
            if chain.pending.is_empty() {
                return true;
            }
            chain.rows
        };
        if let Err(why) = self.confirm(at).await {
            warn(&format!(
                "the audit journal could not commit {} frame(s); they are kept for the next commit: {why}",
                self.state().chain.pending.len()
            ));
            return false;
        }
        true
    }

    /// Returns once the journal holds position `at` (rc1's `confirm`): the pending frames are committed in order, a
    /// group a commit (rc1's group commit), by one driver at a time. A frame leaves [`Chain::pending`] only once its
    /// commit answered, so a caller dropped at its deadline loses none. `Err`: the first failure, its frames kept.
    pub(super) async fn confirm(&self, at: u64) -> Result<(), String> {
        let journal = self.wal.get().ok_or("this node keeps no journal")?;
        if journal.sequence() >= at {
            return Ok(());
        }
        let mut stale = journal.driver().await;
        let mut run = Vec::new();
        while journal.sequence() < at {
            if *stale {
                let tip = super::heads::reload(journal.store(), self.node).await?;
                self.state().chain.heads = tip;
                *stale = false;
            }
            let (rows, next) = self.state().chain.group_with_heads(self.node, &mut run);
            let held = journal.append(&run, &rows).await?;
            let mut state = self.state();
            for _ in 0..held {
                state.chain.unqueue();
            }
            if state.chain.pending.is_empty() && state.chain.pending.capacity() > 1024 {
                state.chain.pending.shrink_to(256);
                state.chain.pending_heads.shrink_to(256);
            }
            state
                .chain
                .joined
                .retain(|joined| *joined > journal.sequence());
            if held < run.len() {
                // An earlier commit applied unseen, with its own heads: the store's tip is the next condition.
                *stale = true;
            } else if next.is_some() {
                state.chain.heads = next;
            }
        }
        Ok(())
    }

    /// On an Ephemeral store, cuts the journal below the newest stamped line, leaving the newest [`RETAIN_TAIL`]
    /// positions (rc1's notary cut): the base takes the audit tail there, and the lines below it are named cut.
    /// Returns `true` when nothing remains to cut or delete.
    async fn cut(&self) -> bool {
        let Some(journal) = self.wal.get().filter(|journal| journal.ephemeral()) else {
            return true;
        };
        if !journal.has_pending_deletes()
            && journal.sequence().saturating_sub(RETAIN_TAIL)
                < journal.base().saturating_add(CUT_BATCH)
        {
            return true;
        }
        // No append moves the head under the cut's commits.
        let _driver = journal.driver().await;
        if journal.has_pending_deletes() {
            if let Err(why) = journal.delete_below().await {
                warn(&format!(
                    "the audit journal did not finish deleting cut rows: {why}"
                ));
                return false;
            }
            if journal.has_pending_deletes() {
                return false;
            }
        }
        let floor = self.state().chain.stamped_at;
        let base = journal.base();
        let through = floor.min(journal.sequence().saturating_sub(RETAIN_TAIL));
        if through < base.saturating_add(CUT_BATCH) {
            return true;
        }
        // The audit tail at the cut: the newest line journaled at or below it (every stamp follows a line).
        let from = through.saturating_sub(SCAN_POSITIONS - 1);
        let frames = match journal.frames_at(from, through + 1 - from).await {
            Ok(frames) => frames,
            Err(why) => {
                warn(&format!(
                    "the audit journal could not scan for cut tail: {why}"
                ));
                return false;
            }
        };
        let tail = frames.iter().rev().find_map(|frame| {
            let line = line_from_body(&frame.body, frame.node_seq)?;
            Some(Tail {
                chain_seq: line.seq,
                node_seq: frame.node_seq,
                fp: line.hash,
            })
        });
        let Some(tail) = tail else {
            return true;
        };
        match journal.cut(through, tail).await {
            Ok(true) => {
                let mut state = self.state();
                state.chain.base = tail.chain_seq;
                state.chain.journal_base = through;
                while state
                    .chain
                    .spans
                    .front()
                    .is_some_and(|&(_, _, to)| to <= tail.chain_seq)
                {
                    state.chain.spans.pop_front();
                }
                false
            }
            Ok(false) => false,
            Err(why) => {
                warn(&format!("the audit journal was not cut: {why}"));
                false
            }
        }
    }

    /// Seals this host's dead predecessors (rc1's predecessor sealer), each finding logged.
    async fn seal_predecessors(&self) {
        let Some(registry) = self
            .notary
            .get()
            .and_then(|keys| keys.registry.as_ref().map(|r| (r, keys)))
        else {
            return;
        };
        for finding in registry.0.seal_predecessors(&registry.1.deployment).await {
            warn(&finding);
        }
    }

    /// Renews this node's writer lease or writes its clean-stop row (`stop == true`).
    async fn registry_step(&self, stop: bool) {
        if let Some(reg) = self.notary.get().and_then(|keys| keys.registry.as_ref()) {
            let res = if stop {
                reg.stop().await
            } else {
                reg.renew().await
            };
            if let Err(why) = res {
                warn(&why);
            }
        }
    }

    /// rc1's readers' read of the store: the day's metering and the current budget windows of every other node, and the
    /// frozen shared base, replacing what the last read found. Also refreshes shared rate-card history (RM15) and
    /// retains unexpired local budget windows across config removals/reactivations (RH14).
    async fn cold_read(&self, store: &crate::store::CoreStore) -> Result<(), String> {
        let now = now_ms() / 1000;
        let windows = self.budget_windows(now);
        let (past, budgets) =
            super::money::hydrate(store, (now - now % 86_400, &windows), self.node).await?;
        let cur_prices = Arc::clone(&super::read(&self.prices));
        let fresh_prices = match super::prices::read_cached(store, Some(&cur_prices)).await {
            Ok(p) => {
                self.clear_prices_error();
                p
            }
            Err(why) => {
                self.note_prices_error(&why);
                return Err(why);
            }
        };
        self.publish_prices(fresh_prices);
        let mut indexed = super::UseIndex::new();
        for (cell, n) in budgets {
            indexed
                .entry(cell.bucket.clone())
                .or_default()
                .entry(cell.window)
                .or_default()
                .insert(cell, n);
        }
        let now2 = now_ms() / 1000;
        let current = self.budget_windows(now2);
        let mut state = self.state();
        (state.past, state.budgets) = (past, indexed);
        prune_live_use(&mut state.live_use, &windows, &current, now2);
        state.last_use_prune = now2;
        Ok(())
    }

    /// One money tick (rc1's money flusher): the cells sealed since the last are handed to the writer, which marks the
    /// latch with how long they are unsaved; a committed batch clears it.
    pub(super) async fn money_tick(
        &self,
        writer: &mut super::money::Writer<'_>,
    ) -> super::money::Tick {
        if writer.is_terminal() {
            let _s = self.state();
            self.money_terminal.store(true, Ordering::Release);
            return super::money::Tick::Terminal;
        }
        let now0 = now_ms() / 1000;
        let today0 = now0 - now0 % 86_400;
        let windows0 = self.budget_windows(now0);
        let taken = match self.take_pending_if_rates_durable(
            now0,
            today0,
            &windows0,
            writer.has_pending(),
            |ev| writer.has_pending_meter_before(ev),
        ) {
            Err(true) => return super::money::Tick::Held,
            Err(false) | Ok(None) => return super::money::Tick::Idle,
            Ok(Some(taken)) => taken,
        };
        let has_write = writer.has_pending() || !taken.is_empty();
        let (tick, adopted) = if has_write {
            let mut batch = Some(taken);
            let tick = writer.tick(|| batch.take().unwrap_or_default()).await;
            let adopted = writer.drain_adopted_meter();
            if tick == super::money::Tick::Terminal {
                let _s = self.state();
                self.money_terminal.store(true, Ordering::Release);
            } else if tick == super::money::Tick::Committed {
                if writer.has_pending() {
                    self.latch.progress(now_ms());
                } else {
                    self.latch.committed(now_ms());
                }
            }
            (tick, adopted)
        } else {
            (super::money::Tick::Idle, Vec::new())
        };
        let now = now_ms() / 1000;
        let today = now - now % 86_400;
        let windows = self.budget_windows(now);
        let cutoff = matches!(
            tick,
            super::money::Tick::Committed | super::money::Tick::Idle
        )
        .then(|| writer.evict_inactive(today, &windows));
        let mut state = self.state();
        let mut changed = !adopted.is_empty();
        let prev_ev = state.evicted_before_day;
        for (cell, delta) in adopted {
            if cell.day < prev_ev {
                if let Some(live) = state.live_meter.get_mut(&cell) {
                    *live = live.saturating_sub(delta);
                    if *live == 0 {
                        state.live_meter.remove(&cell);
                    }
                }
            }
        }
        if let Some(cutoff) = cutoff {
            let pending_floor = state
                .pending
                .keys()
                .filter_map(|r| match r {
                    super::money::Row::Meter(c) if c.day < cutoff => Some(c.day),
                    _ => None,
                })
                .min()
                .unwrap_or(cutoff);
            let new_ev = prev_ev.max(pending_floor);
            if new_ev > prev_ev {
                state.evicted_before_day = new_ev;
                state
                    .live_meter
                    .retain(|c, _| c.day < prev_ev || c.day >= new_ev);
                changed = true;
            }
        }
        let still_committing = writer.has_pending_meter_before(state.evicted_before_day);
        if state.money_committing != still_committing {
            state.money_committing = still_committing;
            changed = true;
        }
        if changed {
            state.money_commit_epoch = state.money_commit_epoch.wrapping_add(1);
        }
        tick
    }

    impl_one! {
        /// Shutdown, after the data plane drained: waits for the notary, money writer, and audit journal worker to finish cleanly.
        pub fn drain_journal(&self) -> Result<(), String> { self.flush_intake(); self.finishing.store(true, Ordering::Release); let finished = lock(&self.drained).take(); let mut first_err: Option<String> = None; let deadline = std::time::Instant::now() + Duration::from_secs(65); if let Some(finished) = finished { for _ in 0..2 { let left = deadline.saturating_duration_since(std::time::Instant::now()); match finished.recv_timeout(left) { Ok(Ok(())) => {} Ok(Err(why)) => { first_err.get_or_insert(why); } Err(_) => { let msg = "the audit notary or the money writer did not finish within shutdown deadline".to_owned(); warn(&msg); first_err.get_or_insert(msg); break; } } } } let jres = self.journal.drain_pending(deadline); if let Err(why) = jres { first_err.get_or_insert(why); } match first_err { Some(err) => Err(err), None if !self.plane_rows_drained() => Err("plane audit rows remained unpersisted at shutdown".to_owned()), None => Ok(()) } }
    }

    /// Signs one page of `kind` over the lines linked since the last stamp; nothing when none are new, the final
    /// page is stamped, or no key is bound. A signature the backend refuses is logged and no page is written.
    fn seal_page(&self, kind: &'static str) -> bool {
        self.flush_intake();
        let Some(keys) = self.notary.get() else {
            return true;
        };
        let _one = lock(&self.stamping);
        let (from, to, fingerprint, to_at) = {
            let state = self.state();
            let chain = &state.chain;
            if chain.sealed || chain.seq <= chain.stamped {
                return true;
            }
            (
                chain.stamped + 1,
                chain.seq,
                chain.head,
                chain.line(chain.seq).map_or(chain.rows, |l| l.at),
            )
        };
        let mut stamp = Stamp {
            at: 0,
            from,
            to,
            fingerprint,
            kind,
            stamped_ms: now_ms(),
            signature: Vec::new(),
            text: None,
        };
        let mut body = keys.stamp_body(self.node, &stamp);
        body.signature.reserve(64);
        let preimage = body.preimage();
        if let Err(why) = keys.notary.sign(&preimage, &mut body.signature) {
            warn(&format!(
                "the audit notary could not sign the {kind} page over lines {from} to {to}: {why}"
            ));
            return false;
        }
        let journaled = body.encode();
        let mut state = self.state();
        let chain = &mut state.chain;
        // rc1 journals the stamp (`audit.stamp.v1`) at its signing date's seconds; it takes the next position.
        let at = chain.journal(Arc::from(journaled), stamp.stamped_ms, PendingHead::None);
        if at == 0 {
            return false;
        }
        stamp.at = at;
        stamp.signature = body.signature;
        // With a journal only the newest stamps are held; the rest are read back by their position.
        if chain.stamps.len() >= chain.retained() {
            chain.stamps.pop_front();
        }
        if chain.spans.len() >= LINES_MAX {
            chain.spans.pop_front();
        }
        chain.spans.push_back((stamp.at, stamp.from, stamp.to));
        chain.stamps.push_back(stamp);
        (chain.stamped, chain.stamped_at, chain.sealed) = (to, to_at, kind == "final");
        true
    }

    impl_one! {
        /// `GET /audit/keys` (rc1's `expose::keys_body`): paginated deployment verifying keys.
        pub fn audit_keys_page(&self, limit: usize, after: Option<&str>) -> String { let mut all: Vec<(String, String)> = self.notary.get().map(|keys| { let p = keys.deployment.public_key(); (p.key_id.to_string(), format!(r#"{{"key_id":{},"algorithm":"{ED25519}","public_key":"{}"}}"#, quote(&p.key_id), hex(&p.bytes))) }).into_iter().collect(); all.sort_by(|a, b| a.0.cmp(&b.0)); let mut page: Vec<_> = all.into_iter().filter(|(id, _)| after.is_none_or(|a| id.as_str() > a)).take(limit.saturating_add(1)).collect(); let more = page.len() > limit; if more { page.truncate(limit); } let next = page.last().filter(|_| more).map(|(id, _)| format!(r#""k1.audit-keys..{}""#, hex(id.as_bytes()))); let items: Vec<&str> = page.iter().map(|(_, j)| j.as_str()).collect(); format!(r#"{{"recipe":"{DIGEST_V7}","signature_domain":"{RECORD_SIGNED}","algorithm":"{ED25519}","items":[{}],"next_cursor":{}}}"#, items.join(","), next.as_deref().unwrap_or("null")) }
        pub fn audit_keys(&self) -> String { self.audit_keys_page(200, None) }
    }

    /// `GET /audit/head` (rc1's `expose::head_body`): the chain's tip and the next position.
    pub fn audit_head(&self) -> String {
        self.stamp();
        let tip = {
            let state = self.state();
            let chain = &state.chain;
            let wall = chain.line(chain.seq).map_or(0, |line| line.wall);
            (chain.seq, chain.head, wall)
        };
        let mut out = format!(
            r#"{{"recipe":"{DIGEST_V7}","signature_domain":"{RECORD_SIGNED}","algorithm":"{ED25519}","next_seq":{},"head":"#,
            tip.0.saturating_add(1)
        );
        match tip {
            (0, _, _) => out.push_str("null"),
            (seq, hash, wall) => {
                let _ = write!(
                    out,
                    r#"{{"seq":{seq},"hash":"{}","signature":null,"key_id":null,"wall":{wall}}}"#,
                    hex(&hash)
                );
            }
        }
        out.push('}');
        out
    }

    /// `GET /audit/range?from=&to=[&cursor=]` (rc1's `audit_page.rs`): the lines `from..=to` up to the snapshot the
    /// first page pins; those in the ring served whole, older ones [`SCAN_POSITIONS`] a page; a cut below the
    /// retained base, and every position the walk did not find, named in `gaps`; each page's stamps (overlapping it,
    /// and the covering stamp of its last line as `anchor`), the lines up to that stamp as `cover` (at most
    /// [`RING`]) and the certificate each stamp names. `Err`: the query is refused (rc1's reason, its message).
    pub async fn audit_range(&self, query: &str) -> Result<String, (&'static str, &'static str)> {
        const BAD: (&str, &str) = ("invalid_query_value", "invalid `from` or `to`");
        const CURSOR: (&str, &str) = ("malformed_cursor", "invalid pagination cursor");
        let (mut from, mut to, mut cursor) = (None, None, None);
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            match name {
                "from" => from = Some(value.parse::<u64>().map_err(|_| BAD)?),
                "to" => to = Some(value.parse::<u64>().map_err(|_| BAD)?),
                "cursor" => cursor = Some(value),
                _ => {}
            }
        }
        let (Some(from), Some(to)) = (from, to) else {
            return Err(("missing_required_query", "`from` and `to` are required"));
        };
        if from > to {
            return Err(BAD);
        }
        self.stamp();
        // The page reads the journal as committed: what was linked and stamped is committed first.
        self.flush().await;
        let mut plan = self.plan(from, to, cursor).ok_or(CURSOR)?;
        plan.to = to;
        if plan.journal {
            self.scan(&mut plan).await;
        }
        let mut page = self.page(plan).ok_or(CURSOR)?;
        self.evidence(&mut page).await;
        Ok(self.range_json(from, to, &page))
    }

    /// The page's stamps no longer held, read back from the journal at their positions (rc1's `Evidence`), and its
    /// anchor among them. A stamp that does not read makes the page incomplete.
    async fn evidence(&self, page: &mut Page) {
        let missing = std::mem::take(&mut page.missing);
        if let (Some(journal), false) = (self.wal.get(), missing.is_empty()) {
            for at in missing {
                let read = journal
                    .frames_at(at, 1)
                    .await
                    .ok()
                    .and_then(|mut frames| frames.pop());
                let stamp = read
                    .and_then(|frame| StampBody::decode(&frame.body))
                    .filter(|body| body.node == self.node);
                match stamp {
                    Some(body) => page.stamps.push(Stamp {
                        at,
                        from: body.from,
                        to: body.to,
                        fingerprint: body.fingerprint,
                        kind: if body.kind == "final" {
                            "final"
                        } else {
                            "live"
                        },
                        stamped_ms: body.stamped_ms,
                        text: Some(Arc::from(body.json(at))),
                        signature: body.signature,
                    }),
                    None => page.plan.incomplete = true,
                }
            }
        } else if !missing.is_empty() {
            page.plan.incomplete = true;
        }
        page.stamps.sort_by_key(|stamp| stamp.at);
        page.anchor = page
            .stamps
            .iter()
            .find(|stamp| Some(stamp.at) == page.anchor_at)
            .cloned();
    }

    /// One range page's plan (rc1's `prepare_audit_page`), taken under the lock: the snapshot, where the walk
    /// starts, the retention cut, and whether the page is read from the ring or scanned from the journal. `None`:
    /// the cursor is not this read's.
    fn plan(&self, from: u64, to: u64, cursor: Option<&str>) -> Option<Plan> {
        let state = self.state();
        let chain = &state.chain;
        let mut plan = match cursor {
            None => Plan {
                snapshot_to: to.min(chain.seq),
                journal_end: chain.rows,
                next_journal: chain.journal_base.saturating_add(1),
                next_audit: from.max(1),
                ..Plan::default()
            },
            Some(token) => {
                let numbers: Vec<u64> = token
                    .strip_prefix("ar1.")?
                    .split('.')
                    .map(str::parse)
                    .collect::<Result<_, _>>()
                    .ok()?;
                let [node, _, c_from, c_to, snapshot_to, journal_end, next_journal, next_audit, incomplete] =
                    numbers.as_slice()
                else {
                    return None;
                };
                let valid = *node == self.node
                    && (*c_from, *c_to) == (from, to)
                    && *snapshot_to <= to.min(chain.seq)
                    && *journal_end <= chain.rows
                    && *next_journal >= 1
                    && *next_journal <= journal_end.saturating_add(1)
                    && *next_audit >= from.max(1)
                    && *incomplete <= 1;
                if !valid {
                    return None;
                }
                Plan {
                    snapshot_to: *snapshot_to,
                    journal_end: *journal_end,
                    next_journal: *next_journal,
                    next_audit: *next_audit,
                    incomplete: *incomplete == 1,
                    ..Plan::default()
                }
            }
        };
        // rc1's `retention`: the positions cut below the retained base are named, and the walk starts above it.
        if chain.base > 0 {
            let lost_end = chain.base.min(to);
            if plan.next_audit <= lost_end {
                plan.gaps.push((plan.next_audit, lost_end));
            }
            plan.next_audit = plan.next_audit.max(chain.base.saturating_add(1));
        }
        // Positions a cut deleted are not read: the lines they kept are named below the base.
        plan.next_journal = plan.next_journal.max(chain.journal_base.saturating_add(1));
        plan.base = chain.base;
        plan.ring = chain.lines.back().map(|newest| {
            let oldest = chain.lines.front().map_or(newest.seq, |line| line.seq);
            (oldest.max(newest.seq.saturating_sub(RING - 1)), newest.seq)
        });
        let covered = plan
            .ring
            .is_some_and(|(ring_from, _)| ring_from <= plan.next_audit);
        plan.scan = !(plan.next_audit > plan.snapshot_to || covered);
        if plan.scan && chain.durable {
            // Read from the journal: the next SCAN_POSITIONS positions, after the lock.
            plan.journal = true;
            return Some(plan);
        }
        let page_end = if plan.scan {
            plan.snapshot_to
                .min(plan.next_audit.saturating_add(SCAN_POSITIONS - 1))
        } else {
            plan.snapshot_to
        };
        for seq in plan.next_audit..=page_end {
            match chain.line(seq) {
                Some(line) => plan.records.push((seq, line.rendered_text())),
                None => plan.incomplete = true,
            }
        }
        if plan.scan {
            plan.scanned = (page_end + 1).saturating_sub(plan.next_audit);
        }
        plan.exhausted = !plan.scan || page_end >= plan.snapshot_to;
        plan.page_end = page_end;
        Some(plan)
    }

    /// rc1's journal scan: the lines journaled at the next [`SCAN_POSITIONS`] positions whose chain position lies in
    /// the walk, each read back from its body (a position that does not read, or a line that does not recompute,
    /// makes the page incomplete).
    async fn scan(&self, plan: &mut Plan) {
        let Some(journal) = self.wal.get() else {
            return;
        };
        let end = plan
            .next_journal
            .saturating_add(SCAN_POSITIONS)
            .min(plan.journal_end.saturating_add(1));
        let count = end.saturating_sub(plan.next_journal);
        match journal.frames_at(plan.next_journal, count).await {
            Ok(frames) => {
                plan.incomplete |= u64::try_from(frames.len()).ok() != Some(count);
                for frame in frames.iter().filter(|f| f.class == Class::Transaction) {
                    let Some(line) = line_from_body(&frame.body, frame.node_seq) else {
                        continue;
                    };
                    if (plan.next_audit..=plan.snapshot_to).contains(&line.seq) {
                        plan.records.push((line.seq, line.rendered_text()));
                    }
                }
            }
            Err(why) => {
                warn(&format!(
                    "the audit range could not read the journal: {why}"
                ));
                plan.incomplete = true;
            }
        }
        plan.records.sort_by_key(|(seq, _)| *seq);
        plan.scanned = count;
        plan.next_journal = end;
        plan.exhausted = end > plan.journal_end;
        plan.page_end = plan
            .records
            .last()
            .map_or(plan.next_audit.saturating_sub(1), |(seq, _)| *seq);
    }

    /// The page from its plan and records (rc1's `finish`), taken under the lock: a position the walk did not find
    /// is a gap, and the page's evidence is every stamp overlapping its lines, the covering stamp of its last line as
    /// its anchor, and the lines from there to that stamp as its cover.
    fn page(&self, mut plan: Plan) -> Option<Page> {
        let state = self.state();
        let chain = &state.chain;
        let mut next_audit = plan.next_audit;
        for (seq, _) in &plan.records {
            if *seq > next_audit {
                plan.gaps.push((next_audit, seq - 1));
            }
            next_audit = seq.checked_add(1)?;
        }
        if !plan.journal {
            next_audit = next_audit.max(plan.page_end.checked_add(1)?);
        }
        if plan.exhausted && next_audit <= plan.to {
            plan.gaps.push((next_audit, plan.to));
        }
        let (mut wanted, mut anchor_at, mut cover) = (Vec::new(), None, Vec::new());
        if let (Some(&(first, _)), Some(&(last, _))) = (plan.records.first(), plan.records.last()) {
            let covering = chain.spans.get(chain.stamp_at(last)).copied();
            for &(at, from, _) in chain.spans.iter().skip(chain.stamp_at(first)) {
                if from > last {
                    break;
                }
                wanted.push(at);
            }
            if let Some((at, _, _)) = covering.filter(|(_, from, _)| *from > last) {
                wanted.push(at);
            }
            anchor_at = covering.map(|(at, _, _)| at);
            let walked_to = covering.map_or(last, |(_, _, to)| to.min(last.saturating_add(RING)));
            for seq in last.saturating_add(1)..=walked_to {
                let Some(line) = chain.line(seq) else {
                    break;
                };
                cover.push(line.rendered_text());
            }
        }
        // The stamps held are copied; the rest are read back from the journal by their positions ([`Ledger::evidence`]).
        let (mut stamps, mut missing) = (Vec::new(), Vec::new());
        for at in wanted {
            match chain.stamps.binary_search_by_key(&at, |stamp| stamp.at) {
                Ok(held) => stamps.extend(chain.stamps.get(held).cloned()),
                Err(_) => missing.push(at),
            }
        }
        plan.next_audit = next_audit;
        Some(Page {
            plan,
            cover,
            stamps,
            anchor: None,
            anchor_at,
            missing,
        })
    }

    /// A range page as rc1's range read prints it, member for member.
    fn range_json(&self, from: u64, to: u64, page: &Page) -> String {
        let p = &page.plan;
        let keys = self.notary.get();
        let text =
            |seq: Option<u64>| seq.map_or_else(|| "null".to_owned(), |seq| format!(r#""{seq}""#));
        let mut out = format!(
            r#"{{"recipe":"{LINK_V1}","signature_domain":"{STAMP_SIGNED}","algorithm":"{ED25519}","from":{from},"to":{to},"snapshot_to":"{}","semantics":"bounded_live_range","retention":{{"ring_from":{},"ring_to":{},"#,
            p.snapshot_to,
            text(p.ring.map(|ring| ring.0)),
            text(p.ring.map(|ring| ring.1)),
        );
        if p.base > 0 {
            let _ = write!(
                out,
                r#""durable_from":"{}","durable_from_known":true}},"truncated_below_base":{{"base_seq":"{}"}}"#,
                p.base.saturating_add(1),
                p.base
            );
        } else {
            out.push_str(r#""durable_from":null,"durable_from_known":false}"#);
        }
        let records = join(p.records.iter().map(|(_, text)| &**text));
        let stamp_texts: Vec<Arc<str>> = page
            .stamps
            .iter()
            .map(|stamp| stamp.rendered_text(self.node, keys))
            .collect();
        let stamps = join(stamp_texts.iter().map(|t| &**t));
        let cover = join(page.cover.iter().map(|text| &**text));
        let certs = keys
            .filter(|_| !page.stamps.is_empty())
            .map_or_else(String::new, |keys| keys.cert.text.to_string());
        let anchor = page.anchor.as_ref().map_or_else(
            || "null".to_owned(),
            |stamp| stamp.rendered_text(self.node, keys).to_string(),
        );
        let _ = write!(
            out,
            r#","records":[{records}],"seal_row":null,"stamps":[{stamps}],"cover":[{cover}],"certs":[{certs}],"anchor":{anchor}"#
        );
        let returned = (p.records.first(), p.records.last());
        let incomplete = p.incomplete || !p.gaps.is_empty();
        let next = if p.exhausted {
            "null".to_owned()
        } else {
            format!(
                r#""ar1.{}.0.{from}.{to}.{}.{}.{}.{}.{}""#,
                self.node,
                p.snapshot_to,
                p.journal_end,
                p.next_journal,
                p.next_audit,
                u8::from(incomplete)
            )
        };
        let mut gaps = String::new();
        for (n, (gap_from, gap_to)) in p.gaps.iter().enumerate() {
            let sep = if n == 0 { "" } else { "," };
            let _ = write!(gaps, r#"{sep}{{"from":"{gap_from}","to":"{gap_to}"}}"#);
        }
        let _ = write!(
            out,
            r#","returned_from":{},"returned_to":{},"next_cursor":{next},"truncated":{},"complete":{},"incomplete":{incomplete},"gaps":[{gaps}],"scanned_positions":"{}","scan_limit":"{SCAN_POSITIONS}"}}"#,
            text(returned.0.map(|(seq, _)| *seq)),
            text(returned.1.map(|(seq, _)| *seq)),
            !p.exhausted,
            p.exhausted && !incomplete,
            p.scanned,
        );
        out
    }

    /// The chain half of `GET /verify`, as a third party checks the three reads: each held line, re-framed from its
    /// published text by the field table, re-hashes to its fingerprint and links to the one before it; the
    /// certificate verifies under the deployment key; each stamp, its preimage rebuilt from its fields, verifies
    /// under the notary key, names its last line's fingerprint and follows the one before it without a gap. A cut
    /// below the retained base and a tail no stamp vouches for are reported. One finding per fault.
    pub(super) fn verify_chain(&self, findings: &mut Vec<String>) {
        self.stamp();
        // Each line and stamp is copied out under the lock one at a time and judged outside it: a verification never
        // holds the request path's lock across the walk.
        let (first, last, base, stamped, count) = {
            let c = &self.state().chain;
            (
                c.lines.front().map_or(1, |l| l.seq),
                c.seq,
                c.base,
                c.stamped,
                c.stamps.len(),
            )
        };
        if base > 0 {
            findings.push(format!(
                "audit lines 1 to {base} are cut below this node's retained base; the chain is held from {}",
                base.saturating_add(1)
            ));
        }
        let (mut prev, mut before) = (None::<(u64, [u8; 32])>, None::<u64>);
        for seq in first..=last {
            let Some(line) = self.state().chain.line(seq).map(|line| Line {
                text: line.text.as_ref().map(Arc::clone),
                body: Arc::clone(&line.body),
                ..*line
            }) else {
                prev = None;
                continue;
            };
            let hash = line.hash;
            if let Err(why) = reverify(&line, seq, prev) {
                findings.push(format!("audit line {seq}: {why}"));
            }
            prev = Some((seq, hash));
        }
        if stamped < last {
            findings.push(format!(
                "audit lines {} to {last} are not yet vouched for by a page stamp",
                stamped.saturating_add(1)
            ));
        }
        let Some(keys) = self.notary.get() else {
            return;
        };
        let (cert, notary) = (&keys.cert, keys.notary.public_key());
        let certified = cert_preimage(
            self.node,
            cert.seq,
            &cert.prev,
            &notary.key_id,
            &notary.bytes,
        );
        if busbar_crypto::verify(keys.deployment.public_key(), &certified, &cert.signature).is_err()
        {
            findings.push(
                "the notary key's certificate does not verify under the deployment key".to_owned(),
            );
        }
        for at in 0..count {
            let Some((stamp, end)) = ({
                let state = self.state();
                state.chain.stamps.get(at).cloned().map(|s| {
                    let end = state.chain.line(s.to).map(|l| l.hash);
                    (s, end)
                })
            }) else {
                break;
            };
            let (from, to) = (stamp.from, stamp.to);
            if busbar_crypto::verify(notary, &keys.preimage(self.node, &stamp), &stamp.signature)
                .is_err()
            {
                findings.push(format!(
                    "the page stamp over lines {from} to {to} does not verify"
                ));
            }
            if end.is_some_and(|hash| hash != stamp.fingerprint) {
                findings.push(format!("the page stamp over lines {from} to {to} names another fingerprint than line {to}'s"));
            }
            if before.is_some_and(|before| before.checked_add(1) != Some(from)) {
                findings.push(format!(
                    "the page stamp over lines {from} to {to} does not follow the page before it"
                ));
            }
            before = Some(to);
        }
    }
}

/// The published texts, comma-joined (a JSON array's body).
fn join<'a>(items: impl Iterator<Item = &'a str>) -> String {
    items.collect::<Vec<_>>().join(",")
}

/// How a unit ended, in rc1's frozen spellings: its outcome, the step that ended it (rc1's `step_tag`) and its
/// finish class.
fn ended(end: End) -> (&'static str, Option<&'static str>, &'static str) {
    match end {
        End::Completed => ("Completed", None, "Complete"),
        End::Refused("denied" | "not_trusted" | "revoked") => {
            ("Refused(Approve, ScopeDenied)", Some("Approve"), "Error")
        }
        End::Refused("not_found" | "no_route") => {
            ("Refused(Route, NoDestination)", Some("Route"), "Error")
        }
        End::Refused("rate_limited") => ("Refused(Admit, RateLimited)", Some("Admit"), "Error"),
        End::Refused("budget") => ("Refused(Admit, OverBudget)", Some("Admit"), "Error"),
        End::Refused(_) => (
            "Refused(Route, DestinationUnreachable)",
            Some("Route"),
            "Error",
        ),
        End::Failed => (
            "Failed(Route, DestinationUnreachable)",
            Some("Route"),
            "Error",
        ),
        End::CallerGone => ("Aborted(Kernel { reason: ClientGone })", None, "Partial"),
    }
}

/// A unit's line content as rc1 journals it after the line's fixed header (`journal_body` from the subject on, the
/// unit facts and the delivery tail). Kept in tests as the golden reference for one-pass [`Chain::link_unit`].
#[cfg(test)]
fn unit_content(sealed: &Sealed, node: u64) -> Vec<u8> {
    let unit = &sealed.unit;
    let (outcome, step, finish) = ended(unit.end);
    let mut w = Writer::default();
    let (tag, val) = unit
        .key
        .as_deref()
        .map_or(("arrival", ""), |k| ("principal", k));
    w.text(tag);
    w.text(val);
    w.num(unit.request_id);
    w.num(0);
    w.text(if unit.instance == ADMIN {
        "admin"
    } else {
        "data"
    });
    w.opt_text(target(unit).as_deref());
    for _ in 0..3 {
        // parent, pre_hook_head, post_hook_head: none.
        w.num(0);
    }
    w.num(unit.arrived_ms / 1000);
    w.num(0);
    w.num(node);
    w.text("request");
    w.text(outcome);
    w.opt_text(step);
    w.text(finish);
    w.num(0);
    w.text("0");
    w.num(0);
    w.num(u64::try_from(unit.classes.len()).unwrap_or(u64::MAX));
    for (class, micros) in &unit.classes {
        w.text(class);
        w.text(&decimal(u128::from(*micros), MICROS));
        // QuantitySource::Count, not estimated.
        w.num(0);
        w.num(0);
    }
    w.num(0);
    w.num(u64::from(sealed.fee_count));
    w.num(0);
    // bucket_chain_ref, the hold, settle, slice and lease refs, their epochs, no hook, not replayed, no child, no
    // correlation.
    w.text("");
    for _ in 0..10 {
        w.num(0);
    }
    w.num(unit.arrived_ms);
    let g = unit.group.as_deref().unwrap_or_default();
    let n = unit.named.as_deref().unwrap_or_default();
    let p = unit.provider.as_deref().unwrap_or_default();
    w.text(&format!("{g}\u{1f}{n}\u{1f}{p}"));
    w.bytes(&[0; 16]);
    w.num(u64::from(unit.status));
    w.num(0);
    w.num(unit.total_us);
    w.num(0);
    w.num(u64::from(unit.attempts));
    // An empty records tail (no user, no label) ahead of the delivery tail.
    w.opt_text(None);
    w.num(0);
    let (state, reason) = delivery(unit);
    w.text(state);
    w.text(reason.unwrap_or_default());
    w.num(unit.body_bytes);
    w.finish()
}

/// rc1's `QuantitySourceTag` of a journaled source.
fn source_tag(r: &mut Reader<'_>) -> Option<String> {
    Some(match r.num()? {
        0 => "Count".to_owned(),
        1 => "TransportUnits".to_owned(),
        2 => "KernelElapsedMono".to_owned(),
        3 => format!("KernelBytes {{ divisor: {} }}", r.num()?),
        4 => format!("KernelFrames {{ factor: {} }}", r.num()?),
        5 => {
            let direction = r.text()?;
            format!(
                "Locator {{ direction: {direction}, ptr: LocatorPtr({:?}) }}",
                r.text()?
            )
        }
        6 => format!("PlaneCount {{ content_fact_key: {:?} }}", r.text()?),
        _ => return None,
    })
}

/// A count group: its count framed and published, then each element's members in turn (`one` reads one element's
/// members into the framer's hash and the element's JSON).
fn group(
    f: &mut Framer,
    r: &mut Reader<'_>,
    name: &str,
    one: &dyn Fn(&mut Framer, &mut Reader<'_>) -> Option<()>,
) -> Option<()> {
    let count = r.num()?;
    f.frame(&count.to_be_bytes());
    if let Some(json) = &mut f.json {
        let count_key = quote(&format!("{name}_count"));
        let _ = write!(json, r#",{count_key}:"{count}",{}:["#, quote(name));
    }
    for n in 0..count {
        if let Some(json) = &mut f.json {
            if n > 0 {
                json.push(',');
            }
        }
        one(f, r)?;
    }
    if let Some(json) = &mut f.json {
        json.push(']');
    }
    Some(())
}

impl_one! {
    fn member_text(f: &mut Framer, sep: &str, name: &str, value: &str) { f.frame(value.as_bytes()); if let Some(json) = &mut f.json { let _ = write!(json, "{sep}{}:{}", quote(name), quote(value)); } }
    fn member_num_end(f: &mut Framer, name: &str, value: u64) { f.frame(&value.to_be_bytes()); if let Some(json) = &mut f.json { let _ = write!(json, r#",{}:"{value}"}}"#, quote(name)); } }
}

/// A link line's content (rc1's journal body from the subject on) published as the line rc1's range read prints:
/// every field of docs/audit-link-v1.md framed into the fingerprint in position order, and the line's arrival
/// seconds. `None`: the content does not decode whole.
fn publish(content: &[u8], with_json: bool) -> Option<(Framer, u64)> {
    let mut r = Reader::new(content);
    let mut f = Framer::new(with_json);
    f.text("subject_tag", r.text()?);
    f.text("subject_value", r.text()?);
    f.number("unit_key", r.num()?);
    f.number("incarnation", r.num()?);
    f.text("op_class", r.text()?);
    f.text("destination", r.opt_text()?.unwrap_or_default());
    f.number("parent", r.opt_num()?.unwrap_or(0));
    f.text("pre_hook_head", r.opt_text()?.unwrap_or_default());
    f.text("post_hook_head", r.opt_text()?.unwrap_or_default());
    let wall = r.num()?;
    f.number("wall", wall);
    f.number("mono", r.num()?);
    f.number("node", r.num()?);
    f.text("origin_kind", r.text()?);
    f.text("outcome", r.text()?);
    let step = r.opt_text()?.unwrap_or_default();
    let lower = step
        .bytes()
        .any(|b| b.is_ascii_uppercase())
        .then(|| step.to_ascii_lowercase());
    f.text("step", lower.as_deref().unwrap_or(step));
    f.text("finish", r.text()?);
    f.number("hook_failed", r.num()?);
    f.text("emission_delta", r.text()?);
    f.number("stale_policy", r.num()?);
    group(&mut f, &mut r, "lines", &|f, r| {
        member_text(f, "{", "class", r.text()?);
        member_text(f, ",", "quantity", r.text()?);
        member_text(f, ",", "source", &source_tag(r)?);
        member_num_end(f, "estimated", r.num()?);
        Some(())
    })?;
    f.number("tier_bp", r.num()?);
    f.number("fee_count", r.num()?);
    let keyed = r.num()?;
    f.number("rate_card_key_present", keyed);
    let key = if keyed == 1 {
        hex(r.bytes()?)
    } else {
        String::new()
    };
    f.text("rate_card_version", &key);
    f.text("bucket_chain_ref", r.text()?);
    for name in ["hold_ref", "settle_ref", "slice_ref", "lease_ref"] {
        f.text(name, r.opt_text()?.unwrap_or_default());
    }
    f.number("lease_epoch", r.num()?);
    f.number("policy_epoch", r.num()?);
    group(&mut f, &mut r, "hooks", &|f, r| {
        member_text(f, "{", "hook", r.text()?);
        member_text(f, ",", "head", r.text()?);
        member_num_end(f, "failed", r.num()?);
        Some(())
    })?;
    f.number("replayed", r.num()?);
    group(&mut f, &mut r, "children", &|f, r| {
        let child = r.num()?;
        f.frame(&child.to_be_bytes());
        if let Some(json) = &mut f.json {
            let _ = write!(json, r#""{child}""#);
        }
        Some(())
    })?;
    f.text("correlation_hash", r.opt_text()?.unwrap_or_default());
    f.number("wall_ms", r.num()?);
    f.text("attribution", r.text()?);
    f.text("boot_nonce", &hex(r.bytes()?));
    f.number("status", r.num()?);
    f.number("ttft_us", r.num()?);
    f.number("total_us", r.num()?);
    group(&mut f, &mut r, "attempts", &|f, r| {
        member_text(f, "{", "outcome", r.text()?);
        member_text(f, ",", "target", r.text()?);
        member_text(f, ",", "reason", r.text()?);
        member_num_end(f, "us", r.num()?);
        Some(())
    })?;
    f.number("attempts_total", r.num()?);
    tails(&mut f, &mut r)?;
    r.done().then_some((f, wall))
}

/// The tails after `attempts_total` (rc1's `write_unit_facts`): a body that goes on frames its records tail first,
/// published only when it keeps a user or a label; then the delivery, minted-via and delegate tails, each published
/// when present.
fn tails(f: &mut Framer, r: &mut Reader<'_>) -> Option<()> {
    if r.done() {
        return Some(());
    }
    let user = r.opt_text()?;
    let labels = r.num()?;
    let mut pairs = Vec::new();
    for _ in 0..labels {
        pairs.push((r.text()?, r.text()?));
    }
    if user.is_some() || !pairs.is_empty() {
        f.number("user_present", u64::from(user.is_some()));
        f.text("user", user.unwrap_or_default());
        f.number("labels_count", labels);
        if let Some(j) = &mut f.json {
            let _ = write!(j, r#","labels":["#);
        }
        for (n, (name, value)) in pairs.iter().enumerate() {
            member_text(f, if n == 0 { "{" } else { ",{" }, "name", name);
            member_text(f, ",", "value", value);
            if let Some(j) = &mut f.json {
                j.push('}');
            }
        }
        if let Some(j) = &mut f.json {
            j.push(']');
        }
    }
    if !r.done() && !matches!(r.peek_text()?, body::MINTED_MARK | body::DELEGATE_MARK) {
        f.text("delivery_state", r.text()?);
        f.text("delivery_reason", r.text()?);
        f.number("delivery_body_bytes", r.num()?);
    }
    if !r.done() && r.peek_text()? == body::MINTED_MARK {
        r.text()?;
        f.text("minted_via_issuer", r.text()?);
        f.text("minted_via_client", r.text()?);
    }
    if !r.done() && r.peek_text()? == body::DELEGATE_MARK {
        f.text("delegate", r.text()?);
        f.text("delegate_id", r.text()?);
        group(f, r, "delegate_chain", &|f, r| {
            let id = r.text()?;
            f.frame(id.as_bytes());
            if let Some(json) = &mut f.json {
                let _ = write!(json, "{}", quote(id));
            }
            Some(())
        })?;
        f.number("delegate_exp", r.num()?);
        let audience = r.opt_text()?;
        f.number("delegate_audience_present", u64::from(audience.is_some()));
        f.text("delegate_audience", audience.unwrap_or_default());
        f.number("delegate_ceiling_present", r.num()?);
        f.number("delegate_ceiling", r.num()?);
        f.text("delegate_scope_digest", &hex(r.bytes()?));
    }
    Some(())
}

/// The certificate line as published (rc1's `expose::notary_key_json`) and its fingerprint (rc1's
/// `recompute_fingerprint`), at journal position `at`.
fn cert_published(
    at: u64,
    node: u64,
    seq: u64,
    linked_ms: u64,
    prev: &[u8; 32],
    key_id: &str,
    public: &[u8],
    signed_by: &str,
    signature: &[u8],
) -> ([u8; 32], String) {
    let (node_be, linked_be, seq_be) = (
        node.to_be_bytes(),
        linked_ms.to_be_bytes(),
        seq.to_be_bytes(),
    );
    let fields: [&[u8]; 10] = [
        NOTARY_RECORD.as_bytes(),
        &node_be,
        key_id.as_bytes(),
        ED25519.as_bytes(),
        public,
        signed_by.as_bytes(),
        signature,
        &linked_be,
        &seq_be,
        prev,
    ];
    let mut h = busbar_crypto::Sha256::new();
    for field in fields {
        h.update(&length(field));
        h.update(field);
    }
    let hash = h.finish();
    let text = format!(
        r#"{{"kind":"notary_key","recipe":"{NOTARY_RECORD}","node_seq":{at},"node":"{node}","seq":"{seq}","linked_ms":"{linked_ms}","prev_hash":"{}","hash":"{}","key_id":{},"sig_alg":"{ED25519}","public_key":"{}","signed_by":{},"signature":"{}"}}"#,
        link_text(prev),
        hex(&hash),
        quote(key_id),
        hex(public),
        quote(signed_by),
        hex(signature)
    );
    (hash, text)
}

/// The chain line a journaled audit body keeps, read at journal position `at`: a unit's line (re-published from its
/// content, its fingerprint required to be the one the body states) or a certificate line; `None` for any other
/// body (a stamp, a break) or one that does not decode or recompute.
fn line_from_body(body: &[u8], at: u64) -> Option<Line> {
    let mut r = Reader::new(body);
    let tag = r.text()?;
    if r.text()? != LINK_V1 {
        return None;
    }
    let seq = r.num()?;
    let prev = r.bytes32()?;
    let hash = r.bytes32()?;
    let linked_ms = r.num()?;
    if tag == body::CERT_TAG {
        let node = r.num()?;
        let key_id = r.text()?;
        let sig_alg = r.text()?;
        let public = r.bytes()?;
        let signed_by = r.text()?;
        let signature = r.bytes()?;
        if !r.done() || sig_alg != ED25519 {
            return None;
        }
        let (computed, text) = cert_published(
            at, node, seq, linked_ms, &prev, key_id, public, signed_by, signature,
        );
        return (computed == hash).then(|| Line {
            seq,
            at,
            hash,
            wall: linked_ms / 1000,
            text: Some(Arc::from(text)),
            body: Arc::from(body),
        });
    }
    if tag != body::LINK_TAG {
        return None;
    }
    let (f, wall) = publish(r.rest(), true)?;
    let line = Line {
        at,
        body: Arc::from(body),
        ..f.link(linked_ms, seq, &prev, wall)
    };
    (line.hash == hash).then_some(line)
}

/// Whether held line `line` is what the chain published at position `seq` after line `prev`: its published text is,
/// byte for byte, the text its journaled content renders (rc1's verifier recomputes the published fields) with the
/// fingerprint it states, at its own position, linked to the line before it.
fn reverify(line: &Line, seq: u64, prev: Option<(u64, [u8; 32])>) -> Result<(), String> {
    let rendered = line_from_body(&line.body, line.at)
        .filter(|rendered| {
            rendered.hash == line.hash
                && line
                    .text
                    .as_ref()
                    .is_none_or(|text| rendered.text.as_ref() == Some(text))
        })
        .ok_or("its fingerprint does not recompute")?;
    if rendered.seq != seq {
        return Err("its published position is not its position".to_owned());
    }
    let mut r = Reader::new(&line.body);
    let before = (r.text(), r.text(), r.num(), r.bytes32())
        .3
        .unwrap_or_default();
    match prev {
        Some((at, hash)) if at + 1 != seq || before != hash => {
            Err(format!("does not link to line {at}"))
        }
        None if seq == 1 && before != [0; 32] => {
            Err("the chain's first line names a predecessor".to_owned())
        }
        _ => Ok(()),
    }
}

/// THE MONEY TASK (rc1's money flusher, its own task beside the notary): before the node serves, every node's
/// committed money is read (rc1's hydrate) and this node's watermark taken (the fresh-node take), answered on `opened`;
/// then each tick commits the money sealed since the last. After the drain it commits what the drain sealed (a held
/// batch first, a bounded number of ticks) and answers `drained`. A node with no store keeps no money.
async fn money_task(
    node: Arc<Node>,
    every_ms: u64,
    opened: std::sync::mpsc::Sender<Result<(), Refusal>>,
    drained: std::sync::mpsc::Sender<Result<(), String>>,
) {
    let ledger = node.ledger();
    let Some(store) = node.store().cloned() else {
        let _ = opened.send(Ok(()));
        let _ = drained.send(Ok(()));
        return;
    };
    let refuse = |why: String| Refusal::new(BOOT_FATAL, format!("the money writer: {why}"));
    if let Err(why) = super::prices::recover_unfinished(&store).await {
        let _ = opened.send(Err(refuse(why)));
        return;
    }
    let writer = match ledger.cold_read(&store).await {
        Ok(()) => super::money::Writer::open(&store, ledger.node).await,
        Err(why) => Err(why),
    };
    let mut writer = match writer {
        Ok(writer) => writer,
        Err(why) => {
            let _ = opened.send(Err(refuse(why)));
            return;
        }
    };
    // The price history, read before the node serves, and the boot's rate card durably activated before serving.
    if !ledger.reprice(&store).await {
        let _ = opened.send(Err(refuse(
            "failed to read rate-card history at boot".into(),
        )));
        return;
    }
    let mut boot_rate_err = None;
    for _ in 0..8 {
        match ledger.record_rates(&store).await {
            Ok(()) => {
                boot_rate_err = None;
                break;
            }
            Err(why) => boot_rate_err = Some(why),
        }
    }
    if let Some(why) = boot_rate_err {
        let _ = opened.send(Err(refuse(format!(
            "failed to activate boot rate card: {why}"
        ))));
        return;
    }
    ledger
        .latch
        .open(now_ms(), super::money::stall_limit(every_ms));
    let _ = opened.send(Ok(()));
    let every = Duration::from_millis(every_ms.max(50));
    let ephemeral = store.store().info().durability == busbar_host::store::Durability::Ephemeral;
    let mut last_cold = std::time::Instant::now();
    let mut swept: Option<std::time::Instant> = None;
    while !ledger.finishing.load(Ordering::Acquire) {
        carriers::sleep(every).await;
        ledger.flush_intake();
        let _ = ledger.record_rates(&store).await;
        ledger.money_tick(&mut writer).await;
        // On a durable shared store, refresh sibling nodes' committed money periodically (skip on single-process Ephemeral).
        if !ephemeral && last_cold.elapsed() >= Duration::from_millis(250) {
            last_cold = std::time::Instant::now();
            if let Err(why) = ledger.cold_read(&store).await {
                warn(&format!(
                    "the money cold read failed; the last read stands: {why}"
                ));
            }
        }
        // rc1's hourly retention sweep of the frozen shared usage windows past the horizon.
        if swept.is_none_or(|at| at.elapsed() >= Duration::from_secs(3600)) {
            swept = Some(std::time::Instant::now());
            if let Err(why) = super::money::prune_shared(&store, now_ms() / 1000).await {
                warn(&format!("the usage ledger: pruning past the 31-day horizon failed; retained for retry: {why}"));
            }
        }
    }
    ledger.flush_intake();
    // Shutdown: activate pending rate cards first, then commit what the drain sealed (backing off 50 ms to 1 s).
    let (mut backoff, mut money_res, deadline, mut held_attempts) = (
        Duration::from_millis(50),
        Ok(()),
        std::time::Instant::now() + Duration::from_secs(15),
        0u32,
    );
    loop {
        if ledger.has_pending_rates() {
            let _ = ledger.record_rates(&store).await;
        }
        match ledger.money_tick(&mut writer).await {
            super::money::Tick::Terminal => {
                ledger.log_pending_unbilled();
                money_res = Err("money writer stopped with unbilled cells".to_owned());
                break;
            }
            super::money::Tick::Idle
                if !ledger.has_pending_rates()
                    && !writer.has_pending()
                    && !ledger.has_pending_money() =>
            {
                break
            }
            super::money::Tick::Idle => held_attempts += u32::from(ledger.has_pending_rates()),
            super::money::Tick::Committed => {
                (held_attempts, backoff) = (0, Duration::from_millis(50));
                if !ledger.has_pending_rates()
                    && !writer.has_pending()
                    && !ledger.has_pending_money()
                {
                    break;
                }
                if std::time::Instant::now() < deadline {
                    continue;
                }
            }
            super::money::Tick::Held => held_attempts += 1,
        }
        if held_attempts >= 8 || std::time::Instant::now() >= deadline {
            writer.unbilled();
            ledger.log_pending_unbilled();
            money_res = Err(if ledger.has_pending_rates() {
                "money writer ended shutdown with unactivated rate cards".to_owned()
            } else {
                "money writer ended shutdown with unbilled cells".to_owned()
            });
            break;
        }
        carriers::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(1));
    }
    if money_res.is_ok() && writer.has_unbilled() {
        money_res = Err("money writer dropped capacity-refused unbilled cells".to_owned());
    }
    let _ = drained.send(money_res);
}

/// Binds `node`'s audit keys (rc1's `bind_split`): the deployment key its store keeps, a fresh notary key, both
/// approved, the certificate linked, the keys set once.
async fn bind(node: &Node, every_ms: u64, at_rest_key: Option<&[u8]>) -> Result<(), Refusal> {
    let refuse = |why: String| Refusal::new(BOOT_FATAL, format!("the audit notary: {why}"));
    let deployment = match node.store() {
        Some(store) => super::keyset::deployment(store, at_rest_key).await,
        None => super::keyset::ephemeral(),
    }
    .map_err(refuse)?;
    let notary = DelegatedSigner::generate().map_err(|e| refuse(e.to_string()))?;
    approve_signer(&deployment).map_err(|e| refuse(e.to_string()))?;
    approve_signer(&notary).map_err(|e| refuse(e.to_string()))?;
    let ledger = node.ledger();
    let (host, mut registry) = (host_identity(), None);
    // rc1's Bootstrap verdict: the node's journal names this keyset, or the bind is refused (KeysetMissing).
    if let Some(store) = node.store() {
        // The node registers on its host first: a stable identity a live incarnation holds refuses the boot.
        registry = Some(
            super::restart::Registry::register(store, ledger.node, &host, node.node_id())
                .await
                .map_err(refuse)?,
        );
        let journal = Journal::open(Arc::clone(store), ledger.node)
            .await
            .map_err(refuse)?;
        let wall = store
            .now()
            .await
            .map_err(|e| refuse(format!("the store clock: {e:?}")))?;
        let frames = journal.frames().await.map_err(refuse)?;
        super::keyset::bootstrap(&journal, &frames, &deployment, wall)
            .await
            .map_err(refuse)?;
        let heads = super::heads::open(&journal, store, ledger.node, &frames)
            .await
            .map_err(refuse)?;
        // Every chain row from here takes the journal's next position.
        let mut state = ledger.state();
        state.chain.durable = true;
        state.chain.rows = journal.sequence();
        state.chain.limits = journal.limits();
        state.chain.heads = heads;
        drop(state);
        let _ = ledger.wal.set(Arc::new(journal));
    }
    let cert = {
        let mut state = ledger.state();
        let (cert, line) = state
            .chain
            .link_cert(&deployment, &notary, ledger.node, now_ms())
            .map_err(refuse)?;
        state.chain.push(line);
        // The certificate is the chain's first position: the exporter holds it before any unit line it vouches for.
        ledger.export_tip(&state.chain);
        cert
    };
    let keys = Notary {
        deployment,
        notary,
        cert,
        every_ms,
        host,
        registry,
    };
    ledger
        .notary
        .set(keys)
        .map_err(|_| refuse("the audit keys are already bound".to_owned()))
}

#[cfg(test)]
mod pending_tests {
    use super::*;

    #[test]
    fn pending_bytes_follow_single_frames_staged_runs_and_removal() {
        let mut chain = Chain {
            limits: (8, 4096),
            ..Chain::default()
        };
        chain.journal(Arc::from([1u8; 7]), 0, PendingHead::None);
        assert_eq!(chain.pending_bytes, HEADER + 7);
        assert_eq!(
            chain.stage(vec![(Class::Transaction, 0, vec![0; 16])]),
            Some(2)
        );
        assert_eq!(chain.pending_bytes, bytes_of(&chain.pending));
        chain.unqueue();
        assert_eq!(chain.pending_bytes, HEADER + 16);
        chain.unqueue();
        assert_eq!(chain.pending_bytes, 0);
    }
}

#[cfg(test)]
#[path = "chain_tests.rs"]
pub(super) mod tests;
