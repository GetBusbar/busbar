// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Hash-chained audit log (`busbar.audit.link.v1`), delegated Ed25519 page stamping, and `/audit/{keys,head,range}` reads.
//!
//! The deployment key (a `LocalSigner`) signs the per-boot `notary_key` certificate, and the `after_restart` pages and
//! break notices written for an earlier boot; the notary key (a `DelegatedSigner`) signs live and final page stamps off
//! the request path. The backend approves both before they sign.

use std::collections::{BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::sync::{atomic::Ordering, Arc};
use std::time::Duration;

use busbar_crypto::{approve_signer, DelegatedSigner, LocalSigner, Signer};
use busbar_host::carriers::{self, Running};
use busbar_host::errors::Refusal;

#[cfg(test)]
use super::{decimal, target, MICROS};
use super::{delivery, lock, now_ms, quote, End, Ledger, Sealed, ADMIN};
use crate::journal::{Class, Journal, Tail, HEADER};
use crate::pipeline::{warn, Node};

use super::body::{self, hex, Preimage, Reader, StampBody, Writer};

pub(super) const LINK_V1: &str = "busbar.audit.link.v1";
const NOTARY_RECORD: &str = "busbar.audit.notary_delegation.record.v1";
const NOTARY_SIGNED: &str = "busbar.audit.notary_delegation.v1";
const STAMP_SIGNED: &str = "busbar.audit.stamp.v1";
const DIGEST_V7: &str = "busbar.audit.digest.v7";
const RECORD_SIGNED: &str = "busbar.audit.record.v1";
const ED25519: &str = "ed25519";
const LINES_MAX: usize = 1_024;
const RING: u64 = 1024;
const SCAN_POSITIONS: u64 = 64;
const CUT_BATCH: u64 = 256;
const RETAIN_TAIL: u64 = 512;
const CUT_TAILS_MAX: usize = 8_192;
pub(super) const HELD_MOST: (usize, usize) = (65_536, 64 * 1024 * 1024);
const RENEW_EVERY: Duration = Duration::from_millis(super::restart::LEASE_TTL_MS / 3);
const BOOT_FATAL: u16 = 9007;

#[derive(Debug)]
pub(super) struct Line {
    seq: u64,
    at: u64,
    prev_hash: [u8; 32],
    hash: [u8; 32],
    wall: u64,
    text: Option<Arc<str>>,
    body: Arc<[u8]>,
}

impl Line {
    impl_one! { fn rendered_text(&self) -> Arc<str> { render_line(self.at, self.text.as_ref().map(Arc::clone), &self.body) } }
}

impl_one! {
    fn render_line(at: u64, text: Option<Arc<str>>, body: &[u8]) -> Arc<str> { text.unwrap_or_else(|| line_from_body(body, at).and_then(|l| l.text).unwrap_or_else(|| Arc::from(""))) }
}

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
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum PendingHead { None, Known(super::heads::Head, bool), Raw }
}

#[derive(Debug, Default)]
pub(super) struct Chain {
    lines: VecDeque<Line>,
    stamps: VecDeque<Stamp>,
    pub(super) seq: u64,
    head: [u8; 32],
    stamped: u64,
    // Journal position (`node_seq`) of newest stamped line; independent of `lines` ring eviction.
    stamped_at: u64,
    rows: u64,
    base: u64,
    sealed: bool,
    pub(super) pending: VecDeque<(Class, u64, Arc<[u8]>)>,
    // Aligned 1:1 with `pending` so `confirm()` folds audit heads without reparsing frames.
    pending_heads: VecDeque<PendingHead>,
    pending_bytes: usize,
    // Frames and bytes the commit driver took ([`Taken`]): still held against `HELD_MOST`.
    taken: (usize, usize),
    // Pending positions committed together with their successor so staged runs are never split.
    joined: BTreeSet<u64>,
    limits: (usize, usize),
    pub(super) durable: bool,
    ephemeral: bool,
    dropping: bool,
    dropped: u64,
    batches: u64,
    // Acknowledged successful non-admin request units since this boot, excluding control frames.
    committed_requests: u64,
    commit_errors: u64,
    spans: VecDeque<(u64, u64, u64)>,
    journal_base: u64,
    cut_tails: VecDeque<Tail>,
    cut_tails_from: u64,
    heads: Option<super::heads::Current>,
    frame: Writer,
    hash_buf: Vec<u8>,
}

#[derive(Debug)]
pub(super) struct Cert {
    at: u64,
    seq: u64,
    prev: [u8; 32],
    signature: Vec<u8>,
    text: Arc<str>,
}

pub(super) struct Notary {
    deployment: LocalSigner,
    notary: DelegatedSigner,
    cert: Cert,
    every_ms: u64,
    host: String,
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
        fn preimage(&self, node: u64, stamp: &Stamp) -> Vec<u8> { self.stamp_body(node, stamp).preimage() }
    }
}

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
    fn link_text(link: &[u8; 32]) -> String { if *link == [0; 32] { String::new() } else { hex(link) } }
}

impl_one! {
    fn length(bytes: &[u8]) -> [u8; 8] { u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_be_bytes() }
    pub(super) fn recomputes(body: &[u8], at: u64) -> bool { line_from_body(body, at).is_some() }
}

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

// Renders a line's JSON, and its hash, from its body for admin reads and `/verify` (`with_json = true`). Linking hashes its own frame (`link_unit_mode`); tests pass `false` to check that hash alone.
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
            prev_hash: *prev,
            hash,
            wall,
            text,
            body: Arc::from([]),
        }
    }
}

impl Chain {
    pub(super) fn event(&self, seq: u64, node: [u8; 16]) -> Option<crate::export::AuditEvent> {
        let line = self.line(seq)?;
        Some(crate::export::AuditEvent {
            node,
            seq,
            prev_hash: line.prev_hash,
            hash: line.hash,
            line: line.rendered_text(),
        })
    }

    impl_one! {
        fn row(&mut self) -> u64 { self.rows += 1; self.rows }
        fn stamp_at(&self, seq: u64) -> usize { self.spans.partition_point(|(_, _, to)| *to < seq) }
    }

    impl_one! { fn retained(&self) -> usize { if self.durable { RING as usize } else { LINES_MAX } } }

    pub(super) fn push(&mut self, line: Line) {
        self.seq = line.seq;
        self.head = line.hash;
        if line.at != 0 {
            if self.cut_tails_from == 0 {
                self.cut_tails_from = line.at;
            }
            let max_cached = if self.ephemeral {
                CUT_TAILS_MAX
            } else {
                (RETAIN_TAIL + CUT_BATCH) as usize
            };
            if self.cut_tails.len() >= max_cached {
                if let Some(evicted) = self.cut_tails.pop_front() {
                    self.cut_tails_from = evicted.node_seq.saturating_add(1);
                }
            }
            self.cut_tails.push_back(Tail {
                chain_seq: line.seq,
                node_seq: line.at,
                fp: line.hash,
            });
        }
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
        fn line(&self, seq: u64) -> Option<&Line> { let first = self.lines.front()?.seq; let at = usize::try_from(seq.checked_sub(first)?).ok()?; self.lines.get(at) }
        // Encodes `audit.link_line.v1` and hashes the fingerprint in one pass with reused buffers and precomputed constant blocks, matching `publish`.
        pub(super) fn link_unit(&mut self, sealed: &Sealed, node: u64, linked_ms: u64) -> Option<(u64, [u8; 32])> { self.link_unit_mode(sealed, node, linked_ms, true) }
        pub(super) fn try_link_unit(&mut self, sealed: &Sealed, node: u64, linked_ms: u64) -> Option<(u64, [u8; 32])> { self.link_unit_mode(sealed, node, linked_ms, false) }
        fn link_unit_mode(&mut self, sealed: &Sealed, node: u64, linked_ms: u64, drop_on_full: bool) -> Option<(u64, [u8; 32])> {
            const SCRATCH_ZERO3: [u8; 24] = [0; 24]; const SCRATCH_ZERO2: [u8; 16] = [0; 16]; const SCRATCH_EMPTY_ZERO10: [u8; 84] = [0; 84];
            const SCRATCH_ZERO16: [u8; 20] = { let mut a = [0u8; 20]; a[3] = 16; a };
            const HASH_ZERO_EMPTY2: [u8; 32] = { let mut a = [0u8; 32]; a[7] = 8; a };
            const HASH_COUNT_ZERO: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 5, b'C', b'o', b'u', b'n', b't', 0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0];
            const HASH_MID_ZEROS: [u8; 136] = { let mut a = [0u8; 136]; (a[55], a[71], a[87], a[103], a[119]) = (8, 8, 8, 8, 8); a };
            const HASH_ZERO32: [u8; 40] = { let mut a = [b'0'; 40]; let mut i = 0; while i < 7 { a[i] = 0; i += 1; } a[7] = 32; a };
            fn frame(h: &mut Vec<u8>, bytes: &[u8]) { h.extend_from_slice(&length(bytes)); h.extend_from_slice(bytes); }
            fn put_text(w: &mut Writer, h: &mut Vec<u8>, s: &str) { w.text(s); frame(h, s.as_bytes()); }
            fn put_num(w: &mut Writer, h: &mut Vec<u8>, n: u64) { w.num(n); frame(h, &n.to_be_bytes()); }
            fn put_parts(w: &mut Writer, h: &mut Vec<u8>, parts: &[&[u8]]) { let len: usize = parts.iter().map(|p| p.len()).sum(); w.extend(&u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes()); h.extend_from_slice(&u64::try_from(len).unwrap_or(u64::MAX).to_be_bytes()); for &p in parts { w.extend(p); h.extend_from_slice(p); } }
            fn fmt_micros(micros: u64, buf: &mut [u8; 24]) -> &[u8] { let (mut whole, mut frac) = (micros / 1_000_000, (micros % 1_000_000) as u32); let (mut rev, mut wn) = ([0u8; 16], 0usize); loop { rev[wn] = b'0' + (whole % 10) as u8; wn += 1; whole /= 10; if whole == 0 { break; } } let mut n = 0usize; while wn > 0 { wn -= 1; buf[n] = rev[wn]; n += 1; } if frac != 0 { buf[n] = b'.'; n += 1; let mut unit = 100_000u32; while frac > 0 && unit > 0 { buf[n] = b'0' + (frac / unit) as u8; n += 1; frac %= unit; unit /= 10; } } &buf[..n] }
            let (unit, (outcome, step, finish)) = (&sealed.unit, ended(sealed.unit.end));
            let ((tag, val), op_class, wall) = (unit.key.as_deref().map_or(("arrival", ""), |k| ("principal", k)), if unit.instance == ADMIN { "admin" } else { "data" }, unit.arrived_ms / 1000);
            let step_lower = match step { Some("Approve") => "approve", Some("Route") => "route", Some("Admit") => "admit", _ => "" };
            let (seq, prev) = (self.seq + 1, self.head);
            self.frame.clear(); self.hash_buf.clear();
            self.frame.text(body::LINK_TAG).text(LINK_V1).num(seq).bytes(&prev);
            let hash_at = self.frame.len() + 4;
            self.frame.bytes(&[0u8; 32]).num(linked_ms);
            let (w, h) = (&mut self.frame, &mut self.hash_buf);
            for s in [tag, val] { put_text(w, h, s); } for n in [unit.request_id, 0] { put_num(w, h, n); } put_text(w, h, op_class);
            if let Some(member) = &unit.member { w.num(1); put_parts(w, h, &[unit.instance.as_bytes(), b"\x1f", member.as_bytes()]); } else if !unit.instance.is_empty() && unit.attempts == 0 && unit.end == End::Completed { w.num(1); put_parts(w, h, &[unit.instance.as_bytes(), b"\x1f"]); } else { w.num(0); frame(h, &[]); }
            w.extend(&SCRATCH_ZERO3); h.extend_from_slice(&HASH_ZERO_EMPTY2);
            for n in [wall, 0, node] { put_num(w, h, n); } for s in ["request", outcome] { put_text(w, h, s); } w.opt_text(step); frame(h, step_lower.as_bytes()); put_text(w, h, finish); put_num(w, h, 0); put_text(w, h, "0");
            for n in [0, u64::try_from(unit.classes.len()).unwrap_or(u64::MAX)] { put_num(w, h, n); }
            let mut num_buf = [0u8; 24];
            for (class, micros) in &unit.classes { put_text(w, h, class); let q = fmt_micros(*micros, &mut num_buf); w.bytes(q); frame(h, q); w.extend(&SCRATCH_ZERO2); h.extend_from_slice(&HASH_COUNT_ZERO); }
            for n in [0, u64::from(sealed.fee_count), 0] { put_num(w, h, n); } w.extend(&SCRATCH_EMPTY_ZERO10); h.extend_from_slice(&HASH_MID_ZEROS); put_num(w, h, unit.arrived_ms);
            put_parts(w, h, &[unit.group.as_deref().unwrap_or_default().as_bytes(), b"\x1f", unit.named.as_deref().unwrap_or_default().as_bytes(), b"\x1f", unit.provider.as_deref().unwrap_or_default().as_bytes()]);
            w.extend(&SCRATCH_ZERO16); h.extend_from_slice(&HASH_ZERO32);
            for n in [u64::from(unit.status), 0, unit.total_us, 0, u64::from(unit.attempts)] { put_num(w, h, n); }
            w.extend(&SCRATCH_ZERO2); let (state, reason) = delivery(unit); for s in [state, reason.unwrap_or_default()] { put_text(w, h, s); } put_num(w, h, unit.body_bytes); if let Some((issuer, client)) = &unit.minted_via { w.text(body::MINTED_MARK); for s in [issuer, client] { put_text(w, h, s); } }
            for raw in [&linked_ms.to_be_bytes()[..], &seq.to_be_bytes()[..], &prev[..]] { frame(h, raw); }
            let hash = busbar_crypto::sha256(h); if h.capacity() > 8192 { h.shrink_to(2048); }
            self.frame.patch(hash_at, &hash);
            let body: Arc<[u8]> = Arc::from(self.frame.as_slice());
            let mut line = Line { seq, at: 0, prev_hash: prev, hash, wall, text: None, body: Arc::clone(&body) };
            let head = PendingHead::Known(super::heads::Head { node, seq: line.seq, hash: line.hash, wall: line.wall }, unit.instance != ADMIN && unit.end == End::Completed && (200..300).contains(&unit.status));
            line.at = self.journal_checked(body, linked_ms, head, drop_on_full); if line.at == 0 { return None; } let linked = (line.seq, line.hash); self.push(line); Some(linked)
        }
    }

    impl_one! {
        // Bounded by `HELD_MOST` so a prolonged store outage cannot OOM the process.
        fn journal(&mut self, body: Arc<[u8]>, at_ms: u64, head: PendingHead) -> u64 { self.journal_checked(body, at_ms, head, true) }
        fn journal_checked(&mut self, body: Arc<[u8]>, at_ms: u64, head: PendingHead, drop_on_full: bool) -> u64 { let add = body.len() + HEADER; while !self.durable && !self.pending.is_empty() && self.full(1, add) { self.unqueue(); } if self.durable && self.full(1, add) { if drop_on_full { self.dropped = self.dropped.saturating_add(1); crate::metrics::count("busbar_audit_pending_dropped_total", &[], 1); if !std::mem::replace(&mut self.dropping, true) { warn("audit: the uncommitted journal is full; audit lines are dropped until it commits"); } } return 0; } self.dropping = false; self.pending_bytes += add; self.pending.push_back((Class::Transaction, at_ms / 1000, body)); self.pending_heads.push_back(head); self.row() }
        fn held(&self) -> usize { self.taken.0 + self.pending.len() }
        fn full(&self, frames: usize, bytes: usize) -> bool { self.held() + frames > HELD_MOST.0 || self.taken.1.saturating_add(self.pending_bytes).saturating_add(bytes) > HELD_MOST.1 }
        fn unqueue(&mut self) -> bool { if let Some((_, _, body)) = self.pending.pop_front() { self.pending_bytes = self.pending_bytes.saturating_sub(body.len() + HEADER); matches!(self.pending_heads.pop_front(), Some(PendingHead::Known(_, true))) } else { false } }
        pub(super) fn stage(&mut self, run: Vec<(Class, u64, Vec<u8>)>) -> Option<u64> { let (frames, bytes) = (run.len(), bytes_of(&run)); if frames == 0 || self.sealed || frames > self.limits.0 || bytes > self.limits.1 || self.full(frames, bytes) { return None; } let last = self.rows + u64::try_from(frames).ok()?; self.joined.extend(self.rows + 1..last); self.rows = last; self.pending_bytes += bytes; for (c, w, b) in run { self.pending.push_back((c, w, Arc::from(b))); self.pending_heads.push_back(if c == Class::Transaction { PendingHead::Raw } else { PendingHead::None }); } Some(last) }
        fn swap_pending(&mut self, with: &mut Self) { use std::mem::swap; swap(&mut self.pending, &mut with.pending); swap(&mut self.pending_heads, &mut with.pending_heads); swap(&mut self.joined, &mut with.joined); swap(&mut self.pending_bytes, &mut with.pending_bytes); }
        fn group_len(&self) -> usize { let (mut bytes, mut whole) = (0, 0); let first = self.rows.saturating_sub(self.pending.len() as u64) + 1; for ((n, (_, _, body)), at) in self.pending.iter().enumerate().zip(first..) { bytes += body.len() + HEADER; if n > 0 && (n >= self.limits.0 || bytes > self.limits.1) { break; }; if !self.joined.contains(&at) { whole = n + 1; } } whole }
        fn group_with_heads(&self, node: u64, run: &mut Vec<(Class, u64, Arc<[u8]>)>) -> (Vec<crate::journal::Row>, Option<super::heads::Current>) { let whole = self.group_len(); run.clear(); run.reserve(whole); let mut fold = super::heads::Fold::new(self.heads.as_ref()); for (i, entry) in self.pending.iter().take(whole).enumerate() { match self.pending_heads.get(i).copied().unwrap_or(PendingHead::Raw) { PendingHead::None => {} PendingHead::Known(head, _) => fold.record_head(node, head), PendingHead::Raw => { if entry.0 == Class::Transaction { if let Some((_, head)) = super::heads::head_of(&entry.2).filter(|(of, _)| *of == node) { fold.record(head); } } } } run.push(entry.clone()); } fold.finish(node, self.heads.as_ref()).map_or((Vec::new(), None), |(rows, next)| (rows, Some(next))) }
    }

    #[cfg(test)]
    fn group(&self) -> Vec<(Class, u64, Arc<[u8]>)> {
        self.pending
            .iter()
            .take(self.group_len())
            .cloned()
            .collect()
    }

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
        self.pending_heads.push_back(PendingHead::Known(
            super::heads::Head {
                node,
                seq,
                hash,
                wall: linked_ms / 1000,
            },
            false,
        ));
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
            prev_hash: prev,
            hash,
            wall: linked_ms / 1000,
            text: Some(text),
            body,
        };
        Ok((cert, line))
    }
}

fn bytes_of<'a, B: AsRef<[u8]> + 'a>(
    frames: impl IntoIterator<Item = &'a (Class, u64, B)>,
) -> usize {
    frames
        .into_iter()
        .map(|(_, _, body)| body.as_ref().len() + HEADER)
        .sum()
}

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

struct Page {
    plan: Plan,
    cover: Vec<(u64, Arc<str>)>,
    cover_need: Option<(u64, u64, u64, bool)>,
    journal_base: u64,
    stamps: Vec<Stamp>,
    anchor: Option<Stamp>,
    anchor_at: Option<u64>,
    missing: Vec<u64>,
}

impl_one! {
    pub(super) fn prune_live_use(live_use: &mut super::UseIndex, keep_a: &[u64], keep_b: &[u64], now: u64) { live_use.retain(|bucket, wins| { let period = bucket.rsplit_once('@').map_or("", |(_, r)| r.split('#').next().unwrap_or("")); let span = match period { "minute" => 60, "hour" => 3600, "day" => 86_400, _ => 31 * 86_400 }; wins.retain(|w, _| *w == 0 || keep_a.contains(w) || keep_b.contains(w) || w.saturating_add(span) > now); !wins.is_empty() }); }
    async fn plane_drain_task(node: Arc<Node>) { let ledger = node.ledger(); while !ledger.finishing.load(Ordering::Acquire) { let notified = ledger.plane_notify.notified(); tokio::pin!(notified); notified.as_mut().enable(); if !ledger.has_plane_rows() { tokio::select! { () = notified => {} () = carriers::sleep(Duration::from_millis(25)) => {} } continue; } let (ok, count) = ledger.drain_plane_step().await; if !ok || count == 0 { carriers::sleep(Duration::from_millis(if ok { 5 } else { 250 })).await; } } }
}

impl_one! {
    /// Every pending frame, taken off the ledger by swap for one driver to commit (a chain of those frames alone, with the heads they fold onto). They still count as held.
    struct Taken<'l> { ledger: &'l Ledger, rows: Chain }
    impl<'l> Taken<'l> {
        fn new(ledger: &'l Ledger) -> Self { let (mut state, mut rows) = (ledger.state(), Chain::default()); let chain = &mut state.chain; (rows.rows, rows.limits, rows.heads) = (chain.rows, chain.limits, chain.heads.take()); rows.swap_pending(chain); chain.taken = (rows.pending.len(), rows.pending_bytes); drop(state); Self { ledger, rows } }
        fn committed(&mut self, frames: usize) { let mut requests = 0u64; for _ in 0..frames { requests += u64::from(self.rows.unqueue()); } let mut state = self.ledger.state(); state.chain.committed_requests = state.chain.committed_requests.saturating_add(requests); state.chain.batches = state.chain.batches.saturating_add(1); state.chain.taken = (self.rows.pending.len(), self.rows.pending_bytes); self.ledger.note_room(&state.chain); }
    }
    // What no commit took goes back before the frames queued since.
    impl Drop for Taken<'_> { fn drop(&mut self) { let (mut state, rows) = (self.ledger.state(), &mut self.rows); let chain = &mut state.chain; (chain.heads, chain.taken) = (rows.heads.take(), (0, 0)); if !rows.pending.is_empty() { rows.swap_pending(chain); chain.pending.append(&mut rows.pending); chain.pending_heads.append(&mut rows.pending_heads); chain.joined.append(&mut rows.joined); chain.pending_bytes += rows.pending_bytes; } else if chain.pending.is_empty() { if chain.pending.capacity() > 64 { chain.pending.shrink_to(16); }; if chain.pending_heads.capacity() > 64 { chain.pending_heads.shrink_to(16); } } self.ledger.note_room(chain); } }
}

impl Ledger {
    impl_one! {
        /// Binds deployment/notary keys and starts the background notary and money tasks.
        pub fn notarize(node: &Arc<Node>, every_ms: u64, at_rest_key: Option<busbar_plugin_sdk::secure::SecureVec>) -> Result<Running, Refusal> { let every_ms = every_ms.clamp(1, 1000); let (bound, answer) = std::sync::mpsc::channel(); let (opened, opening) = std::sync::mpsc::channel(); let (drained, finished) = std::sync::mpsc::channel(); if !node.ledger().cursor_key_configured() { if let Some(k) = at_rest_key.as_deref() { let mut dk = [busbar_crypto::sha256_parts(&[b"busbar.audit.cursor.v2\0", k])]; node.ledger().set_cursor_keys(Some(&dk)); busbar_plugin_sdk::secure::wipe_bytes(&mut dk[0]); } } *lock(&node.ledger().drained) = Some(finished); let (node, mnode, m_drained) = (Arc::clone(node), Arc::clone(node), drained.clone()); let notary_run = carriers::background("busbar-notary", move || { let pnode = Arc::clone(&node); let plane_drain = plane_drain_task(pnode); let snode = Arc::clone(&node); let (seal_tx, seal_rx) = tokio::sync::oneshot::channel::<()>(); let seal_task = async move { if seal_rx.await.is_ok() { snode.ledger().seal_predecessors().await; } }; let task = async move { let bind = bind(&node, every_ms, at_rest_key.as_deref()).await; let ok = bind.is_ok(); let _ = bound.send(bind); if !ok { return; } node.ledger().notary_live.store(true, Ordering::Release); let _ = seal_tx.send(()); let (every, mut renewed, mut last_stamp, mut settled, mut released_after_first) = (Duration::from_millis(every_ms), std::time::Instant::now(), std::time::Instant::now(), false, false); while !node.ledger().finishing.load(Ordering::Acquire) { let mut tick = false; tokio::select! { () = carriers::sleep(every) => { tick = true; } () = node.ledger().intake_notify.notified() => { node.ledger().intake_woken.store(false, Ordering::Release); } } let ledger = node.ledger(); ledger.intake_woken.store(false, Ordering::Release); if !settled || !ledger.notary_idle() { ledger.flush_intake_async().await; if ledger.has_plane_rows() { tokio::task::yield_now().await; } let stamped = if tick || !settled || last_stamp.elapsed() >= every { last_stamp = std::time::Instant::now(); ledger.seal_queued_page("live") } else { true }; let flushed = ledger.flush_sealing().await; let cut_done = ledger.cut().await; settled = stamped && flushed && cut_done; if !released_after_first && settled && ledger.state().seq > 0 { released_after_first = true; let _ = carriers::release_boot_pages(); } }
                if renewed.elapsed() >= RENEW_EVERY { renewed = std::time::Instant::now(); ledger.journal.prune_remote_caches(); ledger.registry_step(false).await; } tokio::task::yield_now().await; } let mut notary_res = node.ledger().drain_before_final_stamp().await; let stamped = node.ledger().stamp_final() || { let _ = node.ledger().flush().await; node.ledger().stamp_final() }; if stamped && node.ledger().flush().await && node.ledger().shutdown_drained() { node.ledger().registry_step(true).await; } else if notary_res.is_ok() { notary_res = Err("shutdown ended with unpersisted audit chain frames".to_owned()); } node.ledger().notary_live.store(false, Ordering::Release); let _ = drained.send(notary_res); }; vec![Box::pin(task) as std::pin::Pin<Box<dyn std::future::Future<Output = ()>>>, Box::pin(plane_drain), Box::pin(seal_task)] })?; let money_run = match carriers::background("busbar-money", move || { let cnode = Arc::clone(&mnode); let (cold_tx, cold_rx) = tokio::sync::oneshot::channel::<()>(); let cold_task = cold_read_task(cnode, cold_rx); vec![Box::pin(money_task(mnode, every_ms, opened, m_drained, cold_tx)) as std::pin::Pin<Box<dyn std::future::Future<Output = ()>>>, Box::pin(cold_task)] }) { Ok(run) => run, Err(err) => { notary_run.stop(); return Err(err); } }; let running = notary_run.merge(money_run); let ended = |what: &str| Refusal::new(BOOT_FATAL, format!("{what}: its thread ended before it was ready")); let bound = answer.recv().unwrap_or_else(|_| Err(ended("the audit notary"))); let money = opening.recv().unwrap_or_else(|_| Err(ended("the money writer"))); match bound.and(money) { Ok(()) => Ok(running), Err(refusal) => { running.stop(); Err(refusal) } } }
    }

    impl_one! {
        // Admission stops an eighth before the bound, so what is already admitted still has its lines kept.
        pub(super) fn note_room(&self, chain: &Chain) { self.chain_rows.store(if chain.durable { chain.held() } else { 0 }, Ordering::Release); self.chain_bytes.store(if chain.durable { chain.taken.1.saturating_add(chain.pending_bytes) } else { 0 }, Ordering::Release); self.journal_full.store(chain.durable && chain.full(HELD_MOST.0 / 8, HELD_MOST.1 / 8), Ordering::Release); }
        // Commits the backlog while units that end meanwhile are still sealed, so a slow store stalls no metering.
        async fn flush_sealing(&self) -> bool { let flush = self.flush(); tokio::pin!(flush); loop { tokio::select! { biased; flushed = &mut flush => return flushed, () = self.intake_notify.notified() => { self.intake_woken.store(false, Ordering::Release); if self.flush_intake_blocks(1) != 0 && self.intake_len.load(Ordering::Acquire) != 0 { self.notify_intake(); } tokio::task::yield_now().await; } } } }
        pub(super) fn stamp(&self) { let _ = self.seal_page("live"); }
        // Signs the one-shot `final` page after data-plane drain; no further stamps are signed after it.
        fn stamp_final(&self) -> bool { self.seal_page("final") }
    }

    impl_one! {
        fn notary_idle(&self) -> bool { if self.intake_len.load(Ordering::Acquire) != 0 || self.refused.load(Ordering::Acquire) != 0 || self.intake_draining.load(Ordering::Acquire) || self.plane_audit.2.load(Ordering::Acquire) != 0 { return false; } let chain = &self.state().chain; (chain.sealed || chain.seq <= chain.stamped) && chain.held() == 0 }
        pub(super) fn shutdown_drained(&self) -> bool { if self.intake_len.load(Ordering::Acquire) != 0 || self.intake_draining.load(Ordering::Acquire) || self.refused.load(Ordering::Acquire) != 0 || !self.plane_rows_drained() { return false; } let chain = &self.state().chain; (self.wal.get().is_none() && !chain.durable) || chain.held() == 0 }
        pub(super) async fn drain_before_final_stamp(&self) -> Result<(), String> { self.plane_notify.notify_waiters(); let mut last_progress = std::time::Instant::now(); let max_deadline = last_progress + Duration::from_secs(60); while !self.shutdown_drained() && last_progress.elapsed() < Duration::from_secs(8) && std::time::Instant::now() < max_deadline { let before = (self.intake_len.load(Ordering::Acquire), self.refused.load(Ordering::Acquire), self.state().chain.held()); let (plane_ok, plane_count) = self.drain_intake_step().await; let flushed = self.flush().await; self.flush_intake(); let after = (self.intake_len.load(Ordering::Acquire), self.refused.load(Ordering::Acquire), self.state().chain.held()); let progressed = plane_count > 0 || after != before; if progressed { last_progress = std::time::Instant::now(); }; if !self.shutdown_drained() && (!plane_ok || !flushed || !progressed) { carriers::sleep(Duration::from_millis(50)).await; } } if !self.plane_rows_drained() { let msg = "shutdown ended with unpersisted plane audit rows".to_owned(); warn(&msg); return Err(msg); }; if !self.shutdown_drained() { let msg = "shutdown ended with unpersisted audit intake, refusals, or journal frames".to_owned(); warn(&msg); return Err(msg); } Ok(()) }
    }

    impl_one! {
        async fn flush(&self) -> bool {
            let at = { let chain = &mut self.state().chain; if self.wal.get().is_none() { chain.pending_bytes = 0; chain.pending.clear(); chain.pending_heads.clear(); if chain.pending.capacity() > 64 { chain.pending.shrink_to(16); }; if chain.pending_heads.capacity() > 64 { chain.pending_heads.shrink_to(16); } }; if chain.held() == 0 { return true; } chain.rows };
            if let Err(why) = self.confirm(at).await { warn(&format!("the audit journal could not commit {} frame(s); they are kept for the next commit: {why}", self.state().chain.pending.len())); return false; } true
        }
        // Group-commits frames through `at` under a single driver, off the ledger lock; what no commit took is pending again when the driver ends or is dropped, so caller timeouts lose none.
        pub(super) async fn confirm(&self, at: u64) -> Result<(), String> {
            let journal = self.wal.get().ok_or("this node keeps no journal")?; if journal.sequence() >= at { return Ok(()); } let mut stale = journal.driver().await; let (mut run, mut taken) = (Vec::new(), Taken::new(self));
            while journal.sequence() < at {
                if *stale { taken.rows.heads = super::heads::reload(journal.store(), self.node).await?; let mut state = self.state(); state.chain.cut_tails.clear(); state.chain.cut_tails_from = 0; *stale = false; }
                let (rows, next) = taken.rows.group_with_heads(self.node, &mut run); let held = journal.append(&run, &rows).await.inspect_err(|_| { let mut state = self.state(); state.chain.commit_errors = state.chain.commit_errors.saturating_add(1); })?; taken.committed(held);
                // A short answer: an earlier commit applied unseen, with its own heads, so the store's tip is the next condition.
                if held < run.len() { *stale = true; } else if next.is_some() { taken.rows.heads = next; } tokio::task::yield_now().await;
            }
            Ok(())
        }
    }

    // On Ephemeral stores, trims journal positions below the newest stamped line while keeping `RETAIN_TAIL`.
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
        let base = journal.base();
        let (through, cached_tail) = {
            let chain = &self.state().chain;
            let through = chain
                .stamped_at
                .min(journal.sequence().saturating_sub(RETAIN_TAIL));
            let tail = if through >= base.saturating_add(CUT_BATCH)
                && chain.cut_tails_from != 0
                && through >= chain.cut_tails_from
            {
                let pos = chain.cut_tails.partition_point(|t| t.node_seq <= through);
                pos.checked_sub(1)
                    .and_then(|i| chain.cut_tails.get(i).copied())
            } else {
                None
            };
            (through, tail)
        };
        if through < base.saturating_add(CUT_BATCH) {
            return true;
        }
        // The audit tail at the cut: cached in memory on active chains, or scanned from store after restart/stale driver.
        let tail = match cached_tail {
            Some(tail) => Some(tail),
            None => {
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
                frames.iter().rev().find_map(|frame| {
                    let line = line_from_body(&frame.body, frame.node_seq)?;
                    Some(Tail {
                        chain_seq: line.seq,
                        node_seq: frame.node_seq,
                        fp: line.hash,
                    })
                })
            }
        };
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
                    .cut_tails
                    .front()
                    .is_some_and(|t| t.node_seq <= through)
                {
                    state.chain.cut_tails.pop_front();
                }
                let cap = (RETAIN_TAIL + CUT_BATCH) as usize;
                if state.chain.cut_tails.len() <= cap && state.chain.cut_tails.capacity() > cap * 4
                {
                    state.chain.cut_tails.shrink_to(cap * 2);
                }
                if state.chain.cut_tails_from != 0 {
                    state.chain.cut_tails_from =
                        state.chain.cut_tails_from.max(through.saturating_add(1));
                }
                while state
                    .chain
                    .spans
                    .front()
                    .is_some_and(|&(_, _, to)| to <= tail.chain_seq)
                {
                    state.chain.spans.pop_front();
                }
                drop(state);
                !journal.has_pending_deletes()
                    && journal.sequence().saturating_sub(RETAIN_TAIL)
                        < through.saturating_add(CUT_BATCH)
            }
            Ok(false) => false,
            Err(why) => {
                warn(&format!("the audit journal was not cut: {why}"));
                false
            }
        }
    }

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

    // Refreshes sibling nodes' metering/budget totals, shared rate-card history, and unexpired local budget windows.
    async fn cold_read(
        &self,
        store: &crate::store::CoreStore,
        include_total: bool,
    ) -> Result<(), String> {
        let now = now_ms() / 1000;
        let mut windows = self.budget_windows(now);
        let read_total = include_total || self.has_total_limit();
        if !read_total {
            windows.retain(|&w| w != 0);
        }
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
        if !read_total {
            // The totals held stay where they are, and the windows just read join them: no bucket is keyed again.
            state.budgets.retain(|_, w| {
                w.retain(|&at, _| at == 0);
                !w.is_empty()
            });
            for (b, w) in std::mem::take(&mut indexed) {
                state.budgets.entry(b).or_default().extend(w);
            }
            indexed = std::mem::take(&mut state.budgets);
        }
        (state.past, state.budgets) = (past, indexed);
        prune_live_use(&mut state.live_use, &windows, &current, now2);
        state.last_use_prune = now2;
        Ok(())
    }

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
                    self.latch.progress(super::money::mono_ms());
                } else {
                    self.latch.committed(super::money::mono_ms());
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
        pub fn drain_journal(&self) -> Result<(), String> { self.flush_intake(); self.finishing.store(true, Ordering::Release); self.intake_notify.notify_waiters(); self.plane_notify.notify_waiters(); let finished = lock(&self.drained).take(); let mut first_err: Option<String> = None; let deadline = std::time::Instant::now() + Duration::from_secs(65); if let Some(finished) = finished { for _ in 0..2 { let left = deadline.saturating_duration_since(std::time::Instant::now()); match finished.recv_timeout(left) { Ok(Ok(())) => {} Ok(Err(why)) => { if why.starts_with("money writer") { first_err = Some(why); } else { first_err.get_or_insert(why); } } Err(_) => { let msg = "the audit notary or the money writer did not finish within shutdown deadline".to_owned(); warn(&msg); first_err = Some(msg); break; } } } } let jres = self.journal.drain_pending(deadline); if let Err(why) = jres { first_err.get_or_insert(why); } match first_err { Some(err) => Err(err), None if !self.shutdown_drained() => Err("shutdown ended with unpersisted audit intake, refusals, plane rows, or journal frames".to_owned()), None => Ok(()) } }
    }

    fn seal_page(&self, kind: &'static str) -> bool {
        self.flush_intake();
        self.seal_queued_page(kind)
    }

    fn seal_queued_page(&self, kind: &'static str) -> bool {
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
        // A journal keeps every line, so its pages stay anchored 4096 times as long; past that the oldest range has no anchor.
        if chain.spans.len() >= LINES_MAX << (12 * u32::from(chain.durable)) {
            chain.spans.pop_front();
        }
        chain.spans.push_back((stamp.at, stamp.from, stamp.to));
        chain.stamps.push_back(stamp);
        (chain.stamped, chain.stamped_at, chain.sealed) = (to, to_at, kind == "final");
        true
    }

    impl_one! {
        /// Paginated `GET /audit/keys` response for deployment verifying keys.
        pub fn audit_keys_page(&self, limit: usize, after: Option<&str>) -> String { let mut all: Vec<(String, String)> = self.notary.get().map(|keys| { let p = keys.deployment.public_key(); (p.key_id.to_string(), format!(r#"{{"key_id":{},"algorithm":"{ED25519}","public_key":"{}"}}"#, quote(&p.key_id), hex(&p.bytes))) }).into_iter().collect(); all.sort_by(|a, b| a.0.cmp(&b.0)); let mut page: Vec<_> = all.into_iter().filter(|(id, _)| after.is_none_or(|a| id.as_str() > a)).take(limit.saturating_add(1)).collect(); let more = page.len() > limit; if more { page.truncate(limit); } let next = page.last().filter(|_| more).map(|(id, _)| format!(r#""k1.audit-keys..{}""#, hex(id.as_bytes()))); let items: Vec<&str> = page.iter().map(|(_, j)| j.as_str()).collect(); format!(r#"{{"recipe":"{DIGEST_V7}","signature_domain":"{RECORD_SIGNED}","algorithm":"{ED25519}","items":[{}],"next_cursor":{}}}"#, items.join(","), next.as_deref().unwrap_or("null")) }
    }

    /// Read-only writer progress. Never stamp or flush to satisfy a sample.
    /// Sample the plane and journal locks separately, outside the ledger lock.
    pub fn audit_drain(&self) -> String {
        let (
            plane_committed,
            overflow,
            plane_intake,
            plane_queued,
            plane_in_flight,
            plane_active_drains,
        ) = {
            let queue = lock(&self.plane_audit.0);
            (
                queue.committed_rows,
                queue.unpersisted_overflow,
                queue.pending_intake_rows,
                queue.queued.len(),
                queue.in_flight_rows,
                queue.active_drains,
            )
        };
        let (plane_writer_active, plane_store_active) = self.journal.plane_writer_activity();
        let committed = self.wal.get().map_or(0, |wal| wal.sequence());
        let intake = self.intake_len.load(Ordering::Acquire);
        let plane = self.plane_audit.2.load(Ordering::Acquire);
        let rowless_dropped = self.rowless_dropped.load(Ordering::Relaxed);
        let (
            durable,
            staged,
            pending,
            pending_bytes,
            batches,
            committed_requests,
            commit_errors,
            dropped,
        ) = {
            let state = self.state();
            let c = &state.chain;
            (
                c.durable && self.wal.get().is_some(),
                c.rows,
                c.held(),
                c.pending_bytes.saturating_add(c.taken.1),
                c.batches,
                c.committed_requests,
                c.commit_errors,
                c.dropped
                    .saturating_add(overflow as u64)
                    .saturating_add(rowless_dropped),
            )
        };
        format!(
            r#"{{"durable":{durable},"committed":{committed},"staged":{staged},"intake":{intake},"pending":{pending},"pending_bytes":{pending_bytes},"plane":{plane},"plane_committed":{plane_committed},"plane_intake":{plane_intake},"plane_queued":{plane_queued},"plane_in_flight":{plane_in_flight},"plane_active_drains":{plane_active_drains},"plane_writer_active":{plane_writer_active},"plane_store_active":{plane_store_active},"batches":{batches},"committed_requests":{committed_requests},"commit_errors":{commit_errors},"dropped":{dropped}}}"#
        )
    }

    /// Renders `GET /audit/head`: the chain tip and next sequence position.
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

    /// Serves `GET /audit/range?from=&to=[&cursor=]` with gaps, covering stamps, anchor, cover lines, and certificates.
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
            self.scan(&mut plan).await?;
        }
        let mut page = self.page(plan).ok_or(CURSOR)?;
        self.evidence(&mut page).await?;
        Ok(self.range_json(from, to, &page))
    }

    impl_one! {
        // The newest line whose position the journal holds: a page promises nothing past it.
        fn confirmed(chain: &Chain, held: u64) -> u64 { if chain.rows <= held { return chain.seq; } let line = chain.lines.iter().rev().find(|line| line.at <= held); let span = chain.spans.iter().rev().find(|span| span.0 <= held); line.map_or(span.map_or(chain.base, |span| span.2), |line| line.seq) }
        async fn evidence(&self, page: &mut Page) -> Result<(), (&'static str, &'static str)> { let unread = |why: String| { warn(&format!("the audit range cannot read its stamps or cover lines: {why}")); ("store_unavailable", "the audit journal could not be read") }; let missing = std::mem::take(&mut page.missing); if let (Some(journal), false) = (self.wal.get(), missing.is_empty()) { let (mut read, mut read_to) = (Vec::new(), 0); for &at in &missing { if at >= read_to { let last = missing.iter().rev().copied().find(|&m| m < at.saturating_add(SCAN_POSITIONS)).unwrap_or(at); read_to = last.saturating_add(1); read = journal.frames_at(at, read_to - at).await.map_err(unread)?; } let stamp = read.iter().find(|frame| frame.node_seq == at).and_then(|frame| StampBody::decode(&frame.body)).filter(|body| body.node == self.node); match stamp { Some(body) => page.stamps.push(Stamp { at, from: body.from, to: body.to, fingerprint: body.fingerprint, kind: if body.kind == "final" { "final" } else { "live" }, stamped_ms: body.stamped_ms, text: Some(Arc::from(body.json(at))), signature: body.signature }), None => page.plan.incomplete = true } } } else if !missing.is_empty() { page.plan.incomplete = true; }; if let Some((missing_from, cover_to, stamp_at, is_future)) = page.cover_need.take() { if let Some(journal) = self.wal.get() { let mut have: BTreeSet<u64> = page.cover.iter().map(|(seq, _)| *seq).collect(); let wanted_count = usize::try_from(cover_to.saturating_sub(missing_from).saturating_add(1)).unwrap_or(usize::MAX); let mut have_missing = (missing_from..=cover_to).filter(|s| have.contains(s)).count(); let floor = page.journal_base.saturating_add(1); let mut end_excl = stamp_at; while have_missing < wanted_count && end_excl > floor { let start = end_excl.saturating_sub(SCAN_POSITIONS).max(floor); let count = end_excl - start; match journal.frames_at(start, count).await { Ok(frames) => { let mut saw_below = false; for frame in frames.iter().filter(|f| f.class == Class::Transaction) { let Some(line) = line_from_body(&frame.body, frame.node_seq) else { continue; }; if line.seq < missing_from { saw_below = true; } else if line.seq <= cover_to && have.insert(line.seq) { page.cover.push((line.seq, line.rendered_text())); have_missing += 1; } } if saw_below { break; } } Err(why) => return Err(unread(why)), } end_excl = start; } } page.cover.sort_by_key(|(seq, _)| *seq); let last = page.plan.records.last().map_or(0, |(seq, _)| *seq); let expected_len = usize::try_from(cover_to.saturating_sub(last)).ok(); let contiguous = expected_len == Some(page.cover.len()) && page.cover.iter().enumerate().all(|(i, (seq, _))| *seq == last.saturating_add(i as u64 + 1)); if !contiguous { page.plan.incomplete = true; if let Some(at) = page.anchor_at.take() { if is_future { page.stamps.retain(|s| s.at != at); } } } } page.stamps.sort_by_key(|stamp| stamp.at); page.anchor = page.anchor_at.and_then(|at| page.stamps.iter().find(|stamp| stamp.at == at).cloned()); if page.anchor_at.is_some() && page.anchor.is_none() { page.plan.incomplete = true; } Ok(()) }
    }

    // The first journal position line `seq` can stand at: a page is begun after the stamp two before its own was journaled.
    impl_one! { fn read_from(chain: &Chain, seq: u64) -> u64 { chain.stamp_at(seq).checked_sub(2).and_then(|i| chain.spans.get(i)).map_or(chain.journal_base, |span| span.0).saturating_add(1) } }

    fn plan(&self, from: u64, to: u64, cursor: Option<&str>) -> Option<Plan> {
        let held = self
            .wal
            .get()
            .map_or(u64::MAX, |journal| journal.sequence());
        let state = self.state();
        let chain = &state.chain;
        let mut plan = match cursor {
            None => Plan {
                snapshot_to: to.min(Self::confirmed(chain, held)),
                journal_end: chain.rows.min(held),
                next_journal: Self::read_from(chain, from),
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
        let mut raw_records = Vec::new();
        for seq in plan.next_audit..=page_end {
            match chain.line(seq) {
                Some(line) => raw_records.push((
                    seq,
                    line.at,
                    line.text.as_ref().map(Arc::clone),
                    Arc::clone(&line.body),
                )),
                None => plan.incomplete = true,
            }
        }
        drop(state);
        for (seq, at, text, body) in raw_records {
            plan.records.push((seq, render_line(at, text, &body)));
        }
        if plan.scan {
            plan.scanned = (page_end + 1).saturating_sub(plan.next_audit);
        }
        plan.exhausted = !plan.scan || page_end >= plan.snapshot_to;
        plan.page_end = page_end;
        Some(plan)
    }

    async fn scan(&self, plan: &mut Plan) -> Result<(), (&'static str, &'static str)> {
        let Some(journal) = self.wal.get() else {
            return Ok(());
        };
        let end = plan
            .next_journal
            .saturating_add(SCAN_POSITIONS)
            .min(plan.journal_end.saturating_add(1));
        let count = end.saturating_sub(plan.next_journal);
        let frames = journal.frames_at(plan.next_journal, count).await;
        let frames = frames.map_err(|why| {
            warn(&format!("the audit range cannot read the journal: {why}"));
            ("store_unavailable", "the audit journal could not be read")
        })?;
        plan.incomplete |= u64::try_from(frames.len()).ok() != Some(count);
        for frame in frames.iter().filter(|f| f.class == Class::Transaction) {
            let Some(line) = line_from_body(&frame.body, frame.node_seq) else {
                continue;
            };
            if (plan.next_audit..=plan.snapshot_to).contains(&line.seq) {
                plan.records.push((line.seq, line.rendered_text()));
            }
        }
        plan.records.sort_by_key(|(seq, _)| *seq);
        plan.scanned = count;
        plan.next_journal = end;
        plan.page_end = plan
            .records
            .last()
            .map_or(plan.next_audit.saturating_sub(1), |(seq, _)| *seq);
        plan.exhausted = end > plan.journal_end || plan.page_end >= plan.snapshot_to;
        Ok(())
    }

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
        let (mut wanted, mut anchor_at, mut cover_raw, mut cover_need) =
            (Vec::new(), None, Vec::new(), None);
        if let (Some(&(first, _)), Some(&(last, _))) = (plan.records.first(), plan.records.last()) {
            let covering = chain.spans.get(chain.stamp_at(last)).copied();
            for &(at, from, _) in chain.spans.iter().skip(chain.stamp_at(first)) {
                if from > last {
                    break;
                }
                wanted.push(at);
            }
            if let Some((at, from, to)) = covering {
                let is_future = from > last;
                if to > last.saturating_add(RING) {
                    plan.incomplete = true;
                } else {
                    if is_future {
                        wanted.push(at);
                    }
                    anchor_at = Some(at);
                    if to > last {
                        let mut missing_from = None;
                        for seq in last.saturating_add(1)..=to {
                            if let Some(line) = chain.line(seq) {
                                cover_raw.push((
                                    seq,
                                    line.at,
                                    line.text.as_ref().map(Arc::clone),
                                    Arc::clone(&line.body),
                                ));
                            } else if missing_from.is_none() {
                                missing_from = Some(seq);
                            }
                        }
                        if let Some(mfrom) = missing_from {
                            cover_need = Some((mfrom, to, at, is_future));
                        }
                    }
                }
            } else if self.notary.get().is_some() && last <= chain.stamped {
                plan.incomplete = true;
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
        let journal_base = chain.journal_base;
        drop(state);
        let cover = cover_raw
            .into_iter()
            .map(|(seq, at, text, body)| (seq, render_line(at, text, &body)))
            .collect();
        plan.next_audit = next_audit;
        Some(Page {
            plan,
            cover,
            cover_need,
            journal_base,
            stamps,
            anchor: None,
            anchor_at,
            missing,
        })
    }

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
        let cover = join(page.cover.iter().map(|(_, text)| &**text));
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

    // Verifies held lines, delegation certificate, and page stamps for `GET /verify` without holding the lock across walks.
    pub(super) fn verify_chain(&self, findings: &mut Vec<String>) {
        self.stamp();
        let (first, last, base, stamped) = {
            let c = &self.state().chain;
            (
                c.lines.front().map_or(1, |l| l.seq),
                c.seq,
                c.base,
                c.stamped,
            )
        };
        // A full ring gave its oldest lines to the journal without moving a durable chain's base; only a short ring can miss one.
        if first > base.saturating_add(1) && last < first.saturating_add(RING - 1) {
            findings.push(format!(
                "audit lines {} to {} are missing above this node's retained base {base}",
                base.saturating_add(1),
                first.saturating_sub(1)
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
        let stamped = if stamped < last {
            self.stamp();
            self.state().chain.stamped
        } else {
            stamped
        };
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
        let stamps: Vec<(Stamp, Option<[u8; 32]>)> = {
            let state = self.state();
            state
                .chain
                .stamps
                .iter()
                .map(|s| (s.clone(), state.chain.line(s.to).map(|l| l.hash)))
                .collect()
        };
        for (stamp, end) in stamps {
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

fn join<'a>(items: impl Iterator<Item = &'a str>) -> String {
    items.collect::<Vec<_>>().join(",")
}

fn ended(end: End) -> (&'static str, Option<&'static str>, &'static str) {
    match end {
        End::Completed => ("Completed", None, "Complete"),
        End::Refused("denied" | "not_trusted" | "revoked") => {
            ("Refused(Approve, ScopeDenied)", Some("Approve"), "Error")
        }
        End::Refused("not_found" | "no_route" | "provider_unserved") => {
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

// Exact v1 frame size without allocating or encoding the completed unit on its request thread.
// Keep this in step with link_unit; the golden encoder tests check every variable field.
pub(super) fn unit_bytes(unit: &super::Unit) -> usize {
    struct Size(usize);
    impl Size {
        fn nums(&mut self, n: usize) {
            self.0 = self.0.saturating_add(8 * n);
        }
        fn text(&mut self, len: usize) {
            self.0 = self.0.saturating_add(4).saturating_add(len);
        }
    }
    let mut w = Size(HEADER);
    w.text(body::LINK_TAG.len());
    w.text(LINK_V1.len());
    w.nums(1);
    w.text(32);
    w.text(32);
    w.nums(1);
    let (outcome, step, finish) = ended(unit.end);
    w.text(if unit.key.is_some() {
        "principal".len()
    } else {
        "arrival".len()
    });
    w.text(unit.key.as_ref().map_or(0, String::len));
    w.nums(2);
    w.text(if unit.instance == ADMIN { 5 } else { 4 });
    w.nums(1);
    if unit.member.is_some()
        || (!unit.instance.is_empty() && unit.attempts == 0 && unit.end == End::Completed)
    {
        w.text(
            unit.instance
                .len()
                .saturating_add(1)
                .saturating_add(unit.member.as_ref().map_or(0, |m| m.len())),
        );
    }
    w.nums(6);
    w.text("request".len());
    w.text(outcome.len());
    w.nums(1);
    if let Some(step) = step {
        w.text(step.len());
    }
    w.text(finish.len());
    w.nums(1);
    w.text(1);
    w.nums(2);
    for (class, micros) in &unit.classes {
        w.text(class.len());
        let whole = micros / 1_000_000;
        let mut digits = usize::try_from(whole.checked_ilog10().unwrap_or(0)).unwrap_or(0) + 1;
        let mut frac = micros % 1_000_000;
        if frac != 0 {
            let mut places = 6;
            while frac.is_multiple_of(10) {
                frac /= 10;
                places -= 1;
            }
            digits += 1 + places;
        }
        w.text(digits);
        w.nums(2);
    }
    w.nums(3);
    w.text(0);
    w.nums(11);
    w.text(
        unit.group
            .as_ref()
            .map_or(0, String::len)
            .saturating_add(unit.named.as_ref().map_or(0, |n| n.len()))
            .saturating_add(unit.provider.as_ref().map_or(0, |p| p.len()))
            .saturating_add(2),
    );
    w.text(16);
    w.nums(7);
    let (state, reason) = delivery(unit);
    w.text(state.len());
    w.text(reason.map_or(0, str::len));
    w.nums(1);
    let add = |(i, c): &(String, String)| body::MINTED_MARK.len() + 12 + i.len() + c.len();
    w.0.saturating_add(unit.minted_via.as_ref().map_or(0, add))
}

// Golden reference encoder for one-pass `Chain::link_unit` tests.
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
    if let Some((issuer, client)) = &unit.minted_via {
        w.text(body::MINTED_MARK);
        w.text(issuer);
        w.text(client);
    }
    w.finish()
}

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
            prev_hash: prev,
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

// Reads the committed money of every node again each 250 ms, the total window once a minute (on every pass when a group
// states a limit `per: total`), until shutdown.
async fn cold_read_task(node: Arc<Node>, ready: tokio::sync::oneshot::Receiver<()>) {
    if ready.await.is_err() {
        return;
    }
    let Some(store) = node.store().cloned() else {
        return;
    };
    if store.store().info().durability == busbar_host::store::Durability::Ephemeral {
        return;
    }
    let ledger = node.ledger();
    let mut last_total = std::time::Instant::now();
    while !ledger.finishing.load(Ordering::Acquire) {
        carriers::sleep(Duration::from_millis(250)).await;
        if ledger.finishing.load(Ordering::Acquire) {
            break;
        }
        let include_total = last_total.elapsed() >= Duration::from_secs(60);
        match ledger.cold_read(&store, include_total).await {
            Ok(()) if include_total => last_total = std::time::Instant::now(),
            Ok(()) => {}
            Err(why) => warn(&format!(
                "the money cold read failed; the last read stands: {why}"
            )),
        }
    }
}

// Hydrates committed money, claims this node's watermark, flushes ticks, and drains remaining money at shutdown.
async fn money_task(
    node: Arc<Node>,
    every_ms: u64,
    opened: std::sync::mpsc::Sender<Result<(), Refusal>>,
    drained: std::sync::mpsc::Sender<Result<(), String>>,
    cold_ready: tokio::sync::oneshot::Sender<()>,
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
    let writer = match ledger.cold_read(&store, true).await {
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
        .open(super::money::mono_ms(), super::money::stall_limit(every_ms));
    let _ = opened.send(Ok(()));
    let _ = cold_ready.send(());
    let every = Duration::from_millis(every_ms.max(50));
    let mut swept: Option<std::time::Instant> = None;
    let mut prune_at = std::time::Instant::now();
    while !ledger.finishing.load(Ordering::Acquire) {
        carriers::sleep(every).await;
        if ledger.latch.unsaved() == 0 {
            ledger.flush_intake();
        }
        let _ = ledger.record_rates(&store).await;
        ledger.money_tick(&mut writer).await;
        // Hourly retention sweep of legacy shared usage windows past the horizon.
        if swept.is_none_or(|at| at.elapsed() >= Duration::from_secs(3600)) {
            swept = Some(std::time::Instant::now());
            if let Err(why) = super::money::prune_shared(&store, now_ms() / 1000).await {
                warn(&format!("the usage ledger: pruning past the 31-day horizon failed; retained for retry: {why}"));
            }
        }
        // The per-node budget rows past the same horizon, a bounded pass at a time: a backlog goes on a second later.
        if std::time::Instant::now() >= prune_at {
            let more = match super::money::prune_nodes(&store, now_ms() / 1000).await {
                Ok(more) => more,
                Err(why) => {
                    warn(&format!("the usage ledger: pruning per-node rows past the 31-day horizon failed; retained for retry: {why}"));
                    false
                }
            };
            prune_at = std::time::Instant::now() + Duration::from_secs(if more { 1 } else { 3600 });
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

async fn bind(node: &Node, every_ms: u64, at_rest_key: Option<&[u8]>) -> Result<(), Refusal> {
    let refuse = |why: String| Refusal::new(BOOT_FATAL, format!("the audit notary: {why}"));
    let deployment = match node.store() {
        Some(store) => super::keyset::deployment(store, at_rest_key, node.keys()).await,
        None => super::keyset::ephemeral(),
    }
    .map_err(refuse)?;
    let notary = DelegatedSigner::generate().map_err(|e| refuse(e.to_string()))?;
    approve_signer(&deployment).map_err(|e| refuse(e.to_string()))?;
    approve_signer(&notary).map_err(|e| refuse(e.to_string()))?;
    let ledger = node.ledger();
    let (host, mut registry) = (host_identity(), None);
    if let Some(store) = node.store() {
        // Register on host first so a forked stable identity held by a live incarnation refuses boot.
        registry = Some(
            super::restart::Registry::register(store, ledger.node, &host, node.stable_id())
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
        state.chain.ephemeral = journal.ephemeral();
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
