// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What an ascending `GET /audit` cursor knows of the rows behind it (M6-audit-late-fork, the
//! designer's digest ruling of 2026-11-24).
//!
//! A row can arrive behind a cursor already handed out: a fork of a seq the reader read (a restored
//! node, split brain, tampering), a lagging node's next row stamped below the cursor, or a whole
//! chain whose clock is behind. A position alone cannot see it. So a cursor carries, per chain that
//! has rows behind it, a fixed-size digest of what the reader was handed:
//!
//! - `segments`: the runs of the chain's line the reader passed, newest first, at most
//!   [`MAX_SEGMENTS`]: each its newest row (`head`) and the lowest `seq` it reaches (`floor`). The
//!   rows reached from a head by `prev_hash`, down to its floor, are ON the line; every other row
//!   behind the cursor is OFF it (a fork, a late row, or a row below a gap past the last segment).
//!   The floor is what makes a row that arrives later ON the line visible: a row filling a gap the
//!   reader passed, or extending the line below its bottom, lies below a floor, so it is off the
//!   line and moves the digest (Designer 2 CHANGE 13:28 point 2), and is served exactly once.
//! - `forks` and `digest`: how many off-line rows the reader was handed, and an order-free digest of
//!   their `(seq, hash)` (the XOR of one 16-byte SHA-256 prefix per row, so a re-read can fold rows as
//!   it serves them).
//!
//! A read recomputes both over the rows behind the cursor now. A mismatch means a row arrived: that
//! chain is RE-READ (a "pass"): every off-line row behind the cursor, in `(seq, hash)` order, before
//! any row past the cursor, with the page flagged `late`. Rows repeat, none is skipped. A pass is
//! resumable (it keeps its marker in the cursor), so a reader always finishes it; a row that arrives
//! above the marker joins the running pass, one that arrives below it is served by exactly one
//! further pass after this one ends, so passes batch arrivals instead of restarting on each. A chain
//! holding more than [`FORK_BOUND`] off-line rows is served complete (its line too) in `(seq, hash)`
//! order, flagged `overflow`. There is no cap that ends a read in Expired.
//!
//! There is one cursor format (Designer 2 CHANGE 13:28): every cursor the server mints is v1 (a
//! restart position and every live-stream event id too; a position with no evidence is minted
//! saying nothing is behind it), and a key of an untagged (pre-release) form is refused: it carries no tag,
//! so accepting it would let a client forge or downgrade a cursor to skip late rows. Its reader is
//! told to restart the walk.
//!
//! The v1 key is `v1:` and base64url (no padding) of: the position's earlier key text
//! (length-prefixed), then per chain in ascending chain order its name, flags, head, counts and
//! digests, then the ended chains' count, digest and re-read ([`EndedEvidence`]), then a 32-byte
//! HMAC-SHA256 tag over the reader scope the key was minted for (the
//! operation and filters of the read: [`crate::audit_ring::AuditPosition::key_in`]) and everything
//! before it. The tag key is derived (HKDF, label `busbar audit-cursor v1`) from the deployment's
//! signing key, so every node that resolves the same signing key accepts the cursor of another and
//! no cursor state is kept on a server; without a signing key it is one random key per process (a
//! cursor then does not survive a restart: the reader gets `400 malformed_cursor` and restarts),
//! which serves one node's walk only: where more than one node serves, the read is refused
//! ([`CursorKeys::serves_fleet`]), and removing the signing key drops its keys. A key minted under
//! a signing key the node held before a rotation is still accepted while that key is among the
//! last [`KEPT_KEYS`] installed. A key that does not decode exactly, was minted for
//! another scope, or whose tag fails (an edited cursor), is refused (`None`), never interpreted.

use base64::Engine as _;

use crate::audit_ring::AuditEntry;
use crate::hashing::Sha256;

/// Past this many off-line rows behind a cursor, a pass serves the chain complete (`overflow`).
pub const FORK_BOUND: u64 = 32;

/// The most runs of one chain's line a cursor names. A chain with more gaps behind the cursor
/// carries the rows below its last named run in the digest instead: still handed, never skipped; a
/// row that later fills one of those gaps re-reads them (a repeat, flagged `late`).
pub const MAX_SEGMENTS: usize = 8;

/// A 16-byte SHA-256 prefix.
pub type Digest16 = [u8; 16];

const NO_DIGEST: Digest16 = [0; 16];

/// What a cursor was handed of every chain with rows behind it, by chain id.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CursorEvidence {
    /// Strictly ascending by `chain`: the chains that can still produce rows (and an ended chain not
    /// yet read to its end, or one with a re-read in progress).
    pub chains: Vec<ChainEvidence>,
    /// The ended chains read to their end, folded into one fixed-size digest (a fleet cursor only).
    pub ended: EndedEvidence,
}

/// What a fleet cursor was handed of the chains that ENDED and were read to their end (Designer
/// 2A 14:20 ruling b). A chain ends when its node identity is retired from the roster (the node
/// stopped: it released its lease, or its lease was closed): it writes no row past its last. Read
/// to its end (every row of it behind the cursor, every one handed over), it leaves the cursor's
/// per-chain list and its rows join this digest, so the cursor names only the chains that can still
/// produce rows and its size follows the LIVE fleet, not every boot there ever was.
///
/// Such a chain is still covered: a read recomputes the digest over the rows of every ended chain
/// not named in the cursor all of whose rows are behind it. A mismatch means a row arrived there (a
/// fork restored on an ended chain, or a whole ended chain whose rows arrived behind the cursor): the
/// ended chains are RE-READ in one resumable pass, `(chain, seq, hash)` order, flagged `late`, as a
/// chain's own pass is (rows repeat, none is skipped; a row that arrives below the pass's marker is
/// served by one further pass).
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EndedEvidence {
    /// How many rows of ended chains the reader was handed, and their [`ended_digest`].
    pub rows: u64,
    pub digest: Digest16,
    /// A re-read of the ended chains in progress.
    pub pass: Option<EndedPass>,
}

/// A re-read of the ended chains in progress: what it served so far.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EndedPass {
    /// The `(chain, seq, hash)` of the last row the pass walked; `None` before its first.
    pub marker: Option<(String, u64, String)>,
    /// The rows it walked, and their [`ended_digest`].
    pub rows: u64,
    pub digest: Digest16,
}

/// One row's share of an [`EndedEvidence`] digest: its chain, `seq` and hash.
#[must_use]
pub fn ended_row_digest(entry: &AuditEntry) -> Digest16 {
    let mut hasher = Sha256::new();
    hasher.update((entry.chain.len() as u64).to_be_bytes());
    hasher.update(entry.chain.as_bytes());
    hasher.update(entry.seq.to_be_bytes());
    hasher.update(entry.hash.as_bytes());
    prefix(&hasher.finalize())
}

/// Fold `entry` into the ended-chain digest `digest`.
pub fn fold_ended(digest: &mut Digest16, entry: &AuditEntry) {
    for (held, add) in digest.iter_mut().zip(ended_row_digest(entry)) {
        *held ^= add;
    }
}

/// How many `rows` (of ended chains) there are, and their ended-chain digest.
#[must_use]
pub fn ended_digest<'a>(rows: impl IntoIterator<Item = &'a AuditEntry>) -> (u64, Digest16) {
    let mut digest = NO_DIGEST;
    let mut count = 0u64;
    for entry in rows {
        fold_ended(&mut digest, entry);
        count += 1;
    }
    (count, digest)
}

/// One chain's evidence (see the module documentation).
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainEvidence {
    pub chain: String,
    /// The runs of the chain's line the reader passed, newest first (see the module
    /// documentation); empty when it passed none (every row it was handed came in a pass).
    pub segments: Vec<Segment>,
    /// How many off-line rows the reader was handed, and their [`set_digest`].
    pub forks: u64,
    pub digest: Digest16,
    /// A re-read in progress.
    pub pass: Option<ForkPass>,
}

/// One run of a chain's line: the rows reached by `prev_hash` from the row [`row_tag`] names
/// `head`, each with a `seq` below the one before it, down to `floor`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Segment {
    pub head: Digest16,
    pub floor: u64,
}

/// A re-read of one chain in progress: what it served so far.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ForkPass {
    /// The `(seq, hash)` of the last row the pass walked; `None` before its first.
    pub marker: Option<(u64, String)>,
    /// The off-line rows it served, and their digest.
    pub forks: u64,
    pub digest: Digest16,
    /// It serves the chain complete (it began over [`FORK_BOUND`] off-line rows).
    pub overflow: bool,
}

impl CursorEvidence {
    #[must_use]
    pub fn chain(&self, chain: &str) -> Option<&ChainEvidence> {
        self.chains
            .binary_search_by(|held| held.chain.as_str().cmp(chain))
            .ok()
            .map(|i| &self.chains[i])
    }
}

/// The tag a `head` names a row's hash by.
#[must_use]
pub fn row_tag(hash: &str) -> Digest16 {
    prefix(&Sha256::digest(hash.as_bytes()))
}

/// One row's share of a [`set_digest`].
#[must_use]
pub fn row_digest(entry: &AuditEntry) -> Digest16 {
    let mut hasher = Sha256::new();
    hasher.update(entry.seq.to_be_bytes());
    hasher.update(entry.hash.as_bytes());
    prefix(&hasher.finalize())
}

/// Fold `entry` into the set digest `digest`.
pub fn fold(digest: &mut Digest16, entry: &AuditEntry) {
    for (held, add) in digest.iter_mut().zip(row_digest(entry)) {
        *held ^= add;
    }
}

/// How many `rows` there are, and their order-free digest.
#[must_use]
pub fn set_digest<'a>(rows: impl IntoIterator<Item = &'a AuditEntry>) -> (u64, Digest16) {
    let mut digest = NO_DIGEST;
    let mut count = 0u64;
    for entry in rows {
        fold(&mut digest, entry);
        count += 1;
    }
    (count, digest)
}

fn prefix(digest: &[u8; 32]) -> Digest16 {
    let mut out = NO_DIGEST;
    out.copy_from_slice(&digest[..16]);
    out
}

/// 1: the audit cursor is born in 1.6.0 (1.5.5's admin cursor was `k1`; VERSIONS-ARE-155-PLUS-ONE).
/// The development builds' tagged and untagged forms are refused: they never verify here.
const VERSION: u8 = 1;
const HAS_PASS: u8 = 2;
const PASS_OVERFLOW: u8 = 4;
const PASS_MARKER: u8 = 8;
const FLAGS: u8 = HAS_PASS | PASS_OVERFLOW | PASS_MARKER;
/// The tag's length: a full HMAC-SHA256.
const TAG: usize = 32;

/// How many signing keys' cursor keys a node keeps accepting after a rotation.
pub const KEPT_KEYS: usize = 16;

/// The longest v1 key (`v1:` and its base64url) a server mints or reads (Designer 2 CHANGE 13:28
/// point 3: the server never mints a cursor it would refuse). The evidence grows with the LIVE
/// chains behind a cursor (an ended chain read to its end leaves it, see [`EndedEvidence`]): about
/// 57 bytes of key text for a chain without gaps or forks, up to about 500 for one with the most
/// runs and a re-read in progress, so about 190 plain live chains fit. Where it would not fit,
/// [`encode`] mints nothing and the read is refused with its published answer instead, so a reader
/// is never handed a cursor that every later read refuses. 11 KiB is what the admin listener
/// carries in a request header with room for the request's other headers: its HTTP/2 server takes
/// a header list of 16 KiB (Designer 2A 14:22 B3).
pub const KEY_MAX: usize = 11 * 1024;

const KEY_LABEL: &[u8] = b"busbar audit-cursor v1";
const KEY_ID: &[u8] = b"busbar audit-cursor key id";

type CursorKey = std::sync::Arc<busbar_contract::crypto::HmacSha256Key>;

/// This process's cursor keys, published whole behind one atomic pointer: every feed page reads
/// them with one `ArcSwap::load` and no lock; the rare install replaces them copy-on-write
/// ([`with_keys_mut`]). A copy shares each key's `Arc`, so no key bytes are duplicated; a key a
/// replace drops is freed (and wiped by its own type) once the last reader of the snapshot that
/// held it lets go.
#[cfg(not(test))]
static KEYS: std::sync::LazyLock<arc_swap::ArcSwap<CursorKeys>> =
    std::sync::LazyLock::new(|| arc_swap::ArcSwap::from_pointee(CursorKeys::new()));

// In the kernel's own tests each test thread holds its own keys, as each node does: a test that
// installs or removes a signing key never changes the keys another test's cursors are minted under.
#[cfg(test)]
thread_local! {
    static KEYS: std::cell::RefCell<CursorKeys> = std::cell::RefCell::new(CursorKeys::new());
}

#[cfg(not(test))]
fn with_keys<R>(f: impl FnOnce(&CursorKeys) -> R) -> R {
    let keys = KEYS.load();
    f(&keys)
}

/// Clone, modify, publish. Two installs that race cannot lose one: `rcu` publishes only over the
/// snapshot it copied and otherwise reruns `f` on the newer one (so `f` must be repeatable).
#[cfg(not(test))]
fn with_keys_mut(f: impl Fn(&mut CursorKeys)) {
    drop(KEYS.rcu(|held| {
        let mut next = CursorKeys::clone(held);
        f(&mut next);
        next
    }));
}

#[cfg(test)]
fn with_keys<R>(f: impl FnOnce(&CursorKeys) -> R) -> R {
    KEYS.with(|keys| f(&keys.borrow()))
}

#[cfg(test)]
fn with_keys_mut(f: impl Fn(&mut CursorKeys)) {
    KEYS.with(|keys| f(&mut keys.borrow_mut()));
}

/// A node's cursor keys (Designer 2A 14:22 B2). With a signing key installed a cursor is minted
/// under the key derived from it, so every node that resolves the same `auth.signing_key` verifies
/// the cursor of another; cursors minted under the signing keys before a rotation stay accepted
/// while they are among the last [`KEPT_KEYS`]. Without one (none configured, or removed: its keys
/// are dropped) the node mints under its own random key, which no other node holds: that serves a
/// single node's walk, and where more than one node serves, the fleet read is refused
/// ([`Self::serves_fleet`]) rather than handing out cursors another node rejects for ever.
///
/// `Clone` copies the key ids and shares each key's `Arc`: it never duplicates key bytes.
#[derive(Clone)]
pub struct CursorKeys {
    /// This process's own key: it mints while no signing key is installed, and this process keeps
    /// reading the cursors it minted under it (no other process holds it).
    own: ([u8; 32], CursorKey),
    /// The keys derived from the deployment's signing keys, newest (minting) first.
    signing: Vec<([u8; 32], CursorKey)>,
}

impl Default for CursorKeys {
    fn default() -> Self {
        Self::new()
    }
}

impl CursorKeys {
    /// A node's keys before any signing key is installed.
    #[must_use]
    pub fn new() -> Self {
        let mut material = [0u8; 32];
        busbar_contract::crypto::fill(&mut material)
            .expect("OS randomness for the audit cursor key");
        Self {
            own: derive_key(&material),
            signing: Vec::new(),
        }
    }

    /// See [`install_key`].
    pub fn install(&mut self, material: Option<&[u8]>) {
        let Some(material) = material else {
            self.signing.clear();
            return;
        };
        let (id, key) = derive_key(material);
        if self.signing.first().is_some_and(|(held, _)| *held == id) {
            return;
        }
        self.signing.retain(|(held, _)| *held != id);
        self.signing.insert(0, (id, key));
        self.signing.truncate(KEPT_KEYS);
    }

    /// See [`install_keys`]: exactly the keys of `materials`, the first minting.
    pub fn install_exact(&mut self, materials: &[&[u8]]) {
        self.signing = materials
            .iter()
            .map(|material| derive_key(material))
            .collect();
    }

    /// Whether a cursor these keys mint may be handed out where `live_nodes` nodes serve: always
    /// under a signing key (every node derives the same key from it), and under the node's own key
    /// only where it serves alone.
    #[must_use]
    pub fn serves_fleet(&self, live_nodes: usize) -> bool {
        live_nodes <= 1 || !self.signing.is_empty()
    }

    fn sign(&self, msg: &[u8]) -> [u8; TAG] {
        self.signing.first().unwrap_or(&self.own).1.sign(msg)
    }

    fn verifies(&self, msg: &[u8], tag: &[u8]) -> bool {
        std::iter::once(&self.own)
            .chain(&self.signing)
            .any(|(_, key)| key.verify(msg, tag).is_ok())
    }
}

fn derive_key(material: &[u8]) -> ([u8; 32], CursorKey) {
    let key = busbar_kernel_identity::caller_ref::derive_hmac_key(material, KEY_LABEL);
    (key.sign(KEY_ID), std::sync::Arc::new(key))
}

/// The cursor keys of a config's signing keys, EXACTLY (Designer 2A 15:08 point 4: no key material
/// outlives its config): `materials` is the signing key first (it mints), then each verify-only key
/// of a rotation in progress (their cursors still verify). Empty (no `auth.signing_key`) drops every
/// signing key's cursor key; a key a later config no longer names is dropped with it.
pub fn install_keys(materials: &[&[u8]]) {
    with_keys_mut(|keys| keys.install_exact(materials));
}

/// Mint cursors under the key derived from the deployment's signing-key `material` (at boot and
/// on every reload that resolves `auth.signing_key`); cursors minted under the keys before it stay
/// accepted while they are among the last [`KEPT_KEYS`]. `None` (the signing key was removed)
/// drops every signing key's cursor key: their cursors are refused and the node mints under its
/// own key again.
#[cfg(test)]
pub fn install_key(material: Option<&[u8]>) {
    with_keys_mut(|keys| keys.install(material));
}

/// Whether this process's cursors may be handed out where `live_nodes` nodes serve (see
/// [`CursorKeys::serves_fleet`]).
#[must_use]
pub fn serves_fleet(live_nodes: usize) -> bool {
    with_keys(|keys| keys.serves_fleet(live_nodes))
}

/// The `reason` label of a cursor refused for its tag.
pub const BAD_SIGNATURE: &str = "bad_signature";
/// The audit action a refused cursor is recorded under.
pub const REFUSED_ACTION: &str = "admin.audit_cursor_refused";

/// Whether `text` (a v1 key after `v1:`) is base64url long enough to carry a tag whose tag does not
/// verify for `scope` under the keys this node holds: an edited, forged or foreign cursor, as against
/// one that is merely malformed.
#[must_use]
pub fn bad_signature(text: &str, scope: &str) -> bool {
    with_keys(|keys| keys.bad_signature(text, scope))
}

/// One cursor refused for its tag, presented by `principal` (never the cursor bytes): counted in
/// `busbar_audit_cursor_refused_total{reason}` and audited once per principal per window through the
/// node's audit gate.
pub fn refuse_bad_signature(principal: &str) {
    keep_sweep();
    refuse_into(&REFUSALS, ring_sink, principal, now_secs());
}

/// One audit row per principal per this window; the rest are counted.
const REFUSAL_WINDOW_SECS: u64 = 60;

type RefusalGate = std::sync::Mutex<crate::auth::login_limits::node::AuditGate>;

/// The node's gate over cursor-refusal audit rows.
static REFUSALS: std::sync::LazyLock<RefusalGate> = std::sync::LazyLock::new(Default::default);

fn ring_sink(action: &str, resource: &str, outcome: &'static str, principal: &str) {
    crate::audit_ring::AUDIT.record_by(action, resource, outcome, principal);
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// [`refuse_bad_signature`] over `gate`, writing its rows to `sink`.
pub(crate) fn refuse_into(
    gate: &RefusalGate,
    sink: fn(&str, &str, &'static str, &str),
    principal: &str,
    now: u64,
) {
    metrics::counter!(crate::snapshot::AUDIT_CURSOR_REFUSED_TOTAL, "reason" => BAD_SIGNATURE)
        .increment(1);
    let decision = gate.lock().unwrap_or_else(|e| e.into_inner()).admit(
        REFUSED_ACTION,
        principal,
        REFUSAL_WINDOW_SECS,
        crate::auth::login_limits::node::AuditBudget::Shared,
        now,
    );
    if let Some(count) = decision.summary {
        write_summary(sink, count);
    }
    if decision.record {
        sink(
            REFUSED_ACTION,
            "audit",
            crate::audit_ring::OUTCOME_REJECTED,
            principal,
        );
    }
}

/// Write what `gate` owes at `now` to `sink`: the count of the refusals it held back once their
/// minute has passed (`u64::MAX`, the shutdown write, takes everything).
pub(crate) fn write_owed_into(
    gate: &RefusalGate,
    sink: fn(&str, &str, &'static str, &str),
    now: u64,
) {
    let owed = gate
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take_owed(now);
    if let Some(count) = owed.summary {
        write_summary(sink, count);
    }
}

/// The principal of the row that counts the refusals the gate held back.
const OWED_PRINCIPAL: &str = "audit-cursor";

fn write_summary(sink: fn(&str, &str, &'static str, &str), count: u64) {
    sink(
        REFUSED_ACTION,
        &format!("suppressed:{count}"),
        crate::audit_ring::OUTCOME_REJECTED,
        OWED_PRINCIPAL,
    );
}

/// The node's refusal gate kept in the host's refresher (security doctor 15:10): its sweep writes
/// the owed count once a minute and its last pass at the drain (`refresh::last_pass`) writes what is
/// left, so a held-back refusal is never dropped. Kept on the first refusal.
struct RefusalSweep;

const REFUSAL_SWEEP: std::time::Duration = std::time::Duration::from_secs(60);

impl crate::refresh::Refreshable for RefusalSweep {
    fn refresh(&self, now: std::time::Instant) -> std::time::Instant {
        write_owed_into(&REFUSALS, ring_sink, now_secs());
        now + REFUSAL_SWEEP
    }

    fn last(&self) {
        write_owed_into(&REFUSALS, ring_sink, u64::MAX);
    }
}

fn keep_sweep() {
    static KEPT: std::sync::OnceLock<std::sync::Arc<RefusalSweep>> = std::sync::OnceLock::new();
    KEPT.get_or_init(|| {
        let sweep = std::sync::Arc::new(RefusalSweep);
        let kept =
            std::sync::Arc::downgrade(&sweep) as std::sync::Weak<dyn crate::refresh::Refreshable>;
        if let Err(why) = crate::refresh::keep(kept, std::time::Instant::now() + REFUSAL_SWEEP) {
            tracing::error!(
                reason = why,
                "the audit cursor refusal sweep is not running: held-back refusal counts are \
                 written only with a later refusal"
            );
        }
        sweep
    });
}

/// The bytes the tag covers: the scope, length-prefixed, then the body.
fn tagged(scope: &str, body: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(10 + scope.len() + body.len());
    put_bytes(&mut msg, scope.as_bytes());
    msg.extend_from_slice(body);
    msg
}

/// The v1 key text after `v1:`: `base` (the position's earlier key) and `evidence`, tagged for
/// the reader `scope`; `None` when the key would be longer than [`KEY_MAX`], or the evidence is not
/// strictly ascending by chain (a key [`decode`] would refuse).
#[must_use]
pub fn encode(base: &str, evidence: &CursorEvidence, scope: &str) -> Option<String> {
    with_keys(|keys| keys.encode(base, evidence, scope))
}

/// The base key text and evidence [`encode`] wrote for `scope`; `None` for anything else.
#[must_use]
pub fn decode(text: &str, scope: &str) -> Option<(String, CursorEvidence)> {
    with_keys(|keys| keys.decode(text, scope))
}

impl CursorKeys {
    /// [`encode`] under these keys.
    #[must_use]
    pub fn encode(&self, base: &str, evidence: &CursorEvidence, scope: &str) -> Option<String> {
        if evidence
            .chains
            .windows(2)
            .any(|pair| pair[0].chain >= pair[1].chain)
            || evidence
                .chains
                .iter()
                .any(|chain| chain.segments.len() > MAX_SEGMENTS)
        {
            return None;
        }
        let mut out = vec![VERSION];
        put_bytes(&mut out, base.as_bytes());
        put_varint(&mut out, evidence.chains.len() as u64);
        for chain in &evidence.chains {
            put_bytes(&mut out, chain.chain.as_bytes());
            let mut flags = 0;
            if let Some(pass) = &chain.pass {
                flags |= HAS_PASS;
                if pass.overflow {
                    flags |= PASS_OVERFLOW;
                }
                if pass.marker.is_some() {
                    flags |= PASS_MARKER;
                }
            }
            out.push(flags);
            put_varint(&mut out, chain.segments.len() as u64);
            for segment in &chain.segments {
                out.extend_from_slice(&segment.head);
                put_varint(&mut out, segment.floor);
            }
            put_counted(&mut out, chain.forks, &chain.digest);
            if let Some(pass) = &chain.pass {
                put_counted(&mut out, pass.forks, &pass.digest);
                if let Some((seq, hash)) = &pass.marker {
                    put_varint(&mut out, *seq);
                    put_bytes(&mut out, hash.as_bytes());
                }
            }
        }
        put_ended(&mut out, &evidence.ended);
        let tag = self.sign(&tagged(scope, &out));
        out.extend_from_slice(&tag);
        if 3 + (out.len() * 4).div_ceil(3) > KEY_MAX {
            return None;
        }
        Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(out))
    }

    /// [`bad_signature`] under these keys.
    #[must_use]
    pub fn bad_signature(&self, text: &str, scope: &str) -> bool {
        if 3 + text.len() > KEY_MAX {
            return false;
        }
        let Ok(bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(text) else {
            return false;
        };
        let Some(at) = bytes.len().checked_sub(TAG) else {
            return false;
        };
        let (body, tag) = bytes.split_at(at);
        !self.verifies(&tagged(scope, body), tag)
    }

    /// [`decode`] under these keys.
    #[must_use]
    pub fn decode(&self, text: &str, scope: &str) -> Option<(String, CursorEvidence)> {
        if 3 + text.len() > KEY_MAX {
            return None;
        }
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(text)
            .ok()?;
        let (body, tag) = bytes.split_at_checked(bytes.len().checked_sub(TAG)?)?;
        let msg = tagged(scope, body);
        if !self.verifies(&msg, tag) {
            return None;
        }
        let mut at = Reader(body);
        if at.byte()? != VERSION {
            return None;
        }
        let base = at.text()?;
        let count = at.varint()?;
        let mut chains: Vec<ChainEvidence> = Vec::new();
        for _ in 0..count {
            let chain = at.text()?;
            if chains.last().is_some_and(|held| held.chain >= chain) {
                return None;
            }
            let flags = at.byte()?;
            if flags & !FLAGS != 0
                || (flags & HAS_PASS == 0 && flags & (PASS_OVERFLOW | PASS_MARKER) != 0)
            {
                return None;
            }
            let runs = at.varint()?;
            if runs > MAX_SEGMENTS as u64 {
                return None;
            }
            let mut segments = Vec::new();
            for _ in 0..runs {
                let head = at.digest()?;
                segments.push(Segment {
                    head,
                    floor: at.varint()?,
                });
            }
            let (forks, digest) = at.counted()?;
            let pass = if flags & HAS_PASS != 0 {
                let (forks, digest) = at.counted()?;
                let marker = if flags & PASS_MARKER != 0 {
                    Some((at.varint()?, at.text()?))
                } else {
                    None
                };
                Some(ForkPass {
                    marker,
                    forks,
                    digest,
                    overflow: flags & PASS_OVERFLOW != 0,
                })
            } else {
                None
            };
            chains.push(ChainEvidence {
                chain,
                segments,
                forks,
                digest,
                pass,
            });
        }
        let ended = at.ended()?;
        if !at.0.is_empty() {
            return None;
        }
        Some((base, CursorEvidence { chains, ended }))
    }
}

/// The ended chains' evidence: its count and digest, flags (a pass, its marker), then the pass's.
fn put_ended(out: &mut Vec<u8>, ended: &EndedEvidence) {
    put_counted(out, ended.rows, &ended.digest);
    let Some(pass) = &ended.pass else {
        out.push(0);
        return;
    };
    let marked = if pass.marker.is_some() {
        PASS_MARKER
    } else {
        0
    };
    out.push(HAS_PASS | marked);
    put_counted(out, pass.rows, &pass.digest);
    if let Some((chain, seq, hash)) = &pass.marker {
        put_bytes(out, chain.as_bytes());
        put_varint(out, *seq);
        put_bytes(out, hash.as_bytes());
    }
}

/// A count, then its digest when the count is not zero (the digest of no rows is all zero).
fn put_counted(out: &mut Vec<u8>, count: u64, digest: &Digest16) {
    put_varint(out, count);
    if count != 0 {
        out.extend_from_slice(digest);
    }
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    put_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let low = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(low);
            return;
        }
        out.push(low | 0x80);
    }
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn byte(&mut self) -> Option<u8> {
        let (&first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(first)
    }

    fn take(&mut self, len: usize) -> Option<&[u8]> {
        let (taken, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(taken)
    }

    /// A minimal LEB128 `u64`.
    fn varint(&mut self) -> Option<u64> {
        let mut value = 0u64;
        for shift in (0..64).step_by(7) {
            let byte = self.byte()?;
            let part = u64::from(byte & 0x7f);
            if shift == 63 && part > 1 {
                return None;
            }
            value |= part << shift;
            if byte & 0x80 == 0 {
                // A trailing zero group is not the minimal form.
                return (shift == 0 || part != 0).then_some(value);
            }
        }
        None
    }

    fn text(&mut self) -> Option<String> {
        let len = usize::try_from(self.varint()?).ok()?;
        String::from_utf8(self.take(len)?.to_vec()).ok()
    }

    fn digest(&mut self) -> Option<Digest16> {
        self.take(16)?.try_into().ok()
    }

    /// What [`put_ended`] wrote.
    fn ended(&mut self) -> Option<EndedEvidence> {
        let (rows, digest) = self.counted()?;
        let pass = match self.byte()? {
            0 => None,
            flags if flags == HAS_PASS || flags == (HAS_PASS | PASS_MARKER) => {
                let (walked, walked_digest) = self.counted()?;
                let marker = if flags & PASS_MARKER != 0 {
                    Some((self.text()?, self.varint()?, self.text()?))
                } else {
                    None
                };
                Some(EndedPass {
                    marker,
                    rows: walked,
                    digest: walked_digest,
                })
            }
            _ => return None,
        };
        Some(EndedEvidence { rows, digest, pass })
    }

    fn counted(&mut self) -> Option<(u64, Digest16)> {
        let count = self.varint()?;
        let digest = if count == 0 {
            NO_DIGEST
        } else {
            self.digest()?
        };
        Some((count, digest))
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
mod limit_bounds {
    use super::*;

    #[test]
    fn key_max_admits_n_and_refuses_n_plus_one() {
        assert_eq!(KEY_MAX, 11 * 1024);
        let evidence = CursorEvidence::default();
        // With no chains a key's raw bytes are its base plus 38 (version, base length, chain
        // count, ended evidence, tag), so a base of 8407 bytes is 8445 raw bytes: `v1:` and 11260
        // base64url characters, the longest key base64 can make within 11264 bytes.
        let longest = encode(&"b".repeat(8407), &evidence, "scope").expect("within KEY_MAX");
        assert_eq!(3 + longest.len(), KEY_MAX - 1);
        assert_eq!(
            decode(&longest, "scope"),
            Some(("b".repeat(8407), evidence.clone())),
            "the longest minted key reads back"
        );
        // One byte more is 8446 raw bytes, 11262 characters: past KEY_MAX, minted never.
        assert_eq!(3 + (8446usize * 4).div_ceil(3), KEY_MAX + 1);
        assert_eq!(encode(&"b".repeat(8408), &evidence, "scope"), None);

        // The read side: a well-formed key of 11260 characters is read up to its tag (a forged
        // tag is a bad signature); one of 11262 is refused for its length before it is decoded.
        let at_limit = "A".repeat(KEY_MAX - 4);
        assert!(3 + at_limit.len() <= KEY_MAX);
        assert!(bad_signature(&at_limit, "scope"));
        assert_eq!(decode(&at_limit, "scope"), None);
        let over = "A".repeat(KEY_MAX - 2);
        assert!(3 + over.len() > KEY_MAX);
        assert!(
            !bad_signature(&over, "scope"),
            "past KEY_MAX the key is refused unread"
        );
        assert_eq!(decode(&over, "scope"), None);
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/cursor_tests.rs"]
mod tests;
