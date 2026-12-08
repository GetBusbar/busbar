// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Core's one redactor: per-instance scrub sets and the URL/FAIL-text helpers (IF §12.16; W1-H0). Plugins log
//! and fail with plain text; core masks it here, and every other core redactor calls these functions.

use core::fmt;
use core::ops::Deref;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};

use arc_swap::ArcSwap;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use percent_encoding::{NON_ALPHANUMERIC, percent_encode};
use zeroize::Zeroize as _;

use crate::fail::FAIL_TEXT_WIRE_MAX;

/// What every masked run becomes.
const MASK: &str = "***";

/// One instance's scrub set. Lock-free reads (ArcSwap of a snapshot: the needles and an index into them). Keyed
/// by **slot**: one entry per bound secret handle (≤ `MAX_BINDINGS` = 1,024 per instance, §12.7) plus the
/// kernel's own slots for that instance (`slot >= 0x1_0000`: upstream client identities, stdio env secrets;
/// ≤ 64), so its size is bounded by config, never by how often secrets rotate (round 18: each slot holds at most
/// two generations, the current values and the ones they replaced, so ≤ 2 × (MAX_BINDINGS + 64) value sets per
/// instance). Round 8 correction: the **pattern map** holds only wiped-on-free copies ([`Needle`]). SA-10 (rule
/// 4): the matcher holds **no** copy of any secret: [`Index`] stores only needle indices and hash-bucket offsets
/// (wiped on free too) and compares every candidate against the [`Needle`] bytes themselves, so once a
/// snapshot's needles are wiped nothing in the set can match, or reveal, the secret (§12.16's former residual,
/// an aho-corasick automaton holding unwiped copies, is gone).
/// Round 16: `live` holds one immutable snapshot per version, the index **and** the flat list of the needles it
/// was built from (the same [`Needle`]s the slots hold, shared, so the snapshot adds no copy), so every reader,
/// the FAIL tail check included, is one `ArcSwap::load` (round 17: = 2 RMWs on the
/// reader's own debt slot, I5's fourth stated exception) and takes no lock. `state` is the writers' lock only.
/// **Round 17, writer-side retirement (I5: no free on a reader thread).** A reader's guard never frees a `Snap`:
/// every `store` goes through `ArcSwap::swap`, and the writer pushes the returned old `Arc<Snap>` onto
/// `ScrubState::retired` before releasing `state`. So after the swap the writer's copy keeps every replaced
/// snapshot alive; a reader whose debt the swap paid (arc-swap `wait_for_readers`) drops its now-owned `Arc` to a
/// count ≥ 1, never 0. Old snapshots are freed (needles zeroed, index wiped) **only on a writer thread**:
/// at the start of every `register`/`forget` (under `state`, `retired.retain(|s| Arc::strong_count(s) > 1)`) and
/// on `reclaim`, which the loader's watchdog thread calls every scan tick (100 ms, §10.6) for each live slot
/// record with `state.try_lock()` (skips the instance if a writer holds it; never blocks). `Drop for Scrub` (after
/// close, cold) frees the rest. `retired` holds at most the snapshots replaced in the last 100 ms plus those a
/// reader still holds.
pub struct Scrub {
    live: ArcSwap<Snap>,
    state: Mutex<ScrubState>,
}

/// One published version: the needles (every slot's two generations) and the index into them.
/// `index` is `None` only for an empty set, or if the index could not be built, which masks every text whole
/// (fail closed, never open).
/// `version` is `ScrubState::version` as it was published; 0 = the empty first one, which replaced none.
struct Snap {
    version: u64,
    index: Option<Index>,
    needles: Box<[Arc<Needle>]>,
}

impl Snap {
    fn over(needles: Vec<Arc<Needle>>, version: u64) -> Snap {
        let index = if needles.is_empty() {
            None
        } else {
            Index::build(&needles)
        };
        Snap {
            version,
            index,
            needles: needles.into_boxed_slice(),
        }
    }

    /// The leftmost-longest needle match starting at or after `from`, as `(start, end)` byte offsets.
    fn find(&self, hay: &[u8], from: usize) -> Option<(usize, usize)> {
        self.index.as_ref()?.find(&self.needles, hay, from)
    }
}

/// SA-10: the one leftmost-longest matcher, an index into a snapshot's needles that holds no needle byte.
/// **Tiers** (1A c1): a needle of length L is filed in tier `t = min(L, WINDOW_MAX) / 4 − 1`, under a hash of its
/// first `4 × (t + 1)` bytes (its *window*: all of it rounded down to 4 bytes when shorter than `WINDOW_MAX`, else
/// its first `WINDOW_MAX` = 32 bytes); within a bucket, longest first. Each tier has `2^bits ≥ 2 × its needles`
/// buckets. `find`, at each text offset, hashes the text's first 4, 8, …, 32 bytes in one pass (one mix per 4
/// bytes, only up to the highest non-empty tier) and walks the non-empty tiers from the longest window down,
/// comparing that bucket's needles, longest first, against the text. Tiers partition needles by length, so the
/// first that fits is the longest match at the leftmost offset: the semantics of the aho-corasick
/// `LeftmostLongest` automaton this replaces (non-overlapping; the next search starts at the previous match's end).
/// **Bound.** Per text offset: ≤ 8 mixes plus, per non-empty tier, the needles in one bucket. A bucket's needles
/// are hash collisions (expected ≤ 1/2 per tier at the load above) plus the needles whose whole window equals the
/// text's: for needles ≥ 32 bytes, those that share their first 32 bytes; shorter, those that share all but at most
/// 3 of their bytes. Secrets that share only a prefix (`sk-proj-…`, an issuer's key format) therefore do not
/// share a bucket, and the work per offset does not grow with their number (C-SCRUB guard
/// `c_scrub_matcher_work_is_bounded_under_many_shared_prefix_secrets`). What can share one is the encodings of one
/// value (padded and unpadded base64): a constant per value. Each compare is ≤ the needle's length. Cost: build
/// O(N log N); memory `4 × (N + Σ (2^bits_t + 1))` bytes; scan no allocation. Every array is wiped on drop: a
/// bucket offset reflects a hash of a needle's bytes.
struct Index {
    tiers: [Tier; TIERS],
    /// One more than the highest non-empty tier: `find` hashes no further.
    top: usize,
}

/// One tier of [`Index`]: bucket `b`'s needles are `order[starts[b]..starts[b + 1]]`. Empty when no needle has
/// this tier's length (`order` empty, `starts` empty).
#[derive(Default)]
struct Tier {
    starts: Box<[u32]>,
    order: Box<[u32]>,
    /// `64 - bits`: a window's bucket is the top `bits` bits of its hash.
    shift: u32,
}

/// The longest window a needle is filed under, and the number of tiers (windows 4, 8, …, 32 bytes).
const WINDOW_MAX: usize = 32;
const TIERS: usize = WINDOW_MAX / MIN_NEEDLE;

/// Bucket count bounds per tier: at least 16, at most 2^20 (4 MiB of offsets); above that, buckets hold more.
const INDEX_BITS_MIN: u32 = 4;
const INDEX_BITS_MAX: u32 = 20;

/// The window hash: one multiply-mix per 4 bytes, in order, so a text's 4-, 8-, …, 32-byte hashes come from one
/// pass. The top bits of the last multiply depend on every word.
fn mix(hash: u64, word: &[u8; MIN_NEEDLE]) -> u64 {
    let word = u32::from_le_bytes(*word);
    (hash.rotate_left(32) ^ u64::from(word)).wrapping_mul(0x9E37_79B9_7F4A_7C15)
}

/// The hash of `bytes` (a multiple of 4 long, ≤ `WINDOW_MAX`).
fn window_hash(bytes: &[u8]) -> u64 {
    bytes.as_chunks::<MIN_NEEDLE>().0.iter().fold(0, mix)
}

impl Index {
    /// None (the snapshot then masks every text whole) only if a needle is shorter than `MIN_NEEDLE` or there are
    /// more than `u32::MAX` of them; neither happens (every needle is filtered to ≥ `MIN_NEEDLE`).
    fn build(needles: &[Arc<Needle>]) -> Option<Index> {
        if u32::try_from(needles.len()).is_err() || needles.iter().any(|n| n.len() < MIN_NEEDLE) {
            return None;
        }
        let tier_of = |needle: &[u8]| needle.len().min(WINDOW_MAX) / MIN_NEEDLE - 1;
        let mut counts = [0_usize; TIERS];
        for needle in needles {
            counts[tier_of(&needle[..])] += 1;
        }
        let mut tiers: [Tier; TIERS] = Default::default();
        let mut top = 0;
        for (t, tier) in tiers.iter_mut().enumerate() {
            if counts[t] == 0 {
                continue;
            }
            top = t + 1;
            let window = (t + 1) * MIN_NEEDLE;
            let bits = counts[t]
                .saturating_mul(2)
                .next_power_of_two()
                .trailing_zeros()
                .clamp(INDEX_BITS_MIN, INDEX_BITS_MAX);
            let buckets = 1_usize << bits;
            let shift = 64 - bits;
            let members = || {
                needles
                    .iter()
                    .enumerate()
                    .filter(move |(_, needle)| tier_of(&needle[..]) == t)
            };
            let bucket = |needle: &[u8]| (window_hash(&needle[..window]) >> shift) as usize;
            let mut starts: Box<[u32]> = vec![0; buckets + 1].into_boxed_slice();
            for (_, needle) in members() {
                starts[bucket(&needle[..]) + 1] += 1;
            }
            let mut sum = 0;
            for start in starts.iter_mut() {
                sum += *start;
                *start = sum;
            }
            let mut fill: Box<[u32]> = Box::from(&starts[..buckets]);
            let mut order: Box<[u32]> = vec![0; counts[t]].into_boxed_slice();
            for (i, needle) in members() {
                let b = bucket(&needle[..]);
                order[fill[b] as usize] = i as u32;
                fill[b] += 1;
            }
            fill.zeroize();
            for bounds in starts.windows(2) {
                let group = &mut order[bounds[0] as usize..bounds[1] as usize];
                if group.len() > 1 {
                    // Stable: equal lengths keep needle order (the buffer it may take holds indices only).
                    group.sort_by_key(|&i| core::cmp::Reverse(needles[i as usize].len()));
                }
            }
            *tier = Tier {
                starts,
                order,
                shift,
            };
        }
        Some(Index { tiers, top })
    }

    /// The leftmost-longest match at or after `from`. Reads `needles` (the snapshot's own), never a copy.
    fn find(&self, needles: &[Arc<Needle>], hay: &[u8], from: usize) -> Option<(usize, usize)> {
        let mut hashes = [0_u64; TIERS];
        let mut at = from;
        while at + MIN_NEEDLE <= hay.len() {
            let rest = &hay[at..];
            let reach = (rest.len() / MIN_NEEDLE).min(self.top);
            let mut hash = 0;
            for (slot, word) in hashes[..reach]
                .iter_mut()
                .zip(rest.as_chunks::<MIN_NEEDLE>().0.iter())
            {
                hash = mix(hash, word);
                *slot = hash;
            }
            for (tier, &hash) in self.tiers[..reach].iter().zip(&hashes[..reach]).rev() {
                if tier.order.is_empty() {
                    continue;
                }
                let b = (hash >> tier.shift) as usize;
                for &i in &tier.order[tier.starts[b] as usize..tier.starts[b + 1] as usize] {
                    let needle: &[u8] = &needles[i as usize];
                    #[cfg(test)]
                    tests::compared();
                    if rest.starts_with(needle) {
                        return Some((at, at + needle.len()));
                    }
                }
            }
            at += 1;
        }
        None
    }
}

impl Drop for Index {
    fn drop(&mut self) {
        for tier in &mut self.tiers {
            tier.starts.zeroize();
            tier.order.zeroize();
        }
    }
}

/// Round 8: everything a rebuild reads, behind the one per-instance Mutex. `version` bumps on every change.
#[derive(Default)]
struct ScrubState {
    slots: BTreeMap<u32, Slot>,
    version: u64,
    retired: Vec<Arc<Snap>>,
}

/// Round 17/18: a slot's patterns, every value registered under it (a template's rendered value and each fill),
/// for the current generation and the one it replaced (empty until the first change).
struct Slot {
    /// SHA-256 over the current values, each length-prefixed, in order (core's hash, [`set_digest`]); None when
    /// no hash was installed, or for a slot no value set ever names.
    digest: Option<[u8; 32]>,
    current: Vec<Arc<Needle>>,
    previous: Vec<Arc<Needle>>,
}

impl ScrubState {
    /// Frees the retired snapshots no reader still holds. Runs only on a writer or the watchdog thread.
    fn retire(&mut self) {
        self.retired.retain(|snap| Arc::strong_count(snap) > 1);
    }
}

impl Default for Scrub {
    fn default() -> Self {
        Self::new()
    }
}

impl Scrub {
    pub fn new() -> Self {
        Scrub {
            live: ArcSwap::from_pointee(Snap::over(Vec::new(), 0)),
            state: Mutex::new(ScrubState::default()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, ScrubState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Custody calls this **only on a per-instance custody cache miss** (§12.2 steps 4-5; the cache is keyed by
    /// `(instance, handle)`, round 7, so every instance's first resolve registers here), never on a hit. It hashes the value
    /// (SHA-256 through core's crypto facade, installed by [`set_digest`]) and compares with the slot's stored digest: equal => return at once
    /// (no lock held beyond the compare, no allocation, no rebuild). Otherwise it **shifts** the slot (round 18,
    /// I14): the current patterns become the slot's previous generation (the generation they displace is dropped and
    /// zeroized, never appended), and the new value's patterns become current: for **each** of
    /// `values` (round 17: a plain SecretRef passes one value; a template passes the rendered text first, then
    /// every fill value, §12.2 step 5), `scrub::needles(value)` (each ≥ 4 bytes; a value shorter than that is not
    /// matched, and custody audits `secret_too_short_to_scrub`), deduplicated across values; then rebuilds the
    /// index once, over every slot's current **and** previous patterns, and swaps it in (the snapshot's `needles`
    /// list is the same union, so `text_tail` covers both). The digest is SHA-256 over the length-prefixed values in order. Rebuilds are
    /// therefore bounded by value changes, not by resolves.
    /// **Round 8, normative (linearizable)**: the digest compare, the map update, the index rebuild **from the
    /// whole map** and the `ArcSwap::store` all happen while holding `state`'s Mutex, in that order; the lock is
    /// released only after the store. The digest of the needles is computed before taking the lock (so the
    /// critical section does no hashing), and the equal-digest early return also happens under the lock. Two
    /// concurrent misses of one instance (two chains, or open plus a request) are therefore serialized: the
    /// second rebuild always sees the first's patterns, and no store can overwrite a newer snapshot with an
    /// older one. Readers (`text`, `text_tail`, `scrub::fail_text`) never take the lock: one `ArcSwap::load` of
    /// the current `Snap` (round 16: `text_tail` included). `forget` follows the same rule.
    /// C-SCRUB-RACE (§14) pins it. Round 19: custody publishes a resolved value only after this call returns
    /// (§12.2 step 5, register-then-publish); `register` itself adds no lock and no wait for it. C-SCRUB-HIT's
    /// publish-order arm pins the order.
    pub fn register(&self, slot: u32, values: &[&[u8]]) {
        let digest = digest(values);
        let mut state = self.lock();
        state.retire();
        let mut fresh = None;
        let unchanged = match (digest, state.slots.get(&slot)) {
            (_, None) => false,
            (Some(digest), Some(s)) => s.digest == Some(digest),
            // No hash installed (a test of this crate with no core): the value sets are compared through the
            // patterns they make, which this call needs anyway.
            (None, Some(s)) => {
                let made = patterns(values);
                let equal = made.len() == s.current.len()
                    && made.iter().zip(&s.current).all(|(a, b)| same(a, b));
                fresh = Some(made);
                equal
            }
        };
        if unchanged {
            return;
        }
        let current = fresh.unwrap_or_else(|| patterns(values));
        match state.slots.get_mut(&slot) {
            Some(entry) => {
                entry.previous = core::mem::replace(&mut entry.current, current);
                entry.digest = digest;
            }
            None => {
                state.slots.insert(
                    slot,
                    Slot {
                        digest,
                        current,
                        previous: Vec::new(),
                    },
                );
            }
        }
        self.publish(&mut state);
    }

    /// Drops a slot's patterns, both generations (unbind, reconfigure removed the handle). Same lock rule as `register`.
    pub fn forget(&self, slot: u32) {
        let mut state = self.lock();
        state.retire();
        if state.slots.remove(&slot).is_some() {
            self.publish(&mut state);
        }
    }

    /// Round 17: frees retired snapshots no reader holds (`strong_count == 1`), if `state` is free
    /// (`try_lock`; returns at once otherwise). Called only by the loader's watchdog thread each scan tick. A set
    /// nothing was ever published to retires nothing and is not locked (on Apple a first lock allocates).
    pub fn reclaim(&self) {
        if self.live.load().version == 0 {
            return;
        }
        let mut state = match self.state.try_lock() {
            Ok(state) => state,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => return,
        };
        state.retire();
    }

    /// Rebuilds the index from the whole map and swaps it in, under `state`; the replaced snapshot is
    /// retired, never dropped here (a reader may still hold it).
    fn publish(&self, state: &mut ScrubState) {
        state.version = state.version.wrapping_add(1);
        let mut all: Vec<Arc<Needle>> = Vec::new();
        for slot in state.slots.values() {
            all.extend(slot.current.iter().chain(&slot.previous).cloned());
        }
        let old = self.live.swap(Arc::new(Snap::over(all, state.version)));
        state.retired.push(old);
    }

    /// Every match -> `***`; then URL userinfo (`scheme://user:pass@` -> `scheme://***@`), credential-named
    /// query parameters (`token, access_token, refresh_token, id_token, key, api_key, apikey, sig, signature,
    /// password, secret, client_secret, code` -> `=***`) and `Authorization:`/`Proxy-Authorization:` values.
    /// Borrowed when nothing matched (no allocation on the common path).
    pub fn text<'t>(&self, text: &'t str) -> Cow<'t, str> {
        scrubbed(&self.live.load(), text)
    }

    /// Whether `text` holds a value registered here (or one of its encodings), the needles alone: no
    /// URL-userinfo, query or header heuristic. A set whose index could not be built holds everything
    /// (fail closed). The settled write-back's leak guard (#430).
    pub fn holds(&self, text: &str) -> bool {
        let snap = self.live.load();
        if snap.needles.is_empty() {
            return false;
        }
        snap.index.is_none() || snap.find(text.as_bytes(), 0).is_some()
    }

    /// A scrub set from explicit needles, not bound to an instance (config_validate's per-credential redaction).
    pub fn from_needles<'n>(needles: impl IntoIterator<Item = &'n [u8]>) -> Self {
        let scrub = Scrub::new();
        let mut current: Vec<Arc<Needle>> = Vec::new();
        for needle in needles {
            if needle.len() >= MIN_NEEDLE && !current.iter().any(|have| same(have, needle)) {
                current.push(Arc::new(Needle::copied(needle)));
            }
        }
        if !current.is_empty() {
            let mut state = scrub.lock();
            state.slots.insert(
                u32::MAX,
                Slot {
                    digest: None,
                    current,
                    previous: Vec::new(),
                },
            );
            scrub.publish(&mut state);
        }
        scrub
    }

    /// Round 15 (I14, C-SCRUB-CUT): `text` first; then, if the result ends in a run of ≥ `MIN_NEEDLE` bytes that
    /// is a proper prefix of any registered needle (a secret or encoding the plugin's wire cut split), that run
    /// becomes `***`. Over-masks a benign tail that happens to match a needle prefix; never under-masks one.
    /// **Round 16 (I5, speed):** lock-free: both passes read the one `Snap` loaded once (the tail walk goes over
    /// `Snap::needles`, never `state`), so a `register` rebuild never blocks it and it never queues behind one;
    /// and the tail walk (O(total needle bytes)) runs **only when `text.len() ≥ FAIL_TEXT_WIRE_MAX − 3`**, i.e.
    /// when the text can be the shim's char-boundary cut (§4.1, §7.8 `bb_fail`: a cut lands in
    /// `[FAIL_TEXT_WIRE_MAX − 3, FAIL_TEXT_WIRE_MAX]`). Only a cut text can end in a split needle: a plugin passes
    /// upstream text whole and never slices it (§4.1). Every shorter text costs exactly `text`. An auth `verify`
    /// REFUSED on every request of a credential-stuffing flood is therefore one load plus one index scan of
    /// its (short) text on the worker, with no lock (B-SYNC's REFUSED arm).
    pub fn text_tail<'t>(&self, text: &'t str) -> Cow<'t, str> {
        let snap = self.live.load();
        let out = scrubbed(&snap, text);
        if text.len() < FAIL_TEXT_WIRE_MAX - 3 {
            return out;
        }
        match tail_run(&snap.needles, &out) {
            None => out,
            Some(start) => {
                let mut owned = out.into_owned();
                owned.truncate(start);
                owned.push_str(MASK);
                Cow::Owned(owned)
            }
        }
    }
}

/// The scrub sets of the instances open now, by process slot: the one list of every secret value core holds for
/// them. The loader's slot table keeps it, so a set is listed exactly while its slot is leased, whoever else still
/// holds the set.
#[derive(Default)]
pub struct ScrubInventory(Mutex<Vec<Option<Arc<Scrub>>>>);

impl ScrubInventory {
    fn lock(&self) -> MutexGuard<'_, Vec<Option<Arc<Scrub>>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Lists `scrub` as the set of `slot`. Grows by 64 slots at a time, as the slot table's pages do.
    pub fn insert(&self, slot: u32, scrub: Arc<Scrub>) {
        let at = slot as usize;
        let mut sets = self.lock();
        if sets.len() <= at {
            sets.resize((at / 64 + 1) * 64, None);
        }
        sets[at] = Some(scrub);
    }

    pub fn remove(&self, slot: u32) {
        if let Some(set) = self.lock().get_mut(slot as usize) {
            *set = None;
        }
    }

    /// Every listed set, in slot order, each held while it is visited and the inventory's lock not held
    /// meanwhile, so a slot leased or released during a visit never waits for it. A set listed or removed
    /// meanwhile may or may not be visited. Allocates nothing.
    pub fn visit(&self, mut visit: impl FnMut(&Scrub)) {
        let mut at = 0;
        loop {
            let set = match self.lock().get(at) {
                Some(set) => set.clone(),
                None => return,
            };
            if let Some(set) = set {
                visit(&set);
            }
            at += 1;
        }
    }
}

/// One pattern a secret value is matched as. It stands where the IF writes `zeroize::Zeroizing<Vec<u8>>`, which
/// core bans (LR-094); the `busbar_contract::secure` types it points to sit above this crate (IF §16.23), so the
/// pattern keeps their rule itself: allocated once at its exact length, never grown, wiped before it is freed.
/// `Debug` prints the length only.
pub struct Needle(Box<[u8]>);

impl Needle {
    fn zeroed(len: usize) -> Self {
        Needle(vec![0; len].into_boxed_slice())
    }

    fn copied(bytes: &[u8]) -> Self {
        Needle(Box::from(bytes))
    }
}

impl Deref for Needle {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Needle {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for Needle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Needle({} bytes)", self.0.len())
    }
}

fn same(a: &[u8], b: &[u8]) -> bool {
    a == b
}

/// Core's SHA-256 (busbar-crypto through busbar-plugin-loader `host_fns`): it hashes every byte slice `feed` hands its
/// update function, in order, and answers the digest. Installed once by core ([`set_digest`]).
pub type Sha256Feed = fn(feed: &mut dyn FnMut(&mut dyn FnMut(&[u8]))) -> [u8; 32];

static DIGEST: std::sync::OnceLock<Sha256Feed> = std::sync::OnceLock::new();

/// Installs core's SHA-256 for [`Scrub::register`]'s value digest, once (a later call is ignored). Core installs it
/// with its other sinks, before any slot registers a value.
pub fn set_digest(sha256: Sha256Feed) {
    let _ = DIGEST.set(sha256);
}

/// SHA-256 over the values, each length-prefixed (u64 LE), in order; None before core installed its hash.
fn digest(values: &[&[u8]]) -> Option<[u8; 32]> {
    let sha256 = DIGEST.get()?;
    Some(sha256(&mut |update| {
        for value in values {
            update(&(value.len() as u64).to_le_bytes());
            update(value);
        }
    }))
}

/// The patterns of `values`, deduplicated across them, in order.
fn patterns(values: &[&[u8]]) -> Vec<Arc<Needle>> {
    let mut current: Vec<Arc<Needle>> = Vec::new();
    for value in values {
        for needle in needles(value) {
            if !current.iter().any(|have| same(have, &needle)) {
                current.push(Arc::new(needle));
            }
        }
    }
    current
}

// The free functions every core redactor uses (round 6; the one implementation).
// The IF writes these inside `pub mod scrub { .. }`; this file *is* the `scrub` module, so they sit at its top
// level and are reached as `abi::host::scrub::{needles, mask_url, strip_userinfo, fail_text}`, the paths
// §12.16 names.

/// Every pattern one secret value is matched as, each ≥ MIN_NEEDLE (4) bytes, longest first, deduplicated:
/// the raw value, its trimmed form, the part after the first `:` of the trimmed form (`user:secret`), and for
/// each of raw and trimmed: standard and URL-safe base64, padded and unpadded (`base64`), percent-encoding
/// (`percent-encoding`, NON_ALPHANUMERIC) and lowercase hex (`hex`). Callers with a structured credential (a
/// service-account JSON `private_key`) call it once more on that inner value. A source shorter than
/// `MIN_NEEDLE` yields nothing, its encodings included. Each pattern is written once into its own exact-size
/// buffer, so no unwiped intermediate copy of the secret is left behind.
pub fn needles(value: &[u8]) -> Vec<Needle> {
    let trimmed = value.trim_ascii();
    let after_colon = trimmed
        .iter()
        .position(|&b| b == b':')
        .map(|colon| &trimmed[colon + 1..]);
    let mut out: Vec<Needle> = Vec::new();
    let mut add = |needle: Needle| {
        if needle.len() >= MIN_NEEDLE && !out.iter().any(|have| same(have, &needle)) {
            out.push(needle);
        }
    };
    for source in [Some(value), Some(trimmed), after_colon]
        .into_iter()
        .flatten()
    {
        if source.len() >= MIN_NEEDLE {
            add(Needle::copied(source));
        }
    }
    for source in [value, trimmed] {
        if source.len() < MIN_NEEDLE {
            continue;
        }
        for (engine, padded) in [
            (&STANDARD, true),
            (&STANDARD_NO_PAD, false),
            (&URL_SAFE, true),
            (&URL_SAFE_NO_PAD, false),
        ] {
            let Some(len) = base64::encoded_len(source.len(), padded) else {
                continue;
            };
            let mut needle = Needle::zeroed(len);
            if engine.encode_slice(source, &mut needle.0).is_ok() {
                add(needle);
            }
        }
        let len: usize = percent_encode(source, NON_ALPHANUMERIC).map(str::len).sum();
        let mut needle = Needle::zeroed(len);
        let mut at = 0;
        for piece in percent_encode(source, NON_ALPHANUMERIC) {
            needle.0[at..at + piece.len()].copy_from_slice(piece.as_bytes());
            at += piece.len();
        }
        add(needle);
        let mut needle = Needle::zeroed(source.len() * 2);
        if hex::encode_to_slice(source, &mut needle.0).is_ok() {
            add(needle);
        }
    }
    out.sort_by_key(|needle| core::cmp::Reverse(needle.len()));
    out
}

pub const MIN_NEEDLE: usize = 4;

/// `scheme://user:pass@host` -> `scheme://***@host`; borrowed when there is no userinfo.
pub fn mask_url(url: &str) -> Cow<'_, str> {
    mask_userinfo(url).map_or(Cow::Borrowed(url), Cow::Owned)
}

/// `scheme://user:pass@host` -> `scheme://host` (for building a dial URL, not for display).
pub fn strip_userinfo(url: &str) -> Cow<'_, str> {
    let Some(sep) = url.find("://") else {
        return Cow::Borrowed(url);
    };
    let rest = &url[sep + 3..];
    let end = rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len());
    match rest[..end].rfind('@') {
        Some(at) => {
            let mut out = String::with_capacity(url.len());
            out.push_str(&url[..sep + 3]);
            out.push_str(&rest[at + 1..]);
            Cow::Owned(out)
        }
        None => Cow::Borrowed(url),
    }
}

/// Round 15: the most plugin FAIL text core shows, logs or audits.
pub const FAIL_TEXT_SHOWN: usize = 512;

/// Round 15 (I14): the one way core turns `Answer::fail` text into shown text, in this order and no other:
/// `scrub.text_tail(text)` (whole needles, URL userinfo, credential parameters, then a trailing partial
/// needle when the text is wire-cut length), then cut to `FAIL_TEXT_SHOWN` bytes at a char boundary. Round 16:
/// lock-free, as `text_tail`. Every adapter (§11.3), the refusal map
/// (§12.15) and the boot-migration report (§12.10) call it; C-SCRUB-CUT pins the order. The general rule it
/// applies, for every plugin text core shortens (FAIL, hook MESSAGE, FACT_TEXT tails): **scrub first, cut
/// after**, never the reverse.
pub fn fail_text<'t>(scrub: &Scrub, text: &'t str) -> Cow<'t, str> {
    let shown = scrub.text_tail(text);
    if shown.len() <= FAIL_TEXT_SHOWN {
        return shown;
    }
    let cut = floor_boundary(&shown, FAIL_TEXT_SHOWN);
    match shown {
        Cow::Borrowed(text) => Cow::Borrowed(&text[..cut]),
        Cow::Owned(mut text) => {
            text.truncate(cut);
            Cow::Owned(text)
        }
    }
}

/// The whole-text passes, in order: needles, then URL userinfo, credential parameters and Authorization values.
fn scrubbed<'t>(snap: &Snap, text: &'t str) -> Cow<'t, str> {
    let mut out = Cow::Borrowed(text);
    if !snap.needles.is_empty() {
        if snap.index.is_none() {
            return Cow::Borrowed(MASK);
        }
        if let Some(masked) = mask_needles(snap, text) {
            out = Cow::Owned(masked);
        }
    }
    for pass in [
        mask_userinfo as fn(&str) -> Option<String>,
        mask_params,
        mask_authorization,
    ] {
        if let Some(masked) = pass(&out) {
            out = Cow::Owned(masked);
        }
    }
    out
}

/// Every needle match -> `***`, widened to char boundaries (a needle need not end on one). None when nothing
/// matched. Matches come from [`Snap::find`], left to right, non-overlapping (each search starts at the previous
/// match's end); the output is built only once a first match is found.
fn mask_needles(snap: &Snap, text: &str) -> Option<String> {
    let hay = text.as_bytes();
    let (mut start, mut end) = snap.find(hay, 0)?;
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    loop {
        let widened = ceil_boundary(text, end);
        if widened > copied {
            let from = floor_boundary(text, start).max(copied);
            out.push_str(&text[copied..from]);
            out.push_str(MASK);
            copied = widened;
        }
        match snap.find(hay, end) {
            Some(next) => (start, end) = next,
            None => break,
        }
    }
    out.push_str(&text[copied..]);
    Some(out)
}

/// `scheme://user:pass@host` -> `scheme://***@host` for every URL in `text`. The authority ends at the first
/// `/`, `?`, `#` or `\` (as today's kernel-egress and connector helpers read it), whitespace or quote; the userinfo
/// is everything before its last `@`.
fn mask_userinfo(text: &str) -> Option<String> {
    let mut out: Option<String> = None;
    let mut copied = 0;
    let mut from = 0;
    while let Some(found) = text[from..].find("://") {
        let start = from + found + 3;
        let rest = &text[start..];
        let end = start
            + rest
                .find(|c: char| {
                    matches!(c, '/' | '?' | '#' | '\\' | '"' | '\'' | '<' | '>')
                        || c.is_whitespace()
                })
                .unwrap_or(rest.len());
        if let Some(at) = text[start..end].rfind('@').map(|at| start + at)
            && &text[start..at] != MASK
        {
            let masked = out.get_or_insert_with(|| String::with_capacity(text.len()));
            masked.push_str(&text[copied..start]);
            masked.push_str(MASK);
            copied = at;
        }
        from = end;
    }
    out.map(|mut masked| {
        masked.push_str(&text[copied..]);
        masked
    })
}

/// The query parameter names whose values are credentials, matched ASCII case-insensitively.
const CREDENTIAL_PARAMS: [&str; 13] = [
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "key",
    "api_key",
    "apikey",
    "sig",
    "signature",
    "password",
    "secret",
    "client_secret",
    "code",
];

/// `?name=value`, `&name=value` and `;name=value` with a credential name -> `name=***`. The value ends at `&`, `;`,
/// `#`, whitespace or a quote.
fn mask_params(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out: Option<String> = None;
    let mut copied = 0;
    let mut from = 0;
    while let Some(found) = bytes[from..]
        .iter()
        .position(|&b| matches!(b, b'?' | b'&' | b';'))
    {
        let name_start = from + found + 1;
        from = name_start;
        let Some(name_len) = bytes[name_start..]
            .iter()
            .position(|&b| !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
        else {
            break;
        };
        let eq = name_start + name_len;
        let name = &text[name_start..eq];
        if bytes[eq] != b'='
            || !CREDENTIAL_PARAMS
                .iter()
                .any(|p| p.eq_ignore_ascii_case(name))
        {
            continue;
        }
        let value = eq + 1;
        let end = value
            + bytes[value..]
                .iter()
                .position(|&b| {
                    matches!(b, b'&' | b';' | b'#' | b'"' | b'\'' | b'<' | b'>')
                        || b.is_ascii_whitespace()
                })
                .unwrap_or(bytes.len() - value);
        from = end;
        if end == value || &text[value..end] == MASK {
            continue;
        }
        let masked = out.get_or_insert_with(|| String::with_capacity(text.len()));
        masked.push_str(&text[copied..value]);
        masked.push_str(MASK);
        copied = end;
    }
    out.map(|mut masked| {
        masked.push_str(&text[copied..]);
        masked
    })
}

/// `Authorization: <value>` and `Proxy-Authorization: <value>` (any case) -> `...: ***`, the value running to the
/// end of its line.
fn mask_authorization(text: &str) -> Option<String> {
    const NAME: &[u8] = b"authorization:";
    let bytes = text.as_bytes();
    let mut out: Option<String> = None;
    let mut copied = 0;
    let mut at = 0;
    while at + NAME.len() <= bytes.len() {
        if !bytes[at..at + NAME.len()].eq_ignore_ascii_case(NAME) {
            at += 1;
            continue;
        }
        let mut value = at + NAME.len();
        while value < bytes.len() && matches!(bytes[value], b' ' | b'\t') {
            value += 1;
        }
        let end = value
            + bytes[value..]
                .iter()
                .position(|&b| matches!(b, b'\r' | b'\n'))
                .unwrap_or(bytes.len() - value);
        if end > value && &text[value..end] != MASK {
            let masked = out.get_or_insert_with(|| String::with_capacity(text.len()));
            masked.push_str(&text[copied..value]);
            masked.push_str(MASK);
            copied = end;
        }
        at = end.max(at + 1);
    }
    out.map(|mut masked| {
        masked.push_str(&text[copied..]);
        masked
    })
}

/// The start of the longest trailing run of `out` (≥ `MIN_NEEDLE` bytes) that is a proper prefix of a needle,
/// moved back to a char boundary.
fn tail_run(needles: &[Arc<Needle>], out: &str) -> Option<usize> {
    let bytes = out.as_bytes();
    let mut best = 0;
    for needle in needles {
        let longest = (needle.len() - 1).min(bytes.len());
        for len in (MIN_NEEDLE.max(best + 1)..=longest).rev() {
            if bytes[bytes.len() - len..] == needle[..len] {
                best = len;
                break;
            }
        }
    }
    (best >= MIN_NEEDLE).then(|| floor_boundary(out, bytes.len() - best))
}

fn floor_boundary(text: &str, mut at: usize) -> usize {
    while !text.is_char_boundary(at) {
        at -= 1;
    }
    at
}

fn ceil_boundary(text: &str, mut at: usize) -> usize {
    while !text.is_char_boundary(at) {
        at += 1;
    }
    at
}

#[cfg(test)]
impl Drop for Snap {
    fn drop(&mut self) {
        tests::snap_dropped();
    }
}

#[cfg(test)]
mod tests {
    //! The H0 arms of C-SCRUB, C-SCRUB-HIT, C-SCRUB-RACE, C-SCRUB-ONE and C-SCRUB-CUT (IF §12.16, §14), over
    //! the scrub set alone. The encodings are literals, so a wrong encoder cannot agree with itself.

    use super::*;
    use crate::fail::FAIL_TEXT_WIRE_MAX;
    use std::sync::{Arc, Barrier};

    const SECRET: &str = "s3cr3t-T0ken!42?";
    /// SECRET's standard base64 (padded, unpadded), percent (NON_ALPHANUMERIC) and lowercase hex forms.
    const ENCODED: [&str; 4] = [
        "czNjcjN0LVQwa2VuITQyPw==",
        "czNjcjN0LVQwa2VuITQyPw",
        "s3cr3t%2DT0ken%2142%3F",
        "7333637233742d54306b656e2134323f",
    ];
    /// A value whose base64 holds a `+`: standard `UGE1NXcwcmR+eA==`, URL-safe `UGE1NXcwcmR-eA`.
    const PLUS: &str = "Pa55w0rd~x";

    /// Whether any run of `MIN_NEEDLE` bytes of `secret` survives in `out`.
    fn leaks(out: &str, secret: &str) -> bool {
        secret
            .as_bytes()
            .windows(MIN_NEEDLE)
            .any(|w| out.as_bytes().windows(MIN_NEEDLE).any(|o| o == w))
    }

    #[test]
    fn c_scrub_masks_a_value_and_every_encoding() {
        let s = Scrub::new();
        s.register(1, &[SECRET.as_bytes()]);
        let mut text = format!("raw {SECRET} trimmed-free");
        for form in ENCODED {
            text.push_str(" | ");
            text.push_str(form);
        }
        let out = s.text(&text);
        assert!(!leaks(&out, SECRET), "{out}");
        for form in ENCODED {
            assert!(!out.contains(form), "{form} survived: {out}");
        }
        assert_eq!(out.matches("***").count(), 5, "{out}");

        let p = Scrub::new();
        p.register(7, &[PLUS.as_bytes()]);
        let out = p.text("std UGE1NXcwcmR+eA== url UGE1NXcwcmR-eA== bare UGE1NXcwcmR-eA end");
        assert_eq!(out, "std *** url *** bare *** end");
    }

    #[test]
    fn c_scrub_masks_the_secret_after_a_colon_and_a_trimmed_value() {
        let s = Scrub::new();
        s.register(3, &[b"  alice:Pa55w0rd~x\n"]);
        let out = s.text("login alice:Pa55w0rd~x then Pa55w0rd~x alone");
        assert!(!out.contains("Pa55w0rd~x"), "{out}");
        assert!(!leaks(&out, PLUS), "{out}");
    }

    #[test]
    fn c_scrub_masks_url_userinfo_credential_params_and_authorization() {
        // Every credential is drawn for this run (none is committed) and none is registered, so only the URL,
        // query and header heuristics can mask it.
        let draw = |slot: &str| {
            use std::hash::BuildHasher as _;
            format!(
                "{slot}{:016x}",
                std::collections::hash_map::RandomState::new().hash_one(slot)
            )
        };
        let [pass, token, key, sig, bearer, basic] =
            ["pass", "token", "key", "sig", "bearer", "basic"].map(draw);
        let s = Scrub::new();
        let text = format!(
            "GET https://alice:{pass}@example.com/x?token={token}&b=1&API_KEY={key};sig={sig}#f code=9 \
             Authorization: Bearer {bearer}\nProxy-Authorization: Basic {basic}\r\nnext",
        );
        let out = s.text(&text);
        assert_eq!(
            out,
            "GET https://***@example.com/x?token=***&b=1&API_KEY=***;sig=***#f code=9 \
             Authorization: ***\nProxy-Authorization: ***\r\nnext"
        );
        for drawn in [&pass, &token, &key, &sig, &bearer, &basic] {
            assert!(!out.contains(drawn.as_str()), "{drawn} survived: {out}");
        }
    }

    #[test]
    fn c_scrub_nothing_matched_borrows() {
        let s = Scrub::new();
        s.register(1, &[SECRET.as_bytes()]);
        assert!(matches!(
            s.text("a plain line with https://example.com/?b=1"),
            Cow::Borrowed(_)
        ));
        assert!(matches!(s.text_tail("short"), Cow::Borrowed(_)));
        assert!(matches!(
            mask_url("https://example.com/a@b"),
            Cow::Borrowed(_)
        ));
        assert!(matches!(
            strip_userinfo("https://example.com"),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn c_scrub_short_values_are_not_needles() {
        let s = Scrub::new();
        s.register(1, &[b"abc"]);
        assert_eq!(s.text("abc abcd"), "abc abcd");
    }

    #[test]
    fn c_scrub_template_registers_every_value() {
        let s = Scrub::new();
        s.register(9, &[b"Bearer abcdef12", b"abcdef12"]);
        let out = s.text("token abcdef12 rejected; base64 YWJjZGVmMTI=; Bearer abcdef12");
        assert_eq!(out, "token *** rejected; base64 ***; ***");
    }

    #[test]
    fn c_scrub_hit_rotation_keeps_two_generations() {
        let s = Scrub::new();
        s.register(1, &[b"value-one-1"]);
        s.register(1, &[b"value-one-1"]);
        s.register(1, &[b"value-two-2"]);
        let both = "v1 value-one-1 v2 value-two-2";
        assert_eq!(s.text(both), "v1 *** v2 ***");
        s.register(1, &[b"value-three-3"]);
        assert_eq!(
            s.text("v1 value-one-1 v2 value-two-2 v3 value-three-3"),
            "v1 value-one-1 v2 *** v3 ***"
        );
    }

    #[test]
    fn c_scrub_forget_drops_both_generations() {
        let s = Scrub::new();
        s.register(1, &[b"first-value"]);
        s.register(1, &[b"second-value"]);
        s.register(2, &[b"other-slot"]);
        s.forget(1);
        assert_eq!(
            s.text("first-value second-value other-slot"),
            "first-value second-value ***"
        );
        s.reclaim();
    }

    #[test]
    fn c_scrub_race_both_slots_masked_after_every_round() {
        const ROUNDS: usize = 2_000;
        let s = Arc::new(Scrub::new());
        let barrier = Arc::new(Barrier::new(2));
        let run = |slot: u32| {
            let (s, barrier) = (Arc::clone(&s), Arc::clone(&barrier));
            std::thread::spawn(move || {
                // Misses are counted, not asserted here: a panic on one side would park the other at the barrier.
                let mut misses = 0_usize;
                let last = format!("slot1-round{:05} slot2-round{:05}", ROUNDS - 1, ROUNDS - 1);
                for round in 0..ROUNDS {
                    let mine = format!("slot{slot}-round{round:05}");
                    s.register(slot, &[mine.as_bytes()]);
                    barrier.wait();
                    let other = format!("slot{}-round{round:05}", 3 - slot);
                    let text = format!("{mine} and {other}");
                    misses += usize::from(s.text(&text) != "*** and ***");
                    barrier.wait();
                }
                // The forget race: both slots dropped at once leave nothing masked.
                s.forget(slot);
                barrier.wait();
                misses += usize::from(s.text(&last) != last);
                misses
            })
        };
        let (a, b) = (run(1), run(2));
        assert_eq!(a.join().expect("slot 1 thread"), 0);
        assert_eq!(b.join().expect("slot 2 thread"), 0);
    }

    #[test]
    fn c_scrub_one_url_helpers() {
        assert_eq!(mask_url("https://u:p@h:1/x?y"), "https://***@h:1/x?y");
        assert_eq!(mask_url("https://tok@h"), "https://***@h");
        assert_eq!(mask_url("https://u:p@w@h/a@b"), "https://***@h/a@b");
        assert_eq!(mask_url("example://u:p@h\\x@y"), "example://***@h\\x@y");
        assert_eq!(strip_userinfo("https://u:p@h:1/x"), "https://h:1/x");
        assert_eq!(strip_userinfo("https://u@w@h/a@b"), "https://h/a@b");
        assert_eq!(strip_userinfo("no scheme u:p@h"), "no scheme u:p@h");
        let s = Scrub::new();
        assert_eq!(
            s.text("dial https://u:p@h:1/x now"),
            "dial https://***@h:1/x now"
        );
    }

    #[test]
    fn c_scrub_from_needles_masks_what_it_is_given() {
        let s = Scrub::from_needles([b"hunter22".as_slice(), b"abc".as_slice()]);
        assert_eq!(s.text("pw hunter22 abc"), "pw *** abc");
    }

    #[test]
    fn c_scrub_cut_scrub_first_then_cut() {
        let secret = "S3CRETVALUE-0123456789-abcdefghijklmnopq";
        assert_eq!(secret.len(), 40);
        let s = Scrub::new();
        s.register(4, &[secret.as_bytes()]);

        // A secret at bytes 500..540: scrubbed whole, then the cut.
        let text = format!("{}{secret}{}", "a".repeat(500), "b".repeat(60));
        let shown = fail_text(&s, &text);
        assert!(shown.len() <= FAIL_TEXT_SHOWN, "{}", shown.len());
        assert!(!leaks(&shown, secret), "{shown}");

        // A secret starting at byte 3,060 and cut by the wire bound at 3,072: the partial tail is masked.
        let cut = format!(
            "{}{}",
            "c".repeat(3_060),
            &secret[..FAIL_TEXT_WIRE_MAX - 3_060]
        );
        assert_eq!(cut.len(), FAIL_TEXT_WIRE_MAX);
        let tail = s.text_tail(&cut);
        assert!(tail.ends_with("***"), "{}", &tail[tail.len() - 20..]);
        assert!(!leaks(&tail, secret));

        // A text shorter than the cut length never pays the tail walk: an ending that is a needle prefix stays.
        assert_eq!(s.text_tail("ends S3CRETVAL"), "ends S3CRETVAL");

        // A benign 600-byte text is shown cut to 512 bytes, at a char boundary.
        let benign = "z".repeat(600);
        assert_eq!(fail_text(&s, &benign), benign[..FAIL_TEXT_SHOWN]);
        let wide = format!("{}é{}", "y".repeat(511), "y".repeat(50));
        let shown = fail_text(&s, &wide);
        assert_eq!(shown.len(), 511);
    }

    #[test]
    fn c_scrub_needles_are_every_form_longest_first() {
        let found = needles(b"  alice:Pa55w0rd~x\n");
        let got: Vec<&[u8]> = found.iter().map(|n| &n[..]).collect();
        for want in [
            b"  alice:Pa55w0rd~x\n".as_slice(),
            b"alice:Pa55w0rd~x",
            b"Pa55w0rd~x",
            b"YWxpY2U6UGE1NXcwcmR+eA==",
            b"YWxpY2U6UGE1NXcwcmR+eA",
            b"YWxpY2U6UGE1NXcwcmR-eA==",
            b"YWxpY2U6UGE1NXcwcmR-eA",
            b"alice%3APa55w0rd%7Ex",
            b"616c6963653a50613535773072647e78",
        ] {
            assert!(
                got.contains(&want),
                "{:?} missing",
                String::from_utf8_lossy(want)
            );
        }
        assert!(
            got.windows(2).all(|w| w[0].len() >= w[1].len()),
            "longest first"
        );
        assert!(got.iter().all(|n| n.len() >= MIN_NEEDLE));
        for (i, n) in got.iter().enumerate() {
            assert!(!got[i + 1..].contains(n), "duplicate");
        }
        assert!(needles(b"abc").is_empty());
        assert_eq!(
            format!("{:?}", found[0]),
            format!("Needle({} bytes)", found[0].len())
        );
    }

    #[test]
    fn c_scrub_hit_an_equal_value_does_not_rebuild() {
        let s = Scrub::new();
        s.register(1, &[b"value-one-1"]);
        let built = s.lock().version;
        for _ in 0..10_000 {
            s.register(1, &[b"value-one-1"]);
        }
        assert_eq!(s.lock().version, built);
        s.register(1, &[b"value-two-2"]);
        assert_eq!(s.lock().version, built + 1);
        assert_eq!(s.lock().slots.len(), 1);
        // A template with the same rendered value but a different fill is a change.
        s.register(1, &[b"value-two-2", b"fill-1"]);
        assert_eq!(s.lock().version, built + 2);
    }

    /// SA-10 (rule 4): the matcher holds no copy of any secret. Every other owner of the needles is dropped,
    /// the snapshot's needles (the only copies) are wiped in place, and the snapshot is put back: a matcher that
    /// reads the needles no longer finds the secret; one that kept its own copy (an automaton) still masks it.
    #[test]
    fn c_scrub_matcher_holds_no_copy_of_a_secret() {
        use zeroize::Zeroize as _;
        let secret = "wiped-secret-value-0123";
        let probe = format!("before {secret} after");
        let s = Scrub::from_needles([secret.as_bytes()]);
        assert_eq!(s.text(&probe), "before *** after");
        assert!(s.holds(&probe));

        let Scrub { live, state } = s;
        let mut state = state.into_inner().unwrap_or_else(PoisonError::into_inner);
        state.slots.clear();
        state.retired.clear();
        let Ok(mut snap) = Arc::try_unwrap(live.into_inner()) else {
            panic!("the snapshot has another owner");
        };
        assert!(!snap.needles.is_empty());
        for needle in snap.needles.iter_mut() {
            let needle = Arc::get_mut(needle).expect("the snapshot is the needle's only owner");
            needle.0.zeroize();
        }
        let s = Scrub {
            live: ArcSwap::from_pointee(snap),
            state: Mutex::new(state),
        };
        assert_eq!(
            s.text(&probe),
            probe,
            "the matcher masked a secret whose every needle is wiped: it holds its own copy"
        );
        assert!(!s.holds(&probe), "the matcher holds its own copy");
    }

    /// The leftmost-longest contract the matcher keeps (the semantics of every scrub output above).
    #[test]
    fn c_scrub_matcher_is_leftmost_longest() {
        // A needle that is a prefix of another: the longer wins where both start; the shorter alone elsewhere.
        let s = Scrub::from_needles([b"abcd".as_slice(), b"abcdefgh".as_slice()]);
        assert_eq!(
            s.text("xx abcdefgh yy abcd zz abcdefg"),
            "xx *** yy *** zz ***efg"
        );
        // Leftmost beats longer: the match that starts first is taken, even when a longer one starts inside it.
        let s = Scrub::from_needles([b"abcdef".as_slice(), b"cdefghijkl".as_slice()]);
        assert_eq!(s.text("abcdefghijkl"), "***ghijkl");
        assert_eq!(s.text("zcdefghijkl"), "z***");
        // Overlapping needles: the first is masked, the overlap is consumed, the rest of the second stays.
        let s = Scrub::from_needles([b"1234abcd".as_slice(), b"abcd5678".as_slice()]);
        assert_eq!(s.text("1234abcd5678"), "***5678");
        assert_eq!(s.text("1234abc abcd5678"), "1234abc ***");
        // Adjacent and repeated matches are masked each; matches are non-overlapping, left to right.
        let s = Scrub::from_needles([b"abcd".as_slice()]);
        assert_eq!(s.text("abcdabcd"), "******");
        assert_eq!(s.text("aabcdabcdd"), "a******d");
        // Empty, shorter-than-a-needle, whole-text and at either edge of the buffer.
        assert!(matches!(s.text(""), Cow::Borrowed("")));
        assert!(!s.holds(""));
        assert_eq!(s.text("abc"), "abc");
        assert_eq!(s.text("abcd"), "***");
        assert_eq!(s.text("abcd tail"), "*** tail");
        assert_eq!(s.text("head abcd"), "head ***");
        assert_eq!(s.text("head abc"), "head abc");
        assert!(s.holds("head abcd"));
        assert!(!s.holds("head abc"));
        // A needle that ends inside a char is widened to the char's end; one that starts inside a char, to its start.
        let s = Scrub::from_needles([b"abcd\xC3".as_slice(), b"\xA9wxyz".as_slice()]);
        assert_eq!(s.text("xabcd\u{e9}y"), "x***y");
        assert_eq!(s.text("q\u{e9}wxyz!"), "q***!");
        // Many needles sharing their first bytes: each is found, the longest at each start.
        let values: Vec<String> = (0..64).map(|i| format!("same-prefix-{i:03}")).collect();
        let s = Scrub::from_needles(values.iter().map(|v| v.as_bytes()));
        let text = values.join(" ");
        assert_eq!(s.text(&text), vec!["***"; 64].join(" "));
        let s = Scrub::from_needles([
            b"same".as_slice(),
            b"same-prefix".as_slice(),
            b"same-p".as_slice(),
        ]);
        assert_eq!(s.text("same-prefix-9 same-pr same-"), "***-9 ***r ***-");
    }

    /// The matcher against a naive leftmost-longest reference over random needles and texts on a small alphabet
    /// (many shared prefixes and overlaps). Deterministic: a fixed xorshift seed.
    #[test]
    fn c_scrub_matcher_equals_a_naive_leftmost_longest_reference() {
        fn reference(needles: &[Vec<u8>], text: &str) -> String {
            let hay = text.as_bytes();
            let mut out = String::new();
            let (mut copied, mut at) = (0, 0);
            while at < hay.len() {
                let longest = needles
                    .iter()
                    .filter(|n| hay[at..].starts_with(n))
                    .map(Vec::len)
                    .max();
                match longest {
                    Some(len) => {
                        let end = ceil_boundary(text, at + len);
                        if end > copied {
                            let start = floor_boundary(text, at).max(copied);
                            out.push_str(&text[copied..start]);
                            out.push_str(MASK);
                            copied = end;
                        }
                        at += len;
                    }
                    None => at += 1,
                }
            }
            out.push_str(&text[copied..]);
            out
        }
        let mut seed = 0x9E37_79B9_7F4A_7C15_u64;
        let mut next = move |bound: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % bound as u64) as usize
        };
        const ALPHABET: [char; 4] = ['a', 'b', '\u{e9}', 'c'];
        for _ in 0..400 {
            let count = 1 + next(12);
            let needles: Vec<Vec<u8>> = (0..count)
                .map(|_| {
                    let len = 1 + next(8);
                    let word: String = (0..len).map(|_| ALPHABET[next(4)]).collect();
                    word.into_bytes()
                })
                .filter(|n| n.len() >= MIN_NEEDLE)
                .collect();
            if needles.is_empty() {
                continue;
            }
            let s = Scrub::from_needles(needles.iter().map(Vec::as_slice));
            for _ in 0..8 {
                let len = next(40);
                let text: String = (0..len).map(|_| ALPHABET[next(4)]).collect();
                let want = reference(&needles, &text);
                assert_eq!(s.text(&text), want, "needles {needles:?} text {text:?}");
                assert_eq!(
                    s.holds(&text),
                    want != text,
                    "needles {needles:?} text {text:?}"
                );
            }
        }
    }

    std::thread_local! {
        /// Needle candidates `Index::find` compared against the text on this thread (the test build only).
        static COMPARES: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    }

    pub(super) fn compared() {
        COMPARES.with(|c| c.set(c.get() + 1));
    }

    /// The candidates one `holds` scan of `text` compares, on this thread.
    fn compares_of(s: &Scrub, text: &str) -> usize {
        COMPARES.with(|c| c.set(0));
        let _ = s.holds(text);
        COMPARES.with(core::cell::Cell::get)
    }

    /// 1A c1: the matcher's work per text offset does not grow with the number of secrets that share a prefix.
    /// `count` keys `sk-proj-<n>-<tail>` (each registered whole, so ~7 needles apiece: raw, base64 ×4, percent,
    /// hex, which share their first bytes across keys) and texts that repeat the shared prefix (the worst
    /// window for a first-bytes index), at 8 and at 1,024 keys: the compares stay ≤ 4 per text byte at either,
    /// and every key is still found.
    #[test]
    fn c_scrub_matcher_work_is_bounded_under_many_shared_prefix_secrets() {
        let key = |n: usize, tail: usize| {
            let filler: String = (0..tail)
                .map(|i| char::from(b'A' + ((n * 7 + i * 13) % 26) as u8))
                .collect();
            format!("sk-proj-{n:04}-{filler}")
        };
        for tail in [40, 12] {
            for count in [8, 1_024] {
                let s = Scrub::new();
                for n in 0..count {
                    s.register(n as u32, &[key(n, tail).as_bytes()]);
                }
                for text in [
                    "sk-proj-".repeat(128),
                    format!("{}{}", "sk-proj-00".repeat(100), "sk-proj-"),
                    "c2stcHJvai".repeat(100),
                    "736b2d70726f6a2d".repeat(64),
                ] {
                    let compares = compares_of(&s, &text);
                    assert!(
                        compares <= 4 * text.len(),
                        "{count} keys (tail {tail}): {compares} compares over {} bytes",
                        text.len()
                    );
                    assert!(!s.holds(&text));
                }
                let last = key(count - 1, tail);
                let text = format!("{} {last} end", "sk-proj-".repeat(16));
                assert_eq!(s.text(&text), format!("{} *** end", "sk-proj-".repeat(16)));
            }
        }
    }

    std::thread_local! {
        static READER: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
    }
    static READER_FREES: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

    /// `Drop for Snap` in the test build: counts a snapshot freed on a thread marked as a reader.
    pub(super) fn snap_dropped() {
        if READER.with(core::cell::Cell::get) {
            READER_FREES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
    }

    #[test]
    fn c_scrub_retire_frees_snapshots_only_on_writer_threads() {
        use core::sync::atomic::{AtomicBool, Ordering};
        let s = Arc::new(Scrub::new());
        for slot in 0..64 {
            s.register(slot, &[format!("binding-{slot:03}-value").as_bytes()]);
        }
        let stop = Arc::new(AtomicBool::new(false));
        let readers: Vec<_> = (0..16)
            .map(|_| {
                let (s, stop) = (Arc::clone(&s), Arc::clone(&stop));
                std::thread::spawn(move || {
                    READER.with(|r| r.set(true));
                    let mut misses = 0_usize;
                    while !stop.load(Ordering::Relaxed) {
                        misses += usize::from(fail_text(&s, "bad binding-007-value") != "bad ***");
                        misses += usize::from(s.text("x binding-063-value") != "x ***");
                    }
                    misses
                })
            })
            .collect();
        let writer = {
            let s = Arc::clone(&s);
            std::thread::spawn(move || {
                for round in 0..2_000 {
                    s.register(1_000, &[format!("rotating-{round:05}").as_bytes()]);
                }
            })
        };
        while !writer.is_finished() {
            s.reclaim();
            std::thread::yield_now();
        }
        writer.join().expect("writer");
        stop.store(true, Ordering::Relaxed);
        for reader in readers {
            assert_eq!(reader.join().expect("reader"), 0);
        }
        s.reclaim();
        s.reclaim();
        assert!(s.lock().retired.is_empty());
        assert_eq!(READER_FREES.load(Ordering::Relaxed), 0);
    }
}
