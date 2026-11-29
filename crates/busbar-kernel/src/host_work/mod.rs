// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};

use busbar_contract::crypto::Sha256;
use busbar_contract::ids::RecordSchemaId;
use busbar_contract::kinds::RecordBytes;
use busbar_contract::services::codes::{MAX_WORK_RECORD, WORK_LIVE, WORK_SETTLED};

mod status;

pub const WORK_SCHEMA: RecordSchemaId = RecordSchemaId::new("kernel-work");

/// The stable reason a unit admitted on a delegated `bbd_` token is refused recoverable work, on
/// the host's `work.open` and on a plane's WORK_OPEN alike. A recovery binding names the
/// principal's key id, which for a delegate is the root's, and recovery restores that id's stored
/// row: the recovered work would run with the root's scopes (A2-DERIVED-UNITS may lift this).
pub const DELEGATED_OPENS_NO_WORK: &str =
    "no recoverable work is opened: a delegated credential opens no recoverable work";

/// The longest lifetime a plane may state for a run's work (RUN-ONCE D): 30 days, in seconds. A
/// run's lifetime is a provider fact the plane states at work open; no operator setting moves it.
pub const MAX_RUN_LIFETIME_S: u32 = busbar_plugin_sdk::plane::RUN_LIFETIME_MAX_S;

/// A plane-stated run lifetime core accepts: above zero and at most [`MAX_RUN_LIFETIME_S`].
#[must_use]
pub fn run_lifetime_ok(lifetime_s: u32) -> bool {
    lifetime_s > 0 && lifetime_s <= MAX_RUN_LIFETIME_S
}

/// The wall-clock instant (ms) a run opened at `opened_ms` with `lifetime_s` reaches its ceiling.
#[must_use]
pub fn run_ceiling_ms(opened_ms: u64, lifetime_s: u32) -> u64 {
    opened_ms.saturating_add(u64::from(lifetime_s).saturating_mul(1_000))
}

/// THE CLOSE MARGIN (IX-C REVIEW 15:30 CHANGE 6): a run is closed with its usage unread 10 minutes
/// after its ceiling, never at it. The ceiling is the opener's wall clock plus the lifetime and is
/// judged by the scanner's wall clock; the margin keeps clock skew or a forward step from closing
/// a run early and dropping its real final. Fixed, documented, no operator setting.
pub const RUN_CLOSE_MARGIN_MS: u64 = 10 * 60 * 1_000;

/// The wall-clock instant (ms) a run opened at `opened_ms` with `lifetime_s` is CLOSED at: its
/// ceiling plus [`RUN_CLOSE_MARGIN_MS`].
#[must_use]
pub fn run_close_ms(opened_ms: u64, lifetime_s: u32) -> u64 {
    run_ceiling_ms(opened_ms, lifetime_s).saturating_add(RUN_CLOSE_MARGIN_MS)
}

pub type Reference = [u8; 16];

pub type Owner = [u8; 32];

/// The bounds of one instance's work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkBounds {
    /// The most live handles one instance holds; the next open is refused. For RUNS (RUN-ONCE B)
    /// the bound is fleet-wide: each node counts its own live runs plus the other nodes' live
    /// runs its tick last read, so the fleet may exceed it by at most the runs the other nodes
    /// open within one tick interval (nodes x opens in one interval; longer only while the read
    /// fails, and a failed read never admits more than the last count allowed).
    pub max_live: usize,
    /// How long a settled handle is retained, in milliseconds.
    pub retain_ms: u64,
}

impl Default for WorkBounds {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl WorkBounds {
    pub const DEFAULT: Self = Self {
        max_live: 4096,
        retain_ms: 300_000,
    };

    const MILLIS_PER_SECOND: u64 = 1_000;

    pub fn of_section(
        section: &str,
        value: &busbar_contract::yaml::Value,
        fallback: Self,
    ) -> Result<Self, String> {
        use busbar_contract::section::{RESERVED_WORK_KEY, WORK_MAX_LIVE_KEY, WORK_RETAIN_S_KEY};
        use busbar_contract::yaml::ValueExt as _;
        let Some(work) = value.get(RESERVED_WORK_KEY) else {
            return Ok(fallback);
        };
        let at = format!("`{section}.{RESERVED_WORK_KEY}`");
        let map = work.as_mapping().ok_or_else(|| {
            format!(
                "{at}: the reserved work bounds must be a map of \
                 `{WORK_MAX_LIVE_KEY}` and `{WORK_RETAIN_S_KEY}`"
            )
        })?;
        let mut bounds = fallback;
        for (key, v) in map {
            match key.as_str() {
                Some(WORK_MAX_LIVE_KEY) => {
                    bounds.max_live = v
                        .as_u64()
                        .filter(|n| *n > 0)
                        .and_then(|n| usize::try_from(n).ok())
                        .ok_or_else(|| {
                            format!("{at}.{WORK_MAX_LIVE_KEY}: must be a whole number above zero")
                        })?;
                }
                Some(WORK_RETAIN_S_KEY) => {
                    bounds.retain_ms = v
                        .as_u64()
                        .and_then(|s| s.checked_mul(Self::MILLIS_PER_SECOND))
                        .ok_or_else(|| {
                            format!("{at}.{WORK_RETAIN_S_KEY}: must be a whole number of seconds")
                        })?;
                }
                _ => {
                    let named = key.as_str().unwrap_or("?");
                    return Err(format!(
                        "{at}: `{named}` is not a work bound \
                         (`{WORK_MAX_LIVE_KEY}`, `{WORK_RETAIN_S_KEY}`)"
                    ));
                }
            }
        }
        Ok(bounds)
    }
}

#[must_use]
pub fn owner_of(principal: Option<&str>) -> Owner {
    let mut ctx = Sha256::new();
    ctx.update(b"busbar work owner\0");
    match principal {
        Some(id) => {
            ctx.update(&[1]);
            ctx.update(id.as_bytes());
        }
        None => ctx.update(&[0]),
    }
    let mut owner = Owner::default();
    owner.copy_from_slice(&ctx.finish());
    owner
}

#[must_use]
pub fn reference_text(r: &Reference) -> String {
    hex::encode(r)
}

// A work reference text (32 lowercase hex digits) as its 16 bytes: the ONE parser; busbar-ports owns it (a plane's
// RUN_USAGE run is read through it at decode, J1a, and busbar-ports is below the kernel).
pub use busbar_ports::codec::plane::parse_work_reference as parse_reference;

/// One handle, as the book and its row hold it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Work {
    /// The instance it belongs to.
    pub instance: Arc<str>,
    /// Its reference.
    pub reference: Reference,
    /// Its kind: a word fixed in the program when the host opens the handle itself, a shared name
    /// when a caller states it or a row is read back.
    pub kind: busbar_contract::kept::Text,
    /// Its owner.
    pub owner: Owner,
    /// Live (`true`) or settled.
    pub live: bool,
    /// When it was opened, ms on the wall clock.
    pub opened_ms: u64,
    /// When it was settled; `0` while live.
    pub settled_ms: u64,
    /// Its record.
    pub record: Vec<u8>,
    /// The unit it was last resumed by.
    pub bound: Option<u64>,
    /// The unit that opened it, in this process; `None` for a handle read from the store (no
    /// unit outlives the process that admitted it). Not part of the row.
    pub opened_by: Option<u64>,
    /// Host-captured original identity for explicitly opted-in recovery.
    pub recovery: Option<RecoveryBinding>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryBinding {
    pub principal: String,
    pub generation: String,
    pub created_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
}

impl Work {
    #[must_use]
    pub fn state(&self) -> u8 {
        if self.live {
            WORK_LIVE
        } else {
            WORK_SETTLED
        }
    }

    #[must_use]
    pub fn row(&self) -> Option<RecordBytes> {
        self.encode(None)
    }

    /// The row of a RUN's live work (RUN-ONCE D): the recovery-bound row with the plane-stated
    /// lifetime kept between its record and its binding. `None` for a settled or unbound handle or
    /// a lifetime outside [`run_lifetime_ok`].
    #[must_use]
    pub fn run_row(&self, lifetime_s: u32) -> Option<RecordBytes> {
        if !run_lifetime_ok(lifetime_s) || !self.live || self.recovery.is_none() {
            return None;
        }
        self.encode(Some(lifetime_s))
    }

    /// The row of a SETTLED run (design point 9, ruling 15:30): the settled work keeps its run
    /// marker and lifetime (version `SETTLED_RUN_ROW_VERSION`), so another caller's GET misses
    /// by scope (404) after the settle too. `None` for a live or recovery-bound handle or a
    /// lifetime outside [`run_lifetime_ok`].
    #[must_use]
    pub fn settled_run_row(&self, lifetime_s: u32) -> Option<RecordBytes> {
        if !run_lifetime_ok(lifetime_s) || self.live || self.recovery.is_some() {
            return None;
        }
        self.encode(Some(lifetime_s))
    }

    fn encode(&self, lifetime_s: Option<u32>) -> Option<RecordBytes> {
        let kind = self.kind.as_bytes();
        if kind.len() > usize::from(u8::MAX) || self.record.len() > MAX_WORK_RECORD {
            return None;
        }
        let mut b = Vec::with_capacity(57 + kind.len() + self.record.len());
        b.push(match (lifetime_s, &self.recovery) {
            (Some(_), Some(_)) => RUN_ROW_VERSION,
            (Some(_), None) => SETTLED_RUN_ROW_VERSION,
            (None, Some(_)) => 2,
            (None, None) => ROW_VERSION,
        });
        b.push(self.state());
        b.extend_from_slice(&self.opened_ms.to_be_bytes());
        b.extend_from_slice(&self.settled_ms.to_be_bytes());
        b.extend_from_slice(&self.owner);
        b.push(u8::try_from(kind.len()).ok()?);
        b.extend_from_slice(kind);
        b.extend_from_slice(&u16::try_from(self.record.len()).ok()?.to_be_bytes());
        b.extend_from_slice(&self.record);
        if let Some(lifetime_s) = lifetime_s {
            b.extend_from_slice(&lifetime_s.to_be_bytes());
        }
        if let Some(binding) = &self.recovery {
            b.extend_from_slice(&busbar_contract::json::to_vec(binding).ok()?);
        }
        RecordBytes::new(b).ok()
    }

    #[must_use]
    pub fn read(instance: &Arc<str>, reference: Reference, row: &[u8]) -> Option<Self> {
        Self::read_run(instance, reference, row).map(|(work, _)| work)
    }

    /// [`Self::read`], with the run lifetime of a run row (`None` for any other row). A run row is
    /// live, recovery-bound, and states a lifetime within [`run_lifetime_ok`], or reads as nothing.
    #[must_use]
    pub fn read_run(
        instance: &Arc<str>,
        reference: Reference,
        row: &[u8],
    ) -> Option<(Self, Option<u32>)> {
        let (&version, rest) = row.split_first()?;
        if version != ROW_VERSION
            && version != 2
            && version != RUN_ROW_VERSION
            && version != SETTLED_RUN_ROW_VERSION
        {
            return None;
        }
        let (&state, rest) = rest.split_first()?;
        let live = match state {
            WORK_LIVE => true,
            WORK_SETTLED => false,
            _ => return None,
        };
        let u64_at =
            |b: &[u8]| -> Option<u64> { Some(u64::from_be_bytes(b.get(..8)?.try_into().ok()?)) };
        let opened_ms = u64_at(rest)?;
        let settled_ms = u64_at(rest.get(8..)?)?;
        let owner: Owner = rest.get(16..48)?.try_into().ok()?;
        let rest = rest.get(48..)?;
        let (&kind_len, rest) = rest.split_first()?;
        let kind = std::str::from_utf8(rest.get(..usize::from(kind_len))?).ok()?;
        let rest = rest.get(usize::from(kind_len)..)?;
        let len = usize::from(u16::from_be_bytes(rest.get(..2)?.try_into().ok()?));
        let bytes = rest.get(2..)?;
        let record = bytes.get(..len)?;
        let (lifetime_s, tail) = if version == RUN_ROW_VERSION || version == SETTLED_RUN_ROW_VERSION
        {
            let lifetime_s = u32::from_be_bytes(bytes.get(len..len + 4)?.try_into().ok()?);
            // A run row is live; a settled run row is settled (and bound to no recovery).
            if live != (version == RUN_ROW_VERSION) || !run_lifetime_ok(lifetime_s) {
                return None;
            }
            (Some(lifetime_s), bytes.get(len + 4..)?)
        } else {
            (None, bytes.get(len..)?)
        };
        let recovery = if version == ROW_VERSION || version == SETTLED_RUN_ROW_VERSION {
            if !tail.is_empty() {
                return None;
            }
            None
        } else {
            let binding: RecoveryBinding = busbar_contract::json::parse(tail).ok()?;
            if binding.principal.is_empty()
                || binding.generation.is_empty()
                || owner_of(Some(&binding.principal)) != owner
                || busbar_contract::host_records::poll_target(record)
                    .ok()??
                    .is_empty()
            {
                return None;
            }
            Some(binding)
        };
        Some((
            Work {
                instance: Arc::clone(instance),
                reference,
                kind: busbar_contract::kept::Text::from(Arc::<str>::from(kind)),
                owner,
                live,
                opened_ms,
                settled_ms,
                record: record.to_vec(),
                bound: None,
                opened_by: None,
                recovery,
            },
            lifetime_s,
        ))
    }
}

const ROW_VERSION: u8 = 1;

/// A run row (RUN-ONCE D): a version-2 row with the plane-stated lifetime (u32 seconds, big
/// endian) between its record and its recovery binding. With 1, 2 and 4 a layout TAG of one row
/// namespace, every one written and read by 1.6.0, not a successor version (FORMATS,
/// VERSIONS-ARE-155-PLUS-ONE): the numbers stay.
const RUN_ROW_VERSION: u8 = 3;

/// A SETTLED run row (design point 9): a version-1 row (no recovery binding) with the run
/// lifetime after its record, so the settled work stays a run (another caller misses by scope).
const SETTLED_RUN_ROW_VERSION: u8 = 4;

#[derive(Debug, Default)]
struct Book {
    next: u64,
    handles: HashMap<u64, Work>,
    by_ref: HashMap<(Arc<str>, Reference), u64>,
    loaded: HashSet<Arc<str>>,
    expired: HashMap<Arc<str>, HashSet<Reference>>,
    /// Store crossings in flight: a legacy settlement, or a native open whose reference
    /// has yet to publish. Both retain their live capacity charge.
    in_flight: HashSet<u64>,
    /// RUN-ONCE B: the live RUN rows of each instance this book does not count itself (other
    /// nodes', or an earlier process's), as the tick's last complete read found them.
    peer_runs: HashMap<Arc<str>, usize>,
    /// The instances whose live runs a complete read has counted at least once: no run of an
    /// instance is written before it (IX-C REVIEW 15:30 CHANGE 5).
    counted: HashSet<Arc<str>>,
}

impl Book {
    /// The live runs this process may still hold for `instance`: `max_live` less the peers' runs
    /// the tick last saw.
    fn run_room(&self, instance: &str, max_live: usize) -> usize {
        max_live.saturating_sub(self.peer_runs.get(instance).copied().unwrap_or(0))
    }

    fn at_bound(&self, instance: &str, max_live: usize) -> bool {
        self.handles
            .values()
            .filter(|w| w.live && w.opened_by.is_some() && w.instance.as_ref() == instance)
            .take(max_live)
            .count()
            == max_live
    }

    fn insert(&mut self, work: Work) -> u64 {
        let key = (Arc::clone(&work.instance), work.reference);
        if let Some(h) = self.by_ref.get(&key) {
            return *h;
        }
        self.next += 1;
        let h = self.next;
        self.by_ref.insert(key, h);
        self.handles.insert(h, work);
        h
    }

    fn remove(&mut self, handle: u64) -> Option<Work> {
        let w = self.handles.remove(&handle)?;
        self.by_ref.remove(&(Arc::clone(&w.instance), w.reference));
        self.in_flight.remove(&handle);
        Some(w)
    }
}

pub mod refusal {

    pub const AT_BOUND: &str = "the instance holds its bound of live work handles";

    pub const NOT_A_HANDLE: &str = "not a work handle of the caller";

    pub const SETTLED: &str = "the work handle is already settled";

    pub const TOO_LONG: &str = "the work record is longer than MAX_WORK_RECORD";

    pub const NO_UNIT: &str = "the crossing serves no unit in flight";
}

/// THE KERNEL'S WORK BOOK: every live handle and every settled one still retained, by handle and by
/// (instance, reference). The store is the durable copy; this is the index over it.
#[derive(Debug, Default)]
pub struct WorkBook {
    inner: Mutex<Book>,
}

/// The local charge for a native open while its caller is waiting for the Store.
pub(crate) struct NativeOpening<'a> {
    book: &'a WorkBook,
    handle: u64,
    published: bool,
}

impl NativeOpening<'_> {
    pub(crate) fn publish(mut self) {
        self.book.lock().in_flight.remove(&self.handle);
        self.published = true;
    }
}

impl Drop for NativeOpening<'_> {
    fn drop(&mut self) {
        if !self.published {
            self.book.unreserve(self.handle);
        }
    }
}

impl WorkBook {
    fn lock(&self) -> MutexGuard<'_, Book> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[must_use]
    pub fn loaded(&self, instance: &str) -> bool {
        self.lock().loaded.contains(instance)
    }

    pub(crate) async fn load_native(
        &self,
        rows: &crate::persistence::scoped::ScopedStore,
        instance: &Arc<str>,
    ) -> Result<(), crate::persistence::scoped::Error> {
        self.load_rows(rows, instance, true).await
    }

    pub(crate) async fn load_native_terminal(
        &self,
        rows: &crate::persistence::scoped::ScopedStore,
        instance: &Arc<str>,
    ) -> Result<(), crate::persistence::scoped::Error> {
        self.load_rows(rows, instance, false).await
    }

    async fn load_rows(
        &self,
        rows: &crate::persistence::scoped::ScopedStore,
        instance: &Arc<str>,
        include_live: bool,
    ) -> Result<(), crate::persistence::scoped::Error> {
        if self.loaded(instance) {
            return Ok(());
        }
        let mut cursor = None;
        let mut found = Vec::new();
        loop {
            let page = rows
                .page(WORK_SCHEMA.as_str(), &[], cursor.as_ref())
                .await?;
            for (key, row) in page.rows {
                if let Ok(reference) = Reference::try_from(key.as_slice()) {
                    if let Some(work) =
                        Work::read(instance, reference, row.expose(&crate::seal::lend()))
                    {
                        if include_live || !work.live {
                            found.push(work);
                        }
                    }
                }
            }
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        let mut book = self.lock();
        if !book.loaded.contains(instance) {
            for work in found {
                book.insert(work);
            }
            book.loaded.insert(Arc::clone(instance));
        }
        Ok(())
    }

    pub fn sweep(&self, instance: &str, now_ms: u64, retain_ms: u64) -> Vec<Reference> {
        let mut book = self.lock();
        let gone: Vec<u64> = book
            .handles
            .iter()
            .filter(|(_, w)| {
                *w.instance == *instance
                    && !w.live
                    && w.settled_ms.saturating_add(retain_ms) <= now_ms
            })
            .map(|(h, _)| *h)
            .collect();
        for handle in gone {
            if let Some(work) = book.remove(handle) {
                book.expired
                    .entry(work.instance)
                    .or_default()
                    .insert(work.reference);
            }
        }
        book.expired
            .get(instance)
            .into_iter()
            .flatten()
            .copied()
            .collect()
    }

    pub(crate) fn deleted_expired(&self, instance: &str, reference: &Reference) {
        let mut book = self.lock();
        if let Some(refs) = book.expired.get_mut(instance) {
            refs.remove(reference);
            if refs.is_empty() {
                book.expired.remove(instance);
            }
        }
    }

    #[must_use]
    pub fn reserve(&self, work: Work, max_live: usize) -> Option<u64> {
        self.reserve_inner(work, max_live, false)
    }

    pub(crate) fn reserve_open(&self, work: Work, max_live: usize) -> Option<NativeOpening<'_>> {
        let handle = self.reserve_inner(work, max_live, true)?;
        Some(NativeOpening {
            book: self,
            handle,
            published: false,
        })
    }

    /// A run's open (RUN-ONCE B): the live charge is taken on the request, the row is written by
    /// the tick. The handle stays in flight until [`Self::publish_open`].
    /// The bound counts this process's live runs plus the peers' runs the tick last saw
    /// ([`Self::observe_peer_runs`]).
    pub(crate) fn reserve_run(&self, work: Work, max_live: usize) -> Option<u64> {
        let mut book = self.lock();
        let room = book.run_room(&work.instance, max_live);
        if book.at_bound(&work.instance, room) {
            return None;
        }
        let handle = book.insert(work);
        book.in_flight.insert(handle);
        Some(handle)
    }

    /// [`Self::reserve_run`]'s room for `instance`: `max_live` less the peers' live runs.
    pub(crate) fn run_room(&self, instance: &str, max_live: usize) -> usize {
        self.lock().run_room(instance, max_live)
    }

    /// RUN-ONCE B: the tick's complete read found `live` live run rows of `instance` that this
    /// book does not count itself. Only a complete read sets it; a failed one keeps the last.
    pub(crate) fn observe_peer_runs(&self, instance: &Arc<str>, live: usize) {
        let mut book = self.lock();
        book.peer_runs.insert(Arc::clone(instance), live);
        book.counted.insert(Arc::clone(instance));
    }

    /// Whether a complete read has counted `instance`'s live runs at least once.
    pub(crate) fn peers_counted(&self, instance: &str) -> bool {
        self.lock().counted.contains(instance)
    }

    /// The live runs this book counts against `instance`'s bound (its own, in flight included).
    pub(crate) fn live_runs(&self, instance: &str) -> usize {
        self.lock()
            .handles
            .values()
            .filter(|w| w.live && w.opened_by.is_some() && w.instance.as_ref() == instance)
            .count()
    }

    /// Whether this book counts `reference` against `instance`'s live bound itself.
    pub(crate) fn counts_live(&self, instance: &Arc<str>, reference: Reference) -> bool {
        let book = self.lock();
        book.by_ref
            .get(&(Arc::clone(instance), reference))
            .and_then(|h| book.handles.get(h))
            .is_some_and(|w| w.live && w.opened_by.is_some())
    }

    /// The row of an open reserved with [`Self::reserve_run`] is durable.
    pub(crate) fn publish_open(&self, handle: u64) {
        self.lock().in_flight.remove(&handle);
    }

    fn reserve_inner(&self, work: Work, max_live: usize, opening: bool) -> Option<u64> {
        let mut book = self.lock();
        if book.at_bound(&work.instance, max_live) {
            return None;
        }
        let handle = book.insert(work);
        if opening {
            book.in_flight.insert(handle);
        }
        Some(handle)
    }

    /// These published opens charge this generation's quota. Only a saturated
    /// open needs to re-observe whether a peer settled or swept one of them.
    pub(crate) fn published_at_bound(
        &self,
        instance: &str,
        max_live: usize,
    ) -> Vec<(Reference, Owner)> {
        let book = self.lock();
        if !book.at_bound(instance, max_live) {
            return Vec::new();
        }
        book.handles
            .iter()
            .filter_map(|(handle, w)| {
                (w.live
                    && w.opened_by.is_some()
                    && w.instance.as_ref() == instance
                    && !book.in_flight.contains(handle))
                .then_some((w.reference, w.owner))
            })
            .collect()
    }

    /// Terminal rows are indexed for retention. Imported live rows consume no
    /// generation-local state. An absent observation cannot cancel an unpublished open.
    pub(crate) fn observe_row(
        &self,
        instance: &Arc<str>,
        reference: Reference,
        row: Option<&Work>,
    ) {
        let mut book = self.lock();
        let handle = book.by_ref.get(&(Arc::clone(instance), reference)).copied();
        if handle.is_some_and(|h| book.in_flight.contains(&h)) {
            return;
        }
        match (handle, row) {
            (Some(h), None) => {
                book.remove(h);
            }
            (Some(h), Some(work)) if !work.live => {
                if let Some(old) = book.handles.get_mut(&h) {
                    if old.owner == work.owner {
                        *old = work.clone();
                    }
                }
            }
            (None, Some(work)) if !work.live => {
                book.insert(work.clone());
            }
            _ => {}
        }
    }

    pub fn unreserve(&self, handle: u64) {
        self.lock().remove(handle);
    }

    #[must_use]
    pub fn by_reference(&self, instance: &str, reference: &Reference) -> Option<(u64, Work)> {
        let book = self.lock();
        let h = *book.by_ref.get(&(Arc::from(instance), *reference))?;
        book.handles.get(&h).map(|w| (h, w.clone()))
    }

    pub fn adopt(&self, work: Work) -> u64 {
        self.lock().insert(work)
    }

    #[must_use]
    pub fn get(&self, instance: &str, handle: u64) -> Option<Work> {
        self.lock()
            .handles
            .get(&handle)
            .filter(|w| *w.instance == *instance)
            .cloned()
    }

    pub fn settle(
        &self,
        instance: &str,
        handle: u64,
        owner: Option<&Owner>,
        in_flight: &dyn Fn(u64) -> bool,
        record: Vec<u8>,
        now_ms: u64,
    ) -> Result<Work, &'static str> {
        let mut book = self.lock();
        let settling = book.in_flight.contains(&handle);
        let w = book
            .handles
            .get_mut(&handle)
            .filter(|w| *w.instance == *instance)
            .ok_or(refusal::NOT_A_HANDLE)?;
        let unit_runs = w.opened_by.into_iter().chain(w.bound).any(in_flight);
        if unit_runs && owner != Some(&w.owner) {
            return Err(refusal::NOT_A_HANDLE);
        }
        if !w.live || settling {
            return Err(refusal::SETTLED);
        }
        let mut settled = w.clone();
        settled.live = false;
        settled.settled_ms = now_ms;
        settled.record = record;
        settled.recovery = None;
        book.in_flight.insert(handle);
        Ok(settled)
    }

    pub fn commit_settle(&self, handle: u64, settled: Work) {
        let mut book = self.lock();
        if !book.in_flight.remove(&handle) {
            return;
        }
        if let Some(w) = book.handles.get_mut(&handle) {
            w.live = settled.live;
            w.settled_ms = settled.settled_ms;
            w.record = settled.record;
        }
    }

    pub fn cancel_settle(&self, handle: u64) {
        self.lock().in_flight.remove(&handle);
    }

    pub fn bind(
        &self,
        instance: &str,
        handle: u64,
        owner: &Owner,
        unit: u64,
    ) -> Result<Work, &'static str> {
        let mut book = self.lock();
        let w = book
            .handles
            .get_mut(&handle)
            .filter(|w| *w.instance == *instance && w.owner == *owner)
            .ok_or(refusal::NOT_A_HANDLE)?;
        w.bound = Some(unit);
        Ok(w.clone())
    }

    pub fn found(&self, handle: u64, unit: u64, in_flight: &dyn Fn(u64) -> bool) {
        if let Some(w) = self.lock().handles.get_mut(&handle) {
            if w.live && !w.bound.is_some_and(in_flight) {
                w.bound = Some(unit);
            }
        }
    }

    #[must_use]
    pub fn held(&self) -> usize {
        self.lock().handles.len()
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/host_work_tests.rs"]
mod tests;
