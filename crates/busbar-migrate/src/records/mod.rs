// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! CORE'S RECORDS STEP (MIGRATE-ON-BOOT §3 4a, §6, §6a, §A6): the boot's one-time conversion of the
//! 1.5.5 logical rows a store's data step left under IMPORT (R0, `persistence::cells`) into native
//! records, and the record-format chain ([`evolve`]).
//!
//! The crate reaches the store only through [`RecordStore`]: four calls (scan, read, commit,
//! register) that the gateway's seam implements over the opened store under the boot's owner
//! authority, with the kernel's own candidate encoders. It links no loader, no store driver and no
//! kernel. Every page is one commit: exact predicates on every IMPORT row it consumes and on
//! SUMMARY, an absent predicate on every native record it writes, so a page applies exactly once, a
//! crash resumes where IMPORT still has rows, and a stale or concurrent owner loses on the
//! predicates.
//!
//! Cold code: a stamped boot whose IMPORT is empty and whose manifest is current enters none of it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use busbar_contract::persistence::cells::{self, table, Cell, IMPORT_NS};
use busbar_contract::persistence::NamespaceId;
use busbar_contract::records::{CredentialMeta, CredentialSecret, VirtualKey};
use busbar_contract::secure::SecureVec;

pub mod attempts;
mod convert;
pub mod evolve;
mod legacy_rows;
pub mod self_keys;
pub mod units;

pub use convert::{scale6, MAX_WHOLE_UNITS};
pub use evolve::{
    evolve, has_step, initial_cursor, published, Manifest, Publication, CURSOR_KEY, RECORD_FORMAT,
};
use legacy_rows::{Fold, Read, ReadKey, Totals};
use units::LegacyColumns;

/// The most rows one page (one commit) carries.
pub const PAGE: u32 = 4096;

/// A generic legacy row (`busbar_plugin_abi::kinds::store::store::R0_ROW`): key = this tag, the TEXT table id, then the
/// row's key cells; value = the table id, then the row's cells in its head's order.
pub const ROW: u8 = 8;

/// A legacy table's head (`busbar_plugin_abi::kinds::store::store::R0_HEAD`): key = this tag and the TEXT table id;
/// value = the table id, the role (the 1.5.5 R0 tag its records held), the key-cell count, then one
/// reference name per value cell. Heads are not counted in SUMMARY.
pub const HEAD: u8 = 9;

/// The SUMMARY row's key.
pub const SUMMARY_KEY: &[u8] = &[table::SUMMARY];

/// The key prefix of an upgrade attempt under IMPORT ([`attempts`]); [`run`] skips them.
pub const ATTEMPT_PREFIX: &[u8] = b"attempt/";

/// A store call that did not answer (no secret in the text).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreFail(pub String);

/// How a commit ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Committed {
    /// Every predicate held; every effect applied, atomically.
    Applied,
    /// A predicate failed (a row changed, a native record exists, another owner moved first);
    /// nothing applied.
    Conflict,
    /// The store fenced this writer: another owner advanced the dataset epoch. Nothing applied,
    /// and nothing this writer sends will.
    Fenced,
    /// The store refused this commit, which had no earlier uncertain send: nothing applied, and a
    /// smaller candidate may pass (#319 r4 §7.2).
    Refused,
}

impl Committed {
    /// The refusal for an outcome that applied nothing and is not a predicate conflict.
    pub(crate) fn unapplied(self, what: &str) -> Refusal {
        match self {
            Self::Fenced => Refusal::Verify(format!(
                "{what} was fenced: another busbar owns this store now; nothing was written"
            )),
            _ => Refusal::Store(format!("the store refused {what}; nothing was written")),
        }
    }
}

/// One commit, built by the records step and executed by the seam.
#[derive(Debug, Default)]
pub struct Candidate {
    /// `(namespace, key, value)` that must hold exactly these bytes (PREDICATE_EXACT).
    pub exact: Vec<(NamespaceId, Vec<u8>, SecureVec)>,
    /// `(namespace, key)` that must be absent (PREDICATE_ABSENT), besides every native record.
    pub absent: Vec<(NamespaceId, Vec<u8>)>,
    /// Records put as given (SUMMARY rewritten, a cursor, a manifest).
    pub put: Vec<(NamespaceId, Vec<u8>, SecureVec)>,
    /// Records deleted.
    pub delete: Vec<(NamespaceId, Vec<u8>)>,
    /// Native records, each written at its own address, which must be absent: the seam encodes
    /// them with the kernel's current encoders.
    pub records: Vec<Native>,
    /// Audit records, committed with the effects.
    pub audit: Vec<Audit>,
}

/// One page of a scan: its rows in key order and the store's own continuation. A page may hold
/// fewer rows than asked (a byte or item bound) and still not be the namespace's end: only an
/// absent [`Page::next`] says no row follows (#319 r4 §7.3).
#[derive(Debug, Default)]
pub struct Page {
    /// The rows, in key order.
    pub rows: Vec<(Vec<u8>, SecureVec)>,
    /// `Some(key)`: more rows may follow; the next page starts after `key`, the last row's key.
    /// `None`: no row of the namespace follows this page.
    pub next: Option<Vec<u8>>,
}

/// THE STORE, as the records step reaches it.
pub trait RecordStore {
    /// Up to `limit` rows of `ns` whose keys sort after `after` (`None`: from the first; `Some`
    /// may name the empty key), in key order, with the store's continuation.
    ///
    /// # Errors
    /// The store's failure.
    fn scan(&self, ns: NamespaceId, after: Option<&[u8]>, limit: u32) -> Result<Page, StoreFail>;
    /// The record at `(ns, key)`, `None` when absent.
    ///
    /// # Errors
    /// The store's failure.
    fn read(&self, ns: NamespaceId, key: &[u8]) -> Result<Option<SecureVec>, StoreFail>;
    /// Apply `c` atomically, or nothing.
    ///
    /// # Errors
    /// The store's failure (the outcome is then unknown; the next boot resumes).
    fn commit(&self, c: Candidate) -> Result<Committed, StoreFail>;
    /// Prove this boot's writer authority still holds (the records step's pages commit under
    /// it). It fences nobody: an ordinary registration keeps the dataset epoch.
    ///
    /// # Errors
    /// The store's failure, or an authority no longer admitted.
    fn register(&self) -> Result<(), StoreFail>;
}

/// The counters of one R0 row: request counts whole, token counts in scale 6 (whole units ×
/// 10^6), as the native ledger and its usage units keep them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Units {
    /// Requests (whole).
    pub requests: u64,
    /// Billable requests (whole).
    pub billable_requests: u64,
    /// Input tokens.
    pub tokens_input: u64,
    /// Output tokens.
    pub tokens_output: u64,
    /// Cache-read tokens.
    pub tokens_cache_read: u64,
    /// Cache-write tokens.
    pub tokens_cache_write: u64,
}

/// One 1.5.5 usage read key, converted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageCell {
    /// The bucket.
    pub bucket: String,
    /// The window's start (Unix seconds).
    pub window_start: i64,
    /// The cell had no head row; its head reads as zero.
    pub headless: bool,
    /// The head: requests and billable requests (token fields 0).
    pub head: Units,
    /// Per lane (1.5.5's priced name), in the store's order.
    pub lanes: Vec<(String, Units)>,
    /// Per lane, in the same order: its counts by the plane's declared classes (scale 6), read from a
    /// legacy row by name; empty for an entry read from the 1.5.5 fixed layout (its counts are in [`Units`]).
    pub classes: Vec<Vec<(String, u64)>>,
}

/// One 1.5.5 metering row, converted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metering {
    /// The billing bucket.
    pub bucket: String,
    /// The key charged.
    pub key_id: String,
    /// The provider.
    pub provider: String,
    /// The lane (1.5.5's priced name).
    pub lane: String,
    /// The key's group when it was used.
    pub key_group_at_use: String,
    /// The pricing version.
    pub pricing_version: String,
    /// The counters.
    pub units: Units,
    /// The counts by the plane's declared classes (scale 6), read from a legacy row by name; empty for a row
    /// read from the 1.5.5 fixed layout (its counts are in [`Units`]).
    pub classes: Vec<(String, u64)>,
}

/// One 1.5.5 audit row, byte-exact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRow {
    /// Its sequence number.
    pub seq: i64,
    /// Its time.
    pub ts: i64,
    /// The action.
    pub action: String,
    /// The resource.
    pub resource: String,
    /// The outcome.
    pub outcome: String,
    /// The principal.
    pub principal: String,
    /// The previous row's hash.
    pub prev_hash: String,
    /// This row's hash.
    pub hash: String,
}

/// A native record the records step writes.
#[derive(Debug, Clone, PartialEq)]
pub enum Native {
    /// A key (live or tombstoned), self-serve keys converted ([`self_keys`]).
    Key(VirtualKey),
    /// A credential, its recoverable secret sealed under the boot's at-rest key.
    Credential(CredentialSecret),
    /// The store revision.
    Revision(u64),
    /// A denied subject.
    Deny {
        /// The subject.
        sub: String,
        /// Why.
        reason: String,
        /// When.
        created_at: u64,
    },
    /// A usage cell.
    Usage(UsageCell),
    /// A metering row.
    Metering(Metering),
    /// A 1.5.5 audit row, as a history record of its own.
    Audit(AuditRow),
}

/// What the records step did, audited and returned.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// The store's physical format before its data step.
    pub physical_from: i64,
    /// The store's physical format after it.
    pub physical_to: i64,
    /// Rows converted, per R0 table tag 1-7 (index 0 unused).
    pub rows: [u64; 8],
    /// Usage cells that had no head row.
    pub headless_cells: u64,
    /// Rows 1.5.5's own read skips, counted by the store.
    pub ignored: u64,
    /// 1.5.5 audit rows whose `prev_hash` does not name the previous row's hash (kept as is).
    pub audit_breaks: u64,
    /// Self-serve-looking keys that could not be verified and keep their 1.5.5 shape.
    pub self_keys_unverified: u64,
    /// The store's digest of its 1.5.5 source.
    pub digest: Vec<u8>,
    /// Legacy rows (`R0_ROW`) converted through their heads.
    pub legacy_rows: u64,
}

/// An audit record the records step writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Audit {
    /// An unstamped boot's records were migrated (its config's MIGRATION_COMPLETED comes at 5C).
    RecordsMigrated(Report),
    /// A stamped boot's records were migrated: the upgrade is complete.
    MigrationCompleted(Report),
    /// The record format moved `from` → `to`, `rows` rows converted.
    RecordsEvolved {
        /// The format before.
        from: u32,
        /// The format after.
        to: u32,
        /// Rows converted.
        rows: u64,
    },
    /// An upgrade attempt settled ([`attempts`]).
    Attempt(attempts::Settled),
}

/// Why the records step refused. Every text starts with its word; on every refusal before the
/// first page, core has written nothing native and IMPORT is untouched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The counts do not close, or a page lost its predicates.
    Verify(String),
    /// A 1.5.5 counter does not fit what 1.6.0 stores.
    Bounds(String),
    /// The config must change first (an at-rest key).
    Config(String),
    /// A row 1.5.5's own read could not have returned.
    Unknown(String),
    /// A newer busbar wrote or began migrating these records.
    Newer(String),
    /// A record format no step reads.
    Unsupported(String),
    /// The store failed.
    Store(String),
}

impl Refusal {
    /// The precise word the text starts with.
    #[must_use]
    pub fn word(&self) -> &'static str {
        match self {
            Self::Verify(_) => "VERIFY",
            Self::Bounds(_) => "BOUNDS",
            Self::Config(_) => "CONFIG",
            Self::Unknown(_) => "UNKNOWN",
            Self::Newer(_) => "NEWER",
            Self::Unsupported(_) => "UNSUPPORTED",
            Self::Store(_) => "STORE",
        }
    }

    fn text(&self) -> &str {
        match self {
            Self::Verify(t)
            | Self::Bounds(t)
            | Self::Config(t)
            | Self::Unknown(t)
            | Self::Newer(t)
            | Self::Unsupported(t)
            | Self::Store(t) => t,
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.word(), self.text())
    }
}

impl std::error::Error for Refusal {}

impl From<StoreFail> for Refusal {
    fn from(fail: StoreFail) -> Self {
        Self::Store(fail.0)
    }
}

/// Seal one recoverable secret under the boot's at-rest key (`AtRestKeys::seal`): the envelope.
pub type Seal<'a> = &'a dyn Fn(&CredentialMeta, &[u8]) -> Result<String, String>;

/// A self-serve key id from its subject and epoch (`derive_self_subject` over the signing key).
pub type SelfId<'a> = &'a dyn Fn(&str, u64) -> String;

/// What [`run`] is given.
#[derive(Clone, Copy)]
pub struct Inputs<'a> {
    /// The boot's at-rest key, `None` when no key is configured.
    pub seal: Option<Seal<'a>>,
    /// The self-serve key id derivation, `None` when no signing key is configured.
    pub self_id: Option<SelfId<'a>>,
    /// The identity provider every verified self-serve binding is stamped with
    /// (`VirtualKey::idp_provider`): the one provider the 1.5.5 configuration could mint self keys
    /// through ([`self_keys::sole_self_key_provider`]). `None` when it named none or several: the
    /// binding then names no provider, and the first token exchange of its subject adopts it
    /// (audited `self_serve.adopt`, BUSBAR-4072).
    pub self_provider: Option<&'a str>,
    /// The stored scope kind of a 1.5.5 grant (1.5.5 judged one kind): the scope kind the plane that
    /// declares the 1.5.5 names checks a grant under (`busbar_migrate::LegacyReach::kind`), handed in
    /// by the boot. `None` when no installed plane declares them: a 1.5.5 KEY row then refuses CONFIG,
    /// as its grant would name a kind no plane owns.
    pub grant_kind: Option<&'a str>,
    /// Whether config.yaml is stamped: the final commit then carries MIGRATION_COMPLETED, else
    /// RECORDS_MIGRATED.
    pub stamped: bool,
}

/// How the conversion resolves a 1.5.5 self-serve key: its id derivation and the provider a
/// verified binding is stamped with ([`Inputs::self_provider`]).
#[derive(Clone, Copy)]
pub struct SelfKeys<'a> {
    /// The self-serve key id derivation.
    pub id: SelfId<'a>,
    /// The provider stamped on a verified binding, `None` for none.
    pub provider: Option<&'a str>,
}

impl<'a> Inputs<'a> {
    /// The self-serve key resolution these inputs give, `None` when no signing key is configured.
    pub(crate) fn self_keys(&self) -> Option<SelfKeys<'a>> {
        self.self_id.map(|id| SelfKeys {
            id,
            provider: self.self_provider,
        })
    }
}

/// The CONFIG refusal when plain rows reach the records step and no at-rest key is configured
/// (the backstop: a stamped, records-pending boot whose key was removed, or a store that skipped
/// its gate).
#[must_use]
pub fn already_migrated_text(n: u64) -> String {
    format!(
        "1.5.5 stored {n} recoverable credentials in the clear; 1.6.0 stores them only sealed. \
         The store is already migrated by its plugin and IMPORT is untouched: restore \
         `auth.signing_key` (the key 1.6.0 derives the at-rest key from) and boot again, or roll back the store (docs/migration-1.6)"
    )
}

/// The R0 SUMMARY row, decoded. A store writes its per-tag counts for tags 1..=`last`: 1..=7 (the
/// 1.5.5 fixed layout) or 1..=8 (with legacy rows, [`ROW`]); the row is written back in its own
/// layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Summary {
    pub(crate) physical_from: i64,
    pub(crate) physical_to: i64,
    /// The last tag the row counts.
    pub(crate) last: u8,
    /// Per tag 1..=last (index 0 unused): `(source_rows, emitted, consumed folds, consumed rows)`.
    pub(crate) tags: [[u64; 4]; 9],
    pub(crate) headless_cells: u64,
    pub(crate) ignored: u64,
    pub(crate) digest: Vec<u8>,
}

/// The cells of a SUMMARY row counting tags 1..=`last`: without and with the consumed-rows tail.
fn summary_cells(last: usize) -> [usize; 2] {
    let base = 2 + 3 * last + 3;
    [base, base + last]
}

impl Summary {
    pub(crate) fn decode(value: &[u8]) -> Result<Self, Refusal> {
        let bad = || Refusal::Unknown("the IMPORT SUMMARY row is malformed".to_owned());
        let cells = cells::decode(value).map_err(|_| bad())?;
        let last = [usize::from(ROW), usize::from(table::LAST)]
            .into_iter()
            .find(|last| summary_cells(*last).contains(&cells.len()))
            .ok_or_else(bad)?;
        let base_cells = summary_cells(last)[0];
        let count = |i: usize| match cells.get(i) {
            None => Ok(0),
            Some(Cell::Int(v)) => u64::try_from(*v).map_err(|_| bad()),
            Some(_) => Err(bad()),
        };
        let mut tags = [[0u64; 4]; 9];
        for (tag, slot) in tags.iter_mut().enumerate().take(last + 1).skip(1) {
            let at = 2 + 3 * (tag - 1);
            *slot = [
                count(at)?,
                count(at + 1)?,
                count(at + 2)?,
                count(base_cells + tag - 1)?,
            ];
        }
        let base = 2 + 3 * last;
        let digest = match cells.get(base + 2) {
            Some(Cell::Blob(bytes)) => bytes.to_vec(),
            _ => return Err(bad()),
        };
        let version = |i: usize| match cells.get(i) {
            Some(Cell::Int(v)) => Ok(*v),
            _ => Err(bad()),
        };
        Ok(Self {
            physical_from: version(0)?,
            physical_to: version(1)?,
            last: u8::try_from(last).map_err(|_| bad())?,
            tags,
            headless_cells: count(base)?,
            ignored: count(base + 1)?,
            digest,
        })
    }

    pub(crate) fn encode(&self) -> SecureVec {
        let int = |v: u64| Cell::Int(i64::try_from(v).unwrap_or(i64::MAX));
        let last = usize::from(self.last);
        let mut out = vec![Cell::Int(self.physical_from), Cell::Int(self.physical_to)];
        for tag in 1..=last {
            out.extend([
                int(self.tags[tag][0]),
                int(self.tags[tag][1]),
                int(self.tags[tag][2]),
            ]);
        }
        out.extend([
            int(self.headless_cells),
            int(self.ignored),
            Cell::Blob(&self.digest),
        ]);
        for tag in 1..=last {
            out.push(int(self.tags[tag][3]));
        }
        SecureVec::from(cells::value(&out))
    }
}

/// What the read-only pass over IMPORT found.
struct Survey {
    summary: Option<(Summary, SecureVec)>,
    /// Every legacy table's head, by table id, and its stored bytes (consumed at the end).
    heads: BTreeMap<String, legacy_rows::Head>,
    head_rows: Vec<(Vec<u8>, SecureVec)>,
    /// The IMPORT keys of every usage read key's legacy rows, wherever they sort: one page consumes
    /// them all and writes the key's one record.
    read_keys: BTreeMap<ReadKey, Vec<Vec<u8>>>,
    /// Usage read keys of legacy rows that had no head row.
    legacy_headless: u64,
    /// The money the legacy rows hold, before any fold.
    legacy_totals: Totals,
    /// Per tag (index 0..=8): folds and rows still under IMPORT.
    remaining: [[u64; 2]; 9],
    plain: u64,
    /// AUDIT rows whose `prev_hash` is not the hash of the row before them (seq - 1).
    audit_breaks: u64,
}

/// The IMPORT rows of one table tag 1-7 or a legacy row; SUMMARY, heads and attempts are not.
fn is_row(key: &[u8]) -> bool {
    matches!(cells::tag_of(key), Some(t) if (1..=table::LAST).contains(&t) || t == ROW)
        && !key.starts_with(ATTEMPT_PREFIX)
}

/// A legacy table's head row.
fn is_head(key: &[u8]) -> bool {
    cells::tag_of(key) == Some(HEAD) && !key.starts_with(ATTEMPT_PREFIX)
}

/// Where the scan after `page` starts: `None` at the namespace's explicit end. A continuation must
/// be the page's last row key, so a page that names one always progresses.
///
/// # Errors
/// VERIFY for an empty page that is not the end, or a continuation that is not its last row.
pub(crate) fn continuation(page: &Page) -> Result<Option<Vec<u8>>, Refusal> {
    match (&page.next, page.rows.last()) {
        (None, _) => Ok(None),
        (Some(next), Some((last, _))) if next == last => Ok(Some(next.clone())),
        (Some(_), _) => Err(Refusal::Verify(
            "the store answered a scan page that does not progress (its continuation is not its \
             last row)"
                .to_owned(),
        )),
    }
}

/// Every row of IMPORT, page by page, through `each`.
fn scan_all(
    store: &dyn RecordStore,
    mut each: impl FnMut(&[u8], &SecureVec) -> Result<(), Refusal>,
) -> Result<(), Refusal> {
    let mut after: Option<Vec<u8>> = None;
    loop {
        let page = store.scan(IMPORT_NS, after.as_deref(), PAGE)?;
        for (key, value) in &page.rows {
            each(key, value)?;
        }
        after = match continuation(&page)? {
            Some(next) => Some(next),
            None => return Ok(()),
        };
    }
}

/// The VERIFY refusal when the legacy rows' totals and the records they fold into differ.
fn totals_differ(when: &str) -> Refusal {
    Refusal::Verify(format!(
        "the legacy rows' request and usage totals differ from the records they become {when}; \
         nothing more was written"
    ))
}

/// The closure pre-check (§A6): read-only passes over IMPORT, before any core write, on the first
/// run and on every resume. The heads are read first (they sort after the rows they name); then
/// every row is converted (without sealing) so a value 1.5.5 could not have returned, a counter
/// 1.6.0 cannot store, or a legacy column nothing names refuses here and not mid-way. Legacy usage
/// rows are folded per read key here too ([`Fold`]), so a fold's refusal also comes before any
/// write, and the rows' totals are asserted equal to the folded records' totals.
fn pass(
    store: &dyn RecordStore,
    legacy: Option<&LegacyColumns<'_>>,
    grant_kind: Option<&str>,
) -> Result<Survey, Refusal> {
    let mut found = Survey {
        summary: None,
        heads: BTreeMap::new(),
        head_rows: Vec::new(),
        read_keys: BTreeMap::new(),
        legacy_headless: 0,
        legacy_totals: Totals::default(),
        remaining: [[0; 2]; 9],
        plain: 0,
        audit_breaks: 0,
    };
    let mut folds: BTreeMap<ReadKey, Fold> = BTreeMap::new();
    let mut folded = Totals::default();
    scan_all(store, |key, value| {
        if is_head(key) {
            let (id, head) = legacy_rows::head(key, value)?;
            if found.heads.insert(id.clone(), head).is_some() {
                return Err(Refusal::Bounds(format!(
                    "legacy table `{id}` has two heads; nothing imported"
                )));
            }
            found.head_rows.push((key.to_vec(), value.clone()));
        }
        Ok(())
    })?;
    let mut chain: BTreeMap<i64, (String, String)> = BTreeMap::new();
    let heads = std::mem::take(&mut found.heads);
    scan_all(store, |key, value| {
        if key == SUMMARY_KEY {
            found.summary = Some((Summary::decode(value)?, value.clone()));
        } else if cells::tag_of(key) == Some(ROW) && is_row(key) {
            let read = legacy_rows::read(key, value, &heads, legacy, None)?;
            found.legacy_totals.add_read(&read)?;
            found.remaining[usize::from(ROW)][0] += 1;
            found.remaining[usize::from(ROW)][1] += 1;
            match read {
                Read::Usage(part) => {
                    let at = part.read_key();
                    folds
                        .entry(at.clone())
                        .or_insert_with(|| Fold::new(&at))
                        .add(part)?;
                    found.read_keys.entry(at).or_default().push(key.to_vec());
                }
                Read::Record { native, .. } => folded.add_native(&native)?,
            }
        } else if is_row(key) {
            let row = convert::row(key, value, None, None, grant_kind)?;
            let tag = usize::from(cells::tag_of(key).unwrap_or(0));
            found.remaining[tag][0] += row.fold;
            found.remaining[tag][1] += 1;
            found.plain += u64::from(row.plain);
            if let Native::Audit(audit) = row.native {
                chain.insert(audit.seq, (audit.prev_hash, audit.hash));
            }
        }
        Ok(())
    })?;
    found.heads = heads;
    for fold in folds.into_values() {
        found.legacy_headless += u64::from(fold.headless());
        folded.add_native(&Native::Usage(fold.cell()))?;
    }
    if folded != found.legacy_totals {
        return Err(totals_differ("before any write"));
    }
    found.audit_breaks = chain
        .iter()
        .filter(|(seq, (prev, _))| {
            seq.checked_sub(1)
                .and_then(|before| chain.get(&before))
                .is_some_and(|(_, hash)| hash != prev)
        })
        .count() as u64;
    Ok(found)
}

/// EVERY 1.5.5 COUNT COLUMN THAT HOLDS A COUNT HAS ITS CLASS (BREAKING-RELEASE, money): a read-only
/// pass over IMPORT, made by the converting seam before anything is written. Each usage and metering
/// row of the 1.5.5 fixed layout carries its counts in the four fixed columns ([`units::columns`]),
/// and each count lands under the class the admitted plane's map (`legacy`, its `D_LEGACY_CLASS`)
/// names for its column. A column holding a count that the map names no class for (or with no map
/// at all) refuses CONFIG naming every such column: a count is never carried under a class core
/// picked and never dropped. A map naming every column passes without a scan.
///
/// # Errors
/// CONFIG naming the columns; UNKNOWN for a row 1.5.5 could not have returned; STORE.
pub fn require_column_classes(
    store: &dyn RecordStore,
    legacy: Option<&LegacyColumns<'_>>,
) -> Result<(), Refusal> {
    let named = |column: &str| {
        legacy.is_some_and(|map| map.columns.iter().any(|(from, _)| *from == column))
    };
    if units::columns(&Units::default())
        .into_iter()
        .all(|(column, _)| named(column))
    {
        return Ok(());
    }
    let mut unnamed: Vec<&'static str> = Vec::new();
    let mut note = |counts: &Units| {
        for (column, count) in units::columns(counts) {
            if count != 0 && !named(column) && !unnamed.contains(&column) {
                unnamed.push(column);
            }
        }
    };
    scan_all(store, |key, value| {
        // Only a usage or metering row carries counts; a key row (whose grant needs the declared scope
        // kind) is not read here.
        if key == SUMMARY_KEY
            || matches!(cells::tag_of(key), Some(ROW | table::KEY))
            || !is_row(key)
        {
            return Ok(());
        }
        match convert::row(key, value, None, None, None)?.native {
            Native::Metering(row) => note(&row.units),
            Native::Usage(cell) => cell.lanes.iter().for_each(|(_, lane)| note(lane)),
            _ => {}
        }
        Ok(())
    })?;
    if unnamed.is_empty() {
        return Ok(());
    }
    let columns = unnamed
        .iter()
        .map(|column| format!("`{column}`"))
        .collect::<Vec<_>>()
        .join(", ");
    Err(Refusal::Config(match legacy {
        Some(map) => format!(
            "the 1.5.5 ledger holds counts in {columns}, and the admitted plane `{}` declares no \
             class for them (`D_LEGACY_CLASS`), so they cannot move and are never dropped or \
             guessed; nothing was written",
            map.term
        ),
        None => format!(
            "the 1.5.5 ledger holds counts in {columns}, and no admitted plane declares a class for \
             them (`D_LEGACY_CLASS`): the plane that served the 1.5.5 lanes is not admitted to this \
             binary, so these counts cannot move and are never dropped or guessed. Admit that plane \
             (a build that links it, or its signed image in the plugins directory under a current \
             `plugins:` block), then boot again; nothing was written"
        ),
    }))
}

/// THE RECORDS STEP (§3 4a, §6) for a store whose records are all in the 1.5.5 fixed layout:
/// [`run_with`] with no plane map.
///
/// # Errors
/// As [`run_with`].
#[cold]
#[inline(never)]
pub fn run(store: &dyn RecordStore, inputs: &Inputs<'_>) -> Result<Option<Report>, Refusal> {
    run_with(store, inputs, None)
}

/// THE RECORDS STEP (§3 4a, §6). `Ok(None)` when IMPORT holds nothing to convert. Otherwise every
/// R0 row becomes its native record, page by page (a legacy row through its table's head, by name
/// and role, its plane counts by `legacy`, the plane's `D_LEGACY_CLASS` map), and the final commit
/// consumes SUMMARY and the heads and writes RECORDS_MIGRATED (unstamped) or MIGRATION_COMPLETED
/// (stamped).
///
/// # Errors
/// VERIFY when the counts do not close (before any core write) or a page loses its predicates;
/// BOUNDS for a counter 1.6.0 cannot store or a legacy row its head does not describe; UNKNOWN for
/// a row 1.5.5 could not have returned or a legacy column nothing names; CONFIG when plain
/// credentials reach the step and no at-rest key is configured, or legacy usage rows arrive and
/// `legacy` is `None`; STORE for a store fault.
#[cold]
#[inline(never)]
pub fn run_with(
    store: &dyn RecordStore,
    inputs: &Inputs<'_>,
    legacy: Option<&LegacyColumns<'_>>,
) -> Result<Option<Report>, Refusal> {
    run_renamed(store, inputs, legacy, &[])
}

/// [`run_with`] on the converting boot, with the groups the planes' answers renamed
/// (`(1.5.5 name, written name)`, `busbar_migrate::Applied::renamed`): each key's group grant is
/// rewritten by [`self_keys::rename_group_grants`] as it is written, so it reaches exactly the groups
/// it reached in 1.5.5.
///
/// # Errors
/// As [`run_with`].
#[cold]
#[inline(never)]
pub fn run_renamed(
    store: &dyn RecordStore,
    inputs: &Inputs<'_>,
    legacy: Option<&LegacyColumns<'_>>,
    renamed: &[(String, String)],
) -> Result<Option<Report>, Refusal> {
    let regrant = |native: &mut Native| {
        if let (Native::Key(key), Some(grant_kind)) = (native, inputs.grant_kind) {
            self_keys::rename_group_grants(key, grant_kind, renamed);
        }
    };
    let found = pass(store, legacy, inputs.grant_kind)?;
    let rows: u64 = found.remaining.iter().map(|r| r[1]).sum();
    let Some((mut summary, mut held)) = found.summary else {
        if rows == 0 && found.head_rows.is_empty() {
            return Ok(None);
        }
        return Err(Refusal::Verify(format!(
            "IMPORT holds {rows} 1.5.5 rows and no SUMMARY row; nothing was written"
        )));
    };
    if found.remaining[usize::from(ROW)][1] > 0 && summary.last < ROW {
        return Err(Refusal::Verify(
            "IMPORT holds legacy rows and its SUMMARY row does not count them; nothing was \
             written"
                .to_owned(),
        ));
    }
    for tag in 1..=usize::from(summary.last) {
        let [source, emitted, folds, consumed] = summary.tags[tag];
        let [left_folds, left_rows] = found.remaining[tag];
        if folds.checked_add(left_folds) != Some(source)
            || consumed.checked_add(left_rows) != Some(emitted)
        {
            return Err(Refusal::Verify(format!(
                "R0 table {tag}: the store counted {source} source rows and wrote {emitted} \
                 IMPORT rows, but {folds} + {left_folds} were found ({consumed} + {left_rows} \
                 IMPORT rows); nothing native was written and IMPORT is untouched"
            )));
        }
    }
    if found.plain > 0 && inputs.seal.is_none() {
        return Err(Refusal::Config(already_migrated_text(found.plain)));
    }
    store.register()?;
    let mut report = Report {
        physical_from: summary.physical_from,
        physical_to: summary.physical_to,
        rows: std::array::from_fn(|tag| summary.tags[tag][3]),
        legacy_rows: summary.tags[usize::from(ROW)][3],
        headless_cells: summary
            .headless_cells
            .checked_add(found.legacy_headless)
            .ok_or_else(|| {
                Refusal::Verify("headless cell count exceeds the SUMMARY range".into())
            })?,
        ignored: summary.ignored,
        digest: summary.digest.clone(),
        audit_breaks: found.audit_breaks,
        ..Report::default()
    };
    // The money the legacy records written hold; equal to the rows' at the end (exact, integers).
    let mut written = Totals::default();
    loop {
        let page: Vec<(Vec<u8>, SecureVec)> = store
            .scan(IMPORT_NS, Some(SUMMARY_KEY), PAGE)?
            .rows
            .into_iter()
            .filter(|(key, _)| is_row(key))
            .collect();
        if page.is_empty() {
            break;
        }
        let mut c = Candidate::default();
        let mut next = summary.clone();
        // Legacy rows this page already consumed with an earlier row of their read key.
        let mut taken: BTreeSet<Vec<u8>> = BTreeSet::new();
        for (key, value) in &page {
            if cells::tag_of(key) != Some(ROW) {
                let mut row = convert::row(
                    key,
                    value,
                    inputs.seal,
                    inputs.self_keys(),
                    inputs.grant_kind,
                )?;
                regrant(&mut row.native);
                let tag = usize::from(cells::tag_of(key).unwrap_or(0));
                next.tags[tag][2] += row.fold;
                next.tags[tag][3] += 1;
                if let Some(count) = report.rows.get_mut(tag) {
                    *count += 1;
                }
                report.self_keys_unverified += u64::from(row.self_unverified);
                c.exact.push((IMPORT_NS, key.clone(), value.clone()));
                c.delete.push((IMPORT_NS, key.clone()));
                c.records.push(row.native);
                continue;
            }
            if taken.contains(key) {
                continue;
            }
            match legacy_rows::read(key, value, &found.heads, legacy, inputs.self_keys())? {
                Read::Record {
                    mut native,
                    self_unverified,
                } => {
                    regrant(&mut native);
                    report.self_keys_unverified += u64::from(self_unverified);
                    written.add_native(&native)?;
                    consume(&mut c, &mut next, key, value.clone());
                    report.legacy_rows += 1;
                    c.records.push(*native);
                }
                Read::Usage(part) => {
                    // Every row of the read key, wherever it sorts (this page, a later one, another
                    // table's rows): one commit consumes them all and writes the key's one record.
                    let at = part.read_key();
                    let rows = found.read_keys.get(&at).filter(|rows| rows.contains(key));
                    let Some(rows) = rows else {
                        return Err(Refusal::Verify(
                            "IMPORT changed since the pre-check: a legacy usage row it did not \
                             see; nothing of this page was written"
                                .to_owned(),
                        ));
                    };
                    let mut fold = Fold::new(&at);
                    for other in rows {
                        let held = if other == key {
                            value.clone()
                        } else {
                            store.read(IMPORT_NS, other)?.ok_or_else(|| {
                                Refusal::Verify(
                                    "IMPORT changed since the pre-check: a legacy usage row is \
                                     gone; nothing of this page was written"
                                        .to_owned(),
                                )
                            })?
                        };
                        match legacy_rows::read(other, &held, &found.heads, legacy, None)? {
                            Read::Usage(row) if row.read_key() == at => fold.add(row)?,
                            _ => {
                                return Err(Refusal::Verify(
                                    "IMPORT changed since the pre-check: a legacy usage row \
                                     moved; nothing of this page was written"
                                        .to_owned(),
                                ))
                            }
                        }
                        consume(&mut c, &mut next, other, held);
                        report.legacy_rows += 1;
                        taken.insert(other.clone());
                    }
                    // Commit the headless count with the rows it consumes so recovery
                    // adds only the unconverted folds on the next run.
                    next.headless_cells += u64::from(fold.headless());
                    let native = Native::Usage(fold.cell());
                    written.add_native(&native)?;
                    c.records.push(native);
                }
            }
        }
        c.exact
            .push((IMPORT_NS, SUMMARY_KEY.to_vec(), held.clone()));
        let encoded = next.encode();
        c.put
            .push((IMPORT_NS, SUMMARY_KEY.to_vec(), encoded.clone()));
        commit(store, c)?;
        summary = next;
        held = encoded;
    }
    for tag in 1..=usize::from(summary.last) {
        let [source, emitted, folds, consumed] = summary.tags[tag];
        if folds != source || consumed != emitted {
            return Err(Refusal::Verify(format!(
                "R0 table {tag}: {folds} of {source} source rows converted at the end"
            )));
        }
    }
    if written != found.legacy_totals {
        return Err(totals_differ("at the end"));
    }
    let mut c = Candidate::default();
    c.exact.push((IMPORT_NS, SUMMARY_KEY.to_vec(), held));
    c.delete.push((IMPORT_NS, SUMMARY_KEY.to_vec()));
    for (key, value) in found.head_rows {
        c.exact.push((IMPORT_NS, key.clone(), value));
        c.delete.push((IMPORT_NS, key));
    }
    c.audit.push(if inputs.stamped {
        Audit::MigrationCompleted(report.clone())
    } else {
        Audit::RecordsMigrated(report.clone())
    });
    commit(store, c)?;
    Ok(Some(report))
}

/// One legacy row consumed by a page: held exactly, deleted, counted under `R0_ROW` (a legacy row
/// folds to 1 source row).
fn consume(c: &mut Candidate, next: &mut Summary, key: &[u8], value: SecureVec) {
    next.tags[usize::from(ROW)][2] += 1;
    next.tags[usize::from(ROW)][3] += 1;
    c.exact.push((IMPORT_NS, key.to_vec(), value));
    c.delete.push((IMPORT_NS, key.to_vec()));
}

/// One commit; a lost predicate is VERIFY with nothing of the page written.
fn commit(store: &dyn RecordStore, c: Candidate) -> Result<(), Refusal> {
    match store.commit(c)? {
        Committed::Applied => Ok(()),
        Committed::Conflict => Err(Refusal::Verify(
            "a page of the records step lost its predicates: a native record already exists \
             where a 1.5.5 row lands, or another busbar moved first; nothing of the page was \
             written"
                .to_owned(),
        )),
        other => Err(other.unapplied("a page of the records step")),
    }
}

#[cfg(test)]
#[path = "../tests/records_tests.rs"]
mod tests;
