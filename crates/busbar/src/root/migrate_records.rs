// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Migrate-on-boot steps 4 and 5S/5C on the store side (MIGRATE-ON-BOOT r42 §3 4a, 4b and 5, §6):
//! the seam's `RecordStore` over the opened store, and its calls into `busbar_migrate::records`.
//!
//! [`Store`] delegates the three calls the records step makes (one page of a scan, one atomic
//! commit, the writer authority) to the store FST admission handed the boot, under the owner
//! authority it registered. Each native record the step writes is encoded here with the kernel's
//! own migration encoders and lands where it must be absent; the discovery index rows usage and
//! metering share are written once and matched exactly after that. Each audit record commits with
//! its effects, under [`AUDIT_NS`], and is logged.
//!
//! [`step4`] runs after admission and before step 5: a one-row IMPORT scan; when it holds rows,
//! the attempts are settled (4b) and the R0 rows become native records (4a), their recoverable
//! secrets sealed under the at-rest key the store bootstrap resolved and 1.5.5 self keys verified
//! against the signing key. A stamped boot over an empty IMPORT reads that one row and nothing
//! else.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use busbar_contract::persistence::cells::{self, Cell, IMPORT_NS};
use busbar_contract::persistence::{Address, NamespaceId};
use busbar_contract::records::{AuditRecord, LaneTokens, MeteringRow, UsageLedger};
use busbar_contract::secure::{SecureArray, SecureVec};
use busbar_kernel::persistence::facade::CoreStore;
use busbar_kernel::persistence::format_migration::MigrationOwner;
use busbar_kernel::persistence::import_target::r0::{Access, Commit, Outcome};
use busbar_kernel::persistence::import_target::records as encode;
use busbar_kernel::persistence::startup::FormatChain;
use busbar_migrate::records::{
    self, attempts, Audit, Candidate, Committed, Native, Page, RecordStore, Report, StoreFail,
};

/// Where the records step's audit records live: core's own namespace, beside IMPORT, never a
/// plugin's. Key `<WORD>/<16 random bytes, hex>`; value the cells `[word, line]`.
pub(crate) const AUDIT_NS: NamespaceId = NamespaceId(*b"busbar.migrate.a");

/// THE STORE, as the records step reaches it: blocking calls over the admitted store, made from
/// a blocking thread while the boot's runtime drives the store's I/O.
pub(crate) struct Store {
    access: Access,
    runtime: tokio::runtime::Handle,
    /// The admitted plane's map from the 1.5.5 count columns to its declared classes
    /// (`D_LEGACY_CLASS`), read once, when the first usage or metering record is encoded.
    legacy: std::sync::OnceLock<Option<crate::root::migrate::LegacyMap>>,
}

impl Store {
    pub(crate) fn new(core: Arc<CoreStore>, runtime: tokio::runtime::Handle) -> Self {
        Self::over(Access::new(core), runtime)
    }

    /// Over `access`: the admitted store's, or a record-format migration owner's.
    fn over(access: Access, runtime: tokio::runtime::Handle) -> Self {
        Self {
            access,
            runtime,
            legacy: std::sync::OnceLock::new(),
        }
    }

    /// The `(1.5.5 column, declared class)` pairs the records step converts the fixed count columns
    /// by: the same admitted plane map [`run_blocking_renamed`] hands the step, read once (empty
    /// when no admitted plane declares one: a stored count then refuses, [`column_counts`]).
    fn legacy_columns(&self) -> Result<Vec<(&str, &str)>, StoreFail> {
        if self.legacy.get().is_none() {
            let map = crate::root::migrate::admitted_legacy_map().map_err(StoreFail)?;
            let _ = self.legacy.set(map);
        }
        Ok(self
            .legacy
            .get()
            .and_then(Option::as_ref)
            .map(crate::root::migrate::LegacyMap::columns)
            .unwrap_or_default())
    }

    /// `c` as one native commit, `None` when it cannot hold (two records land at one address, or a
    /// shared index row already holds other bytes): the step's VERIFY, nothing written.
    fn native(&self, c: Candidate) -> Result<Option<(Commit, Vec<Audit>)>, StoreFail> {
        let mut commit = Commit::default();
        let mut seen: Vec<Address> = Vec::new();
        let mut claim = |address: &Address| {
            if seen.contains(address) {
                return false;
            }
            seen.push(address.clone());
            true
        };
        for (ns, key, value) in c.exact {
            let address = at(ns, key);
            if !claim(&address) {
                return Ok(None);
            }
            commit.expect.push((address, Some(value)));
        }
        for (ns, key) in c.absent {
            let address = at(ns, key);
            if !claim(&address) {
                return Ok(None);
            }
            commit.expect.push((address, None));
        }
        for (ns, key, value) in c.put {
            commit.put.push((at(ns, key), value));
        }
        for (ns, key) in c.delete {
            commit.delete.push(at(ns, key));
        }
        let mut shared: Vec<(Address, SecureVec)> = Vec::new();
        let legacy = if c.records.iter().any(is_shared) {
            self.legacy_columns()?
        } else {
            Vec::new()
        };
        for native in &c.records {
            let rows = rows_of(native, &legacy)?;
            for (index, (address, value)) in rows.into_iter().enumerate() {
                if index > 0 && is_shared(native) {
                    match shared.iter().find(|(held, _)| *held == address) {
                        Some((_, held)) if held.as_slice() == value.as_slice() => {}
                        Some(_) => return Ok(None),
                        None => shared.push((address, value)),
                    }
                    continue;
                }
                if !claim(&address) {
                    return Ok(None);
                }
                commit.expect.push((address.clone(), None));
                commit.put.push((address, value));
            }
        }
        for (address, value) in shared {
            if !claim(&address) {
                return Ok(None);
            }
            let stored = self
                .runtime
                .block_on(self.access.read(address.clone()))
                .map_err(StoreFail)?;
            match stored {
                None => {
                    commit.expect.push((address.clone(), None));
                    commit.put.push((address, value));
                }
                Some(stored) if stored.as_slice() == value.as_slice() => {
                    commit.expect.push((address, Some(stored)));
                }
                Some(_) => return Ok(None),
            }
        }
        for audit in &c.audit {
            let address = at(AUDIT_NS, audit_key(audit)?);
            if !claim(&address) {
                return Ok(None);
            }
            let (word, line) = audit_line(audit);
            commit.expect.push((address.clone(), None));
            commit.put.push((
                address,
                SecureVec::from(cells::value(&[Cell::Text(word), Cell::Text(&line)])),
            ));
        }
        Ok(Some((commit, c.audit)))
    }
}

impl RecordStore for Store {
    fn scan(&self, ns: NamespaceId, after: Option<&[u8]>, limit: u32) -> Result<Page, StoreFail> {
        let page = self
            .runtime
            .block_on(self.access.scan(ns, after, limit))
            .map_err(StoreFail)?;
        Ok(Page {
            rows: page.rows,
            next: page.next,
        })
    }

    fn read(&self, ns: NamespaceId, key: &[u8]) -> Result<Option<SecureVec>, StoreFail> {
        self.runtime
            .block_on(self.access.read(at(ns, key.to_vec())))
            .map_err(StoreFail)
    }

    fn commit(&self, c: Candidate) -> Result<Committed, StoreFail> {
        let Some((commit, audits)) = self.native(c)? else {
            return Ok(Committed::Conflict);
        };
        let outcome = self
            .runtime
            .block_on(self.access.commit(commit))
            .map_err(StoreFail)?;
        Ok(committed(outcome, &audits))
    }

    fn register(&self) -> Result<(), StoreFail> {
        self.access.register().map_err(StoreFail)
    }
}

/// A commit's outcome as the records step reads it; an applied commit's audit records are also
/// logged.
fn committed(outcome: Outcome, audits: &[Audit]) -> Committed {
    match outcome {
        Outcome::Applied => {
            for audit in audits {
                let (word, line) = audit_line(audit);
                tracing::info!(target: "busbar::migrate", "{word}: {line}");
            }
            Committed::Applied
        }
        Outcome::Conflict => Committed::Conflict,
        Outcome::Fenced => Committed::Fenced,
        Outcome::Refused => Committed::Refused,
    }
}

/// The record-format chain's store (#319 r4 §7, §9): the records step's [`Store`] over the
/// migration owner's access, and the owner's final publication.
struct OwnerStore<'a> {
    store: Store,
    owner: &'a MigrationOwner,
}

impl RecordStore for OwnerStore<'_> {
    fn scan(&self, ns: NamespaceId, after: Option<&[u8]>, limit: u32) -> Result<Page, StoreFail> {
        self.store.scan(ns, after, limit)
    }

    fn read(&self, ns: NamespaceId, key: &[u8]) -> Result<Option<SecureVec>, StoreFail> {
        self.store.read(ns, key)
    }

    fn commit(&self, c: Candidate) -> Result<Committed, StoreFail> {
        self.store.commit(c)
    }

    fn register(&self) -> Result<(), StoreFail> {
        self.store.register()
    }
}

impl OwnerStore<'_> {
    /// THE FINAL PUBLICATION: apply `c` (the last step's zero-payload completion: exact on the
    /// manifest and the cursor, the cursor deleted, its evidence) atomically with the manifest at
    /// `(format, 0)` under a fresh registrar and the dataset epoch advanced past this owner.
    ///
    /// # Errors
    /// The store's failure (the outcome is then unknown; the next boot reinspects).
    fn finalize(&self, c: Candidate, format: u32) -> Result<Committed, StoreFail> {
        let Some((commit, audits)) = self.store.native(c)? else {
            return Ok(Committed::Conflict);
        };
        let outcome = self
            .store
            .runtime
            .block_on(self.owner.finalize(commit, format))
            .map_err(StoreFail)?;
        Ok(committed(outcome, &audits))
    }
}

/// The record-format step, as the kernel's admission asks for it (#319 r4 §5).
pub(crate) struct Chain;

impl FormatChain for Chain {
    fn has_step(&self, from: u32) -> bool {
        records::has_step(from)
    }

    fn initial_cursor(&self, from: u32) -> Option<Vec<u8>> {
        records::initial_cursor(from)
    }
}

/// The record-format conversion over `owner`, on a blocking thread while the boot's runtime
/// drives the store (#319 r4 §7): `Ok(rows)` once its final publication applied.
///
/// # Errors
/// The chain's refusal, its word first; nothing serves and the tail stays nonzero.
pub(crate) async fn evolve(owner: Arc<MigrationOwner>) -> Result<u64, String> {
    let runtime = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        let store = OwnerStore {
            store: Store::over(owner.access(), runtime),
            owner: &owner,
        };
        let (ns, key) = MigrationOwner::manifest_at();
        let publication = records::evolve(
            &store,
            &records::Manifest {
                ns,
                key: &key,
                bytes: owner.manifest_bytes(),
                format: owner.format(),
                migrating_to: owner.migrating_to(),
            },
        )
        .map_err(|refusal| refusal.to_string())?
        .ok_or_else(|| "VERIFY: a migration owner holds a current manifest".to_owned())?;
        records::published(
            store.finalize(publication.candidate, publication.format),
            publication.rows,
        )
        .map_err(|refusal| refusal.to_string())
    })
    .await
    .map_err(|error| format!("the record-format step did not finish: {error}"))?
}

fn at(ns: NamespaceId, key: Vec<u8>) -> Address {
    Address {
        namespace: ns.0,
        key,
    }
}

/// Usage and metering records carry their discovery index row second; every source row of one
/// window shares it.
fn is_shared(native: &Native) -> bool {
    matches!(native, Native::Usage(_) | Native::Metering(_))
}

fn fail(what: &str, error: impl std::fmt::Debug) -> StoreFail {
    StoreFail(format!(
        "the kernel's encoder refused a converted 1.5.5 {what} ({error:?}); nothing of this page \
         was written"
    ))
}

fn secure_rows(
    rows: Vec<(Address, busbar_contract::Secret<Vec<u8>>)>,
) -> Vec<(Address, SecureVec)> {
    let seal = busbar_kernel::seal::lend();
    rows.into_iter()
        .map(|(address, value)| (address, SecureVec::from(value.expose(&seal).clone())))
        .collect()
}

/// The native rows of one converted record, the kernel's own encoders' bytes. `legacy`: the plane's
/// `(1.5.5 column, declared class)` map the fixed count columns convert by.
fn rows_of(
    native: &Native,
    legacy: &[(&str, &str)],
) -> Result<Vec<(Address, SecureVec)>, StoreFail> {
    let rows = match native {
        Native::Key(key) => encode::identity::migration_key(key).map_err(|e| fail("key", e))?,
        Native::Credential(credential) => {
            // A revoked credential keeps no envelope; 1.5.5's delete removed a tombstoned key's
            // credentials, so none reaches here with its owner tombstoned.
            let envelope = if credential.meta.revoked_at.is_some() {
                &[][..]
            } else {
                credential.secret.as_bytes()
            };
            encode::identity::migration_credential_rows(&credential.meta, envelope, false)
                .map_err(|e| fail("credential", e))?
        }
        Native::Revision(revision) => vec![encode::identity::migration_revision(*revision)
            .map_err(|e| fail("store revision", e))?],
        Native::Deny {
            sub,
            reason,
            created_at,
        } => vec![encode::identity::migration_denied(sub, reason, *created_at)
            .map_err(|e| fail("denied subject", e))?],
        Native::Usage(cell) => {
            let window = u64::try_from(cell.window_start)
                .map_err(|_| fail("usage cell", "a negative window start"))?;
            encode::ledger::migration_usage(&cell.bucket, window, &ledger_of(cell, legacy)?)
                .map_err(|e| fail("usage cell", e))?
        }
        Native::Metering(row) => {
            let bucket: u64 = row
                .bucket
                .parse()
                .map_err(|_| fail("metering row", "a bucket that is not a whole number"))?;
            encode::ledger::migration_metering(bucket, &metering_of(row, legacy)?)
                .map_err(|e| fail("metering row", e))?
        }
        Native::Audit(row) => {
            let record = AuditRecord {
                seq: u64::try_from(row.seq).map_err(|_| fail("audit row", "a negative seq"))?,
                ts: u64::try_from(row.ts).map_err(|_| fail("audit row", "a negative time"))?,
                action: row.action.clone(),
                resource: row.resource.clone(),
                outcome: row.outcome.clone(),
                principal: row.principal.clone(),
                prev_hash: row.prev_hash.clone(),
                hash: row.hash.clone(),
            };
            encode::history::migration_audit_rows(encode::AUDIT_OWNER, &record)
                .map_err(|e| fail("audit row", e))?
        }
    };
    Ok(secure_rows(rows))
}

/// One converted usage cell as the native ledger holds it.
///
/// # Errors
/// As [`column_counts`].
fn ledger_of(cell: &records::UsageCell, legacy: &[(&str, &str)]) -> Result<UsageLedger, StoreFail> {
    let mut lanes = Vec::with_capacity(cell.lanes.len());
    for ((member, units), classes) in cell
        .lanes
        .iter()
        .zip(cell.classes.iter().map(Some).chain(std::iter::repeat(None)))
    {
        lanes.push(LaneTokens {
            scale: busbar_contract::count::COUNT_SCALE,
            lane: member.clone(),
            usage_units: with_classes(column_counts(units, legacy)?, classes.map(Vec::as_slice)),
        });
    }
    Ok(UsageLedger {
        requests: cell.head.requests,
        billable_requests: cell.head.billable_requests,
        lanes,
    })
}

/// One converted metering row as the native ledger holds it: every count by class, in `usage_units`.
/// THE ONE-TIME CONVERSION of a 1.5.5 row's fixed count columns: each lands, exactly, under the class
/// the plane declared for its column ([`column_counts`]); a legacy row read by name already carries
/// its counts by declared class, and each is added exactly. No count stays in a fixed member.
///
/// # Errors
/// As [`column_counts`].
fn metering_of(row: &records::Metering, legacy: &[(&str, &str)]) -> Result<MeteringRow, StoreFail> {
    Ok(MeteringRow {
        pricing: None,
        scale: busbar_contract::count::COUNT_SCALE,
        key_id: row.key_id.clone(),
        lane: row.lane.clone(),
        provider: row.provider.clone(),
        requests: row.units.requests,
        billable_requests: row.units.billable_requests,
        key_group_at_use: row.key_group_at_use.clone(),
        pricing_version: row.pricing_version.clone(),
        priced_from_ms: 0,
        usage_units: with_classes(column_counts(&row.units, legacy)?, Some(&row.classes)),
    })
}

/// `counts` with every declared-class count of a legacy row read by name added, exactly; a zero
/// count is not kept.
fn with_classes(
    mut counts: std::collections::BTreeMap<String, i128>,
    classes: Option<&[(String, u64)]>,
) -> std::collections::BTreeMap<String, i128> {
    for (class, count) in classes.unwrap_or_default() {
        if *count != 0 {
            *counts.entry(class.clone()).or_default() += i128::from(*count);
        }
    }
    counts
}

/// The four 1.5.5 fixed count columns of one converted entry, already in scale 6, each under the class
/// the plane declared for the column (`legacy`, `D_LEGACY_CLASS`); two columns one class names add
/// exactly. A zero count is not kept. Core holds no class for a column: the seam's pre-check
/// (`records::require_column_classes`) refuses a store whose counts have none before anything is
/// written, and a count reaching here without one refuses the page (never dropped, never carried
/// under a class core picked).
///
/// # Errors
/// A column holding a count that `legacy` names no class for, naming every such column.
fn column_counts(
    units: &records::Units,
    legacy: &[(&str, &str)],
) -> Result<std::collections::BTreeMap<String, i128>, StoreFail> {
    let mut counts = std::collections::BTreeMap::new();
    let mut unnamed: Vec<&str> = Vec::new();
    for (column, count) in records::units::columns(units) {
        if count == 0 {
            continue;
        }
        match legacy.iter().find(|(declared, _)| *declared == column) {
            Some((_, class)) => {
                *counts.entry((*class).to_owned()).or_insert(0i128) += i128::from(count);
            }
            None => unnamed.push(column),
        }
    }
    if unnamed.is_empty() {
        return Ok(counts);
    }
    Err(StoreFail(format!(
        "CONFIG: the 1.5.5 count columns `{}` hold counts and no admitted plane declares a class \
         for them (`D_LEGACY_CLASS`); they are never dropped or guessed, and nothing of this page \
         was written",
        unnamed.join("`, `")
    )))
}

/// An audit record's word and its one line (no secret: counts, digests and nonces only).
pub(crate) fn audit_line(audit: &Audit) -> (&'static str, String) {
    match audit {
        Audit::RecordsMigrated(report) => ("RECORDS_MIGRATED", report_line(report)),
        Audit::MigrationCompleted(report) => ("MIGRATION_COMPLETED", report_line(report)),
        Audit::RecordsEvolved { from, to, rows } => (
            "RECORDS_EVOLVED",
            format!("record format {from} -> {to}, {rows} rows converted"),
        ),
        Audit::Attempt(attempts::Settled::Completed { digest, nonce }) => (
            "MIGRATION_COMPLETED",
            format!(
                "plan {}, attempt {}",
                hex::encode(digest),
                hex::encode(nonce)
            ),
        ),
        Audit::Attempt(attempts::Settled::Refused {
            digest,
            nonce,
            text,
        }) => (
            "MIGRATION_REFUSED",
            format!(
                "plan {}, attempt {}: {text}",
                hex::encode(digest),
                hex::encode(nonce)
            ),
        ),
        Audit::Attempt(attempts::Settled::Abandoned { digest, nonce }) => (
            "MIGRATION_ABANDONED",
            format!(
                "plan {}, attempt {}",
                hex::encode(digest),
                hex::encode(nonce)
            ),
        ),
    }
}

/// The records step's report, as its audit line.
pub(crate) fn report_line(report: &Report) -> String {
    format!(
        "store format {} -> {}; rows per R0 table {:?}; legacy rows {}; headless cells {}; ignored {}; audit \
         breaks {}; self_keys_unverified {}; source digest {}",
        report.physical_from,
        report.physical_to,
        &report.rows[1..],
        report.legacy_rows,
        report.headless_cells,
        report.ignored,
        report.audit_breaks,
        report.self_keys_unverified,
        hex::encode(&report.digest)
    )
}

/// A fresh key under [`AUDIT_NS`] for one audit record.
fn audit_key(audit: &Audit) -> Result<Vec<u8>, StoreFail> {
    let mut nonce = [0u8; 16];
    busbar_contract::crypto::fill(&mut nonce)
        .map_err(|_| StoreFail("the boot drew no entropy for an audit record".to_owned()))?;
    let (word, _) = audit_line(audit);
    Ok(format!("{word}/{}", hex::encode(nonce)).into_bytes())
}

/// What this directory shows of its own upgrade (§A6 "Attempts"): the stamp, the nonce in
/// `<config>.busbar-attempt`, and config.yaml's SHA-256 now.
pub(crate) fn local(config: &Path) -> Result<attempts::Local, String> {
    let text = std::fs::read_to_string(config)
        .map_err(|e| format!("CONFIG: cannot read {}: {e}", config.display()))?;
    let version = busbar_contract::upgrade::config_version(&text)
        .map_err(|_| format!("CONFIG: cannot read the stamp in {}", config.display()))?;
    let path = busbar_migrate::attempt_file(config);
    let nonce = match std::fs::read_to_string(&path) {
        Ok(marker) => Some(
            hex::decode(marker.trim())
                .ok()
                .and_then(|raw| <[u8; 16]>::try_from(raw).ok())
                .ok_or_else(|| format!("CONFIG: malformed attempt marker {}", path.display()))?,
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("CONFIG: cannot read {}: {e}", path.display())),
    };
    Ok(attempts::Local {
        stamped: version >= busbar_contract::upgrade::CONFIG_FORMAT,
        nonce,
        config_sha256: busbar_contract::crypto::sha256_parts(&[text.as_bytes()]),
    })
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// The at-rest key and signing key the store bootstrap resolved, for the step's two closures.
pub(crate) struct Keys {
    pub(crate) at_rest: Option<busbar_kernel::governance::at_rest::AtRestKeys>,
    /// The root signing seed, copied once into wiped custody: it is wiped when the keys drop.
    pub(crate) seed: Option<SecureArray<32>>,
}

impl Keys {
    /// Derive migration custody from the secrets owned by this boot, before publication.
    pub(crate) fn from_core(core: &crate::root::min3_boot::CoreSecrets) -> Result<Self, String> {
        let keys = busbar_kernel::appbuild::records_keys_from(core.signing_key.as_deref())?;
        Ok(Self {
            seed: keys.signer.as_ref().map(|signer| {
                // Copied straight from the signer's borrow into storage wiped on drop: no plain copy.
                let mut seed = SecureArray::<32>::zeroed();
                seed.copy_from_slice(signer.secret_bytes());
                seed
            }),
            at_rest: keys.at_rest,
        })
    }
}

fn has_import(store: &Store) -> Result<bool, String> {
    store
        .scan(IMPORT_NS, None, 1)
        .map(|page| !page.rows.is_empty())
        .map_err(|fail| format!("STORE: {}", fail.0))
}

/// Steps 4b and 4a over `store`, blocking. `Ok(None)` when IMPORT is empty (one one-row scan).
///
/// # Errors
/// The records step's refusal, its word first (VERIFY, BOUNDS, CONFIG, UNKNOWN, STORE); nothing of
/// a refused page was written and IMPORT still holds every row not converted.
#[cold]
#[inline(never)]
pub(crate) fn run_blocking(
    store: &Store,
    keys: &Keys,
    config: &Path,
    stamped: bool,
) -> Result<Option<Report>, String> {
    if !has_import(store)? {
        return Ok(None);
    }
    busbar_migrate::with_recovery_lock(config, || {
        run_blocking_renamed(store, keys, config, stamped, &[])
    })
    .map_err(|e| e.to_string())?
}

/// [`run_blocking`] with the groups the planes' answers renamed (`busbar_migrate::check_settled`):
/// each stored key's member-group grant is rewritten as the document's role bindings are (MIG-RENAME-GRANTS).
#[cold]
#[inline(never)]
fn run_blocking_renamed(
    store: &Store,
    keys: &Keys,
    config: &Path,
    stamped: bool,
    renamed: &[(String, String)],
) -> Result<Option<Report>, String> {
    // The admitted plane that owned the 1.5.5 count columns converts them, and the legacy usage
    // rows, by its declared classes (`D_LEGACY_CLASS`), linked or dropped in alike. Every column
    // holding a stored count must have its class before anything is written (settled attempts
    // included): with none, CONFIG names the columns; core holds no class to put them under.
    let legacy_map = crate::root::migrate::admitted_legacy_map()?;
    let columns = legacy_map
        .as_ref()
        .map(crate::root::migrate::LegacyMap::columns);
    let legacy = legacy_map
        .as_ref()
        .zip(columns.as_deref())
        .map(|(map, columns)| records::units::LegacyColumns {
            term: &map.term,
            columns,
        });
    records::require_column_classes(store, legacy.as_ref()).map_err(|r| r.to_string())?;
    let observed = local(config)?;
    let settled = attempts::settle(store, &observed, now()).map_err(|r| r.to_string())?;
    if settled.iter().any(|outcome| matches!(outcome, attempts::Settled::Completed {nonce,..} if Some(*nonce) == observed.nonce)) {
        if let Err(e) = std::fs::remove_file(busbar_migrate::attempt_file(config)) {
            if e.kind() != std::io::ErrorKind::NotFound {
                return Err(format!("CONFIG: cannot remove the completed migration marker: {e}"));
            }
        }
    }
    let seal = |meta: &busbar_contract::records::CredentialMeta, plain: &[u8]| {
        keys.at_rest
            .as_ref()
            .ok_or_else(|| "no at-rest key".to_owned())
            .and_then(|at_rest| at_rest.seal(meta, plain))
    };
    let self_id = |sub: &str, epoch: u64| {
        busbar_kernel::governance::self_subject_id(
            keys.seed.as_deref().unwrap_or(&[0; 32]),
            sub,
            epoch,
        )
    };
    // The one identity provider the configuration could mint a self-serve key through is stamped on
    // every verified self-serve binding; with none or several, the bindings name no provider and
    // the token exchange's adoption of one is audited (BUSBAR-4072). The upgrade keeps
    // `identity-providers`, `auth.chain` and every `browser_login` block, so the converted
    // config.yaml of a resumed records step names the same providers as the 1.5.5 one.
    let config_text = std::fs::read_to_string(config)
        .map_err(|e| format!("CONFIG: cannot read {}: {e}", config.display()))?;
    let self_provider = records::self_keys::sole_self_key_provider(&config_text);
    // A 1.5.5 key's grant is carried under the scope kind the admitted plane that owned the 1.5.5
    // names declares (`legacy_map` above); with none, a 1.5.5 key row refuses CONFIG.
    let inputs = records::Inputs {
        seal: keys.at_rest.is_some().then_some(&seal as records::Seal<'_>),
        self_id: keys
            .seed
            .is_some()
            .then_some(&self_id as records::SelfId<'_>),
        self_provider: self_provider.as_deref(),
        stamped,
        grant_kind: legacy_map.as_ref().map(|map| map.kind.as_str()),
    };
    // With no admitted plane's map, a legacy usage row refuses CONFIG.
    let report = records::run_renamed(store, &inputs, legacy.as_ref(), renamed)
        .map_err(|r| r.to_string())?;
    Ok(report)
}

/// Step 4 with custody supplied by the boot owner, without consulting published MIN-3 state.
pub(crate) async fn step4_with_keys(
    core: Arc<CoreStore>,
    keys: Keys,
    config: PathBuf,
    stamped: bool,
) -> Result<(), String> {
    let runtime = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        let store = Store::new(core, runtime);
        run_blocking(&store, &keys, &config, stamped)
    })
    .await
    .map_err(|error| format!("the records step did not finish: {error}"))?
    .map(|report| {
        if let Some(report) = report {
            tracing::info!(
                target: "busbar::migrate",
                "the 1.5.5 records were migrated: {}",
                report_line(&report)
            );
        }
    })
}

/// Step 4 then step 5 over the opened store: the records conversion and the config.yaml write the
/// converting boot performs together. A refusal of the step-5 document must leave the store as it
/// was found (MIGRATE-ON-BOOT r42: nothing has been changed until the document is accepted).
///
/// # Errors
/// The records step's refusal, or the write's refusal text.
pub(crate) fn convert_and_write(
    store: &Store,
    keys: &Keys,
    plan: &busbar_migrate::Plan,
    settled: &[busbar_migrate::Settled],
    check: busbar_migrate::Check<'_>,
    config: &Path,
    stamped: bool,
) -> Result<busbar_migrate::Written, String> {
    // Document acceptance and record conversion share the upgrade directory lock.
    // A later publication failure can leave completed record pages in the store.
    // The groups the planes' answers renamed: the written role bindings grant their new names, and
    // the stored keys' grants are rewritten the same way in this conversion (MIG-RENAME-GRANTS).
    let mut record_error = None;
    let result = busbar_migrate::write_with_records(
        store,
        plan,
        settled,
        check,
        config,
        |renamed| {
            match (|| {
                if !has_import(store)? {
                    return Ok(None);
                }
                run_blocking_renamed(store, keys, config, stamped, renamed)
            })() {
                Ok(Some(report)) => {
                    tracing::info!(target: "busbar::migrate","the 1.5.5 records were migrated: {}",report_line(&report))
                }
                Ok(None) => (),
                Err(error) => {
                    record_error = Some(error);
                    return Err(busbar_migrate::Refusal::Config(
                        "record conversion refused".into(),
                    ));
                }
            }
            Ok(())
        },
    );
    result.map_err(|refusal| record_error.unwrap_or_else(|| refusal.to_string()))
}

#[cfg(test)]
mod key_handoff_tests {
    use super::Keys;
    use crate::root::min3_boot::CoreSecrets;
    use busbar_contract::secure::SecureVec;

    #[test]
    fn explicit_boot_keys_are_derived_before_publication_and_invalid_keys_refuse() {
        let missing = Keys::from_core(&CoreSecrets::default()).unwrap();
        assert!(missing.seed.is_none());
        assert!(missing.at_rest.is_none());
        let core = CoreSecrets {
            signing_key: Some(SecureVec::from(&[7u8; 32][..])),
            ..CoreSecrets::default()
        };
        let supplied = Keys::from_core(&core).unwrap();
        assert_eq!(supplied.seed.as_deref(), Some(&[7u8; 32]));
        assert!(supplied.at_rest.is_some());
        let invalid = CoreSecrets {
            signing_key: Some(SecureVec::from(&[7u8; 3][..])),
            ..CoreSecrets::default()
        };
        assert!(Keys::from_core(&invalid).is_err());
    }
}

#[cfg(test)]
#[path = "tests/format_admission.rs"]
mod format_admission;

#[cfg(test)]
#[path = "tests/migrate_records_classes.rs"]
mod migrate_records_classes;
