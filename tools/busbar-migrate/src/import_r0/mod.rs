// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Engine-side 1.5.5 -> 1.6.0 store record importer (`busbar.import.r0` -> 1.6.0 native records).
//!
//! Store plugins (`sqlite`, `postgres`, `mysql`, `valkey`, or any third-party store) own their
//! physical storage format and stage 1.5.5 tables into the opaque `busbar.import.r0` (`IMPORT_NS`)
//! namespace with an `R0_SUMMARY` row. This module operates exclusively over the generic store
//! read/scan/commit contract (`ImportStore`), draining `busbar.import.r0` page-by-page into 1.6.0
//! engine records and deleting `R0_SUMMARY` in the final commit so the store plugin can perform
//! its atomic FREEZE step.

pub mod decode;
pub mod encode;
pub mod host;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use busbar_contract::persistence::cells::{self, table, IMPORT_NS};
use busbar_plugin_sdk::json;
use busbar_plugin_sdk::secure::SecureVec;

use crate::sealer::Sealer;

use decode::{
    decode_fixed_row, decode_head, decode_legacy_row, is_data_row, FixedRow, LegacyColumns,
    LegacyRow, Refusal, SelfKeys, Summary, Totals, UsageFold, UsageReadKey, SUMMARY_KEY,
};
use encode::{
    audit_admin_chain_reg, check_format_manifest, encode_audit_legacy, encode_audit_verified,
    encode_format_manifest, encode_legacy_deny, encode_legacy_revision, encode_metering,
    encode_migration_audit, encode_usage, host_address, key_json, verify_scheme1_audit, Addr,
    KeyTableDoc, AT_REST_INSTANCE, AT_REST_KIDS_KEY, AT_REST_KID_SCHEMA, AUDIT_ADMIN_SCHEMA,
    AUDIT_INSTANCE, FORMAT_KEY, FORMAT_NAMESPACE, KEYS_INSTANCE, KEYS_SCHEMA, KEYS_TABLE_KEY,
    RETIRED_FORMAT_NAMESPACE, STEP_KEY,
};

/// Maximum IMPORT rows consumed in a single atomic commit (stays well under store `max_out`).
const CHUNK_ROWS: usize = 64;
/// Maximum rows requested per scan page.
const SCAN_LIMIT: usize = 256;

/// One condition or write row in a raw store commit (`None` = absent / delete).
pub type RawCommitRow = ([u8; 16], Vec<u8>, Option<SecureVec>);

/// Result of one raw store commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitOutcome {
    /// All conditions held and all writes were applied atomically.
    Applied,
    /// A condition failed; nothing was applied.
    Conflict,
}

/// One page returned by [`ImportStore::scan_raw`].
#[derive(Debug, Default)]
pub struct ScanPage {
    pub rows: Vec<(Vec<u8>, SecureVec)>,
    pub next: Option<Vec<u8>>,
}

/// Generic store boundary used by the R0 importer (implemented over `busbar_host::store::Store`
/// in production and an in-memory map in unit tests).
pub trait ImportStore {
    /// Store dataset identifier (`Info::dataset`).
    fn dataset(&self) -> [u8; 16];
    /// Writer identity for stamping the format manifest.
    fn writer(&self) -> [u8; 16];
    /// Coherent point read of native `(namespace, key)` addresses.
    fn read_raw(&self, addrs: &[([u8; 16], &[u8])]) -> Result<Vec<Option<SecureVec>>, Refusal>;
    /// Ordered scan of native rows in `namespace` starting with `prefix` after `after`.
    fn scan_raw(
        &self,
        namespace: [u8; 16],
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<ScanPage, Refusal>;
    /// Atomic conditional commit of native `(namespace, key, value)` rows.
    fn commit_raw(
        &self,
        conditions: &[RawCommitRow],
        writes: &[RawCommitRow],
    ) -> Result<CommitOutcome, Refusal>;
}

/// Inputs supplied to [`run`].
pub struct Inputs {
    /// Optional 32-byte `auth.signing_key` secret for sealing recoverable credentials and verifying
    /// 1.5.5 self-serve keys.
    pub signing_key: Option<[u8; 32]>,
    /// Optional sole identity provider that could mint self-serve keys in this configuration.
    pub self_provider: Option<String>,
    /// Plane mapping from 1.5.5 count columns to 1.6.0 declared usage classes.
    pub legacy: LegacyColumns,
}

impl Default for Inputs {
    fn default() -> Self {
        Self {
            signing_key: None,
            self_provider: None,
            legacy: LegacyColumns::llm_default(),
        }
    }
}

/// Summary of a completed 1.5.5 `busbar.import.r0` import run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    pub physical_from: i64,
    pub physical_to: i64,
    pub keys: u64,
    pub credentials_sealed: u64,
    pub denylist: u64,
    pub revision: Option<u64>,
    pub usage: u64,
    pub metering: u64,
    pub audit: u64,
    pub audit_breaks: u64,
    pub legacy_rows: u64,
    pub headless_cells: u64,
    pub ignored: u64,
    pub self_keys_verified: u64,
    pub self_keys_unverified: u64,
    pub digest: Vec<u8>,
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "imported 1.5.5 store (physical {} -> {}): keys={}, credentials_sealed={}, denylist={}, \
             usage={}, metering={}, audit={} (breaks={}), legacy_rows={}",
            self.physical_from,
            self.physical_to,
            self.keys,
            self.credentials_sealed,
            self.denylist,
            self.usage,
            self.metering,
            self.audit,
            self.audit_breaks,
            self.legacy_rows,
        )
    }
}

/// Returns the `CONFIG` refusal text when plain recoverable 1.5.5 credentials exist and no
/// `auth.signing_key` is configured.
#[must_use]
pub fn missing_signing_key_text(plain_count: u64) -> String {
    format!(
        "1.5.5 stored {plain_count} recoverable credential(s) in the clear; 1.6.0 stores them only \
         sealed. IMPORT is untouched and nothing native was written: configure `auth.signing_key` \
         and run `busbar-migrate --store <config.yaml>` again"
    )
}

fn scan_all(store: &dyn ImportStore, ns: [u8; 16]) -> Result<Vec<(Vec<u8>, SecureVec)>, Refusal> {
    let mut all = Vec::new();
    let mut after: Option<Vec<u8>> = None;
    loop {
        let page = store.scan_raw(ns, b"", after.as_deref(), SCAN_LIMIT)?;
        all.extend(page.rows);
        match page.next {
            Some(next) => after = Some(next),
            None => return Ok(all),
        }
    }
}

fn apply_commit(
    store: &dyn ImportStore,
    conditions: &[RawCommitRow],
    writes: &[RawCommitRow],
    what: &str,
) -> Result<(), Refusal> {
    match store.commit_raw(conditions, writes)? {
        CommitOutcome::Applied => Ok(()),
        CommitOutcome::Conflict => Err(Refusal::Verify(format!(
            "{what} lost its predicates: a target record already exists, a concurrent writer moved \
             first, or 1.5.5 modified the legacy tables; nothing of this commit was applied"
        ))),
    }
}

struct KeyRow {
    key: Vec<u8>,
    val: SecureVec,
    tag: u8,
    vk: Box<busbar_contract::records::VirtualKey>,
    self_ver: bool,
    self_unver: bool,
}

struct CredRow {
    key: Vec<u8>,
    val: SecureVec,
    cred: Box<decode::DecodedCredential>,
}

struct RevRow {
    key: Vec<u8>,
    val: SecureVec,
    rev: u64,
}

struct DenyRow {
    key: Vec<u8>,
    val: SecureVec,
    deny: decode::DecodedDeny,
}

struct FixedUsageRow {
    key: Vec<u8>,
    val: SecureVec,
    usage: decode::DecodedUsage,
    fold: u64,
}

struct LegacyUsageRow {
    key: Vec<u8>,
    val: SecureVec,
    part: decode::UsagePart,
}

struct MeteringRow {
    key: Vec<u8>,
    val: SecureVec,
    tag: u8,
    row: decode::DecodedMetering,
}

struct AuditImportRow {
    key: Vec<u8>,
    val: SecureVec,
    row: decode::DecodedAudit,
}

struct Survey {
    summary: Option<(Summary, SecureVec)>,
    head_rows: Vec<(Vec<u8>, SecureVec)>,
    remaining: [[u64; 2]; 9],
    plain_credentials: u64,
    legacy_totals: Totals,
    legacy_headless: u64,
    key_rows: Vec<KeyRow>,
    cred_rows: Vec<CredRow>,
    rev_rows: Vec<RevRow>,
    deny_rows: Vec<DenyRow>,
    fixed_usage_rows: Vec<FixedUsageRow>,
    legacy_usage_groups: BTreeMap<UsageReadKey, Vec<LegacyUsageRow>>,
    metering_rows: Vec<MeteringRow>,
    audit_rows: Vec<AuditImportRow>,
    key_ids: BTreeSet<String>,
    denied_subs: BTreeSet<String>,
}

fn survey(store: &dyn ImportStore, inputs: &Inputs) -> Result<Survey, Refusal> {
    let all = scan_all(store, IMPORT_NS.0)?;
    let mut summary = None;
    let mut heads = BTreeMap::new();
    let mut head_rows = Vec::new();
    let mut data_rows = Vec::new();

    for (key, val) in all {
        if key == SUMMARY_KEY {
            let decoded = Summary::decode(val.as_slice())?;
            summary = Some((decoded, val));
        } else if cells::tag_of(&key) == Some(table::HEAD) {
            let (id, head) = decode_head(&key, val.as_slice())?;
            heads.insert(id, head);
            head_rows.push((key, val));
        } else if is_data_row(&key) {
            data_rows.push((key, val));
        }
    }

    let self_keys = inputs.signing_key.as_ref().map(|seed| SelfKeys {
        seed,
        provider: inputs.self_provider.as_deref(),
    });

    let mut remaining = [[0u64; 2]; 9];
    let mut plain_credentials = 0u64;
    let mut legacy_totals = Totals::default();
    let mut key_rows = Vec::new();
    let mut cred_rows = Vec::new();
    let mut rev_rows = Vec::new();
    let mut deny_rows = Vec::new();
    let mut fixed_usage_rows = Vec::new();
    let mut legacy_usage_groups: BTreeMap<UsageReadKey, Vec<LegacyUsageRow>> = BTreeMap::new();
    let mut metering_rows = Vec::new();
    let mut audit_rows = Vec::new();
    let mut key_ids = BTreeSet::new();
    let mut denied_subs = BTreeSet::new();

    for (key, val) in data_rows {
        let tag = cells::tag_of(&key).unwrap_or(0);
        if tag == table::ROW {
            remaining[usize::from(table::ROW)][0] += 1;
            remaining[usize::from(table::ROW)][1] += 1;
            match decode_legacy_row(&key, val.as_slice(), &heads, &inputs.legacy, self_keys)? {
                LegacyRow::Key {
                    key: vk,
                    self_verified,
                    self_unverified,
                } => {
                    key_ids.insert(vk.id.clone());
                    key_rows.push(KeyRow {
                        key,
                        val,
                        tag: table::ROW,
                        vk,
                        self_ver: self_verified,
                        self_unver: self_unverified,
                    });
                }
                LegacyRow::Metering(row) => {
                    legacy_totals.add_metering(&row)?;
                    metering_rows.push(MeteringRow {
                        key,
                        val,
                        tag: table::ROW,
                        row,
                    });
                }
                LegacyRow::UsagePart(part) => {
                    legacy_totals.add_counts(
                        part.requests,
                        part.billable_requests,
                        &part.classes,
                    )?;
                    legacy_usage_groups
                        .entry(part.read_key())
                        .or_default()
                        .push(LegacyUsageRow { key, val, part });
                }
            }
        } else {
            let t = usize::from(tag);
            match decode_fixed_row(&key, val.as_slice(), &inputs.legacy, self_keys)? {
                FixedRow::Key {
                    key: vk,
                    self_verified,
                    self_unverified,
                } => {
                    remaining[t][0] += 1;
                    remaining[t][1] += 1;
                    key_ids.insert(vk.id.clone());
                    key_rows.push(KeyRow {
                        key,
                        val,
                        tag,
                        vk,
                        self_ver: self_verified,
                        self_unver: self_unverified,
                    });
                }
                FixedRow::Credential { cred, plain } => {
                    remaining[t][0] += 1;
                    remaining[t][1] += 1;
                    plain_credentials += u64::from(plain);
                    cred_rows.push(CredRow { key, val, cred });
                }
                FixedRow::Revision(rev) => {
                    remaining[t][0] += 1;
                    remaining[t][1] += 1;
                    rev_rows.push(RevRow { key, val, rev });
                }
                FixedRow::Deny(deny) => {
                    remaining[t][0] += 1;
                    remaining[t][1] += 1;
                    denied_subs.insert(deny.sub.clone());
                    deny_rows.push(DenyRow { key, val, deny });
                }
                FixedRow::Usage { usage, fold } => {
                    remaining[t][0] += fold;
                    remaining[t][1] += 1;
                    fixed_usage_rows.push(FixedUsageRow {
                        key,
                        val,
                        usage,
                        fold,
                    });
                }
                FixedRow::Metering(row) => {
                    remaining[t][0] += 1;
                    remaining[t][1] += 1;
                    metering_rows.push(MeteringRow { key, val, tag, row });
                }
                FixedRow::Audit(row) => {
                    remaining[t][0] += 1;
                    remaining[t][1] += 1;
                    audit_rows.push(AuditImportRow { key, val, row });
                }
            }
        }
    }

    // Pre-validate every legacy usage fold before writing anything native.
    let mut legacy_headless = 0u64;
    let mut folded_totals = Totals::default();
    for ((bucket, window), parts) in &legacy_usage_groups {
        let mut fold = UsageFold::new(bucket, *window);
        for item in parts {
            fold.add(item.part.clone())?;
        }
        if fold.headless() {
            legacy_headless += 1;
        }
        folded_totals.add_usage(&fold.finish())?;
    }
    for m in &metering_rows {
        if m.tag == table::ROW {
            folded_totals.add_metering(&m.row)?;
        }
    }
    if folded_totals != legacy_totals {
        return Err(Refusal::Verify(
            "legacy usage/metering totals do not conserve during pre-check; nothing written"
                .to_owned(),
        ));
    }

    audit_rows.sort_by_key(|a| a.row.seq);

    Ok(Survey {
        summary,
        head_rows,
        remaining,
        plain_credentials,
        legacy_totals,
        legacy_headless,
        key_rows,
        cred_rows,
        rev_rows,
        deny_rows,
        fixed_usage_rows,
        legacy_usage_groups,
        metering_rows,
        audit_rows,
        key_ids,
        denied_subs,
    })
}

fn check_format_state(store: &dyn ImportStore) -> Result<bool, Refusal> {
    let rows = store.read_raw(&[
        (FORMAT_NAMESPACE, FORMAT_KEY),
        (RETIRED_FORMAT_NAMESPACE, FORMAT_KEY),
        (FORMAT_NAMESPACE, STEP_KEY),
    ])?;
    if rows.get(1).and_then(Option::as_deref).is_some() {
        return Err(Refusal::Unsupported(
            "a 1.6.0 pre-release build wrote this store (`busbar.format1/active`); recreate the \
             store and import 1.5.5 data again"
                .to_owned(),
        ));
    }
    if rows.get(2).and_then(Option::as_deref).is_some() {
        return Err(Refusal::Verify(
            "store format migration is already in progress (`busbar.recfmt1/step` present)"
                .to_owned(),
        ));
    }
    if let Some(bytes) = rows.first().and_then(Option::as_deref) {
        check_format_manifest(bytes, store.dataset())?;
        return Ok(true);
    }
    Ok(false)
}

/// Drains `busbar.import.r0` into 1.6.0 native engine records and deletes `R0_SUMMARY` in the
/// final commit (triggering store plugin FREEZE).
///
/// Returns `Ok(None)` when `busbar.import.r0` is already empty (idempotent).
///
/// # Errors
/// Returns a coded [`Refusal`] when format state is invalid, `R0_SUMMARY` counts do not close,
/// plain recoverable credentials lack `auth.signing_key`, any row is malformed or out of bounds,
/// or a store commit conflicts or fails.
pub fn run(store: &dyn ImportStore, inputs: &Inputs) -> Result<Option<Report>, Refusal> {
    let manifest_present = check_format_state(store)?;
    let mut found = survey(store, inputs)?;

    let remaining_rows: u64 = found.remaining.iter().map(|r| r[1]).sum();
    let Some((mut summary, mut held_summary)) = found.summary.take() else {
        if remaining_rows == 0 && found.head_rows.is_empty() {
            return Ok(None);
        }
        return Err(Refusal::Verify(format!(
            "IMPORT holds {remaining_rows} 1.5.5 row(s) and no SUMMARY row; nothing was written"
        )));
    };
    if found.remaining[usize::from(table::ROW)][1] > 0 && summary.last < table::ROW {
        return Err(Refusal::Verify(
            "IMPORT holds legacy rows and its SUMMARY row does not count them; nothing was written"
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
    if found.plain_credentials > 0 && inputs.signing_key.is_none() {
        return Err(Refusal::Config(missing_signing_key_text(
            found.plain_credentials,
        )));
    }

    let sealer = inputs
        .signing_key
        .as_ref()
        .map(|seed| {
            Sealer::of_material(seed)
                .map_err(|e| Refusal::Config(format!("cannot initialize at-rest sealer: {e}")))
        })
        .transpose()?;

    let mut report = Report {
        physical_from: summary.physical_from,
        physical_to: summary.physical_to,
        headless_cells: summary
            .headless_cells
            .checked_add(found.legacy_headless)
            .ok_or_else(|| Refusal::Verify("headless cell count exceeds SUMMARY range".into()))?,
        ignored: summary.ignored,
        digest: summary.digest.clone(),
        ..Report::default()
    };

    // Phase A: Keys, Credentials, Revision, Denylist (keys -> creds -> rev -> denylist last).
    import_identity(
        store,
        inputs,
        sealer.as_ref(),
        &found,
        &mut summary,
        &mut held_summary,
        &mut report,
    )?;

    // Phase B: Usage & Metering (with exact legacy conservation verification).
    let written_legacy_totals = import_ledger(
        store,
        inputs,
        &found,
        &mut summary,
        &mut held_summary,
        &mut report,
    )?;
    if written_legacy_totals != found.legacy_totals {
        return Err(Refusal::Verify(
            "legacy usage/metering totals differed after import; SUMMARY was not deleted"
                .to_owned(),
        ));
    }

    // Phase C: Audit log rows (verified scheme-1 prefix to journal.v1.admin, post-break to legacy).
    import_audit(store, &found, &mut summary, &mut held_summary, &mut report)?;

    // Phase D: Verify closure and execute final FREEZE commit (deletes SUMMARY + R0_HEAD rows).
    for tag in 1..=usize::from(summary.last) {
        let [source, emitted, folds, consumed] = summary.tags[tag];
        if folds != source || consumed != emitted {
            return Err(Refusal::Verify(format!(
                "R0 table {tag}: {folds} of {source} source rows ({consumed} of {emitted} IMPORT \
                 rows) converted at the end"
            )));
        }
    }

    let nonce = busbar_crypto::random::<16>()
        .map_err(|e| Refusal::Store(format!("CSPRNG unavailable: {e:?}")))?;
    let (audit_addr, audit_val) = encode_migration_audit(&report, nonce);

    let mut conds = vec![(IMPORT_NS.0, SUMMARY_KEY.to_vec(), Some(held_summary))];
    let mut writes = vec![
        (IMPORT_NS.0, SUMMARY_KEY.to_vec(), None),
        (audit_addr.0, audit_addr.1, Some(audit_val)),
    ];
    for (hk, hv) in found.head_rows {
        conds.push((IMPORT_NS.0, hk.clone(), Some(hv)));
        writes.push((IMPORT_NS.0, hk, None));
    }
    if !manifest_present {
        let manifest = SecureVec::from(encode_format_manifest(store.dataset(), store.writer()));
        conds.push((FORMAT_NAMESPACE, FORMAT_KEY.to_vec(), None));
        conds.push((FORMAT_NAMESPACE, STEP_KEY.to_vec(), None));
        conds.push((RETIRED_FORMAT_NAMESPACE, FORMAT_KEY.to_vec(), None));
        writes.push((FORMAT_NAMESPACE, FORMAT_KEY.to_vec(), Some(manifest)));
    }
    apply_commit(store, &conds, &writes, "the final 1.5.5 freeze commit")?;

    Ok(Some(report))
}

fn import_identity(
    store: &dyn ImportStore,
    inputs: &Inputs,
    sealer: Option<&Sealer>,
    found: &Survey,
    summary: &mut Summary,
    held_summary: &mut SecureVec,
    report: &mut Report,
) -> Result<(), Refusal> {
    if found.key_rows.is_empty()
        && found.cred_rows.is_empty()
        && found.rev_rows.is_empty()
        && found.deny_rows.is_empty()
    {
        return Ok(());
    }

    let table_addr = host_address(KEYS_INSTANCE, KEYS_SCHEMA, KEYS_TABLE_KEY)?;
    let kid_addr = host_address(AT_REST_INSTANCE, AT_REST_KID_SCHEMA, AT_REST_KIDS_KEY)?;
    let initial = store.read_raw(&[(table_addr.0, &table_addr.1), (kid_addr.0, &kid_addr.1)])?;
    let mut held_table = initial.first().cloned().flatten();
    let mut kid_present = initial.get(1).and_then(Option::as_ref).is_some();
    let mut doc = KeyTableDoc::decode(held_table.as_deref())?;

    // Build ordered work items: keys, credentials, revision, then denylist last (for crash safety).
    enum IdItem<'a> {
        Key(&'a KeyRow),
        Cred(&'a CredRow),
        Rev(&'a RevRow),
        Deny(&'a DenyRow),
    }
    let mut items = Vec::with_capacity(
        found.key_rows.len() + found.cred_rows.len() + found.rev_rows.len() + found.deny_rows.len(),
    );
    for k in &found.key_rows {
        items.push(IdItem::Key(k));
    }
    for c in &found.cred_rows {
        items.push(IdItem::Cred(c));
    }
    for r in &found.rev_rows {
        items.push(IdItem::Rev(r));
    }
    for d in &found.deny_rows {
        items.push(IdItem::Deny(d));
    }

    for chunk in items.chunks(CHUNK_ROWS) {
        let mut conds: Vec<RawCommitRow> = Vec::new();
        let mut writes: Vec<RawCommitRow> = Vec::new();
        let mut next_summary = summary.clone();
        let mut table_dirty = false;
        let mut sealed_any = false;
        let mut chunk_keys = 0u64;
        let mut chunk_legacy = 0u64;
        let mut chunk_creds_sealed = 0u64;
        let mut chunk_deny = 0u64;
        let mut chunk_self_ver = 0u64;
        let mut chunk_self_unver = 0u64;
        let mut chunk_rev = None;

        for item in chunk {
            match item {
                IdItem::Key(item) => {
                    let denied = found.denied_subs.contains(&item.vk.id);
                    let row_json = key_json(&item.vk, denied, &inputs.legacy.grant_kind)?;
                    doc.push_key(row_json)?;
                    table_dirty = true;
                    chunk_keys += 1;
                    chunk_self_ver += u64::from(item.self_ver);
                    chunk_self_unver += u64::from(item.self_unver);
                    if item.tag == table::ROW {
                        chunk_legacy += 1;
                    }
                    let t = usize::from(item.tag);
                    next_summary.tags[t][2] += 1;
                    next_summary.tags[t][3] += 1;
                    conds.push((IMPORT_NS.0, item.key.clone(), Some(item.val.clone())));
                    writes.push((IMPORT_NS.0, item.key.clone(), None));
                }
                IdItem::Cred(item) => {
                    if doc.push_credential(&item.cred, sealer)? {
                        table_dirty = true;
                        sealed_any = true;
                        chunk_creds_sealed += 1;
                    }
                    let t = usize::from(table::CREDENTIAL);
                    next_summary.tags[t][2] += 1;
                    next_summary.tags[t][3] += 1;
                    conds.push((IMPORT_NS.0, item.key.clone(), Some(item.val.clone())));
                    writes.push((IMPORT_NS.0, item.key.clone(), None));
                }
                IdItem::Rev(item) => {
                    let (addr, val) = encode_legacy_revision(item.rev)?;
                    conds.push((addr.0, addr.1.clone(), None));
                    writes.push((addr.0, addr.1, Some(val)));
                    chunk_rev = Some(item.rev);
                    let t = usize::from(table::REVISION);
                    next_summary.tags[t][2] += 1;
                    next_summary.tags[t][3] += 1;
                    conds.push((IMPORT_NS.0, item.key.clone(), Some(item.val.clone())));
                    writes.push((IMPORT_NS.0, item.key.clone(), None));
                }
                IdItem::Deny(item) => {
                    chunk_deny += 1;
                    // Apply denylist to any keys already in the table (including resumed runs).
                    let prev_keys = doc.keys.clone();
                    doc.apply_denylist(&found.denied_subs);
                    if doc.keys != prev_keys {
                        table_dirty = true;
                    }
                    if !found.key_ids.contains(&item.deny.sub)
                        && !doc.keys.iter().any(|row| {
                            row.get("id").and_then(json::Value::as_str) == Some(&item.deny.sub)
                        })
                    {
                        let (addr, val) = encode_legacy_deny(&item.deny)?;
                        conds.push((addr.0, addr.1.clone(), None));
                        writes.push((addr.0, addr.1, Some(val)));
                    }
                    let t = usize::from(table::DENY);
                    next_summary.tags[t][2] += 1;
                    next_summary.tags[t][3] += 1;
                    conds.push((IMPORT_NS.0, item.key.clone(), Some(item.val.clone())));
                    writes.push((IMPORT_NS.0, item.key.clone(), None));
                }
            }
        }

        let next_table = if table_dirty {
            let encoded = doc.encode()?;
            conds.push((table_addr.0, table_addr.1.clone(), held_table.clone()));
            writes.push((table_addr.0, table_addr.1.clone(), Some(encoded.clone())));
            Some(encoded)
        } else {
            None
        };

        let mut wrote_kid = false;
        if sealed_any && !kid_present {
            if let Some(sealer) = sealer {
                conds.push((kid_addr.0, kid_addr.1.clone(), None));
                writes.push((
                    kid_addr.0,
                    kid_addr.1.clone(),
                    Some(SecureVec::from(sealer.kid().as_bytes())),
                ));
                wrote_kid = true;
            }
        }

        let encoded_summary = next_summary.encode();
        conds.push((
            IMPORT_NS.0,
            SUMMARY_KEY.to_vec(),
            Some(held_summary.clone()),
        ));
        writes.push((
            IMPORT_NS.0,
            SUMMARY_KEY.to_vec(),
            Some(encoded_summary.clone()),
        ));

        apply_commit(store, &conds, &writes, "an identity import page")?;
        if let Some(t) = next_table {
            held_table = Some(t);
        }
        if wrote_kid {
            kid_present = true;
        }
        *summary = next_summary;
        *held_summary = encoded_summary;
        report.keys += chunk_keys;
        report.legacy_rows += chunk_legacy;
        report.credentials_sealed += chunk_creds_sealed;
        report.denylist += chunk_deny;
        report.self_keys_verified += chunk_self_ver;
        report.self_keys_unverified += chunk_self_unver;
        if let Some(r) = chunk_rev {
            report.revision = Some(r);
        }
    }

    Ok(())
}

fn ensure_index(
    store: &dyn ImportStore,
    seen: &BTreeSet<Addr>,
    batch_added: &mut BTreeSet<Addr>,
    addr: &Addr,
    expected_val: &[u8],
    conds: &mut Vec<RawCommitRow>,
    writes: &mut Vec<RawCommitRow>,
) -> Result<(), Refusal> {
    if seen.contains(addr) || batch_added.contains(addr) {
        return Ok(());
    }
    let existing = store
        .read_raw(&[(addr.0, &addr.1)])?
        .into_iter()
        .next()
        .flatten();
    match existing {
        None => {
            conds.push((addr.0, addr.1.clone(), None));
            writes.push((addr.0, addr.1.clone(), Some(SecureVec::from(expected_val))));
        }
        Some(bytes) if bytes.as_slice() == expected_val => {
            conds.push((addr.0, addr.1.clone(), Some(bytes)));
        }
        Some(_) => {
            return Err(Refusal::Verify(
                "ledger partition index row holds unexpected bytes; nothing of this page was written"
                    .to_owned(),
            ));
        }
    }
    batch_added.insert(addr.clone());
    Ok(())
}

fn import_ledger(
    store: &dyn ImportStore,
    inputs: &Inputs,
    found: &Survey,
    summary: &mut Summary,
    held_summary: &mut SecureVec,
    report: &mut Report,
) -> Result<Totals, Refusal> {
    enum LedgerUnit<'a> {
        FixedUsage(&'a FixedUsageRow),
        LegacyUsage(&'a UsageReadKey, &'a [LegacyUsageRow]),
        Metering(&'a MeteringRow),
    }

    impl LedgerUnit<'_> {
        fn import_row_count(&self) -> usize {
            match self {
                Self::FixedUsage(_) | Self::Metering(_) => 1,
                Self::LegacyUsage(_, rows) => rows.len(),
            }
        }
    }

    let mut units = Vec::with_capacity(
        found.fixed_usage_rows.len() + found.legacy_usage_groups.len() + found.metering_rows.len(),
    );
    for u in &found.fixed_usage_rows {
        units.push(LedgerUnit::FixedUsage(u));
    }
    for (rk, rows) in &found.legacy_usage_groups {
        units.push(LedgerUnit::LegacyUsage(rk, rows));
    }
    for m in &found.metering_rows {
        units.push(LedgerUnit::Metering(m));
    }

    let mut written_legacy_totals = Totals::default();
    let mut seen_indexes: BTreeSet<Addr> = BTreeSet::new();
    let mut idx = 0;

    while idx < units.len() {
        let mut conds: Vec<RawCommitRow> = Vec::new();
        let mut writes: Vec<RawCommitRow> = Vec::new();
        let mut batch_indexes: BTreeSet<Addr> = BTreeSet::new();
        let mut next_summary = summary.clone();
        let mut batch_rows = 0usize;
        let mut chunk_usage = 0u64;
        let mut chunk_metering = 0u64;
        let mut chunk_legacy = 0u64;

        while idx < units.len() {
            let cost = units[idx].import_row_count();
            if batch_rows > 0 && batch_rows + cost > CHUNK_ROWS {
                break;
            }
            match &units[idx] {
                LedgerUnit::FixedUsage(item) => {
                    let ((idx_addr, idx_val), (data_addr, data_val)) =
                        encode_usage(&item.usage, &inputs.legacy)?;
                    ensure_index(
                        store,
                        &seen_indexes,
                        &mut batch_indexes,
                        &idx_addr,
                        &idx_val,
                        &mut conds,
                        &mut writes,
                    )?;
                    conds.push((data_addr.0, data_addr.1.clone(), None));
                    writes.push((data_addr.0, data_addr.1, Some(data_val)));
                    conds.push((IMPORT_NS.0, item.key.clone(), Some(item.val.clone())));
                    writes.push((IMPORT_NS.0, item.key.clone(), None));
                    let t = usize::from(table::USAGE);
                    next_summary.tags[t][2] += item.fold;
                    next_summary.tags[t][3] += 1;
                    chunk_usage += 1;
                }
                LedgerUnit::LegacyUsage((bucket, window), rows) => {
                    let mut fold = UsageFold::new(bucket, *window);
                    for item in *rows {
                        fold.add(item.part.clone())?;
                        conds.push((IMPORT_NS.0, item.key.clone(), Some(item.val.clone())));
                        writes.push((IMPORT_NS.0, item.key.clone(), None));
                        let t = usize::from(table::ROW);
                        next_summary.tags[t][2] += 1;
                        next_summary.tags[t][3] += 1;
                        chunk_legacy += 1;
                    }
                    if fold.headless() {
                        next_summary.headless_cells += 1;
                    }
                    let usage = fold.finish();
                    written_legacy_totals.add_usage(&usage)?;
                    let ((idx_addr, idx_val), (data_addr, data_val)) =
                        encode_usage(&usage, &inputs.legacy)?;
                    ensure_index(
                        store,
                        &seen_indexes,
                        &mut batch_indexes,
                        &idx_addr,
                        &idx_val,
                        &mut conds,
                        &mut writes,
                    )?;
                    conds.push((data_addr.0, data_addr.1.clone(), None));
                    writes.push((data_addr.0, data_addr.1, Some(data_val)));
                    chunk_usage += 1;
                }
                LedgerUnit::Metering(item) => {
                    let ((idx_addr, idx_val), (data_addr, data_val)) =
                        encode_metering(&item.row, &inputs.legacy)?;
                    ensure_index(
                        store,
                        &seen_indexes,
                        &mut batch_indexes,
                        &idx_addr,
                        &idx_val,
                        &mut conds,
                        &mut writes,
                    )?;
                    conds.push((data_addr.0, data_addr.1.clone(), None));
                    writes.push((data_addr.0, data_addr.1, Some(data_val)));
                    conds.push((IMPORT_NS.0, item.key.clone(), Some(item.val.clone())));
                    writes.push((IMPORT_NS.0, item.key.clone(), None));
                    let t = usize::from(item.tag);
                    next_summary.tags[t][2] += 1;
                    next_summary.tags[t][3] += 1;
                    if item.tag == table::ROW {
                        written_legacy_totals.add_metering(&item.row)?;
                        chunk_legacy += 1;
                    }
                    chunk_metering += 1;
                }
            }
            batch_rows += cost;
            idx += 1;
        }

        let encoded_summary = next_summary.encode();
        conds.push((
            IMPORT_NS.0,
            SUMMARY_KEY.to_vec(),
            Some(held_summary.clone()),
        ));
        writes.push((
            IMPORT_NS.0,
            SUMMARY_KEY.to_vec(),
            Some(encoded_summary.clone()),
        ));

        apply_commit(store, &conds, &writes, "a usage/metering import page")?;
        seen_indexes.extend(batch_indexes);
        *summary = next_summary;
        *held_summary = encoded_summary;
        report.usage += chunk_usage;
        report.metering += chunk_metering;
        report.legacy_rows += chunk_legacy;
    }

    Ok(written_legacy_totals)
}

fn recover_prev_verified_hash(
    store: &dyn ImportStore,
    prev_seq: u64,
) -> Result<Option<String>, Refusal> {
    let addr = host_address(AUDIT_INSTANCE, AUDIT_ADMIN_SCHEMA, &prev_seq.to_be_bytes())?;
    let Some(bytes) = store
        .read_raw(&[(addr.0, &addr.1)])?
        .into_iter()
        .next()
        .flatten()
    else {
        return Ok(None);
    };
    let doc = json::parse_value(bytes.as_slice()).map_err(|e| {
        Refusal::Verify(format!("stored admin audit row {prev_seq} malformed: {e}"))
    })?;
    let Some(text) = doc.get("text").and_then(json::Value::as_str) else {
        return Ok(None);
    };
    let full = format!("{text}}}");
    let body = json::parse_value(full.as_bytes()).map_err(|e| {
        Refusal::Verify(format!("stored admin audit body {prev_seq} malformed: {e}"))
    })?;
    Ok(body
        .get("hash")
        .and_then(json::Value::as_str)
        .map(str::to_owned))
}

fn import_audit(
    store: &dyn ImportStore,
    found: &Survey,
    summary: &mut Summary,
    held_summary: &mut SecureVec,
    report: &mut Report,
) -> Result<(), Refusal> {
    if found.audit_rows.is_empty() {
        return Ok(());
    }

    let (reg_addr, reg_val) = audit_admin_chain_reg()?;
    let mut chain_registered = store
        .read_raw(&[(reg_addr.0, &reg_addr.1)])?
        .into_iter()
        .next()
        .flatten()
        .is_some();

    let first_seq = found.audit_rows[0].row.seq;
    let (mut chain_ok, mut expected_seq, mut expected_prev) = if first_seq == 1 {
        (true, 1u64, String::new())
    } else if first_seq > 1 {
        match recover_prev_verified_hash(store, first_seq - 1)? {
            Some(prev_hash) => (true, first_seq, prev_hash),
            None => (false, first_seq, String::new()),
        }
    } else {
        (false, 1u64, String::new())
    };

    for chunk in found.audit_rows.chunks(CHUNK_ROWS) {
        let mut conds: Vec<RawCommitRow> = Vec::new();
        let mut writes: Vec<RawCommitRow> = Vec::new();
        let mut next_summary = summary.clone();
        let mut wrote_verified = false;
        let mut chunk_audit = 0u64;
        let mut chunk_breaks = 0u64;

        for item in chunk {
            let verified =
                chain_ok && verify_scheme1_audit(&item.row, expected_seq, &expected_prev);
            let (addr, encoded) = if verified {
                expected_seq = expected_seq.saturating_add(1);
                expected_prev.clone_from(&item.row.hash);
                wrote_verified = true;
                encode_audit_verified(&item.row)?
            } else {
                chain_ok = false;
                chunk_breaks += 1;
                encode_audit_legacy(&item.row)?
            };
            conds.push((addr.0, addr.1.clone(), None));
            writes.push((addr.0, addr.1, Some(encoded)));
            conds.push((IMPORT_NS.0, item.key.clone(), Some(item.val.clone())));
            writes.push((IMPORT_NS.0, item.key.clone(), None));
            let t = usize::from(table::AUDIT);
            next_summary.tags[t][2] += 1;
            next_summary.tags[t][3] += 1;
            chunk_audit += 1;
        }

        let mut register_now = false;
        if wrote_verified && !chain_registered {
            conds.push((reg_addr.0, reg_addr.1.clone(), None));
            writes.push((
                reg_addr.0,
                reg_addr.1.clone(),
                Some(SecureVec::from(reg_val.as_slice())),
            ));
            register_now = true;
        }

        let encoded_summary = next_summary.encode();
        conds.push((
            IMPORT_NS.0,
            SUMMARY_KEY.to_vec(),
            Some(held_summary.clone()),
        ));
        writes.push((
            IMPORT_NS.0,
            SUMMARY_KEY.to_vec(),
            Some(encoded_summary.clone()),
        ));

        apply_commit(store, &conds, &writes, "an audit import page")?;
        if register_now {
            chain_registered = true;
        }
        *summary = next_summary;
        *held_summary = encoded_summary;
        report.audit += chunk_audit;
        report.audit_breaks += chunk_breaks;
    }

    Ok(())
}
