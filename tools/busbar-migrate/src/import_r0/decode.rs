// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Pure decoder for 1.5.5 R0 rows staged in `busbar.import.r0` (`IMPORT_NS`).
//!
//! Reads both fixed core-kind R0 tags (`R0_KEY`, `R0_CREDENTIAL`, `R0_REVISION`, `R0_DENY`,
//! `R0_USAGE`, `R0_METERING`, `R0_AUDIT`) and generic legacy tables (`R0_HEAD` + `R0_ROW`),
//! validating column types, counter bounds, and exact integer conservation before any native
//! record is written.

use std::collections::BTreeMap;
use std::fmt;

use busbar_contract::persistence::cells::{self, table, Cell, HEADLESS};
use busbar_contract::records::{scope_kinds, CredentialMeta, ScopeRef, SecretForm, VirtualKey};
use busbar_plugin_sdk::codec::hex_lower;
use busbar_plugin_sdk::json;
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::yaml::{self, prelude::*};

/// The SUMMARY row key (`[R0_SUMMARY]`).
pub const SUMMARY_KEY: &[u8] = &[table::SUMMARY];
/// Prefix of upgrade-attempt marker keys under `IMPORT_NS` (skipped by row scans).
pub const ATTEMPT_PREFIX: &[u8] = b"attempt/";
/// Largest 1.5.5 whole-unit counter that scales by 10^6 into a non-negative `i64` micro-unit.
pub const MAX_WHOLE_UNITS: u64 = (i64::MAX as u64) / 1_000_000;
/// 1.5.5 plaintext recoverable credential envelope prefix.
pub const PLAIN_PREFIX: &str = "v1:plain:";
/// Separator between plane root term and member name in 1.6.0 qualified lanes.
pub const LANE_SEP: char = '\u{1f}';

const SELF_GROUP_PREFIX: &str = "user:";
const SELF_NAME_PREFIX: &str = "self-serve key (";
const SELF_EPOCH_PROBE: u64 = 256;
const BINDING_MARKER_PREFIX: &str = "binding:";

const KEY_COLUMNS: [&str; 11] = [
    "id",
    "name",
    "key_group",
    "labels",
    "enabled",
    "generation_hash",
    "created_at",
    "updated_at",
    "expires_at",
    "deleted_at",
    "revision",
];
const USAGE_COLUMNS: [&str; 5] = [
    "window_start",
    "bucket_id",
    "bucket_scope",
    "requests",
    "billable_requests",
];
const METERING_COLUMNS: [&str; 7] = [
    "bucket",
    "key_id",
    "provider",
    "key_group_at_use",
    "pricing_version",
    "requests",
    "billable_requests",
];
const LEGACY_ROLES: [u8; 3] = [table::KEY, table::USAGE, table::METERING];

/// Why R0 decoding or import refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Counts do not close, or a commit predicate conflicted.
    Verify(String),
    /// A 1.5.5 counter or legacy row structure exceeds 1.6.0 bounds.
    Bounds(String),
    /// Configuration must change first (for example, `auth.signing_key` missing for plain secrets).
    Config(String),
    /// A row does not match what 1.5.5 could have stored.
    Unknown(String),
    /// A newer busbar release wrote or started migrating this store.
    Newer(String),
    /// A retired or unsupported store format was encountered.
    Unsupported(String),
    /// The store plugin returned an I/O or availability error.
    Store(String),
}

impl Refusal {
    /// Canonical prefix word for this refusal category.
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

impl From<Refusal> for busbar_config::errors::Refusal {
    fn from(r: Refusal) -> Self {
        Self::new(9007, r.to_string())
    }
}

/// Scales a 1.5.5 whole-unit counter by 10^6 into micro-units (`0..=i64::MAX`).
#[must_use]
pub fn scale6(v: i64) -> Option<u64> {
    let u = u64::try_from(v).ok()?;
    (u <= MAX_WHOLE_UNITS).then(|| u * 1_000_000)
}

/// Plane mapping from 1.5.5 usage/metering column names to 1.6.0 declared usage classes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyColumns {
    /// Plane root term used to qualify lanes (for example, `"pools"`).
    pub term: String,
    /// Scope kind used for 1.5.5 key grants (for example, `"pool"` -> `allowed_pools`).
    pub grant_kind: String,
    /// `(legacy_column_name, declared_class_name)` pairs.
    pub columns: Vec<(String, String)>,
}

impl LegacyColumns {
    /// Frozen 1.5.5 LLM plane mapping (`pools`, `pool`, and the 1.5.5 token columns).
    #[must_use]
    pub fn llm_default() -> Self {
        Self {
            term: "pools".to_owned(),
            grant_kind: "pool".to_owned(),
            columns: vec![
                ("tokens_input".to_owned(), "input".to_owned()),
                ("tokens_output".to_owned(), "output".to_owned()),
                ("tokens_cache_read".to_owned(), "cache_read".to_owned()),
                ("tokens_cache_write".to_owned(), "cache_write".to_owned()),
                ("tokens_cache_creation".to_owned(), "cache_write".to_owned()),
            ],
        }
    }

    /// Looks up the 1.6.0 class name for a 1.5.5 column name.
    #[must_use]
    pub fn class_for(&self, column: &str) -> Option<&str> {
        self.columns
            .iter()
            .find(|(from, _)| from == column)
            .map(|(_, class)| class.as_str())
    }

    /// Qualifies a 1.5.5 lane under `self.term` unless already qualified.
    #[must_use]
    pub fn qualify_lane(&self, lane: &str) -> String {
        if lane.contains(LANE_SEP) {
            lane.to_owned()
        } else {
            format!("{}{LANE_SEP}{lane}", self.term)
        }
    }
}

/// Self-serve key verification inputs derived from `auth.signing_key` and `config.yaml`.
#[derive(Clone, Copy)]
pub struct SelfKeys<'a> {
    /// 32-byte signing secret used to verify 1.5.5 self-serve key ids.
    pub seed: &'a [u8; 32],
    /// Sole identity provider that could mint self-serve keys, if unambiguous.
    pub provider: Option<&'a str>,
}

/// Derives a 1.5.5 self-serve key id (`vk_<32 hex>`) from `seed`, `user_sub`, and `epoch`.
#[must_use]
pub fn self_subject_id(seed: &[u8; 32], user_sub: &str, epoch: u64) -> String {
    let epoch_text = epoch.to_string();
    let tag = busbar_crypto::hmac_sha256_parts(
        seed,
        &[
            SELF_GROUP_PREFIX.as_bytes(),
            user_sub.as_bytes(),
            b"#",
            epoch_text.as_bytes(),
        ],
    )
    .unwrap_or([0u8; 32]);
    format!("vk_{}", hex_lower(tag.get(..16).unwrap_or_default()))
}

/// Returns the sole identity provider in `config_text` that could mint a self-serve key, or `None`
/// when zero or multiple providers could mint one.
#[must_use]
pub fn sole_self_key_provider(config_text: &str) -> Option<String> {
    let doc: Value = yaml::from_str(config_text).ok()?;
    let chain: Vec<&str> = doc
        .get("auth")
        .and_then(|a| a.get("chain"))
        .and_then(Value::as_sequence)
        .map(|seq| seq.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let mut minting = doc
        .get("identity-providers")
        .and_then(Value::as_mapping)
        .into_iter()
        .flatten()
        .filter_map(|(name, def)| {
            let name = name.as_str()?;
            let hosted = def.get("browser_login").is_some_and(|v| !v.is_null());
            (name != "keys" && (hosted || chain.contains(&name))).then_some(name)
        });
    let sole = minting.next()?;
    minting.next().is_none().then(|| sole.to_owned())
}

/// Extracts the token generation claim from a 1.5.5 `generation_hash` (`binding:<id>:<gen>`).
#[must_use]
pub fn binding_generation(generation_hash: &str) -> &str {
    generation_hash
        .strip_prefix(BINDING_MARKER_PREFIX)
        .and_then(|rest| rest.split_once(':'))
        .map_or(generation_hash, |(_id, gen)| gen)
}

/// Extracts the completed rotation count from a 1.5.5 `generation_hash` (`...:g<N>`).
#[must_use]
pub fn legacy_rotation_count(generation_hash: &str) -> u64 {
    generation_hash
        .rsplit_once(":g")
        .filter(|(_, n)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|(_, n)| n.parse::<u64>().ok())
        .map_or(0, |n| n.saturating_sub(1))
}

/// Returns true when `key` is a data row under `IMPORT_NS` (not SUMMARY, not HEAD, not attempt/).
#[must_use]
pub fn is_data_row(key: &[u8]) -> bool {
    if key == SUMMARY_KEY || key.starts_with(ATTEMPT_PREFIX) {
        return false;
    }
    matches!(cells::tag_of(key), Some(1..=table::LAST | table::ROW))
}

/// Decoded `R0_SUMMARY` row, preserving either the 1..=7 or 1..=8 layout and original digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    pub physical_from: i64,
    pub physical_to: i64,
    pub last: u8,
    /// Per tag `1..=last`: `[source_rows, emitted, consumed_folds, consumed_rows]`.
    pub tags: [[u64; 4]; 9],
    pub headless_cells: u64,
    pub ignored: u64,
    pub digest: Vec<u8>,
}

fn summary_cells(last: usize) -> [usize; 2] {
    let base = 2 + 3 * last + 3;
    [base, base + last]
}

impl Summary {
    /// Decodes a stored `R0_SUMMARY` value.
    pub fn decode(value: &[u8]) -> Result<Self, Refusal> {
        let bad = || Refusal::Unknown("the IMPORT SUMMARY row is malformed".to_owned());
        let cells = cells::decode(value).map_err(|_| bad())?;
        let last = [usize::from(table::ROW), usize::from(table::LAST)]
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

    /// Encodes the updated `R0_SUMMARY` value in its original layout plus consumed-rows tail.
    #[must_use]
    pub fn encode(&self) -> SecureVec {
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

/// One legacy table header (`R0_HEAD`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    pub role: u8,
    pub pk_cells: usize,
    pub names: Vec<String>,
}

fn keyed(key: &[u8]) -> Result<(&str, usize), Refusal> {
    let cells = cells::decode(key.get(1..).unwrap_or_default()).map_err(|_| {
        Refusal::Bounds("a legacy row key is malformed; nothing imported".to_owned())
    })?;
    match cells.first() {
        Some(Cell::Text(id)) => Ok((id, cells.len() - 1)),
        _ => Err(Refusal::Bounds(
            "a legacy row key names no table id; nothing imported".to_owned(),
        )),
    }
}

/// Decodes an `R0_HEAD` entry into `(table_id, Head)`.
pub fn decode_head(key: &[u8], value: &[u8]) -> Result<(String, Head), Refusal> {
    let (id, _) = keyed(key)?;
    let bad = |what: &str| {
        Refusal::Bounds(format!(
            "the head of legacy table `{id}` {what}; nothing imported"
        ))
    };
    let cells = cells::decode(value).map_err(|_| bad("is malformed"))?;
    let (Some(Cell::Text(named)), Some(Cell::Int(role)), Some(Cell::Int(pk))) =
        (cells.first(), cells.get(1), cells.get(2))
    else {
        return Err(bad("is not table id, role, key-cell count"));
    };
    if *named != id {
        return Err(bad("names another table in its value"));
    }
    let role = u8::try_from(*role)
        .ok()
        .filter(|r| LEGACY_ROLES.contains(r))
        .ok_or_else(|| bad("names an unknown role"))?;
    let pk_cells = usize::try_from(*pk).map_err(|_| bad("has a negative key-cell count"))?;
    let mut names = Vec::with_capacity(cells.len().saturating_sub(3));
    for cell in cells.iter().skip(3) {
        let Cell::Text(col) = cell else {
            return Err(bad("has a non-text column name"));
        };
        if col.is_empty() || names.iter().any(|seen: &String| seen == col) {
            return Err(bad("names an empty or duplicate column"));
        }
        names.push((*col).to_owned());
    }
    Ok((
        id.to_owned(),
        Head {
            role,
            pk_cells,
            names,
        },
    ))
}

/// Decoded 1.5.5 fixed-column counters (requests whole, token fields in scale-6 micro-units).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Units {
    pub requests: u64,
    pub billable_requests: u64,
    pub tokens_input: u64,
    pub tokens_output: u64,
    pub tokens_cache_read: u64,
    pub tokens_cache_write: u64,
}

impl Units {
    /// Projects fixed 1.5.5 token columns into `(class_name, micro_units)` under `legacy`.
    pub fn to_classes(&self, legacy: &LegacyColumns) -> Result<BTreeMap<String, u64>, Refusal> {
        let mut out: BTreeMap<String, u64> = BTreeMap::new();
        for (col, count) in [
            ("tokens_input", self.tokens_input),
            ("tokens_output", self.tokens_output),
            ("tokens_cache_read", self.tokens_cache_read),
            ("tokens_cache_write", self.tokens_cache_write),
        ] {
            if count == 0 {
                continue;
            }
            let Some(class) = legacy.class_for(col) else {
                return Err(Refusal::Config(format!(
                    "1.5.5 column `{col}` has no mapped usage class for plane `{}`; nothing written",
                    legacy.term
                )));
            };
            let entry = out.entry(class.to_owned()).or_default();
            *entry = checked_add_micro("fixed", class, *entry, count)?;
        }
        Ok(out)
    }
}

/// Decoded 1.5.5 credential row (secret still plaintext if `plain_secret` is `Some`).
#[derive(Clone)]
pub struct DecodedCredential {
    pub meta: CredentialMeta,
    pub plain_secret: Option<SecureVec>,
}

/// Decoded 1.5.5 denylist row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedDeny {
    pub sub: String,
    pub reason: String,
    pub created_at: u64,
}

/// Decoded 1.5.5 usage cell (either from fixed `R0_USAGE` or folded from `R0_ROW` parts).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedUsage {
    pub bucket: String,
    pub window_start: u64,
    pub headless: bool,
    pub requests: u64,
    pub billable_requests: u64,
    /// `(member_or_lane, class -> micro_units)`.
    pub lanes: Vec<(String, BTreeMap<String, u64>)>,
}

/// Decoded 1.5.5 metering row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedMetering {
    pub day: u64,
    pub key_id: String,
    pub provider: String,
    pub lane: String,
    pub key_group_at_use: String,
    pub pricing_version: String,
    pub requests: u64,
    pub billable_requests: u64,
    pub classes: BTreeMap<String, u64>,
}

/// Decoded 1.5.5 audit log row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedAudit {
    pub seq: u64,
    pub ts: u64,
    pub action: String,
    pub resource: String,
    pub outcome: String,
    pub principal: String,
    pub prev_hash: String,
    pub hash: String,
}

/// Read key for folding legacy usage rows: `(bucket_id, window_start)`.
pub type UsageReadKey = (String, u64);

/// One legacy usage row before folding into a [`DecodedUsage`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsagePart {
    pub table: String,
    pub bucket: String,
    pub window_start: u64,
    pub lane: Option<String>,
    pub requests: u64,
    pub billable_requests: u64,
    pub classes: BTreeMap<String, u64>,
}

impl UsagePart {
    #[must_use]
    pub fn read_key(&self) -> UsageReadKey {
        (self.bucket.clone(), self.window_start)
    }
}

/// Exact integer conservation totals across legacy usage and metering rows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Totals {
    pub requests: u128,
    pub billable_requests: u128,
    pub classes: BTreeMap<String, u128>,
}

impl Totals {
    pub fn add_counts(
        &mut self,
        requests: u64,
        billable_requests: u64,
        classes: &BTreeMap<String, u64>,
    ) -> Result<(), Refusal> {
        let ov = || Refusal::Bounds("1.5.5 ledger totals overflow conservation range".to_owned());
        self.requests = self
            .requests
            .checked_add(u128::from(requests))
            .ok_or_else(ov)?;
        self.billable_requests = self
            .billable_requests
            .checked_add(u128::from(billable_requests))
            .ok_or_else(ov)?;
        for (class, count) in classes {
            if *count == 0 {
                continue;
            }
            let slot = self.classes.entry(class.clone()).or_default();
            *slot = slot.checked_add(u128::from(*count)).ok_or_else(ov)?;
        }
        Ok(())
    }

    pub fn add_usage(&mut self, cell: &DecodedUsage) -> Result<(), Refusal> {
        self.add_counts(cell.requests, cell.billable_requests, &BTreeMap::new())?;
        for (_, classes) in &cell.lanes {
            self.add_counts(0, 0, classes)?;
        }
        Ok(())
    }

    pub fn add_metering(&mut self, row: &DecodedMetering) -> Result<(), Refusal> {
        self.add_counts(row.requests, row.billable_requests, &row.classes)
    }
}

/// Folds every legacy `UsagePart` sharing one `(bucket, window_start)` into a single `DecodedUsage`.
pub struct UsageFold {
    bucket: String,
    window_start: u64,
    has_head: bool,
    requests: u64,
    billable_requests: u64,
    lanes: Vec<(String, BTreeMap<String, u64>)>,
}

impl UsageFold {
    #[must_use]
    pub fn new(bucket: &str, window_start: u64) -> Self {
        Self {
            bucket: bucket.to_owned(),
            window_start,
            has_head: false,
            requests: 0,
            billable_requests: 0,
            lanes: Vec::new(),
        }
    }

    pub fn add(&mut self, part: UsagePart) -> Result<(), Refusal> {
        self.requests = checked_add_whole(&part.table, "requests", self.requests, part.requests)?;
        self.billable_requests = checked_add_whole(
            &part.table,
            "billable_requests",
            self.billable_requests,
            part.billable_requests,
        )?;
        match part.lane {
            None => {
                if self.has_head {
                    return Err(Refusal::Unknown(format!(
                        "legacy table `{}` has duplicate head row for bucket `{}` window {}",
                        part.table, self.bucket, self.window_start
                    )));
                }
                if part.classes.values().any(|&v| v != 0) {
                    return Err(Refusal::Unknown(format!(
                        "legacy table `{}` head row carries non-zero lane counts for bucket `{}` window {}",
                        part.table, self.bucket, self.window_start
                    )));
                }
                self.has_head = true;
            }
            Some(lane) => {
                if self.lanes.iter().any(|(seen, _)| seen == &lane) {
                    return Err(Refusal::Unknown(format!(
                        "legacy table `{}` has duplicate lane `{lane}` for bucket `{}` window {}",
                        part.table, self.bucket, self.window_start
                    )));
                }
                self.lanes.push((lane, part.classes));
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn headless(&self) -> bool {
        !self.has_head
    }

    #[must_use]
    pub fn finish(self) -> DecodedUsage {
        let headless = !self.has_head;
        DecodedUsage {
            bucket: self.bucket,
            window_start: self.window_start,
            headless,
            requests: self.requests,
            billable_requests: self.billable_requests,
            lanes: self.lanes,
        }
    }
}

/// Decoded fixed-tag row from `IMPORT_NS`.
pub enum FixedRow {
    Key {
        key: Box<VirtualKey>,
        self_verified: bool,
        self_unverified: bool,
    },
    Credential {
        cred: Box<DecodedCredential>,
        plain: bool,
    },
    Revision(u64),
    Deny(DecodedDeny),
    Usage {
        usage: DecodedUsage,
        fold: u64,
    },
    Metering(DecodedMetering),
    Audit(DecodedAudit),
}

/// Decoded generic legacy `R0_ROW`.
pub enum LegacyRow {
    Key {
        key: Box<VirtualKey>,
        self_verified: bool,
        self_unverified: bool,
    },
    Metering(DecodedMetering),
    UsagePart(UsagePart),
}

/// Decodes a fixed-tag row (`R0_KEY`, `R0_CREDENTIAL`, `R0_REVISION`, `R0_DENY`, `R0_USAGE`,
/// `R0_METERING`, `R0_AUDIT`).
pub fn decode_fixed_row(
    key: &[u8],
    value: &[u8],
    legacy: &LegacyColumns,
    self_keys: Option<SelfKeys<'_>>,
) -> Result<FixedRow, Refusal> {
    let tag = cells::tag_of(key)
        .ok_or_else(|| Refusal::Unknown("an IMPORT row has an empty key".to_owned()))?;
    let cells = cells::decode(value).map_err(|_| {
        Refusal::Unknown(format!(
            "an IMPORT row of R0 table {tag} is not well-formed cells"
        ))
    })?;
    let cols = Cols { tag, cells };
    match tag {
        table::KEY => {
            let (vk, verified, unverified) =
                decode_fixed_key(&cols, &legacy.grant_kind, self_keys)?;
            Ok(FixedRow::Key {
                key: Box::new(vk),
                self_verified: verified,
                self_unverified: unverified,
            })
        }
        table::CREDENTIAL => decode_credential(&cols),
        table::REVISION => Ok(FixedRow::Revision(cols.time(0)?)),
        table::DENY => Ok(FixedRow::Deny(DecodedDeny {
            sub: cols.text(0)?.to_owned(),
            reason: cols.text(1)?.to_owned(),
            created_at: cols.time(2)?,
        })),
        table::USAGE => decode_fixed_usage(&cols, legacy),
        table::METERING => decode_fixed_metering(&cols, legacy),
        table::AUDIT => Ok(FixedRow::Audit(DecodedAudit {
            seq: cols.time(0)?,
            ts: cols.time(1)?,
            action: cols.text(2)?.to_owned(),
            resource: cols.text(3)?.to_owned(),
            outcome: cols.text(4)?.to_owned(),
            principal: cols.text(5)?.to_owned(),
            prev_hash: cols.text(6)?.to_owned(),
            hash: cols.text(7)?.to_owned(),
        })),
        _ => Err(Refusal::Unknown(format!(
            "unexpected R0 table tag {tag} in IMPORT"
        ))),
    }
}

/// Decodes one `R0_ROW` via its table's `R0_HEAD`.
pub fn decode_legacy_row(
    key: &[u8],
    value: &[u8],
    heads: &BTreeMap<String, Head>,
    legacy: &LegacyColumns,
    self_keys: Option<SelfKeys<'_>>,
) -> Result<LegacyRow, Refusal> {
    let (id, pk) = keyed(key)?;
    let Some(head) = heads.get(id) else {
        return Err(Refusal::Bounds(format!(
            "legacy table `{id}` has rows and no head (R0_HEAD); nothing imported"
        )));
    };
    let bad = |what: &str| {
        Refusal::Bounds(format!(
            "a row of legacy table `{id}` {what}; nothing imported"
        ))
    };
    if pk != head.pk_cells {
        return Err(bad("has another key-cell count than its head states"));
    }
    let cells = cells::decode(value).map_err(|_| bad("is malformed"))?;
    match cells.first() {
        Some(Cell::Text(named)) if *named == id => {}
        _ => return Err(bad("names another table in its value")),
    }
    if cells.len() - 1 != head.names.len() {
        return Err(bad("has another cell count than its head names"));
    }
    let named = Named {
        table: id,
        cells: head
            .names
            .iter()
            .map(String::as_str)
            .zip(cells[1..].iter().copied())
            .collect(),
    };
    match head.role {
        table::KEY => {
            if let Some((col, _)) = named.cells.iter().find(|(n, _)| {
                !KEY_COLUMNS.contains(n) && scope_kinds::kind_for_wire_field(n).is_none()
            }) {
                return Err(Refusal::Unknown(format!(
                    "column `{col}` of legacy key table `{id}` is not one 1.6.0 reads; nothing written"
                )));
            }
            let (vk, verified, unverified) =
                decode_named_key(&named, &legacy.grant_kind, self_keys)?;
            Ok(LegacyRow::Key {
                key: Box::new(vk),
                self_verified: verified,
                self_unverified: unverified,
            })
        }
        table::METERING => {
            let lane_col = named
                .lane_column(&METERING_COLUMNS, legacy)?
                .ok_or_else(|| {
                    Refusal::Unknown(format!(
                        "legacy metering table `{id}` has no lane column; nothing written"
                    ))
                })?;
            let mut own: Vec<&str> = METERING_COLUMNS.to_vec();
            own.push(lane_col);
            Ok(LegacyRow::Metering(DecodedMetering {
                day: day_bucket(&named)?,
                key_id: named.text("key_id")?.to_owned(),
                provider: named.text("provider")?.to_owned(),
                lane: named.text(lane_col)?.to_owned(),
                key_group_at_use: named.text("key_group_at_use")?.to_owned(),
                pricing_version: named.text("pricing_version")?.to_owned(),
                requests: named.clamped("requests")?,
                billable_requests: named.clamped("billable_requests")?,
                classes: named.classes(&own, legacy)?,
            }))
        }
        _ => decode_legacy_usage_part(&named, legacy).map(LegacyRow::UsagePart),
    }
}

struct Cols<'a> {
    tag: u8,
    cells: Vec<Cell<'a>>,
}

impl<'a> Cols<'a> {
    fn unknown(&self, what: &str) -> Refusal {
        Refusal::Unknown(format!(
            "an IMPORT row of R0 table {} is not what 1.5.5 reads: {what}",
            self.tag
        ))
    }

    fn get(&self, i: usize) -> Result<Cell<'a>, Refusal> {
        self.cells
            .get(i)
            .copied()
            .ok_or_else(|| self.unknown("a column is missing"))
    }

    fn text(&self, i: usize) -> Result<&'a str, Refusal> {
        match self.get(i)? {
            Cell::Text(t) => Ok(t),
            _ => Err(self.unknown("a text column holds another type")),
        }
    }

    fn opt_text(&self, i: usize) -> Result<Option<&'a str>, Refusal> {
        match self.get(i)? {
            Cell::Null => Ok(None),
            Cell::Text(t) => Ok(Some(t)),
            _ => Err(self.unknown("a text column holds another type")),
        }
    }

    fn int(&self, i: usize) -> Result<i64, Refusal> {
        match self.get(i)? {
            Cell::Int(v) => Ok(v),
            _ => Err(self.unknown("an integer column holds another type")),
        }
    }

    fn opt_int(&self, i: usize) -> Result<Option<i64>, Refusal> {
        match self.get(i)? {
            Cell::Null => Ok(None),
            Cell::Int(v) => Ok(Some(v)),
            _ => Err(self.unknown("an integer column holds another type")),
        }
    }

    fn time(&self, i: usize) -> Result<u64, Refusal> {
        u64::try_from(self.int(i)?).map_err(|_| self.unknown("a time or revision is negative"))
    }

    fn opt_time(&self, i: usize) -> Result<Option<u64>, Refusal> {
        self.opt_int(i)?
            .map(|v| u64::try_from(v).map_err(|_| self.unknown("a time is negative")))
            .transpose()
    }

    fn whole(&self, i: usize) -> Result<u64, Refusal> {
        u64::try_from(self.int(i)?).map_err(|_| self.unknown("a request count is negative"))
    }

    fn units(&self, i: usize, field: &str, at: &str) -> Result<u64, Refusal> {
        let v = self.int(i)?;
        scale6(v).ok_or_else(|| {
            Refusal::Bounds(format!(
                "R0 table {}: 1.5.5 counter `{field}` = {v} at {at} exceeds 1.6.0 range",
                self.tag
            ))
        })
    }

    fn six(&self, i: usize, at: &str) -> Result<Units, Refusal> {
        Ok(Units {
            requests: self.whole(i)?,
            billable_requests: self.whole(i + 1)?,
            tokens_input: self.units(i + 2, "tokens_input", at)?,
            tokens_output: self.units(i + 3, "tokens_output", at)?,
            tokens_cache_read: self.units(i + 4, "tokens_cache_read", at)?,
            tokens_cache_write: self.units(i + 5, "tokens_cache_write", at)?,
        })
    }
}

struct Named<'a> {
    table: &'a str,
    cells: Vec<(&'a str, Cell<'a>)>,
}

impl<'a> Named<'a> {
    fn get(&self, name: &str) -> Result<Cell<'a>, Refusal> {
        self.cells
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, c)| *c)
            .ok_or_else(|| {
                Refusal::Unknown(format!(
                    "legacy table `{}` is missing column `{name}`; nothing written",
                    self.table
                ))
            })
    }

    fn has(&self, name: &str) -> bool {
        self.cells.iter().any(|(n, _)| *n == name)
    }

    fn wrong(&self, name: &str, what: &str) -> Refusal {
        Refusal::Unknown(format!(
            "column `{name}` of legacy table `{}` {what}; nothing written",
            self.table
        ))
    }

    fn text(&self, name: &str) -> Result<&'a str, Refusal> {
        match self.get(name)? {
            Cell::Text(t) => Ok(t),
            _ => Err(self.wrong(name, "is not text")),
        }
    }

    fn opt_text(&self, name: &str) -> Result<Option<&'a str>, Refusal> {
        match self.get(name)? {
            Cell::Null => Ok(None),
            Cell::Text(t) => Ok(Some(t)),
            _ => Err(self.wrong(name, "is not text")),
        }
    }

    fn int(&self, name: &str) -> Result<i64, Refusal> {
        match self.get(name)? {
            Cell::Int(v) => Ok(v),
            _ => Err(self.wrong(name, "is not an integer")),
        }
    }

    fn time(&self, name: &str) -> Result<u64, Refusal> {
        u64::try_from(self.int(name)?).map_err(|_| self.wrong(name, "is negative"))
    }

    fn opt_time(&self, name: &str) -> Result<Option<u64>, Refusal> {
        match self.get(name)? {
            Cell::Null => Ok(None),
            Cell::Int(v) => u64::try_from(v)
                .map(Some)
                .map_err(|_| self.wrong(name, "is negative")),
            _ => Err(self.wrong(name, "is not an integer")),
        }
    }

    fn clamped(&self, name: &str) -> Result<u64, Refusal> {
        Ok(self.int(name)?.max(0).unsigned_abs())
    }

    fn lane_column(
        &self,
        own: &[&str],
        legacy: &LegacyColumns,
    ) -> Result<Option<&'a str>, Refusal> {
        let mut rest = self
            .cells
            .iter()
            .map(|(name, _)| *name)
            .filter(|name| !own.contains(name) && legacy.class_for(name).is_none());
        let lane = rest.next();
        if let Some(extra) = rest.next() {
            return Err(self.unnamed(extra, legacy));
        }
        Ok(lane)
    }

    fn unnamed(&self, name: &str, legacy: &LegacyColumns) -> Refusal {
        Refusal::Unknown(format!(
            "column `{name}` of legacy table `{}` is neither a core column nor mapped by plane `{}`; nothing written",
            self.table, legacy.term
        ))
    }

    fn classes(
        &self,
        own: &[&str],
        legacy: &LegacyColumns,
    ) -> Result<BTreeMap<String, u64>, Refusal> {
        let mut out: BTreeMap<String, u64> = BTreeMap::new();
        for (name, cell) in &self.cells {
            if own.contains(name) {
                continue;
            }
            let Some(class) = legacy.class_for(name) else {
                return Err(self.unnamed(name, legacy));
            };
            let Cell::Int(v) = cell else {
                return Err(self.wrong(name, "is not an integer"));
            };
            let clamped = (*v).max(0);
            let micro = scale6(clamped).ok_or_else(|| {
                Refusal::Bounds(format!(
                    "legacy table `{}` column `{name}` = {clamped} exceeds 1.6.0 range",
                    self.table
                ))
            })?;
            if micro == 0 {
                continue;
            }
            let slot = out.entry(class.to_owned()).or_default();
            *slot = checked_add_micro(self.table, class, *slot, micro)?;
        }
        Ok(out)
    }
}

fn checked_add_whole(table: &str, field: &str, a: u64, b: u64) -> Result<u64, Refusal> {
    a.checked_add(b).ok_or_else(|| {
        Refusal::Bounds(format!(
            "table `{table}` field `{field}` overflows u64 during 1.5.5 import"
        ))
    })
}

fn checked_add_micro(table: &str, class: &str, a: u64, b: u64) -> Result<u64, Refusal> {
    let max_micro = i64::MAX as u64;
    a.checked_add(b)
        .filter(|sum| *sum <= max_micro)
        .ok_or_else(|| {
            Refusal::Bounds(format!(
                "table `{table}` usage class `{class}` overflows 1.6.0 micro-unit range"
            ))
        })
}

fn resolve_self_key(
    key: &mut VirtualKey,
    grant_kind: &str,
    self_keys: Option<SelfKeys<'_>>,
) -> (bool, bool) {
    if key.allowed_scopes.is_none() {
        key.allowed_scopes = Some(vec![ScopeRef::of(grant_kind, "*")]);
    }
    if key.idp_subject.is_some() {
        return (false, false);
    }
    let candidate = key
        .group
        .as_deref()
        .and_then(|g| g.strip_prefix(SELF_GROUP_PREFIX))
        .or_else(|| {
            key.name
                .strip_prefix(SELF_NAME_PREFIX)
                .and_then(|rest| rest.strip_suffix(')'))
        })
        .filter(|sub| !sub.is_empty())
        .map(str::to_owned);
    let Some(sub) = candidate else {
        return (false, false);
    };
    let Some(SelfKeys { seed, provider }) = self_keys else {
        return (false, true);
    };
    let marker_epoch = key
        .generation_hash
        .strip_prefix(BINDING_MARKER_PREFIX)
        .and_then(|rest| rest.rsplit_once(':'))
        .and_then(|(id, ep)| (id == key.id).then(|| ep.parse::<u64>().ok()).flatten());
    let verified = marker_epoch
        .into_iter()
        .chain(0..=SELF_EPOCH_PROBE)
        .any(|epoch| self_subject_id(seed, &sub, epoch) == key.id);
    if !verified {
        return (false, true);
    }
    key.idp_subject = Some(sub);
    key.binding_mode = Some("user-bound".to_owned());
    key.idp_provider = provider.map(str::to_owned);
    (true, false)
}

fn decode_fixed_key(
    cols: &Cols<'_>,
    grant_kind: &str,
    self_keys: Option<SelfKeys<'_>>,
) -> Result<(VirtualKey, bool, bool), Refusal> {
    let scopes = cols
        .opt_text(3)?
        .map(|raw| {
            json::parse_str::<Vec<String>>(raw)
                .map_err(|_| cols.unknown(&format!("its `{grant_kind}` grant is not a JSON array")))
        })
        .transpose()?;
    let labels: BTreeMap<String, String> = json::parse_str(cols.text(4)?)
        .map_err(|_| cols.unknown("labels is not a JSON object of strings"))?;
    let enabled = match cols.int(5)? {
        0 => false,
        1 => true,
        _ => return Err(cols.unknown("enabled is not 0 or 1")),
    };
    cols.time(8)?;
    let mut vk = VirtualKey {
        id: cols.text(0)?.to_owned(),
        name: cols.text(1)?.to_owned(),
        group: cols
            .opt_text(2)?
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        allowed_scopes: scopes.map(|names| {
            names
                .into_iter()
                .map(|name| ScopeRef::of(grant_kind, name))
                .collect()
        }),
        labels,
        enabled,
        generation_hash: cols.text(6)?.to_owned(),
        created_at: cols.time(7)?,
        expires_at: cols.opt_time(9)?,
        deleted_at: cols.opt_time(10)?,
        revision: cols.time(11)?,
        migrated_from: Some("1.5.5".to_owned()),
        ..VirtualKey::default()
    };
    let (verified, unverified) = resolve_self_key(&mut vk, grant_kind, self_keys);
    Ok((vk, verified, unverified))
}

fn decode_named_key(
    named: &Named<'_>,
    default_grant_kind: &str,
    self_keys: Option<SelfKeys<'_>>,
) -> Result<(VirtualKey, bool, bool), Refusal> {
    let mut grant_cols = named
        .cells
        .iter()
        .filter_map(|(col, cell)| Some((scope_kinds::kind_for_wire_field(col)?, *col, *cell)));
    let (grant_kind, allowed_scopes) = match (grant_cols.next(), grant_cols.next()) {
        (Some((kind, col, cell)), None) => {
            let parsed = match cell {
                Cell::Null => None,
                Cell::Text(raw) => {
                    let names: Vec<String> = json::parse_str(raw)
                        .map_err(|_| named.wrong(col, "is not a JSON string array"))?;
                    Some(
                        names
                            .into_iter()
                            .map(|name| ScopeRef::of(&kind, name))
                            .collect(),
                    )
                }
                _ => return Err(named.wrong(col, "is not text or NULL")),
            };
            (kind, parsed)
        }
        (None, _) => (default_grant_kind.to_owned(), None),
        (Some(_), Some((_, second, _))) => {
            return Err(named.wrong(second, "is a second scope-grant column"));
        }
    };
    let labels: BTreeMap<String, String> = json::parse_str(named.text("labels")?)
        .map_err(|_| named.wrong("labels", "is not a JSON object of strings"))?;
    let enabled = match named.get("enabled")? {
        Cell::Int(0) => false,
        Cell::Int(1) => true,
        Cell::Text("0" | "false" | "FALSE" | "f") => false,
        Cell::Text("1" | "true" | "TRUE" | "t") => true,
        _ => return Err(named.wrong("enabled", "is not a boolean or 0/1")),
    };
    if named.has("updated_at") {
        named.time("updated_at")?;
    }
    let group = named
        .opt_text("key_group")?
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let mut vk = VirtualKey {
        id: named.text("id")?.to_owned(),
        name: named.text("name")?.to_owned(),
        group,
        allowed_scopes,
        labels,
        enabled,
        generation_hash: named.text("generation_hash")?.to_owned(),
        created_at: named.time("created_at")?,
        expires_at: named.opt_time("expires_at")?,
        deleted_at: named.opt_time("deleted_at")?,
        revision: named.clamped("revision")?,
        migrated_from: Some("1.5.5".to_owned()),
        ..VirtualKey::default()
    };
    let (verified, unverified) = resolve_self_key(&mut vk, &grant_kind, self_keys);
    Ok((vk, verified, unverified))
}

fn decode_credential(cols: &Cols<'_>) -> Result<FixedRow, Refusal> {
    let form = match cols.text(6)? {
        "none" => SecretForm::None,
        "recoverable" => SecretForm::Recoverable,
        "digest" => SecretForm::Digest,
        _ => {
            return Err(cols.unknown("secret_form is not none, recoverable or digest"));
        }
    };
    let slot = u8::try_from(cols.int(3)?)
        .ok()
        .filter(|s| *s <= 1)
        .ok_or_else(|| cols.unknown("slot is not 0 or 1"))?;
    let meta = CredentialMeta {
        id: cols.text(0)?.to_owned(),
        key_id: cols.text(1)?.to_owned(),
        kind: cols.text(2)?.to_owned(),
        slot,
        public_id: cols.text(4)?.to_owned(),
        secret_form: form,
        created_at: cols.time(7)?,
        updated_at: cols.time(8)?,
        expires_at: cols.opt_time(9)?,
        revoked_at: cols.opt_time(10)?,
        revoke_reason: cols.opt_text(11)?.map(str::to_owned),
        revision: cols.time(12)?,
    };
    let stored = cols.opt_text(5)?;
    if (form == SecretForm::None) != stored.is_none() {
        return Err(cols.unknown("secret must be NULL exactly when secret_form is none"));
    }
    let plain_secret = match (form, stored) {
        (SecretForm::Recoverable, Some(s)) => {
            let plain = s
                .strip_prefix(PLAIN_PREFIX)
                .ok_or_else(|| cols.unknown("a recoverable secret is not a v1:plain: envelope"))?;
            Some(SecureVec::from(plain.as_bytes()))
        }
        _ => None,
    };
    let plain = plain_secret.is_some();
    Ok(FixedRow::Credential {
        cred: Box::new(DecodedCredential { meta, plain_secret }),
        plain,
    })
}

fn decode_fixed_usage(cols: &Cols<'_>, legacy: &LegacyColumns) -> Result<FixedRow, Refusal> {
    let flags = cols.int(0)?;
    if flags & !HEADLESS != 0 {
        return Err(cols.unknown("usage flags carry an unknown bit"));
    }
    let headless = flags & HEADLESS != 0;
    let bucket = cols.text(1)?;
    let window_start = cols.time(2)?;
    let at = format!("bucket {bucket}, window {window_start}");
    let requests = cols.whole(3)?;
    let billable_requests = cols.whole(4)?;
    let rest = cols.cells.len().saturating_sub(5);
    if !rest.is_multiple_of(7) {
        return Err(cols.unknown("usage lane entries are not groups of 7 cells"));
    }
    let mut lanes = Vec::with_capacity(rest / 7);
    for m in 0..rest / 7 {
        let i = 5 + 7 * m;
        let lane = cols.text(i)?;
        let lane_at = format!("{at}, lane {lane}");
        let u = cols.six(i + 1, &lane_at)?;
        let classes = u.to_classes(legacy)?;
        lanes.push((lane.to_owned(), classes));
    }
    let fold = u64::from(!headless) + lanes.len() as u64;
    Ok(FixedRow::Usage {
        usage: DecodedUsage {
            bucket: bucket.to_owned(),
            window_start,
            headless,
            requests,
            billable_requests,
            lanes,
        },
        fold,
    })
}

fn decode_fixed_metering(cols: &Cols<'_>, legacy: &LegacyColumns) -> Result<FixedRow, Refusal> {
    let day = match cols.get(0)? {
        Cell::Int(v) => {
            u64::try_from(v).map_err(|_| cols.unknown("metering bucket is negative"))?
        }
        Cell::Text(s) => s
            .parse::<u64>()
            .map_err(|_| cols.unknown("metering bucket is not an unsigned integer"))?,
        _ => return Err(cols.unknown("metering bucket is not integer or text")),
    };
    let key_id = cols.text(1)?;
    let provider = cols.text(2)?;
    let lane = cols.text(3)?;
    let group = cols.text(4)?;
    let pricing_version = cols.text(5)?;
    let at = format!("bucket {day}, key {key_id}, lane {lane}");
    let u = cols.six(6, &at)?;
    let classes = u.to_classes(legacy)?;
    Ok(FixedRow::Metering(DecodedMetering {
        day,
        key_id: key_id.to_owned(),
        provider: provider.to_owned(),
        lane: lane.to_owned(),
        key_group_at_use: group.to_owned(),
        pricing_version: pricing_version.to_owned(),
        requests: u.requests,
        billable_requests: u.billable_requests,
        classes,
    }))
}

fn day_bucket(named: &Named<'_>) -> Result<u64, Refusal> {
    match named.get("bucket")? {
        Cell::Int(v) => u64::try_from(v).map_err(|_| named.wrong("bucket", "is negative")),
        Cell::Text(s) => s
            .parse::<u64>()
            .map_err(|_| named.wrong("bucket", "is not an unsigned integer")),
        _ => Err(named.wrong("bucket", "is not an integer or decimal text")),
    }
}

fn decode_legacy_usage_part(
    named: &Named<'_>,
    legacy: &LegacyColumns,
) -> Result<UsagePart, Refusal> {
    let lane_col = named.lane_column(&USAGE_COLUMNS, legacy)?;
    let mut own: Vec<&str> = USAGE_COLUMNS.to_vec();
    if let Some(col) = lane_col {
        own.push(col);
    }
    if named.has("bucket_scope") {
        let _ = named.opt_text("bucket_scope")?;
    }
    let bucket = named.text("bucket_id")?.to_owned();
    let window_start = named.time("window_start")?;
    let lane = match lane_col {
        Some(col) => named
            .opt_text(col)?
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        None => None,
    };
    Ok(UsagePart {
        table: named.table.to_owned(),
        bucket,
        window_start,
        lane,
        requests: named.clamped("requests")?,
        billable_requests: named.clamped("billable_requests")?,
        classes: named.classes(&own, legacy)?,
    })
}
