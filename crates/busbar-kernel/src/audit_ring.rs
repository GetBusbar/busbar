// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use serde::Serialize;

/// One admin audit record. `outcome` is a stable token tooling can branch on. The record is
/// HASH-CHAINED for tamper-EVIDENCE: `hash` is the SHA-256 of bytes fixed by this record's own
/// `scheme` (the recipe is on `hash`), and `prev_hash` is the preceding entry's `hash`. Recomputing
/// the chain detects any altered/reordered/deleted entry (detection, not prevention; a compromised
/// host can still rewrite the whole chain; prevention is shipping the log off-box to a SIEM).
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct AuditEntry {
    /// The chain this record belongs to: the node id of the node that wrote it (`node_<16 hex>`), or
    /// `admin` for the deployment's single chain from before per-node chains (1.5.5 and earlier
    /// 1.6 builds; closed, never appended to by a node). Every node writes its own chain; `seq` and
    /// `prev_hash` are positions within this chain only.
    #[serde(default = "audit_chain_default")]
    pub chain: String,
    /// Monotonic sequence number within `chain` (1-based).
    pub seq: u64,
    /// Unix seconds when the mutation was attempted.
    pub ts: u64,
    /// The action, `noun.verb` (e.g. `hook.register`, `hook.delete`).
    pub action: String,
    /// The resource acted on (e.g. `hook:compress`). Never a secret.
    pub resource: String,
    /// Stable outcome token: `applied` (mutation committed) | `rejected` (validation/conflict, nothing
    /// changed) | `degraded` (the engine recorded a fault or reduced function; no write was refused).
    pub outcome: String,
    /// WHO: the authenticated principal id that attempted the mutation (`admin` for the operator
    /// token; a virtual-key id or an external module's principal id otherwise). Attribution, never a
    /// credential.
    pub principal: String,
    /// The preceding entry's `hash` (empty for the first entry of the process, or the oldest retained
    /// entry whose predecessor was pruned).
    pub prev_hash: String,
    /// The tamper-evidence digest: lowercase hex SHA-256 over the bytes this record's `scheme` names.
    /// Integers are written in decimal ASCII and strings as their UTF-8 bytes unless stated.
    ///
    /// Scheme 1: `prev_hash|seq|ts|action|resource|outcome|principal`, the fields joined by `|`
    /// (1.5.5's formula).
    ///
    /// Scheme 2: `prev_hash|seq` as in scheme 1, then one zero byte (0x00), then `ts`, `action`,
    /// `resource`, `outcome` and `principal`, each as its byte length (8 bytes, big-endian) followed
    /// by its bytes; `ts` is its 8-byte big-endian value, so its length is 8.
    ///
    /// Scheme 3 (ADMIN-API-1.6 section 7.2): `prev_hash|seq` as before, then the row suffix: one 0x03
    /// byte, `ts` as scheme 2 writes it, `action`, `resource`, `outcome` and `principal` each
    /// length-prefixed, then `config_generation`, `request_id`, `idempotency_key`, `kind` and
    /// `instance` (each length-prefixed: a single 0x00 byte when absent, 0x01 and the bytes when
    /// present), `sections_changed` (an 8-byte big-endian count, then each name length-prefixed),
    /// `severity` and `message` (length-prefixed) and `data` as one length-prefixed field holding its
    /// canonical JSON (members in ascending order of their names' UTF-8 bytes, no whitespace,
    /// minimal string escapes), so every member of `data` is inside the digest.
    ///
    /// Scheme 4 (the admin API 1.6 single-shape design, section 7.1): `prev_hash|seq` as before, then one 0x04 byte
    /// and scheme 3's row fields in scheme 3's order and framing (`ts` is `at_ms` divided by 1000),
    /// then `at_ms` as its 8-byte big-endian value, then `client_request_id`, `trace_id`,
    /// `operation_id` and `on_behalf_of` (each framed like `request_id`), then `unconditional` as one
    /// byte (0x01 when true, 0x00 when false), then `before_digest` and `after_digest` (framed like
    /// `request_id`). A member this record does not serve is absent (a single 0x00 field).
    pub hash: String,
    /// WHICH RECIPE `hash` was sealed under: 1 (the 1.5.5 pipe join), 2 (length-prefixed fields), 3 (the row fields)
    /// or 4 (the row fields and the request fields); all are stated on `hash`. A record is sealed under 4
    /// when it is written through the row path (`AUDIT.record_by` and `emit_row_now`: every admin
    /// request's rows; an earlier engine sealed those under 3), under 1 otherwise when its
    /// `action`, `resource` and `outcome` carry no `|`, and under 2 when they do, so its fields always
    /// read back exactly. A
    /// record without this field is scheme 1. A verifier checks each record under its own scheme.
    #[serde(default = "audit_scheme_default")]
    pub scheme: u8,
    /// The durable config generation after the change (the `config_generation` `GET /info` and
    /// the config ETag report, never the per-process `config_version`), as a decimal string: on
    /// every applied row of a config-changing request, null otherwise.
    #[serde(default)]
    pub config_generation: Option<String>,
    /// The config sections the change touched (empty when it touched none, or none is known).
    #[serde(default)]
    pub sections_changed: Vec<String>,
    /// The admin request's id (its `X-Request-Id`), null for a row no request caused.
    #[serde(default)]
    pub request_id: Option<String>,
    /// The request's `Idempotency-Key`, null when it carried none.
    #[serde(default)]
    pub idempotency_key: Option<String>,
    /// The engine kind of the instance an engine event is about.
    #[serde(default)]
    pub kind: Option<String>,
    /// The instance an engine event is about.
    #[serde(default)]
    pub instance: Option<String>,
    /// `info`, `warning` or `error`.
    #[serde(default = "audit_severity_default")]
    pub severity: String,
    /// Core-written text for the row; empty for rows from before scheme 3.
    #[serde(default)]
    pub message: String,
    /// Members typed per action. Always an object; `{}` when the action has none.
    #[serde(default)]
    pub data: AuditData,
    /// Epoch milliseconds of the same instant as `ts`, sealed by scheme 4; absent on older schemes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_ms: Option<u64>,
    /// Scheme 4: whether the request was admitted on `If-Match: *`, a deliberately unconditional
    /// mutation; absent on older schemes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unconditional: Option<bool>,
    /// Scheme 4: the caller's own `X-Request-Id`, kept beside the minted `request_id`; absent when
    /// the request sent none (or an invalid one), and on older schemes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_request_id: Option<String>,
    /// Scheme 4: the W3C trace id the request arrived in (32 lowercase hex digits); absent when it
    /// arrived in none, and on older schemes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    /// Scheme 4: the operation the request created (`GET /operations/{key}` serves the same id);
    /// absent when it created none, and on older schemes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    /// TRUE only for entries THIS process appended live (the seam's live emit). Seeded entries — restored from the durable store — are FALSE. `#[serde(skip)]` gives
    /// the right default (false) on the encoded/store-seeding paths; the live-append sites set it true
    /// explicitly. It carries no ring logic now that the durable rebase is retired; the boot-verify
    /// golden still asserts restored entries come back seeded (`false`).
    ///
    /// It is now WRITE-ONLY outside tests (every fill site sets it; only the boot-verify golden and the
    /// seam round-trip witness read it back), so its read is `cfg(test)`; the field is retained as the
    /// seam↔ring provenance marker those witnesses assert on.
    #[serde(skip)]
    pub recorded_here: bool,
}

pub const AUDIT_SCHEME_PIPE: u8 = 1;

pub const AUDIT_SCHEME_LENGTH_PREFIXED: u8 = 2;

pub const AUDIT_SCHEME_ROW: u8 = 3;

pub const AUDIT_SCHEME_ROW4: u8 = 4;

/// The severities a row may carry.
pub const SEVERITIES: [&str; 3] = ["info", "warning", "error"];

fn audit_severity_default() -> String {
    SEVERITIES[0].to_string()
}

/// The deployment's single admin chain from before per-node chains: read in place, never appended
/// to by a node.
pub const AUDIT_CHAIN_SINGLE: &str = "admin";

fn audit_chain_default() -> String {
    AUDIT_CHAIN_SINGLE.to_string()
}

/// Where a record sits in the fleet view: its chain's running instant in milliseconds (the latest
/// `at_ms`, or `ts * 1000`, of it and of every earlier record of its chain), then its chain, then its
/// place in that chain. The fleet view of every node's chain is ordered by this; one chain alone is
/// ordered by `seq`.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AuditPosition {
    pub at_ms: u64,
    pub chain: String,
    pub seq: u64,
    /// Distinguishes retained rows sharing this position.
    pub fork_hash: Option<String>,
    /// Fleet expiry acknowledged by a scoped restart cursor. Row positions omit it.
    pub fleet_resume: Option<Box<AuditPosition>>,
    /// What an ascending page's cursor knows of the rows behind it, so a row arriving there later
    /// is served, never skipped (see `audit::cursor`). A position built inside a read (a row's, a
    /// restart's) carries none and pages by plain keyset; minted, it says nothing is behind it, so
    /// every cursor that comes back carries evidence.
    pub evidence: Option<Box<crate::audit::cursor::CursorEvidence>>,
}

impl AuditPosition {
    /// The cursor key the server hands out for this position, tagged for the reader `scope` (the
    /// operation and the filters of the read that mints it): `v1:` (`audit::cursor`) over the
    /// position (`<at_ms>.<chain>.<seq>`, the numbers zero-padded to 20 digits; with a fork hash or
    /// a fleet restart inside) and its evidence (none behind it when the position carries none).
    /// There is one format: every key minted is v1, and [`Self::parse_in`] reads v1 only. `None`
    /// when the key would pass its cap (`audit::cursor::KEY_MAX`): the server mints nothing rather
    /// than a cursor it would refuse.
    #[must_use]
    pub fn mint(&self, scope: &str) -> Option<String> {
        let none = crate::audit::cursor::CursorEvidence::default();
        let evidence = self.evidence.as_deref().unwrap_or(&none);
        crate::audit::cursor::encode(&self.plain_key(), evidence, scope)
            .map(|key| format!("v1:{key}"))
    }

    /// [`Self::mint`] for a test that knows it fits.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn key_in(&self, scope: &str) -> String {
        self.mint(scope).expect("a cursor within its cap")
    }

    /// [`Self::key_in`] unscoped.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn key(&self) -> String {
        self.key_in("")
    }

    /// Where a walk starts: before every row, with nothing behind it. A reader whose cursor is
    /// refused as one of an untagged (pre-release) form restarts from here.
    #[must_use]
    pub fn walk_start() -> Self {
        Self {
            evidence: Some(Box::default()),
            ..Self::default()
        }
    }

    fn plain_key(&self) -> String {
        let key = self.row_key();
        match &self.fleet_resume {
            Some(fleet) => format!("v3:{}:{}", hex::encode(key), hex::encode(fleet.row_key())),
            None => key,
        }
    }

    fn row_key(&self) -> String {
        let key = format!("{:020}.{}.{:020}", self.at_ms, self.chain, self.seq);
        match &self.fork_hash {
            Some(hash) => format!("v2:{key}:{}", hex::encode(hash)),
            None => key,
        }
    }

    /// [`Self::parse_in`] unscoped.
    #[must_use]
    pub fn parse(key: &str) -> Option<Self> {
        Self::parse_in(key, "")
    }

    /// The position a [`Self::mint`] for `scope` names; `None` for anything else: a key edited,
    /// minted for another scope or under a key this node no longer holds, and every key of an
    /// untagged (pre-release) form (never accepted, see [`Self::is_legacy_key`]).
    #[must_use]
    pub fn parse_in(key: &str, scope: &str) -> Option<Self> {
        let wrapped = key.strip_prefix("v1:")?;
        let (base, evidence) = crate::audit::cursor::decode(wrapped, scope)?;
        let mut position = Self::parse_plain(&base)?;
        position.evidence = Some(Box::new(evidence));
        Some(position)
    }

    /// Count and audit (rate-limited, subject `principal`) a `key` [`Self::parse_in`] refused when its
    /// tag failed for `scope`; any other refusal (malformed, an untagged (pre-release) form) is not recorded.
    pub fn note_refused(key: &str, scope: &str, principal: &str) {
        if key
            .strip_prefix("v1:")
            .is_some_and(|wrapped| crate::audit::cursor::bad_signature(wrapped, scope))
        {
            crate::audit::cursor::refuse_bad_signature(principal);
        }
    }

    /// Whether `key` is a well-formed key of an untagged (pre-release) form (refused by
    /// [`Self::parse_in`]): its reader is told to restart the walk, not that it sent garbage.
    #[must_use]
    pub fn is_legacy_key(key: &str) -> bool {
        !key.starts_with("v1:") && Self::parse_plain(key).is_some()
    }

    fn parse_plain(key: &str) -> Option<Self> {
        if let Some(compound) = key.strip_prefix("v3:") {
            let (scoped, fleet) = compound.split_once(':')?;
            let scoped = String::from_utf8(hex::decode(scoped).ok()?).ok()?;
            let fleet = String::from_utf8(hex::decode(fleet).ok()?).ok()?;
            let mut position = Self::parse_row_key(&scoped)?;
            position.fleet_resume = Some(Box::new(Self::parse_row_key(&fleet)?));
            return Some(position);
        }
        Self::parse_row_key(key)
    }

    fn parse_row_key(key: &str) -> Option<Self> {
        let (key, fork_hash) = match key.strip_prefix("v2:") {
            Some(key) => {
                let (base, hash) = key.rsplit_once(':')?;
                (base, Some(String::from_utf8(hex::decode(hash).ok()?).ok()?))
            }
            None => (key, None),
        };
        let (at_ms, rest) = key.split_once('.')?;
        let (chain, seq) = rest.rsplit_once('.')?;
        let digits = |s: &str| s.len() == 20 && s.bytes().all(|b| b.is_ascii_digit());
        if !digits(at_ms) || !digits(seq) {
            return None;
        }
        Some(Self {
            at_ms: at_ms.parse().ok()?,
            chain: chain.to_owned(),
            seq: seq.parse().ok()?,
            fork_hash,
            fleet_resume: None,
            evidence: None,
        })
    }

    /// The position just before this one in its own chain: reading strictly after it starts at
    /// this record.
    #[must_use]
    pub fn before(&self) -> Self {
        Self {
            seq: self.seq.saturating_sub(1),
            fork_hash: None,
            fleet_resume: None,
            evidence: None,
            ..self.clone()
        }
    }
}

impl AuditEntry {
    /// The instant the fleet view orders this record by, in milliseconds.
    #[must_use]
    pub fn order_ms(&self) -> u64 {
        self.at_ms.unwrap_or(self.ts.saturating_mul(1000))
    }
}

/// One chain as a page observed it: what is retained of it and its newest record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct AuditChainSpan {
    /// The chain (see `AuditEntry::chain`).
    pub chain: String,
    /// Lowest and highest retained `seq` of the chain, as decimal strings.
    pub retained_from: String,
    pub retained_to: String,
    /// How many of the chain's records are retained, as a decimal string. Less than
    /// `retained_to - retained_from + 1` means records are missing inside the retained range.
    pub retained_count: String,
    /// The `hash` of the chain's newest retained record.
    pub head_hash: String,
}

/// Every chain among `entries`, by chain id.
#[must_use]
pub fn chain_spans<'a>(entries: impl IntoIterator<Item = &'a AuditEntry>) -> Vec<AuditChainSpan> {
    let mut spans: std::collections::BTreeMap<&str, (u64, u64, u64, &str)> =
        std::collections::BTreeMap::new();
    for entry in entries {
        let span = spans.entry(entry.chain.as_str()).or_insert((
            entry.seq,
            entry.seq,
            0,
            entry.hash.as_str(),
        ));
        span.0 = span.0.min(entry.seq);
        if entry.seq >= span.1 {
            span.1 = entry.seq;
            span.3 = entry.hash.as_str();
        }
        span.2 += 1;
    }
    spans
        .into_iter()
        .map(|(chain, (from, to, count, head))| AuditChainSpan {
            chain: chain.to_owned(),
            retained_from: from.to_string(),
            retained_to: to.to_string(),
            retained_count: count.to_string(),
            head_hash: head.to_owned(),
        })
        .collect()
}

impl Default for AuditEntry {
    fn default() -> Self {
        Self {
            chain: audit_chain_default(),
            seq: 0,
            ts: 0,
            action: String::new(),
            resource: String::new(),
            outcome: String::new(),
            principal: String::new(),
            prev_hash: String::new(),
            hash: String::new(),
            scheme: AUDIT_SCHEME_PIPE,
            config_generation: None,
            sections_changed: Vec::new(),
            request_id: None,
            idempotency_key: None,
            kind: None,
            instance: None,
            severity: audit_severity_default(),
            message: String::new(),
            data: AuditData::default(),
            at_ms: None,
            unconditional: None,
            client_request_id: None,
            trace_id: None,
            operation_id: None,
            recorded_here: false,
        }
    }
}

/// A row's `data`: one JSON object, held in the canonical form scheme 3 digests (see
/// `audit::canonical`). It serializes as the object itself.
/// Why [`AuditData::from_json`] refused a text: it is not one JSON object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotAnObject;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditData(String);

impl Default for AuditData {
    fn default() -> Self {
        Self("{}".to_string())
    }
}

impl AuditData {
    /// Canonicalize the JSON object `text`. `Err` when it is not one JSON object.
    pub fn from_json(text: &str) -> Result<Self, NotAnObject> {
        crate::audit::canonical::canonical_object(text)
            .map(Self)
            .map_err(|()| NotAnObject)
    }

    /// The canonical bytes, as text: exactly what scheme 3 digests.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Serialize for AuditData {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let value: sonic_rs::Value =
            sonic_rs::from_str(&self.0).map_err(serde::ser::Error::custom)?;
        value.serialize(serializer)
    }
}

impl<'de> serde::Deserialize<'de> for AuditData {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = <sonic_rs::Value as serde::Deserialize>::deserialize(deserializer)?;
        let text = sonic_rs::to_string(&value).map_err(serde::de::Error::custom)?;
        Self::from_json(&text)
            .map_err(|NotAnObject| serde::de::Error::custom("`data` must be a JSON object"))
    }
}

#[cfg(feature = "openapi-schema")]
impl schemars::JsonSchema for AuditData {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "AuditData".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "object",
            "additionalProperties": true,
            "description": "Members typed per action (the `x-busbar-audit-actions` catalogue); `{}` when the action has none."
        })
    }
}

fn audit_scheme_default() -> u8 {
    AUDIT_SCHEME_PIPE
}

pub use crate::audit::vocab::{OUTCOME_APPLIED, OUTCOME_DEGRADED, OUTCOME_REJECTED};

pub use crate::audit::MAX_AUDIT_ENTRIES;

pub struct AuditLog {
    _private: (),
}

impl AuditLog {
    /// Write one admin audit row under hash scheme 4, stamped with the request in flight (its id, its
    /// `Idempotency-Key`, and on an applied row the config generation and sections it changed).
    pub fn record_by(&self, action: &str, resource: &str, outcome: &'static str, principal: &str) {
        crate::audit::auditlog::emit_row_now(crate::audit::auditlog::AuditRowInput {
            action: action.to_string(),
            resource: resource.to_string(),
            outcome: outcome.to_string(),
            principal: principal.to_string(),
            ..Default::default()
        });
    }

    /// Write a fully specified row (an engine event, say) under hash scheme 4.
    pub fn record_row(&self, row: crate::audit::auditlog::AuditRowInput) {
        crate::audit::auditlog::emit_row_now(row);
    }

    /// [`Self::record_row`], stamped with the op's own wall reading (milliseconds) instead of a fresh one.
    pub fn record_row_at(&self, row: crate::audit::auditlog::AuditRowInput, at_ms: u64) {
        crate::audit::auditlog::emit_row_at(row, at_ms);
    }
}

pub static AUDIT: AuditLog = AuditLog { _private: () };

/// Additive metadata for a live admin ring page. All new exact positions are decimal strings.
#[derive(Debug, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct AuditPage {
    pub items: Vec<AuditEntry>,
    /// The `seq` of the first/last returned record (in its own chain), null for an empty page.
    pub returned_from: Option<String>,
    pub returned_to: Option<String>,
    /// The `seq` of the oldest/newest record of the unfiltered view (in its own chain), observed
    /// with the items. Per-chain bounds are in `chains`.
    pub retained_from: Option<String>,
    pub retained_to: Option<String>,
    /// Every chain the unfiltered view holds (one per node that wrote, plus `admin` when the
    /// deployment's single pre-node chain is retained), by chain id.
    pub chains: Vec<AuditChainSpan>,
    /// The position of the last returned row: the next page resumes strictly after it.
    #[serde(skip)]
    pub last_position: Option<AuditPosition>,
    /// The position of each returned row, in `items` order: what a live stream names each row's
    /// event by, so a reader resumes strictly after the last row it read. An ascending page of one
    /// chain (what a stream reads) gives each the full cursor after its row, evidence included; a
    /// fleet page's carry none but the last.
    #[serde(skip)]
    pub positions: Vec<AuditPosition>,
    /// The newest position of the unfiltered view in its order: an ascending feed with no matching
    /// row resumes past it.
    #[serde(skip)]
    pub scanned_to: Option<AuditPosition>,
    pub retention_limit: String,
    /// `live_offset` (legacy): concurrent appends/evictions may duplicate or skip rows across pages.
    /// `keyset`: a page resumes strictly after the last row's position (its `seq` when one `chain`
    /// is read, its fleet position otherwise), so no retained row is duplicated.
    pub semantics: String,
    /// Always false: this live filtered inventory does not prove complete audit coverage.
    pub complete: bool,
    /// The page serves rows that arrived behind the cursor after it was handed out (a fork of a
    /// `seq` already read, a node's row stamped below the cursor, a chain new to the reader): they
    /// are the first `late_rows` items, before any row past the cursor, in chain then `(seq, hash)`
    /// order, so out of time order. The chain they belong to is re-read: rows the reader already
    /// holds may repeat, byte-identical; none is skipped.
    pub late: bool,
    /// How many of `items`, from the first, are such late rows, as a decimal string.
    pub late_rows: String,
    /// A re-read chain holds more forks than a reader is re-read past one by one (32): it is
    /// served complete, its line too, in `(seq, hash)` order, so the reader can rebuild it whole.
    pub overflow: bool,
    /// Rows of ended chains the reader was already handed are no longer held (removed by retention
    /// or deleted) since its last page. Nothing unread is skipped; the ended chains still held are
    /// re-read, flagged `late`.
    pub missing: bool,
    /// More matching rows existed in this observation.
    pub truncated: bool,
}
