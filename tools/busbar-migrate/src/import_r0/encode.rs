// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Pure 1.6.0 engine record encoder for imported 1.5.5 R0 domain rows.
//!
//! Produces exact byte-for-byte record namespaces, keys, and values expected by `busbar-engine`:
//! - Keys, revoked flags, and sealed issued credentials in `busbar.keys / keys.v1 / table`
//! - At-rest sealing kid marker in `busbar.boot / busbar.at_rest_kid.v1 / kids`
//! - Frozen shared usage rows and partition indexes in `busbar.usage.v1\0`
//! - Frozen shared metering rows and partition indexes in `busbar.meter.v1\0`
//! - Verified scheme-1 admin audit rows in `busbar.audit-journal / journal.v1.admin` (+ chain registration)
//! - Non-verifiable or post-break 1.5.5 audit rows archived in `busbar.audit-journal / legacy.1.5.5.v1`
//! - Core format manifest (`BSCFMT1\0` format 1) in `busbar.recfmt1 / active`
//! - Migration completion audit record in `busbar.migrate.a`

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use busbar_contract::persistence::cells::{self, Cell};
use busbar_contract::records::VirtualKey;
use busbar_plugin_sdk::codec::hex_lower;
use busbar_plugin_sdk::json;
use busbar_plugin_sdk::secure::SecureVec;

use crate::sealer::Sealer;

use super::decode::{
    binding_generation, legacy_rotation_count, DecodedAudit, DecodedCredential, DecodedDeny,
    DecodedMetering, DecodedUsage, LegacyColumns, Refusal,
};
use super::Report;

/// Core host-private record owner namespace (`busbar.hostrec1\0`).
pub const HOST_RECORDS: [u8; 16] = *b"busbar.hostrec1\0";
/// Frozen shared metering namespace (`busbar.meter.v1\0`).
pub const SHARED_METERING: [u8; 16] = *b"busbar.meter.v1\0";
/// Frozen shared usage namespace (`busbar.usage.v1\0`).
pub const SHARED_USAGE: [u8; 16] = *b"busbar.usage.v1\0";
/// Core record-format manifest namespace (`busbar.recfmt1\0\0`).
pub const FORMAT_NAMESPACE: [u8; 16] = *b"busbar.recfmt1\0\0";
/// Retired pre-release format manifest namespace (`busbar.format1\0\0`).
pub const RETIRED_FORMAT_NAMESPACE: [u8; 16] = *b"busbar.format1\0\0";
/// Migration audit namespace (`busbar.migrate.a`).
pub const AUDIT_MIGRATE_NS: [u8; 16] = *b"busbar.migrate.a";

pub const FORMAT_KEY: &[u8] = b"active";
pub const STEP_KEY: &[u8] = b"step";
pub const RECORD_FORMAT: u32 = 1;

pub const KEYS_INSTANCE: &str = "busbar.keys";
pub const KEYS_SCHEMA: &str = "keys.v1";
pub const KEYS_TABLE_KEY: &[u8] = b"table";
pub const LEGACY_DENY_SCHEMA: &str = "legacy.denylist.v1";
pub const LEGACY_REV_SCHEMA: &str = "legacy.revision.v1";
pub const LEGACY_REV_KEY: &[u8] = b"revision";

pub const AT_REST_INSTANCE: &str = "busbar.boot";
pub const AT_REST_KID_SCHEMA: &str = "busbar.at_rest_kid.v1";
pub const AT_REST_KIDS_KEY: &[u8] = b"kids";

pub const AUDIT_INSTANCE: &str = "busbar.audit-journal";
pub const AUDIT_ADMIN_SCHEMA: &str = "journal.v1.admin";
pub const AUDIT_CHAINS_SCHEMA: &str = "journal.chains.v1";
pub const AUDIT_LEGACY_SCHEMA: &str = "legacy.1.5.5.v1";

/// One native store address `(namespace, key)`.
pub type Addr = ([u8; 16], Vec<u8>);
/// Encoded partition index row paired with its data row.
pub type IndexedRow = ((Addr, Vec<u8>), (Addr, SecureVec));

/// Partitioned namespace derivation matching `busbar_engine::store::partition`.
#[must_use]
pub fn partition(owner: &[u8; 16], parts: &[&[u8]]) -> [u8; 16] {
    let count = u64::try_from(parts.len()).unwrap_or(u64::MAX).to_be_bytes();
    let mut fed: Vec<&[u8]> = vec![
        b"busbar.persistence.partition/1\0".as_slice(),
        owner.as_slice(),
        count.as_slice(),
    ];
    let lens: Vec<[u8; 8]> = parts
        .iter()
        .map(|p| u64::try_from(p.len()).unwrap_or(u64::MAX).to_be_bytes())
        .collect();
    for (part, len) in parts.iter().zip(&lens) {
        fed.push(len.as_slice());
        fed.push(part);
    }
    let digest = busbar_crypto::sha256_parts(&fed);
    let mut out = [0u8; 16];
    if let Some(head) = digest.get(..16) {
        out.copy_from_slice(head);
    }
    out[0] |= 0x80;
    out
}

/// Length-framed key matching `busbar_engine::store::framed`.
#[must_use]
pub fn framed(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let mut key = vec![tag];
    for part in parts {
        key.extend_from_slice(&u32::try_from(part.len()).unwrap_or(u32::MAX).to_be_bytes());
        key.extend_from_slice(part);
    }
    key
}

/// Host-private record address matching `busbar_engine::store::Scope::host_private`.
pub fn host_address(instance: &str, schema: &str, key: &[u8]) -> Result<Addr, Refusal> {
    let len = u16::try_from(instance.len())
        .map_err(|_| Refusal::Bounds("host instance label exceeds 65535 bytes".to_owned()))?;
    let mut scope = len.to_be_bytes().to_vec();
    scope.extend_from_slice(instance.as_bytes());
    let ns = partition(&HOST_RECORDS, &[schema.as_bytes(), &scope]);
    let mut full = framed(b'R', &[&HOST_RECORDS, schema.as_bytes()]);
    full.extend_from_slice(&scope);
    full.extend_from_slice(key);
    Ok((ns, full))
}

/// Partition index row `(key, value)` for `busbar.usage.v1\0` or `busbar.meter.v1\0`.
#[must_use]
pub fn partition_index(family: [u8; 16], time: u64) -> (Addr, Vec<u8>) {
    let key = framed(b'P', &[&time.to_be_bytes()]);
    let mut val = Vec::with_capacity(9);
    val.push(1);
    val.extend_from_slice(&time.to_be_bytes());
    ((family, key), val)
}

/// Encodes one migrated 1.5.5 `VirtualKey` into the JSON object shape `busbar-engine/src/authn.rs`
/// decodes from `busbar.keys / keys.v1 / table`.
pub fn key_json(
    vk: &VirtualKey,
    denylisted: bool,
    default_grant_kind: &str,
) -> Result<json::Value, Refusal> {
    let revoked = denylisted;
    let enabled = vk.enabled && !revoked && vk.deleted_at.is_none();
    let generation = binding_generation(&vk.generation_hash);
    let rotation_count = legacy_rotation_count(&vk.generation_hash);

    let mut by_kind: BTreeMap<String, Vec<String>> = BTreeMap::new();
    match &vk.allowed_scopes {
        None => {
            by_kind.insert(
                format!("allowed_{default_grant_kind}s"),
                vec!["*".to_owned()],
            );
        }
        Some(scopes) => {
            for scope in scopes {
                by_kind
                    .entry(format!("allowed_{}s", scope.kind))
                    .or_default()
                    .push(scope.value.clone());
            }
        }
    }
    let mut grants: Vec<json::Value> = Vec::with_capacity(by_kind.len());
    for (field, names) in by_kind {
        let arr_text = json::to_string(&names)
            .map_err(|e| Refusal::Unknown(format!("cannot encode key grants: {e}")))?;
        grants.push(json::json!([field, arr_text]));
    }

    let idp = vk.idp_subject.as_ref().map(|sub| {
        let provider = vk.idp_provider.as_deref().unwrap_or("");
        json::json!([provider, sub])
    });

    Ok(json::json!({
        "id": vk.id,
        "name": vk.name,
        "admin": json::Value::Null,
        "admin_verbs": json::Value::Null,
        "group": vk.group,
        "audience": json::Value::Null,
        "grants": grants,
        "labels": vk.labels,
        "created_at": vk.created_at,
        "revoked": revoked,
        "enabled": enabled,
        "expires_at": vk.expires_at,
        "deleted_at": vk.deleted_at,
        "idp": idp,
        "generation": generation,
        "rotated_at": json::Value::Null,
        "rotation_count": rotation_count,
    }))
}

/// Existing `busbar.keys / keys.v1 / table` payload parsed as raw JSON arrays for idempotent merge.
#[derive(Default)]
pub struct KeyTableDoc {
    pub keys: Vec<json::Value>,
    pub revoked: Vec<json::Value>,
    pub issued: Vec<json::Value>,
}

impl KeyTableDoc {
    /// Parses an existing `busbar.keys / keys.v1 / table` value, or returns an empty document.
    pub fn decode(raw: Option<&[u8]>) -> Result<Self, Refusal> {
        let Some(bytes) = raw else {
            return Ok(Self::default());
        };
        let val = json::parse_value(bytes)
            .map_err(|e| Refusal::Verify(format!("existing key table JSON is malformed: {e}")))?;
        let keys = val
            .get("keys")
            .and_then(json::Value::as_array)
            .ok_or_else(|| Refusal::Verify("existing key table missing `keys` array".to_owned()))?
            .clone();
        let revoked = val
            .get("revoked")
            .and_then(json::Value::as_array)
            .ok_or_else(|| {
                Refusal::Verify("existing key table missing `revoked` array".to_owned())
            })?
            .clone();
        let issued = val
            .get("issued")
            .and_then(json::Value::as_array)
            .ok_or_else(|| Refusal::Verify("existing key table missing `issued` array".to_owned()))?
            .clone();
        Ok(Self {
            keys,
            revoked,
            issued,
        })
    }

    /// Merges a converted 1.5.5 key row (refuses duplicate key id if already present with different content).
    pub fn push_key(&mut self, row: json::Value) -> Result<(), Refusal> {
        let id = row
            .get("id")
            .and_then(json::Value::as_str)
            .unwrap_or_default();
        if let Some(existing) = self
            .keys
            .iter()
            .find(|k| k.get("id").and_then(json::Value::as_str) == Some(id))
        {
            if existing == &row {
                return Ok(());
            }
            return Err(Refusal::Verify(format!(
                "key `{id}` already exists in 1.6.0 store with different state; nothing written"
            )));
        }
        self.keys.push(row);
        Ok(())
    }

    /// Applies `denylisted` revocation flags to any already-present keys in the table.
    pub fn apply_denylist(&mut self, denied: &BTreeSet<String>) {
        for item in &mut self.keys {
            let is_denied = item
                .get("id")
                .and_then(json::Value::as_str)
                .is_some_and(|id| denied.contains(id));
            if is_denied {
                if let Some(obj) = item.as_object_mut() {
                    obj.insert("revoked".to_owned(), json::Value::Bool(true));
                    obj.insert("enabled".to_owned(), json::Value::Bool(false));
                }
            }
        }
    }

    /// Seals and merges a live recoverable 1.5.5 credential into `issued`.
    /// Returns `Ok(true)` when a credential was sealed and added.
    pub fn push_credential(
        &mut self,
        cred: &DecodedCredential,
        sealer: Option<&Sealer>,
    ) -> Result<bool, Refusal> {
        let now_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        if cred.meta.revoked_at.is_some() || cred.meta.expires_at.is_some_and(|at| at <= now_s) {
            return Ok(false);
        }
        let Some(plain) = &cred.plain_secret else {
            return Ok(false);
        };
        let sealer = sealer.ok_or_else(|| {
            Refusal::Config(
                "1.5.5 recoverable credentials require `auth.signing_key` for at-rest sealing"
                    .to_owned(),
            )
        })?;
        let already = self.issued.iter().any(|entry| {
            entry.as_array().is_some_and(|a| {
                a.first().and_then(json::Value::as_str) == Some(cred.meta.key_id.as_str())
                    && a.get(1).and_then(json::Value::as_str) == Some(cred.meta.kind.as_str())
                    && a.get(2).and_then(json::Value::as_str) == Some(cred.meta.public_id.as_str())
            })
        });
        if already {
            return Ok(false);
        }
        // Matches `crates/busbar-engine/src/authn.rs::encode_state` and `decode_state` AAD exactly.
        let aad = [
            cred.meta.key_id.as_str(),
            "",
            cred.meta.kind.as_str(),
            cred.meta.public_id.as_str(),
        ];
        let envelope = sealer.seal_credential(aad, plain.as_slice()).map_err(|e| {
            Refusal::Config(format!(
                "failed to seal 1.5.5 credential `{}` under auth.signing_key: {e}",
                cred.meta.id
            ))
        })?;
        self.issued.push(json::json!([
            cred.meta.key_id,
            cred.meta.kind,
            cred.meta.public_id,
            envelope,
        ]));
        Ok(true)
    }

    /// Serializes the key table to UTF-8 JSON bytes wrapped in a wiping `SecureVec`.
    pub fn encode(&self) -> Result<SecureVec, Refusal> {
        let bytes = json::to_vec(&json::json!({
            "keys": self.keys,
            "revoked": self.revoked,
            "issued": self.issued,
        }))
        .map_err(|e| Refusal::Unknown(format!("cannot encode key table: {e}")))?;
        Ok(SecureVec::from(bytes))
    }
}

/// Encodes a non-key 1.5.5 denylist entry for preservation under `legacy.denylist.v1`.
pub fn encode_legacy_deny(deny: &DecodedDeny) -> Result<(Addr, SecureVec), Refusal> {
    let addr = host_address(KEYS_INSTANCE, LEGACY_DENY_SCHEMA, deny.sub.as_bytes())?;
    let bytes = json::to_vec(&json::json!({
        "sub": deny.sub,
        "reason": deny.reason,
        "created_at": deny.created_at,
    }))
    .map_err(|e| Refusal::Unknown(format!("cannot encode denylist row: {e}")))?;
    Ok((addr, SecureVec::from(bytes)))
}

/// Encodes the 1.5.5 store revision for preservation under `legacy.revision.v1`.
pub fn encode_legacy_revision(revision: u64) -> Result<(Addr, SecureVec), Refusal> {
    let addr = host_address(KEYS_INSTANCE, LEGACY_REV_SCHEMA, LEGACY_REV_KEY)?;
    Ok((addr, SecureVec::from(revision.to_string().into_bytes())))
}

/// Encodes one migrated 1.5.5 usage cell into its frozen shared row (`busbar.usage.v1\0`)
/// and partition index row, matching `busbar_engine::audit::money::shared_use`.
pub fn encode_usage(cell: &DecodedUsage, legacy: &LegacyColumns) -> Result<IndexedRow, Refusal> {
    let index = partition_index(SHARED_USAGE, cell.window_start);
    let ns = partition(&SHARED_USAGE, &[&cell.window_start.to_be_bytes()]);
    let key = framed(
        b'U',
        &[
            &SHARED_USAGE,
            cell.bucket.as_bytes(),
            &cell.window_start.to_be_bytes(),
        ],
    );
    let lanes: Vec<json::Value> = cell
        .lanes
        .iter()
        .map(|(lane, classes)| {
            let map: BTreeMap<&str, u64> = classes
                .iter()
                .filter(|(_, &micro)| micro != 0)
                .map(|(class, &micro)| (class.as_str(), micro))
                .collect();
            json::json!({
                "scale": 6u64,
                "lane": legacy.qualify_lane(lane),
                "usage_units": map,
            })
        })
        .collect();
    let val = json::to_vec(&json::json!({
        "version": 1u64,
        "record": {
            "requests": cell.requests,
            "billable_requests": cell.billable_requests,
            "lanes": lanes,
        }
    }))
    .map_err(|e| Refusal::Unknown(format!("cannot encode usage cell: {e}")))?;
    Ok((index, ((ns, key), SecureVec::from(val))))
}

/// Encodes one migrated 1.5.5 metering row into its frozen shared row (`busbar.meter.v1\0`)
/// and partition index row, matching `busbar_engine::audit::money::shared_meter`.
pub fn encode_metering(
    row: &DecodedMetering,
    legacy: &LegacyColumns,
) -> Result<IndexedRow, Refusal> {
    let index = partition_index(SHARED_METERING, row.day);
    let ns = partition(&SHARED_METERING, &[&row.day.to_be_bytes()]);
    let qualified_lane = legacy.qualify_lane(&row.lane);
    let key = framed(
        b'M',
        &[
            &SHARED_METERING,
            &row.day.to_be_bytes(),
            row.key_id.as_bytes(),
            qualified_lane.as_bytes(),
            row.provider.as_bytes(),
            &0u64.to_be_bytes(),
            row.key_group_at_use.as_bytes(),
            row.pricing_version.as_bytes(),
        ],
    );
    let map: BTreeMap<&str, u64> = row
        .classes
        .iter()
        .filter(|(_, &micro)| micro != 0)
        .map(|(class, &micro)| (class.as_str(), micro))
        .collect();
    let val = json::to_vec(&json::json!({
        "version": 1u64,
        "record": {
            "scale": 6u64,
            "key_id": row.key_id,
            "lane": qualified_lane,
            "provider": row.provider,
            "requests": row.requests,
            "billable_requests": row.billable_requests,
            "key_group_at_use": row.key_group_at_use,
            "pricing_version": row.pricing_version,
            "priced_from_ms": 0u64,
            "usage_units": map,
        }
    }))
    .map_err(|e| Refusal::Unknown(format!("cannot encode metering row: {e}")))?;
    Ok((index, ((ns, key), SecureVec::from(val))))
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Checks whether a 1.5.5 audit row satisfies `busbar-engine/src/audit/journal.rs` scheme-1
/// verification rules so it can be loaded directly into `journal.v1.admin`.
#[must_use]
pub fn verify_scheme1_audit(row: &DecodedAudit, expected_seq: u64, expected_prev: &str) -> bool {
    if row.seq != expected_seq
        || row.prev_hash != expected_prev
        || !is_hex64(&row.hash)
        || row.action.contains('|')
        || row.resource.contains('|')
        || row.outcome.contains('|')
    {
        return false;
    }
    let preimage = format!(
        "{}|{}|{}|{}|{}|{}|{}",
        row.prev_hash, row.seq, row.ts, row.action, row.resource, row.outcome, row.principal
    );
    let computed = hex_lower(&busbar_crypto::sha256(preimage.as_bytes()));
    computed == row.hash
}

fn json_quote(s: &str) -> Result<String, Refusal> {
    json::to_string(s).map_err(|e| Refusal::Unknown(format!("cannot quote JSON string: {e}")))
}

/// Encodes one verified scheme-1 1.5.5 audit row for `busbar.audit-journal / journal.v1.admin`,
/// matching `busbar_engine::audit::journal::parse_stored_row_opt`.
pub fn encode_audit_verified(row: &DecodedAudit) -> Result<(Addr, SecureVec), Refusal> {
    let addr = host_address(AUDIT_INSTANCE, AUDIT_ADMIN_SCHEMA, &row.seq.to_be_bytes())?;
    let mut text = String::with_capacity(256);
    let _ = write!(
        text,
        r#"{{"chain":"admin","seq":{},"ts":{},"action":{},"resource":{},"outcome":{},"principal":{},"prev_hash":{},"scheme":1,"hash":{}"#,
        row.seq,
        row.ts,
        json_quote(&row.action)?,
        json_quote(&row.resource)?,
        json_quote(&row.outcome)?,
        json_quote(&row.principal)?,
        json_quote(&row.prev_hash)?,
        json_quote(&row.hash)?,
    );
    let val = json::to_vec(&json::json!({
        "chain": "admin",
        "action": row.action,
        "resource": row.resource,
        "text": text,
    }))
    .map_err(|e| Refusal::Unknown(format!("cannot encode verified audit row: {e}")))?;
    Ok((addr, SecureVec::from(val)))
}

/// Encodes a non-verifiable or post-break 1.5.5 audit row for verbatim archival under
/// `busbar.audit-journal / legacy.1.5.5.v1`.
pub fn encode_audit_legacy(row: &DecodedAudit) -> Result<(Addr, SecureVec), Refusal> {
    let addr = host_address(AUDIT_INSTANCE, AUDIT_LEGACY_SCHEMA, &row.seq.to_be_bytes())?;
    let val = json::to_vec(&json::json!({
        "seq": row.seq,
        "ts": row.ts,
        "action": row.action,
        "resource": row.resource,
        "outcome": row.outcome,
        "principal": row.principal,
        "prev_hash": row.prev_hash,
        "hash": row.hash,
    }))
    .map_err(|e| Refusal::Unknown(format!("cannot encode legacy audit row: {e}")))?;
    Ok((addr, SecureVec::from(val)))
}

/// Address of the `"admin"` audit chain registration row (`journal.chains.v1`).
pub fn audit_admin_chain_reg() -> Result<(Addr, Vec<u8>), Refusal> {
    let addr = host_address(AUDIT_INSTANCE, AUDIT_CHAINS_SCHEMA, b"admin")?;
    Ok((addr, b"1".to_vec()))
}

/// Validates an existing `busbar.recfmt1 / active` manifest matching `busbar_engine::store::check_manifest`.
pub fn check_format_manifest(bytes: &[u8], dataset: [u8; 16]) -> Result<(), Refusal> {
    let u32_at = |at: usize| {
        bytes
            .get(at..at + 4)
            .and_then(|s| s.try_into().ok())
            .map(u32::from_le_bytes)
    };
    let u64_at = |at: usize| {
        bytes
            .get(at..at + 8)
            .and_then(|s| s.try_into().ok())
            .map(u64::from_le_bytes)
    };
    if bytes.len() != 80 {
        return Err(Refusal::Unknown(
            "corrupt format manifest length".to_owned(),
        ));
    }
    if bytes.get(..8) != Some(b"BSCFMT1\0".as_slice()) {
        return Err(Refusal::Unsupported(
            "unsupported format manifest header".to_owned(),
        ));
    }
    let Some(fmt) = u32_at(8) else {
        return Err(Refusal::Unknown("corrupt format manifest".to_owned()));
    };
    if ![12, 16, 20].into_iter().all(|a| u32_at(a) == Some(fmt))
        || bytes.get(76..80) != Some(&[0; 4][..])
    {
        return Err(Refusal::Unknown("corrupt format manifest".to_owned()));
    }
    let tail = u32_at(72).unwrap_or(u32::MAX);
    if fmt > RECORD_FORMAT || tail > RECORD_FORMAT {
        return Err(Refusal::Newer(format!(
            "record format {fmt} was written by a newer busbar release"
        )));
    }
    if tail != 0
        || bytes.get(24..40) != Some(dataset.as_slice())
        || bytes.get(48..64) == Some(&[0; 16][..])
        || u64_at(40) == Some(0)
        || u64_at(64) == Some(0)
    {
        return Err(Refusal::Unknown("corrupt format manifest".to_owned()));
    }
    if fmt != RECORD_FORMAT {
        return Err(Refusal::Unsupported(format!(
            "unsupported record format {fmt}"
        )));
    }
    Ok(())
}

/// Encodes a fresh 80-byte `BSCFMT1\0` format-1 manifest matching `busbar_engine::store::admit_format`.
#[must_use]
pub fn encode_format_manifest(dataset: [u8; 16], writer: [u8; 16]) -> Vec<u8> {
    let mut b = Vec::with_capacity(80);
    b.extend_from_slice(b"BSCFMT1\0");
    for _ in 0..4 {
        b.extend_from_slice(&RECORD_FORMAT.to_le_bytes());
    }
    b.extend_from_slice(&dataset);
    b.extend_from_slice(&1u64.to_le_bytes());
    b.extend_from_slice(&writer);
    b.extend_from_slice(&1u64.to_le_bytes());
    b.extend_from_slice(&[0u8; 8]);
    b
}

/// Encodes the `MIGRATION_COMPLETED` audit row under `busbar.migrate.a`.
#[must_use]
pub fn encode_migration_audit(report: &Report, nonce: [u8; 16]) -> (Addr, SecureVec) {
    let key = format!("MIGRATION_COMPLETED/{}", hex_lower(&nonce)).into_bytes();
    let line = format!(
        "physical {}->{} keys={} credentials={} denylist={} usage={} metering={} audit={} legacy_rows={} audit_breaks={} digest={}",
        report.physical_from,
        report.physical_to,
        report.keys,
        report.credentials_sealed,
        report.denylist,
        report.usage,
        report.metering,
        report.audit,
        report.legacy_rows,
        report.audit_breaks,
        hex_lower(&report.digest),
    );
    let val = cells::value(&[Cell::Text("MIGRATION_COMPLETED"), Cell::Text(&line)]);
    ((AUDIT_MIGRATE_NS, key), SecureVec::from(val))
}
