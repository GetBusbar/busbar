// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::audit::cursor;
use crate::audit::journal::NeutralBody;
use crate::audit::stream_registry::{self, Decode, StreamRecord};
use crate::audit::{verify_chain, ChainBreak, Framing};
use crate::audit_ring::{AuditData, AuditEntry, AuditPosition, MAX_AUDIT_ENTRIES};
use crate::host_records_async::{
    AsyncHistory, HistoryCollection, HistoryError, HistoryMode, HistoryOutcome,
};
use crate::persistence::facade::CoreStore;
use crate::store::plane_view::{encode, KIND_AUDIT};
use busbar_contract::export_calls::{ExportLossFacts, ExportLossKind};
use busbar_contract::records::Retention;
use busbar_contract::records::{
    PlaneDisposition, PlaneRecord, PlaneSelector, RecordStoreError, RecordStoreResult,
};

/// Stable core-owned audit lineage, independent of a plugin instance name.
pub const PERSISTENCE_OWNER: &str = "busbar.core.admin-audit";

pub(crate) const KIND_ID_AUDIT: u32 = 3;

/// The logical admin log a row is queued for. A node appends it to its own chain (see
/// `NativeAuditStorage::chain`); as a stored chain it names the deployment's single pre-node chain.
const ADMIN_LOG: &str = crate::audit_ring::AUDIT_CHAIN_SINGLE;

const AUDIT_FRAMING: Framing = Framing::PipeSeparated;
const AUDIT_DIGESTS_SCOPE: bool = false;

pub(crate) fn register_audit_stream(app: &Arc<crate::state::App>) {
    register_audit_stream_as(KIND_ID_AUDIT, app);
}

pub(crate) fn register_audit_stream_as(kind_id: u32, app: &Arc<crate::state::App>) {
    // The legacy registry retains framing/read-cache ownership only. It receives
    // no synchronous backend sink and never authorizes durable publication.
    stream_registry::register(
        kind_id,
        KIND_AUDIT.to_string(),
        AUDIT_FRAMING,
        AUDIT_DIGESTS_SCOPE,
        Decode::Native(reframe_audit),
        usize::MAX,
    );
    if let Some(store) = app
        .governance
        .as_ref()
        .and_then(|gov| gov.core_store_handle().ok())
    {
        if let Err(error) = install_native(kind_id, store) {
            tracing::error!("{error}");
        }
    }
}

pub(crate) fn audit_suffix(
    ts: u64,
    action: &str,
    resource: &str,
    outcome: &str,
    principal: &str,
) -> Vec<u8> {
    format!("|{ts}|{action}|{resource}|{outcome}|{principal}").into_bytes()
}

const SAFE_SUFFIX_MARKER: u8 = 0x00;

pub(crate) fn audit_suffix_safe(
    ts: u64,
    action: &str,
    resource: &str,
    outcome: &str,
    principal: &str,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(SAFE_SUFFIX_MARKER);
    push_lp(&mut out, &ts.to_be_bytes());
    push_lp(&mut out, action.as_bytes());
    push_lp(&mut out, resource.as_bytes());
    push_lp(&mut out, outcome.as_bytes());
    push_lp(&mut out, principal.as_bytes());
    out
}

/// Everything an audit row says besides its position in the chain (ADMIN-API-1.6 section 7.2).
/// The five legacy fields come first; then the scheme 3 fields, then what scheme 4 adds
/// (the admin API 1.6 single-shape design, section 7.1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditRowInput {
    pub action: String,
    pub resource: String,
    pub outcome: String,
    pub principal: String,
    pub config_generation: Option<String>,
    pub sections_changed: Vec<String>,
    pub request_id: Option<String>,
    pub idempotency_key: Option<String>,
    pub kind: Option<String>,
    pub instance: Option<String>,
    /// `info`, `warning` or `error`; empty is `info`.
    pub severity: String,
    pub message: String,
    pub data: AuditData,
    /// The caller's own `X-Request-Id`, kept beside the minted `request_id` (section 7).
    pub client_request_id: Option<String>,
    /// The W3C trace id the request arrived in: 32 lowercase hex digits.
    pub trace_id: Option<String>,
    /// The operation the request created (an `Idempotency-Key` request).
    pub operation_id: Option<String>,
    /// The request was admitted on `If-Match: *`: a deliberately unconditional mutation.
    pub unconditional: bool,
}

/// The first byte of a scheme 3 suffix. Scheme 1 starts with `|` and scheme 2 with 0x00.
const ROW_SUFFIX_MARKER: u8 = 0x03;

/// The first byte of a scheme 4 suffix.
const ROW4_SUFFIX_MARKER: u8 = 0x04;

fn push_opt(out: &mut Vec<u8>, value: Option<&str>) {
    match value {
        None => push_lp(out, &[0]),
        Some(text) => {
            let mut field = Vec::with_capacity(text.len() + 1);
            field.push(1);
            field.extend_from_slice(text.as_bytes());
            push_lp(out, &field);
        }
    }
}

/// The bytes scheme 3 seals for one row (the recipe is on `AuditEntry::hash`): the tests build the
/// legacy rows the verifier must keep reading with it; nothing seals under scheme 3 any more.
#[cfg(test)]
pub(crate) fn row_suffix(ts: u64, row: &AuditRowInput) -> Vec<u8> {
    let mut out = vec![ROW_SUFFIX_MARKER];
    push_row_fields(&mut out, ts, row);
    out
}

/// The bytes scheme 4 seals for one row (the admin API 1.6 single-shape design, section 7.1; the recipe is on
/// `AuditEntry::hash`): scheme 3's fields after a 0x04 marker, `ts` being `at_ms / 1000`, then `at_ms`
/// (8 bytes, big-endian), `client_request_id`, `trace_id`, `operation_id` and `on_behalf_of`
/// (each framed like `request_id`), `unconditional` (one byte, 0x00 or 0x01), then `before_digest`
/// and `after_digest` (framed like `request_id`). `client_request_id`, `trace_id` and `operation_id`
/// are the request's (absent on a row no request caused); `on_behalf_of` and the digests are sealed
/// absent until a release fills them.
pub(crate) fn row4_suffix(at_ms: u64, row: &AuditRowInput) -> Vec<u8> {
    let mut out = vec![ROW4_SUFFIX_MARKER];
    push_row_fields(&mut out, at_ms / 1000, row);
    out.extend_from_slice(&at_ms.to_be_bytes());
    push_opt(&mut out, row.client_request_id.as_deref());
    push_opt(&mut out, row.trace_id.as_deref());
    push_opt(&mut out, row.operation_id.as_deref());
    // on_behalf_of
    push_opt(&mut out, None);
    out.push(u8::from(row.unconditional));
    // before_digest, after_digest
    push_opt(&mut out, None);
    push_opt(&mut out, None);
    out
}

/// Scheme 3's fields after the marker, shared by schemes 3 and 4.
fn push_row_fields(out: &mut Vec<u8>, ts: u64, row: &AuditRowInput) {
    push_lp(out, &ts.to_be_bytes());
    push_lp(out, row.action.as_bytes());
    push_lp(out, row.resource.as_bytes());
    push_lp(out, row.outcome.as_bytes());
    push_lp(out, row.principal.as_bytes());
    push_opt(out, row.config_generation.as_deref());
    push_opt(out, row.request_id.as_deref());
    push_opt(out, row.idempotency_key.as_deref());
    push_opt(out, row.kind.as_deref());
    push_opt(out, row.instance.as_deref());
    out.extend_from_slice(&(row.sections_changed.len() as u64).to_be_bytes());
    for section in &row.sections_changed {
        push_lp(out, section.as_bytes());
    }
    let severity = if row.severity.is_empty() {
        crate::audit_ring::SEVERITIES[0]
    } else {
        row.severity.as_str()
    };
    push_lp(out, severity.as_bytes());
    push_lp(out, row.message.as_bytes());
    push_lp(out, row.data.as_str().as_bytes());
}

/// A sealed suffix read back: its `ts`, the scheme it was sealed under and the row, and on a scheme 4
/// row its `at_ms`.
pub(crate) struct ParsedSuffix {
    pub(crate) ts: u64,
    pub(crate) at_ms: Option<u64>,
    pub(crate) scheme: u8,
    pub(crate) row: AuditRowInput,
}

fn lossy(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

fn take_opt(rest: &mut &[u8]) -> Option<String> {
    let field = take_lp(rest);
    match field.split_first() {
        Some((1, text)) => Some(String::from_utf8_lossy(text).into_owned()),
        _ => None,
    }
}

fn ts_of(bytes: &[u8]) -> u64 {
    let mut buf = [0u8; 8];
    let n = bytes.len().min(8);
    buf[..n].copy_from_slice(&bytes[..n]);
    u64::from_be_bytes(buf)
}

/// Read a sealed suffix of any scheme. A scheme 1 or 2 suffix reads with the row defaults
/// (severity `info`, no `data`); a damaged scheme 3 suffix reads as far as it goes and never panics.
pub(crate) fn parse_suffix_entry(content: &[u8]) -> ParsedSuffix {
    let (scheme, mut rest) = match content.split_first() {
        Some((&ROW_SUFFIX_MARKER, rest)) => (crate::audit_ring::AUDIT_SCHEME_ROW, rest),
        Some((&ROW4_SUFFIX_MARKER, rest)) => (crate::audit_ring::AUDIT_SCHEME_ROW4, rest),
        _ => {
            let (ts, action, resource, outcome, principal, scheme) = parse_audit_suffix(content);
            return ParsedSuffix {
                ts,
                at_ms: None,
                scheme,
                row: AuditRowInput {
                    action,
                    resource,
                    outcome,
                    principal,
                    severity: crate::audit_ring::SEVERITIES[0].to_string(),
                    ..Default::default()
                },
            };
        }
    };
    let ts = ts_of(&take_lp(&mut rest));
    let action = lossy(take_lp(&mut rest));
    let resource = lossy(take_lp(&mut rest));
    let outcome = lossy(take_lp(&mut rest));
    let principal = lossy(take_lp(&mut rest));
    let config_generation = take_opt(&mut rest);
    let request_id = take_opt(&mut rest);
    let idempotency_key = take_opt(&mut rest);
    let kind = take_opt(&mut rest);
    let instance = take_opt(&mut rest);
    let count = match rest.split_first_chunk::<8>() {
        Some((count, after)) => {
            rest = after;
            u64::from_be_bytes(*count)
        }
        None => {
            rest = &[];
            0
        }
    };
    let mut sections_changed = Vec::new();
    for _ in 0..count {
        if rest.is_empty() {
            break;
        }
        sections_changed.push(lossy(take_lp(&mut rest)));
    }
    let severity = lossy(take_lp(&mut rest));
    let message = lossy(take_lp(&mut rest));
    let data = AuditData::from_json(&lossy(take_lp(&mut rest))).unwrap_or_default();
    let (at_ms, correlation, unconditional) = if scheme == crate::audit_ring::AUDIT_SCHEME_ROW4 {
        let at_ms = match rest.split_first_chunk::<8>() {
            Some((at_ms, after)) => {
                rest = after;
                Some(u64::from_be_bytes(*at_ms))
            }
            None => {
                rest = &[];
                None
            }
        };
        let client_request_id = take_opt(&mut rest);
        let trace_id = take_opt(&mut rest);
        let operation_id = take_opt(&mut rest);
        // on_behalf_of: sealed absent by every writer so far.
        let _ = take_opt(&mut rest);
        let unconditional = rest.first() == Some(&1);
        (
            at_ms,
            (client_request_id, trace_id, operation_id),
            unconditional,
        )
    } else {
        (None, (None, None, None), false)
    };
    let (client_request_id, trace_id, operation_id) = correlation;
    ParsedSuffix {
        ts,
        at_ms,
        scheme,
        row: AuditRowInput {
            action,
            resource,
            outcome,
            principal,
            config_generation,
            sections_changed,
            request_id,
            idempotency_key,
            kind,
            instance,
            severity,
            message,
            data,
            client_request_id,
            trace_id,
            operation_id,
            unconditional,
        },
    }
}

/// The entry for a sealed suffix at its chain position (on the single chain `admin` until the
/// caller names its chain).
fn entry_of(
    seq: u64,
    prev_hash: String,
    hash: String,
    parsed: ParsedSuffix,
    recorded_here: bool,
) -> AuditEntry {
    let ParsedSuffix {
        ts,
        at_ms,
        scheme,
        row,
    } = parsed;
    let unconditional =
        (scheme == crate::audit_ring::AUDIT_SCHEME_ROW4).then_some(row.unconditional);
    AuditEntry {
        chain: ADMIN_LOG.to_owned(),
        seq,
        ts,
        at_ms,
        unconditional,
        action: row.action,
        resource: row.resource,
        outcome: row.outcome,
        principal: row.principal,
        prev_hash,
        hash,
        scheme,
        config_generation: row.config_generation,
        sections_changed: row.sections_changed,
        request_id: row.request_id,
        idempotency_key: row.idempotency_key,
        kind: row.kind,
        instance: row.instance,
        severity: row.severity,
        message: row.message,
        data: row.data,
        client_request_id: row.client_request_id,
        trace_id: row.trace_id,
        operation_id: row.operation_id,
        recorded_here,
    }
}

/// Every action the engine writes to the admin audit (ADMIN-API-1.6 section 7.2). The set is closed:
/// `action=` matches these names and their nouns (the part before the first dot, or the whole name
/// when it has none), and `components.x-busbar-audit-actions` publishes it. Sorted by byte order.
/// `audit_action_catalogue_closed` reads every emitter in the engine's sources and holds this list
/// equal to what they write.
/// `store.disconnected` and `store.connected` are the audit flusher's stall and recovery,
/// `plugin.health` one breaker transition of a plugin instance (section 17 engine events; never coalesced).
/// `plugin.declined` a plugin's refusal to load an instance with its own reason (the one generic load step).
/// `keyset.rotated` is not listed: 1.6.0 has no keyset rotation, so nothing could write it
/// (DES-I-3-376); nor is `signing_key.report`, whose writer left with `POST /signing-key/rotate`
/// (#306); nor `plugin.reloaded`, which no released version wrote (1.5.5 had no such row): every
/// plugin reload is the operator's `plugin.reload`, `config.reload` or `config.apply` row.
/// Outside the set are the rows a plane names itself: an AUDIT frame's action, a plane admin
/// verb's `<audit_kind>.<verb>` and a plane-owned named map's `<admin_noun>.<verb>`, whose nouns the
/// plane declares.
pub const AUDIT_ACTIONS: &[&str] = &[
    "admin.audit_cursor_refused",
    "admin.auth_throttled",
    "admin.egress",
    "admin.forbidden",
    "admin.rate_limited",
    "admin.restart",
    "admin.retired_header",
    "amend_rate_history",
    "audit.backpressure",
    "auth.admin_chain_put",
    "auth.cache_flush",
    "auth.login_account_locked",
    "auth.login_alarm",
    "auth.login_failed",
    "auth.login_plugin_throttled",
    "auth.login_succeeded",
    "auth.login_throttled",
    "auth.login_throttled.suppressed",
    "auth.operator.accepted",
    "auth.operator.inert",
    "auth.operator.refused",
    "budget_overshoot",
    "chain_break",
    "commit_upgrade",
    "config.apply",
    "config.document",
    "config.egress_proxy",
    "config.insecure_transport_accepted",
    "config.insecure_transport_removed",
    "config.private_reach_granted",
    "config.private_reach_removed",
    "config.reload",
    "config.rollback",
    "config.settings",
    "config.signing_key_refused",
    "config.tls_trust_anchor",
    "credential.at_rest.open",
    "credential.at_rest.rewrap",
    "credential.delegate",
    "credential.delegate.revoke",
    "datagram_denied_then_heard",
    "datagram_session_ended",
    "datagram_target_denied",
    "datagram_targets_refused_unjudged",
    "destination_unverified",
    "diagnostic.raised",
    "dtls_fingerprint_mismatch",
    "egress.caller_credential_refused",
    "egress.caller_credential_used",
    "egress.credential_in_clear_admitted",
    "egress.dial_refused",
    "egress.insecure_transport_refused",
    "egress.tls_anchor_file_changed",
    "egress.tls_anchor_withdrawn",
    "egress.tls_verification_failed",
    "export.loss",
    "exporter.delete",
    "exporter.replace",
    "exporter.settings",
    "fleet_cap.bucket_refused",
    "group.create",
    "group.delete",
    "group.patch",
    "group.provision",
    "group.replace",
    "hook.attach",
    "hook.delete",
    "hook.detach",
    "hook.register",
    "hook.replace",
    "hook.settings",
    "identity-provider.delete",
    "identity-provider.replace",
    "identity-provider.settings",
    "key.create",
    "key.delete",
    "key.patch",
    "key.revoke",
    "key.rotate",
    "media_session_closed",
    "media_session_opened",
    "media_session_refused",
    "media_session_walk_failed",
    "migrate.insecure_transport_accepted",
    "migrate.metadata_carve_out_removed",
    "migrate.private_reach_added",
    "migrate.ungoverned_binding_added",
    "node.boot",
    "node.drain",
    "outbound_credential_backoff",
    "outbound_credential_no_lifetime",
    "overlay.reset",
    "plane-usage-unread",
    "plane_audit_suppressed",
    "plane_judge_rate_limited",
    "plane_push_delivered",
    "plane_push_dropped",
    "plane_push_expired",
    "plane_push_failed",
    "plane_push_held_refused",
    "plane_push_refused",
    "plane_push_target_deleted",
    "plane_push_target_removed",
    "plane_push_target_replaced",
    "plane_push_target_set",
    "plane_push_target_unopened",
    "plane_record_write",
    "plane_usage_rounded",
    "plane_usage_undeclared",
    "plugin.admitted.untrusted",
    crate::config_validate::authorization_origin::AUTHORIZATION_ORIGIN_CHANGED,
    "plugin.credential.revoke",
    "plugin.credential.rotate",
    "plugin.declined",
    "plugin.fips.non_compliant",
    "plugin.health",
    "plugin.inspect",
    "plugin.install",
    "plugin.need",
    "plugin.op",
    "plugin.open",
    "plugin.private_reach_refused",
    "plugin.refusals",
    "plugin.reload",
    "plugin.remove",
    "plugin.reopen",
    "plugin.rollback",
    "plugin.trust",
    "principal_held",
    "provision_refused",
    "self_serve.adopt",
    "self_serve.mint",
    "shutdown.drain_incomplete",
    "store.connected",
    "store.disconnected",
    "store.restored",
    "ticket_signing_rotated",
    "transport_residue_closed",
    "trust_approve",
    "trust_demote",
    "trust_quarantine",
    "trust_revoke",
    "trust_unquarantine",
    "upstream_child_tripped",
    "upstream_credential.refresh",
    "usage_class_undeclared",
];

pub(crate) fn admin_suffix(
    ts: u64,
    action: &str,
    resource: &str,
    outcome: &str,
    principal: &str,
) -> (Vec<u8>, u8) {
    if [action, resource, outcome].iter().any(|f| f.contains('|')) {
        (
            audit_suffix_safe(ts, action, resource, outcome, principal),
            crate::audit_ring::AUDIT_SCHEME_LENGTH_PREFIXED,
        )
    } else {
        (
            audit_suffix(ts, action, resource, outcome, principal),
            crate::audit_ring::AUDIT_SCHEME_PIPE,
        )
    }
}

fn push_lp(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn take_lp(rest: &mut &[u8]) -> Vec<u8> {
    let Some((len_bytes, after_len)) = rest.split_first_chunk::<8>() else {
        *rest = &[];
        return Vec::new();
    };
    let len = u64::from_be_bytes(*len_bytes) as usize;
    let Some(field) = after_len.get(..len) else {
        *rest = &[];
        return Vec::new();
    };
    *rest = &after_len[len..];
    field.to_vec()
}

fn parse_audit_suffix(content: &[u8]) -> (u64, String, String, String, String, u8) {
    if let Some(rest) = content.strip_prefix(&[SAFE_SUFFIX_MARKER]) {
        let mut rest = rest;
        let ts_bytes = take_lp(&mut rest);
        let mut ts_buf = [0u8; 8];
        let n = ts_bytes.len().min(8);
        ts_buf[..n].copy_from_slice(&ts_bytes[..n]);
        let ts = u64::from_be_bytes(ts_buf);
        let action = String::from_utf8_lossy(&take_lp(&mut rest)).into_owned();
        let resource = String::from_utf8_lossy(&take_lp(&mut rest)).into_owned();
        let outcome = String::from_utf8_lossy(&take_lp(&mut rest)).into_owned();
        let principal = String::from_utf8_lossy(&take_lp(&mut rest)).into_owned();
        return (
            ts,
            action,
            resource,
            outcome,
            principal,
            crate::audit_ring::AUDIT_SCHEME_LENGTH_PREFIXED,
        );
    }

    let s = String::from_utf8_lossy(content);
    let f: Vec<&str> = s.trim_start_matches('|').splitn(5, '|').collect();
    (
        f.first().and_then(|v| v.parse().ok()).unwrap_or(0),
        f.get(1).copied().unwrap_or_default().to_string(),
        f.get(2).copied().unwrap_or_default().to_string(),
        f.get(3).copied().unwrap_or_default().to_string(),
        f.get(4).copied().unwrap_or_default().to_string(),
        crate::audit_ring::AUDIT_SCHEME_PIPE,
    )
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedAuditBody {
    seq: u64,
    prev_hash: String,
    hash: String,
    content: Vec<u8>,
}
fn decode_audit_body(body: &[u8]) -> RecordStoreResult<NeutralBody> {
    let value: PersistedAuditBody = busbar_contract::json::parse(body)
        .map_err(|_| RecordStoreError("unknown or damaged native audit body".into()))?;
    Ok(NeutralBody {
        seq: value.seq,
        prev_hash: value.prev_hash,
        hash: value.hash,
        content: value.content,
    })
}

fn reframe_audit(scope: &str, body: &[u8]) -> RecordStoreResult<StreamRecord> {
    let nb = decode_audit_body(body)?;
    Ok(StreamRecord::from_parts(
        scope.to_string(),
        nb.seq,
        nb.prev_hash,
        nb.hash,
        nb.content,
        AUDIT_FRAMING,
        AUDIT_DIGESTS_SCOPE,
    ))
}

/// The entry a stored body holds; `chain` is the chain it is stored under (its history scope).
pub(crate) fn audit_entry_from_body(chain: &str, body: &[u8]) -> RecordStoreResult<AuditEntry> {
    let nb = decode_audit_body(body)?;
    let mut entry = entry_of(
        nb.seq,
        nb.prev_hash,
        nb.hash,
        parse_suffix_entry(&nb.content),
        false,
    );
    chain.clone_into(&mut entry.chain);
    Ok(entry)
}

/// What a boot restore actually found. Every number is reported rather than summed: they mean
/// different things to an operator, and a single number hides the one that is bad news.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct AuditRestored {
    /// Records read back, over every chain (each node's, and the single pre-node chain `admin`).
    pub(crate) records: usize,
    /// Rows the store returned that could NOT be decoded — a body from a store format no released
    /// build wrote, or a corrupt/tampered row. COUNTED and SKIPPED per-record (never aborting the
    /// restore), and reported LOUDLY at the skip site with a coded diagnostic. On this
    /// tamper-evidence surface an unreadable row may be tamper evidence, not a mere format mismatch.
    pub(crate) unreadable: usize,
    /// Chains that FAILED to verify. Tamper evidence. The records are still restored and the chain
    /// still resumes from the broken tail — refusing would let anyone who can write to the store erase
    /// history by corrupting one record — but the break is reported.
    pub(crate) chain_breaks: Vec<ChainBreak>,
}

#[derive(PartialEq, Eq)]
struct AuditIdentity {
    scope: String,
    seq: u64,
    prev_hash: String,
    hash: String,
    content: Vec<u8>,
}

struct KeptAuditEntry {
    entry: AuditEntry,
    identity: AuditIdentity,
    /// Where the fleet view places it (see [`Placed`]).
    at_ms: u64,
}

/// A record as the fleet view places it: at its chain's running instant, the latest `at_ms` (or
/// `ts * 1000`) of it and of every earlier record of its chain. A chain therefore always reads in
/// `seq` order inside the fleet view, even when its node's clock stepped back or a seconds-only
/// row follows a millisecond row within one second, and (instant, chain, seq) is a total order.
#[derive(Clone, Copy)]
struct Placed<'a> {
    tied: bool,
    at_ms: u64,
    entry: &'a AuditEntry,
}

impl Placed<'_> {
    fn key(&self) -> (u64, &str, u64) {
        (self.at_ms, self.entry.chain.as_str(), self.entry.seq)
    }

    fn position(&self) -> AuditPosition {
        AuditPosition {
            at_ms: self.at_ms,
            chain: self.entry.chain.clone(),
            seq: self.entry.seq,
            fork_hash: self.tied.then(|| self.entry.hash.clone()),
            fleet_resume: None,
            evidence: None,
        }
    }

    fn cmp_position(&self, at: &AuditPosition) -> std::cmp::Ordering {
        self.key()
            .cmp(&(at.at_ms, at.chain.as_str(), at.seq))
            .then_with(|| self.cmp_fork(at))
    }
    fn cmp_fork(&self, at: &AuditPosition) -> std::cmp::Ordering {
        at.fork_hash
            .as_ref()
            .map_or(std::cmp::Ordering::Equal, |hash| self.entry.hash.cmp(hash))
    }
}

/// Places `rows`, sorted by (chain, seq): each record at its chain's running instant.
fn place(rows: &[AuditEntry]) -> Vec<Placed<'_>> {
    let mut placed = Vec::with_capacity(rows.len());
    let mut running: Option<(&str, u64)> = None;
    for entry in rows {
        let at_ms = match running {
            Some((chain, at)) if chain == entry.chain => at.max(entry.order_ms()),
            _ => entry.order_ms(),
        };
        running = Some((entry.chain.as_str(), at_ms));
        placed.push(Placed {
            at_ms,
            entry,
            tied: false,
        });
    }
    placed
}

/// The ring's records in fleet order, and the newest position it ever evicted.
#[derive(Default)]
struct Ring {
    kept: VecDeque<KeptAuditEntry>,
    /// An ascending read resuming below this position lost the rows evicted above it.
    evicted_to: Option<AuditPosition>,
    chains: std::collections::HashMap<String, ChainEvictions>,
    // A chain without live rows keeps its cursor evidence only while this FIFO holds it.
    tombstones: VecDeque<String>,
    forgot_chains: bool,
}

struct ChainEvictions {
    live: usize,
    known_history: bool,
    evicted_to: Option<AuditPosition>,
}

impl Ring {
    /// Re-place `chain`'s kept rows at its running instant over (seq, hash) order, as `place`
    /// places a Store read, after a row landed before rows the chain already placed. A row only
    /// ever moves later (its earlier placement, which may carry an evicted predecessor's instant,
    /// is the floor), then the ring is re-sorted into fleet order.
    fn replace_chain(&mut self, chain: &str) {
        let mut rows: Vec<usize> = (0..self.kept.len())
            .filter(|&i| self.kept[i].entry.chain == chain)
            .collect();
        rows.sort_by(|&a, &b| {
            let (a, b) = (&self.kept[a].entry, &self.kept[b].entry);
            (a.seq, &a.hash).cmp(&(b.seq, &b.hash))
        });
        let mut running = 0u64;
        for i in rows {
            let kept = &mut self.kept[i];
            kept.at_ms = kept.at_ms.max(running);
            running = kept.at_ms;
        }
        self.kept.make_contiguous().sort_by(|a, b| {
            (a.at_ms, &a.entry.chain, a.entry.seq, &a.entry.hash).cmp(&(
                b.at_ms,
                &b.entry.chain,
                b.entry.seq,
                &b.entry.hash,
            ))
        });
    }

    fn retain_chain(&mut self, chain: &str) {
        if let Some(history) = self.chains.get_mut(chain) {
            if history.live == 0 {
                self.tombstones.retain(|held| held != chain);
            }
            history.live += 1;
        } else {
            self.chains.insert(
                chain.to_owned(),
                ChainEvictions {
                    live: 1,
                    known_history: !self.forgot_chains,
                    evicted_to: None,
                },
            );
        }
    }

    fn evict_chain(&mut self, at: AuditPosition) {
        let history = self
            .chains
            .get_mut(&at.chain)
            .expect("retained audit chain");
        history.live -= 1;
        if history
            .evicted_to
            .as_ref()
            .is_none_or(|held| (at.seq, &at.fork_hash) > (held.seq, &held.fork_hash))
        {
            history.evicted_to = Some(at.clone());
        }
        if history.live == 0 {
            self.tombstones.push_back(at.chain);
            if self.tombstones.len() > MAX_AUDIT_ENTRIES {
                let forgotten = self.tombstones.pop_front().expect("nonempty tombstones");
                self.chains.remove(&forgotten);
                self.forgot_chains = true;
            }
        }
    }

    fn expired_after(&self, after: &AuditPosition, chain: Option<&str>) -> Option<AuditPosition> {
        let Some(chain) = chain else {
            return self
                .evicted_to
                .as_ref()
                .filter(|evicted| fleet_cursor_below(after, evicted))
                .cloned();
        };

        let history = self.chains.get(chain);
        let scoped = history.and_then(|history| history.evicted_to.as_ref());
        let scoped_expired =
            scoped.is_some_and(|evicted| cursor_below(after, evicted, after.seq.cmp(&evicted.seq)));
        let known = history.map_or(!self.forgot_chains, |history| history.known_history);
        if known {
            return scoped.filter(|_| scoped_expired).cloned();
        }

        // Incomplete history retains the former fleet fallback. A restart carries
        // the exact fleet position that was reported, separately from the scoped
        // sequence used by page_of. A further fleet advance can still expire it.
        let resumed = if after.chain == chain {
            after.fleet_resume.as_deref()
        } else {
            None
        };
        let fleet = self.evicted_to.as_ref();
        let fleet_expired = fleet.is_some_and(|evicted| match resumed {
            Some(acknowledged) => acknowledged < evicted,
            None => fleet_cursor_below(after, evicted),
        });
        if !scoped_expired && !fleet_expired {
            return None;
        }

        let mut restart = scoped.cloned().unwrap_or_else(|| {
            let first = self
                .kept
                .iter()
                .filter(|row| row.entry.chain == chain)
                .map(|row| row.entry.seq)
                .min();
            AuditPosition {
                at_ms: after.at_ms,
                chain: chain.to_owned(),
                seq: first.map_or(after.seq, |seq| seq.saturating_sub(1)),
                fork_hash: if first.is_none() {
                    after.fork_hash.clone()
                } else {
                    None
                },
                fleet_resume: None,
                evidence: None,
            }
        });
        restart.fleet_resume = fleet.cloned().map(Box::new);
        Some(restart)
    }
}

fn fleet_cursor_below(after: &AuditPosition, evicted: &AuditPosition) -> bool {
    let order =
        (after.at_ms, &after.chain, after.seq).cmp(&(evicted.at_ms, &evicted.chain, evicted.seq));
    cursor_below(after, evicted, order)
}

fn cursor_below(after: &AuditPosition, evicted: &AuditPosition, order: std::cmp::Ordering) -> bool {
    order
        .then_with(|| match (&after.fork_hash, &evicted.fork_hash) {
            (Some(after), Some(evicted)) => after.cmp(evicted),
            _ => std::cmp::Ordering::Equal,
        })
        .is_lt()
}

pub struct PlaneAuditLog {
    kind_id: u32,

    ring: Mutex<Ring>,

    /// Pulsed by `push_entry` so `GET /audit?wait=` wakes on the next mutation.
    appended: tokio::sync::Notify,
}

/// A stored read can establish an expired cursor only after observing retention.
#[derive(Debug)]
pub enum AuditReadError {
    Expired(AuditPosition),
    Unavailable,
    /// More than one node serves and no `auth.signing_key` is configured: a cursor minted here would
    /// be refused by every other node (Designer 2A 14:22 B2). Published as `409 cursor_key_unshared`.
    Unshared,
}

/// One keyset read of `GET /audit`: rows strictly after `after`. With `chain` set the read is that
/// one chain in `seq` order; otherwise it is the fleet view, every chain merged by position.
#[derive(Default)]
pub struct AuditQuery<'a> {
    /// Resume strictly after this position (ascending: greater; descending: smaller; compared by
    /// `seq` alone when `chain` is set). `None` starts at the oldest (ascending) or newest
    /// (descending) retained row.
    pub after: Option<AuditPosition>,
    pub descending: bool,
    pub limit: usize,
    /// Each entry is an exact `noun.verb` or a bare `noun` that matches every `noun.*`. Empty admits all.
    pub actions: &'a [&'a str],
    pub resource: Option<&'a str>,
    /// `info`, `warning` or `error`: exact.
    pub severity: Option<&'a str>,
    /// The engine kind of the instance a row is about: exact.
    pub kind: Option<&'a str>,
    /// The instance a row is about: exact.
    pub instance: Option<&'a str>,
    /// One chain only (a node id, or `admin`): exact.
    pub chain: Option<&'a str>,
}

/// Whether `action` is admitted by an `action=` filter: an entry with a dot is an exact action name,
/// a dot-free entry is a noun and admits its whole family.
pub(crate) fn action_admitted(filter: &[&str], action: &str) -> bool {
    filter.is_empty()
        || filter.iter().any(|f| {
            if f.contains('.') {
                action == *f
            } else {
                action.split('.').next() == Some(*f)
            }
        })
}

/// Whether `query`'s action, resource, severity, kind and instance filters admit `entry`.
fn query_admits(query: &AuditQuery<'_>, entry: &AuditEntry) -> bool {
    action_admitted(query.actions, &entry.action)
        && query.resource.is_none_or(|r| entry.resource == r)
        && query.severity.is_none_or(|s| entry.severity == s)
        && query.kind.is_none_or(|k| entry.kind.as_deref() == Some(k))
        && query
            .instance
            .is_none_or(|i| entry.instance.as_deref() == Some(i))
}

/// One keyset page of `view` (the unfiltered rows a read observed, in any order) for `query`.
/// Ascending, a page is `complete` when it reached the tail of one chain: the fleet view of
/// several chains is time-ordered, and a node can commit a row behind a cursor already past it, so
/// only a one-chain read proves it is caught up.
///
/// Such a row is not lost: an ascending page's cursor carries the evidence of what it was handed
/// (`audit::cursor`), and a read from it serves every row that arrived behind it first, flagged
/// `late`, before the rows past it.
fn page_of(view: Vec<Placed<'_>>, query: &AuditQuery<'_>) -> crate::audit_ring::AuditPage {
    page_of_ended(view, query, &EndedChains::new())
}

/// The chains of the fleet that ended (see `audit::cursor`): their node identity is retired, so
/// they produce no rows past their last.
pub(crate) type EndedChains = std::collections::BTreeSet<String>;

#[cfg(test)]
thread_local! {
    /// Runs at the start of every page computation (a test probe of what the reader holds).
    pub(crate) static PAGE_PROBE: std::cell::RefCell<Option<Box<dyn Fn()>>> =
        const { std::cell::RefCell::new(None) };
}

/// [`page_of`] over a fleet where the chains `ended` names ended.
fn page_of_ended(
    mut view: Vec<Placed<'_>>,
    query: &AuditQuery<'_>,
    ended: &EndedChains,
) -> crate::audit_ring::AuditPage {
    use std::cmp::Ordering;
    #[cfg(test)]
    PAGE_PROBE.with(|probe| {
        if let Some(probe) = probe.borrow().as_ref() {
            probe();
        }
    });
    let chain_view = query.chain.is_some();
    if let Some(chain) = query.chain {
        view.retain(|placed| placed.entry.chain == chain);
        view.sort_by(|a, b| (a.entry.seq, &a.entry.hash).cmp(&(b.entry.seq, &b.entry.hash)));
    } else {
        view.sort_by(|a, b| {
            a.key()
                .cmp(&b.key())
                .then_with(|| a.entry.hash.cmp(&b.entry.hash))
        });
    }
    // Find ambiguous positions before filtering so each event can resume independently.
    for i in 1..view.len() {
        let tied = if chain_view {
            view[i - 1].entry.seq == view[i].entry.seq
        } else {
            view[i - 1].key() == view[i].key()
        };
        if tied {
            view[i - 1].tied = true;
            view[i].tied = true;
        }
    }
    let past = |placed: &Placed<'_>| -> Ordering {
        match &query.after {
            None => Ordering::Greater,
            Some(after) => past_of(placed, after, chain_view),
        }
    };
    let behind_cursor = |placed: &Placed<'_>| past(placed) != Ordering::Greater;
    let wanted = if query.descending {
        Ordering::Less
    } else {
        Ordering::Greater
    };
    let limit = query.limit.clamp(1, MAX_AUDIT_ENTRIES);
    // What the cursor was handed of the rows behind it: rows that arrived there since are re-read.
    let prior = match (&query.after, query.descending) {
        (Some(after), false) => after.evidence.as_deref(),
        _ => None,
    };
    // A fleet cursor: the ended chains read to their end that it folded into its ended digest (every
    // row behind it, none named in it), and their re-read when a row arrived there.
    let ended_old: std::collections::BTreeSet<&str> = match prior {
        Some(evidence) if !chain_view => chains_all_behind(&view, behind_cursor)
            .into_iter()
            .filter(|chain| ended.contains(*chain) && evidence.chain(chain).is_none())
            .collect(),
        _ => std::collections::BTreeSet::new(),
    };
    let mut passes = prior.map_or_else(Vec::new, |evidence| {
        late_passes(&view, evidence, behind_cursor, &ended_old)
    });
    let mut ended_read = prior.filter(|_| !chain_view).and_then(|evidence| {
        // The rows behind the cursor on chains it names no evidence of: every row its ended
        // digest folded is among them while it is still held.
        let unnamed_behind = || {
            view.iter()
                .filter(|&placed| {
                    behind_cursor(placed) && evidence.chain(&placed.entry.chain).is_none()
                })
                .count() as u64
        };
        ended_pass(&view, &evidence.ended, &ended_old, unnamed_behind)
    });
    let mut chosen: Vec<Placed<'_>> = Vec::with_capacity(limit.min(view.len()));
    // The view index of each row served past the cursor, and, in one chain's view, the re-read's
    // state after each late row served (so each event id resumes exactly after its row).
    let mut chosen_at: Vec<usize> = Vec::new();
    let mut late_marks: Vec<(cursor::ForkPass, bool)> = Vec::new();
    let mut has_more = false;
    'late: for pass in &mut passes {
        while let Some(&i) = pass.rows.get(pass.walked) {
            let placed = view[i];
            let admitted = query_admits(query, placed.entry);
            if admitted && chosen.len() == limit {
                has_more = true;
                break 'late;
            }
            pass.walk(placed.entry);
            if admitted {
                chosen.push(placed);
                if chain_view {
                    late_marks.push((pass.state.clone(), pass.done()));
                }
            }
        }
    }
    if let (false, Some(read)) = (has_more, ended_read.as_mut()) {
        while let Some(&i) = read.rows.get(read.walked) {
            let placed = view[i];
            let admitted = query_admits(query, placed.entry);
            if admitted && chosen.len() == limit {
                has_more = true;
                break;
            }
            read.walk(placed.entry);
            if admitted {
                chosen.push(placed);
            }
        }
    }
    let late_rows = chosen.len();
    if late_rows > 0 {
        let view = if chain_view { "chain" } else { "fleet" };
        metrics::counter!(crate::snapshot::AUDIT_LATE_ROWS_SERVED_TOTAL, "view" => view)
            .increment(late_rows as u64);
    }
    if !has_more {
        let mut order = view.iter().enumerate();
        loop {
            let next = if query.descending {
                order.next_back()
            } else {
                order.next()
            };
            let Some((i, placed)) = next else { break };
            if (query.after.is_none() || past(placed) == wanted)
                && query_admits(query, placed.entry)
            {
                if chosen.len() == limit {
                    has_more = true;
                    break;
                }
                chosen.push(*placed);
                chosen_at.push(i);
            }
        }
    }
    // An ascending cursor carries the evidence of what this page handed over, at its position: the
    // last row past the old cursor it served, or the old cursor when it served late rows only.
    let no_ended = cursor::EndedEvidence::default();
    let ended_mint = (!chain_view && !query.descending).then(|| EndedMint {
        ended,
        old: &ended_old,
        read: ended_read.as_ref(),
        held: prior.map_or(&no_ended, |evidence| &evidence.ended),
    });
    let evidence_of = |at: &AuditPosition| -> cursor::CursorEvidence {
        evidence_at(
            &view,
            |placed| past_of(placed, at, chain_view) != Ordering::Greater,
            behind_cursor,
            prior,
            &passes,
            ended_mint,
        )
    };
    let cursor_at = |at: AuditPosition| -> AuditPosition {
        let evidence = evidence_of(&at);
        AuditPosition {
            fleet_resume: None,
            evidence: Some(Box::new(evidence)),
            ..at
        }
    };
    let mut positions: Vec<AuditPosition> = chosen.iter().map(Placed::position).collect();
    if chain_view && !query.descending {
        // One chain's view is what a live stream reads: every event id is a full cursor, so a
        // reader reconnecting after any event resumes exactly after it (nothing repeated, nothing
        // skipped). A late row's id is the old cursor with the re-read advanced past that row.
        let chain = query.chain.unwrap_or_default();
        let held = prior.and_then(|evidence| evidence.chain(chain));
        for (slot, (state, done)) in positions.iter_mut().zip(&late_marks) {
            let Some(after) = &query.after else { break };
            let evidence = if *done {
                evidence_of(after)
            } else {
                cursor::CursorEvidence {
                    chains: vec![carried(chain, held, state.clone())],
                    ..Default::default()
                }
            };
            *slot = AuditPosition {
                fleet_resume: None,
                evidence: Some(Box::new(evidence)),
                ..after.clone()
            };
        }
        // A row past the cursor: its evidence is recomputed, unless every row up to it extends
        // the line the previous event's evidence heads (the common case: one cheap step per row).
        let mut previous: Option<(usize, u64, cursor::CursorEvidence)> = None;
        for (slot, &i) in positions[late_rows..].iter_mut().zip(&chosen_at) {
            let extended = previous
                .take()
                .and_then(|(from, seq, evidence)| extend_line(&view, from, i, seq, evidence));
            let evidence = match extended {
                Some(evidence) => evidence,
                None => evidence_of(slot),
            };
            previous = Some((i, view[i].entry.seq, evidence.clone()));
            slot.evidence = Some(Box::new(evidence));
        }
    }
    let mut last_position = positions.last().cloned();
    let mut scanned_to = view.last().map(Placed::position);
    if !query.descending {
        if !chosen.is_empty() {
            let at = match (chosen.len() > late_rows, &query.after) {
                (true, _) => chosen.last().map(Placed::position),
                (false, Some(after)) => Some(after.clone()),
                (false, None) => None,
            };
            last_position = at.map(&cursor_at);
            if let (Some(slot), Some(at)) = (positions.last_mut(), &last_position) {
                // A live stream's last event of a page names this full cursor.
                slot.clone_from(at);
            }
        } else if !has_more {
            scanned_to = scanned_to.map(&cursor_at);
        }
    }
    let overflow = passes
        .iter()
        .any(|pass| pass.state.overflow && pass.walked > 0);
    let (lowest, highest) = if query.descending {
        (chosen.last(), chosen.first())
    } else {
        (chosen.first(), chosen.last())
    };
    let chains = crate::audit_ring::chain_spans(view.iter().map(|placed| placed.entry));
    crate::audit_ring::AuditPage {
        returned_from: lowest.map(|p| p.entry.seq.to_string()),
        returned_to: highest.map(|p| p.entry.seq.to_string()),
        retained_from: view.first().map(|p| p.entry.seq.to_string()),
        retained_to: view.last().map(|p| p.entry.seq.to_string()),
        last_position,
        positions,
        scanned_to,
        retention_limit: MAX_AUDIT_ENTRIES.to_string(),
        semantics: "keyset".into(),
        complete: !query.descending && !has_more && (chain_view || chains.len() <= 1),
        late: late_rows > 0,
        late_rows: late_rows.to_string(),
        overflow: late_rows > 0 && overflow,
        missing: ended_read.as_ref().is_some_and(|read| read.missing),
        chains,
        truncated: has_more,
        items: chosen.iter().map(|placed| placed.entry.clone()).collect(),
    }
}

/// How `placed` compares with the cursor `after`: by `(seq, fork)` in one chain's view, by fleet
/// position otherwise.
fn past_of(placed: &Placed<'_>, after: &AuditPosition, chain_view: bool) -> std::cmp::Ordering {
    if chain_view {
        placed
            .entry
            .seq
            .cmp(&after.seq)
            .then_with(|| placed.cmp_fork(after))
    } else {
        placed.cmp_position(after)
    }
}

/// The rows of `view` that `behind` admits, per chain (ascending), each in `(seq, hash)` order, as
/// indices into `view`.
fn behind_by_chain<'a>(
    view: &[Placed<'a>],
    behind: impl Fn(&Placed<'a>) -> bool,
) -> std::collections::BTreeMap<&'a str, Vec<usize>> {
    let mut chains: std::collections::BTreeMap<&'a str, Vec<usize>> =
        std::collections::BTreeMap::new();
    for (i, placed) in view.iter().enumerate() {
        if behind(placed) {
            chains
                .entry(placed.entry.chain.as_str())
                .or_default()
                .push(i);
        }
    }
    for rows in chains.values_mut() {
        rows.sort_by(|&a, &b| {
            let (a, b) = (view[a].entry, view[b].entry);
            (a.seq, &a.hash).cmp(&(b.seq, &b.hash))
        });
    }
    chains
}

/// The hashes of a chain's line as `segments` name it among `rows` (one chain's rows behind a
/// cursor): for each run, the row tagged its head, then every row reached from it by `prev_hash`
/// with a lower `seq`, down to the run's floor. Empty without segments.
fn line_of<'a>(
    view: &[Placed<'a>],
    rows: &[usize],
    segments: &[cursor::Segment],
) -> std::collections::HashSet<&'a str> {
    let mut line = std::collections::HashSet::new();
    if segments.is_empty() {
        return line;
    }
    let by_hash: std::collections::HashMap<&str, &'a AuditEntry> = rows
        .iter()
        .map(|&i| (view[i].entry.hash.as_str(), view[i].entry))
        .collect();
    let mut by_tag: std::collections::HashMap<cursor::Digest16, &'a AuditEntry> =
        std::collections::HashMap::new();
    for &i in rows {
        by_tag
            .entry(cursor::row_tag(&view[i].entry.hash))
            .or_insert(view[i].entry);
    }
    for segment in segments {
        let mut at = by_tag.get(&segment.head).copied();
        while let Some(entry) = at {
            if entry.seq < segment.floor || !line.insert(entry.hash.as_str()) {
                break;
            }
            at = by_hash
                .get(entry.prev_hash.as_str())
                .copied()
                .filter(|prev| prev.seq < entry.seq);
        }
    }
    line
}

/// The runs of one chain's line among `rows` (its rows behind a cursor, in `(seq, hash)` order)
/// over the rows `handed` admits (by view index), as a cursor names them, and the hashes they
/// cover: greedily from the newest handed row not yet on a run, each run walking `prev_hash` down
/// while the rows are handed, of a lower `seq`, and on no run before; at most
/// [`cursor::MAX_SEGMENTS`] runs. [`line_of`] over the same rows reads back exactly these hashes.
fn segments_of<'a>(
    view: &[Placed<'a>],
    rows: &[usize],
    handed: impl Fn(usize) -> bool,
) -> (Vec<cursor::Segment>, std::collections::HashSet<&'a str>) {
    let by_hash: std::collections::HashMap<&str, usize> = rows
        .iter()
        .map(|&i| (view[i].entry.hash.as_str(), i))
        .collect();
    let mut line = std::collections::HashSet::new();
    let mut segments = Vec::new();
    for &i in rows.iter().rev() {
        if segments.len() == cursor::MAX_SEGMENTS {
            break;
        }
        let head = view[i].entry;
        if !handed(i) || line.contains(head.hash.as_str()) {
            continue;
        }
        let mut floor = head.seq;
        let mut at = Some(i);
        while let Some(j) = at {
            let entry = view[j].entry;
            if !handed(j) || !line.insert(entry.hash.as_str()) {
                break;
            }
            floor = entry.seq;
            at = by_hash
                .get(entry.prev_hash.as_str())
                .copied()
                .filter(|&prev| view[prev].entry.seq < entry.seq);
        }
        segments.push(cursor::Segment {
            head: cursor::row_tag(&head.hash),
            floor,
        });
    }
    (segments, line)
}

/// One chain's re-read on this page (see `audit::cursor`).
struct LatePass<'a> {
    chain: &'a str,
    /// The rows it walks on this page, in `(seq, hash)` order, as indices into the view.
    rows: Vec<usize>,
    walked: usize,
    /// The chain's line as the cursor named it.
    line: std::collections::HashSet<&'a str>,
    state: cursor::ForkPass,
    /// The chain's off-line rows behind the cursor on this read: how many, and their digest.
    off: (u64, cursor::Digest16),
}

impl<'a> LatePass<'a> {
    fn walk(&mut self, entry: &'a AuditEntry) {
        self.walked += 1;
        self.state.marker = Some((entry.seq, entry.hash.clone()));
        if !self.line.contains(entry.hash.as_str()) {
            self.state.forks += 1;
            cursor::fold(&mut self.state.digest, entry);
        }
    }

    fn done(&self) -> bool {
        self.walked == self.rows.len()
    }
}

/// Every chain behind the cursor whose rows changed since `evidence` was minted (or whose re-read
/// is in progress), with the rows its re-read still walks: the chain's off-line rows, or every row
/// when it overflowed.
fn late_passes<'a>(
    view: &[Placed<'a>],
    evidence: &cursor::CursorEvidence,
    behind: impl Fn(&Placed<'a>) -> bool,
    ended_old: &std::collections::BTreeSet<&str>,
) -> Vec<LatePass<'a>> {
    let mut passes = Vec::new();
    for (chain, rows) in behind_by_chain(view, behind) {
        if ended_old.contains(chain) {
            // Covered by the cursor's ended digest, re-read by the ended pass.
            continue;
        }
        let held = evidence.chain(chain);
        let line = line_of(view, &rows, held.map_or(&[][..], |held| &held.segments[..]));
        let off = cursor::set_digest(
            rows.iter()
                .map(|&i| view[i].entry)
                .filter(|entry| !line.contains(entry.hash.as_str())),
        );
        let handed = held.map_or((0, [0; 16]), |held| (held.forks, held.digest));
        let state = match held.and_then(|held| held.pass.clone()) {
            Some(pass) => pass,
            None if handed != off => {
                // An integrity event: rows arrived behind a cursor (a fork, or a row stamped late).
                tracing::warn!(
                    chain,
                    off_line_rows = off.0,
                    "audit rows arrived behind a reader's cursor: the chain is re-read"
                );
                cursor::ForkPass {
                    overflow: off.0 > cursor::FORK_BOUND,
                    ..cursor::ForkPass::default()
                }
            }
            None => continue,
        };
        let rows = rows
            .into_iter()
            .filter(|&i| {
                let entry = view[i].entry;
                (state.overflow || !line.contains(entry.hash.as_str()))
                    && state.marker.as_ref().is_none_or(|(seq, hash)| {
                        (entry.seq, entry.hash.as_str()) > (*seq, hash.as_str())
                    })
            })
            .collect();
        passes.push(LatePass {
            chain,
            rows,
            walked: 0,
            line,
            state,
            off,
        });
    }
    passes
}

/// The evidence of a cursor at the position `behind` names, after a page from the cursor at
/// `behind_old` (evidence `prior`, re-reads `passes`): per chain with rows behind it, the runs of its
/// line ([`segments_of`]: a row arriving later on the line falls below a run's floor, so it is off
/// every run) and the digest of its rows off them. A re-read not finished is carried as it stands.
/// A re-read that served exactly the chain's off-line rows hands them over; one that did not (a row
/// arrived below its marker) hands over only what it and the page handed, so the next read re-reads
/// the chain again: a repeat, never a skip. Without `prior` (the first page) every row behind is
/// handed over.
fn evidence_at<'a>(
    view: &[Placed<'a>],
    behind: impl Fn(&Placed<'a>) -> bool,
    behind_old: impl Fn(&Placed<'a>) -> bool,
    prior: Option<&cursor::CursorEvidence>,
    passes: &[LatePass<'a>],
    ended: Option<EndedMint<'_, '_>>,
) -> cursor::CursorEvidence {
    // The ended chains leave the per-chain list once read to their end, unless the ended chains'
    // re-read is still running or missed a row (then only what it handed is folded, see below).
    let settled = ended
        .as_ref()
        .is_some_and(|ended| ended.read.is_none_or(EndedRead::settled));
    let all_behind = match ended {
        Some(_) => chains_all_behind(view, &behind),
        None => std::collections::BTreeSet::new(),
    };
    let mut chains = Vec::new();
    let mut leaving: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for (chain, rows) in behind_by_chain(view, &behind) {
        if ended
            .as_ref()
            .is_some_and(|ended| ended.old.contains(chain))
        {
            continue;
        }
        let held = prior.and_then(|evidence| evidence.chain(chain));
        let pass = passes.iter().find(|pass| pass.chain == chain);
        if let Some(pass) = pass.filter(|pass| !pass.done()) {
            chains.push(carried(chain, held, pass.state.clone()));
            continue;
        }
        let mut complete = true;
        let newly: std::collections::HashSet<usize> = rows
            .iter()
            .copied()
            .filter(|&i| prior.is_none() || !behind_old(&view[i]))
            .collect();
        let (segments, forks, digest) = match pass {
            // A re-read that did not serve exactly the chain's off-line rows (a row arrived below
            // its marker): only the rows it handed over are named, the old line's and this page's
            // on the runs, the rest it served in the digest, so a row it missed stays off every run
            // and out of the digest, and the next read re-reads the chain.
            Some(pass) if (pass.state.forks, pass.state.digest) != pass.off => {
                complete = false;
                let handed = |i: usize| {
                    newly.contains(&i) || pass.line.contains(view[i].entry.hash.as_str())
                };
                let (segments, line) = segments_of(view, &rows, handed);
                let (mut forks, mut digest) = (pass.state.forks, pass.state.digest);
                for &i in &rows {
                    if handed(i) && !line.contains(view[i].entry.hash.as_str()) {
                        forks += 1;
                        cursor::fold(&mut digest, view[i].entry);
                    }
                }
                (segments, forks, digest)
            }
            // Every row behind the cursor was handed over: the runs of its line, and the digest of
            // every row off them.
            _ => {
                let (segments, line) = segments_of(view, &rows, |_| true);
                let (forks, digest) = cursor::set_digest(
                    rows.iter()
                        .map(|&i| view[i].entry)
                        .filter(|entry| !line.contains(entry.hash.as_str())),
                );
                (segments, forks, digest)
            }
        };
        // Every row of an ended chain behind the cursor, every one handed over: it leaves the list.
        if settled
            && complete
            && all_behind.contains(chain)
            && ended
                .as_ref()
                .is_some_and(|ended| ended.ended.contains(chain))
        {
            leaving.insert(chain);
            continue;
        }
        chains.push(cursor::ChainEvidence {
            chain: chain.to_owned(),
            segments,
            forks,
            digest,
            pass: None,
        });
    }
    let ended = match ended {
        None => cursor::EndedEvidence::default(),
        // Every row of every ended chain folded (those the cursor held and those leaving now) was
        // handed over.
        Some(ended) if settled => {
            let (rows, digest) =
                cursor::ended_digest(view.iter().map(|placed| placed.entry).filter(|entry| {
                    let chain = entry.chain.as_str();
                    ended.old.contains(chain) || leaving.contains(chain)
                }));
            cursor::EndedEvidence {
                rows,
                digest,
                pass: None,
            }
        }
        Some(ended) => match ended.read {
            // Still running: what the cursor held, and the re-read as it stands.
            Some(read) if !read.done() => cursor::EndedEvidence {
                pass: Some(read.state.clone()),
                ..ended.held.clone()
            },
            // Ended, but a row arrived below its marker: only what it handed, so the next read
            // re-reads the ended chains once more (a repeat, never a skip).
            Some(read) => cursor::EndedEvidence {
                rows: read.state.rows,
                digest: read.state.digest,
                pass: None,
            },
            None => cursor::EndedEvidence::default(),
        },
    };
    cursor::CursorEvidence { chains, ended }
}

/// What [`evidence_at`] needs of a fleet read's ended chains.
#[derive(Clone, Copy)]
struct EndedMint<'r, 'a> {
    /// The chains whose node identity is retired.
    ended: &'r EndedChains,
    /// Those the read's cursor folded into its ended digest.
    old: &'r std::collections::BTreeSet<&'a str>,
    /// Their re-read on this page, when one runs.
    read: Option<&'r EndedRead>,
    /// The cursor's ended evidence.
    held: &'r cursor::EndedEvidence,
}

/// The ended chains' re-read on this page (see [`cursor::EndedEvidence`]).
struct EndedRead {
    /// The rows it walks on this page, in `(chain, seq, hash)` order, as indices into the view.
    rows: Vec<usize>,
    walked: usize,
    state: cursor::EndedPass,
    /// The rows of the ended chains the cursor folded, on this read: how many, and their digest.
    now: (u64, cursor::Digest16),
    /// Rows of the ended chains the cursor was handed are no longer held: this read found it.
    missing: bool,
}

impl EndedRead {
    fn walk(&mut self, entry: &AuditEntry) {
        self.walked += 1;
        self.state.marker = Some((entry.chain.clone(), entry.seq, entry.hash.clone()));
        self.state.rows += 1;
        cursor::fold_ended(&mut self.state.digest, entry);
    }

    fn done(&self) -> bool {
        self.walked == self.rows.len()
    }

    /// It walked to its end and handed exactly the rows there are now.
    fn settled(&self) -> bool {
        self.done() && (self.state.rows, self.state.digest) == self.now
    }
}

/// The ended chains' re-read on this read, when the rows of the ended chains the cursor folded
/// (`old`) are not what it was handed (`held`), or a re-read is in progress.
fn ended_pass(
    view: &[Placed<'_>],
    held: &cursor::EndedEvidence,
    old: &std::collections::BTreeSet<&str>,
    unnamed_behind: impl FnOnce() -> u64,
) -> Option<EndedRead> {
    let mut rows: Vec<usize> = (0..view.len())
        .filter(|&i| old.contains(view[i].entry.chain.as_str()))
        .collect();
    rows.sort_by(|&a, &b| {
        let (a, b) = (view[a].entry, view[b].entry);
        (&a.chain, a.seq, &a.hash).cmp(&(&b.chain, b.seq, &b.hash))
    });
    let now = cursor::ended_digest(rows.iter().map(|&i| view[i].entry));
    let mut missing = false;
    let state = match &held.pass {
        Some(pass) => pass.clone(),
        None if (held.rows, held.digest) != now => {
            // Fewer rows behind the cursor on chains it names nothing of than the reader was handed
            // of ended chains: at least one it was handed is gone (removed by retention or
            // deleted), told as missing (Designer 2A 15:10 row 6). Otherwise rows arrived (a row
            // on an ended chain, or an ended chain late).
            missing = unnamed_behind() < held.rows;
            if missing {
                tracing::warn!(
                    handed_rows = held.rows,
                    ended_rows = now.0,
                    "audit rows of ended chains a reader was handed are no longer held (rows missing): the ended chains are re-read"
                );
            } else {
                tracing::warn!(
                    handed_rows = held.rows,
                    ended_rows = now.0,
                    "audit rows arrived on ended chains behind a reader's cursor: they are re-read"
                );
            }
            cursor::EndedPass::default()
        }
        None => return None,
    };
    rows.retain(|&i| {
        let entry = view[i].entry;
        state.marker.as_ref().is_none_or(|(chain, seq, hash)| {
            (entry.chain.as_str(), entry.seq, entry.hash.as_str())
                > (chain.as_str(), *seq, hash.as_str())
        })
    });
    Some(EndedRead {
        rows,
        walked: 0,
        state,
        now,
        missing,
    })
}

/// The chains of `view` every row of which `behind` admits.
fn chains_all_behind<'a>(
    view: &[Placed<'a>],
    behind: impl Fn(&Placed<'a>) -> bool,
) -> std::collections::BTreeSet<&'a str> {
    let mut all: std::collections::BTreeMap<&'a str, bool> = std::collections::BTreeMap::new();
    for placed in view {
        *all.entry(placed.entry.chain.as_str()).or_insert(true) &= behind(placed);
    }
    all.into_iter()
        .filter_map(|(chain, behind)| behind.then_some(chain))
        .collect()
}

/// A chain whose re-read is not finished: what the cursor held of it, carried as it stands, with
/// the re-read's state.
fn carried(
    chain: &str,
    held: Option<&cursor::ChainEvidence>,
    state: cursor::ForkPass,
) -> cursor::ChainEvidence {
    cursor::ChainEvidence {
        chain: chain.to_owned(),
        segments: held.map_or_else(Vec::new, |held| held.segments.clone()),
        forks: held.map_or(0, |held| held.forks),
        digest: held.map_or([0; 16], |held| held.digest),
        pass: Some(state),
    }
}

/// One chain's view: `evidence` (that of the cursor at the row `view[from]`, seq `seq`, which
/// heads the chain's line) moved to the row `view[to]`, when every row after `from` up to `to`
/// extends that line by one `prev_hash` link: [`evidence_at`] at `to` would then differ only in
/// the head. `None` otherwise (the caller recomputes it).
fn extend_line(
    view: &[Placed<'_>],
    from: usize,
    to: usize,
    mut seq: u64,
    mut evidence: cursor::CursorEvidence,
) -> Option<cursor::CursorEvidence> {
    let [chain] = evidence.chains.as_mut_slice() else {
        return None;
    };
    if chain.pass.is_some() {
        return None;
    }
    let top = chain.segments.first_mut()?;
    let mut head = top.head;
    for placed in view.get(from + 1..=to)? {
        let entry = placed.entry;
        if entry.seq <= seq || cursor::row_tag(&entry.prev_hash) != head {
            return None;
        }
        head = cursor::row_tag(&entry.hash);
        seq = entry.seq;
    }
    top.head = head;
    Some(evidence)
}

/// Whether age retention purged rows a reader at `after` had not yet read: a chain's oldest
/// retained row with `seq > 1` had its earlier rows removed. `rows` is sorted by (chain, seq).
/// Returns the position to restart from (reading strictly after it starts at the oldest retained
/// row), or `None` when nothing unread was purged.
fn purged_past(
    rows: &[Placed<'_>],
    after: &AuditPosition,
    chain: Option<&str>,
) -> Option<AuditPosition> {
    let mut oldest: Option<&Placed<'_>> = None;
    let mut lost = false;
    let mut previous: Option<&str> = None;
    for row in rows {
        if previous == Some(row.entry.chain.as_str()) {
            continue;
        }
        previous = Some(row.entry.chain.as_str());
        if chain.is_some_and(|only| only != row.entry.chain) {
            continue;
        }
        if oldest.is_none_or(|held| row.key() < held.key()) {
            oldest = Some(row);
        }
        if row.entry.seq > 1 {
            lost |= if chain.is_some() || after.chain == row.entry.chain {
                after.seq.saturating_add(1) < row.entry.seq
            } else {
                row.cmp_position(after) == std::cmp::Ordering::Greater
            };
        }
    }
    lost.then(|| oldest.map(|row| row.position().before()))
        .flatten()
}

/// One Store-path page of `placed` (sorted by (chain, seq, hash)) for `query`, where `ended` names
/// the fleet's ended chains and `shared` says whether a cursor minted here verifies on every node
/// that serves ([`cursor::serves_fleet`]).
fn read_page(
    placed: Vec<Placed<'_>>,
    query: &AuditQuery<'_>,
    ended: &EndedChains,
    shared: bool,
) -> Result<crate::audit_ring::AuditPage, AuditReadError> {
    // First: a restart is a cursor too, and none is handed out where it would not verify on every
    // node (Designer 2A 15:10 row 4).
    if !shared {
        return Err(AuditReadError::Unshared);
    }
    if let (false, Some(after)) = (query.descending, &query.after) {
        if let Some(restart) = purged_past(&placed, after, query.chain) {
            return Err(AuditReadError::Expired(restart));
        }
    }
    Ok(page_of_ended(placed, query, ended))
}

/// How long one roster scan answers audit reads: the lease TTL, within which a node's change of
/// state shows in the roster in any case.
const ROSTER_HOLD: std::time::Duration =
    std::time::Duration::from_millis(crate::persistence::boot_identity::LEASE_TTL_MS);

/// The roster as audit reads use it: the ended chains and how many nodes serve.
pub(crate) type Roster = (Arc<EndedChains>, usize);

/// The last roster scan, held for [`ROSTER_HOLD`]. A failed scan is not held.
pub(crate) struct RosterCache {
    held: Mutex<Option<(std::time::Instant, Roster)>>,
}

static ROSTER: RosterCache = RosterCache::new();

impl RosterCache {
    pub(crate) const fn new() -> Self {
        Self {
            held: Mutex::new(None),
        }
    }

    /// The roster at `now`: the held scan while it is fresh, else `fetch`'s.
    pub(crate) async fn get<F, Fut>(
        &self,
        now: std::time::Instant,
        fetch: F,
    ) -> Result<Roster, AuditReadError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<(EndedChains, usize), AuditReadError>>,
    {
        let fresh = self
            .held
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .filter(|(at, _)| now.saturating_duration_since(*at) < ROSTER_HOLD)
            .map(|(_, roster)| roster.clone());
        if let Some(roster) = fresh {
            return Ok(roster);
        }
        // Scanned outside the lock: concurrent misses each scan once, none waits on another.
        let (ended, serving) = fetch().await?;
        let roster = (Arc::new(ended), serving);
        *self.held.lock().unwrap_or_else(|e| e.into_inner()) = Some((now, roster.clone()));
        Ok(roster)
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/audit_chain_view_tests.rs"]
mod chain_view_tests;

pub static AUDIT_LOG: std::sync::LazyLock<PlaneAuditLog> =
    std::sync::LazyLock::new(PlaneAuditLog::new);

#[cfg(any(test, feature = "test-support"))]
static ACCEPTED_ENTRY_TEST_HOOK: std::sync::OnceLock<fn(&AuditEntry)> = std::sync::OnceLock::new();

#[cfg(any(test, feature = "test-support"))]
pub fn install_accepted_entry_test_hook(hook: fn(&AuditEntry)) {
    let _ = ACCEPTED_ENTRY_TEST_HOOK.set(hook);
}

impl Default for PlaneAuditLog {
    fn default() -> Self {
        Self::new()
    }
}

impl PlaneAuditLog {
    pub(crate) fn new() -> Self {
        Self {
            kind_id: KIND_ID_AUDIT,
            ring: Mutex::new(Ring::default()),
            appended: tokio::sync::Notify::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_kind_id(kind_id: u32) -> Self {
        Self {
            kind_id,
            ring: Mutex::new(Ring::default()),
            appended: tokio::sync::Notify::new(),
        }
    }

    /// Build an isolated ring without registering a native owner or touching the process audit log.
    #[cfg(feature = "test-support")]
    pub fn from_test_entries(entries: impl IntoIterator<Item = AuditEntry>) -> Self {
        let log = Self {
            kind_id: fresh_test_kind_id(),
            ..Self::default()
        };
        for entry in entries {
            let scope = entry.chain.clone();
            log.push_entry(entry, &scope, Vec::new(), false);
        }
        log
    }

    fn push_entry(&self, entry: AuditEntry, scope: &str, content: Vec<u8>, restoring: bool) {
        let identity = AuditIdentity {
            scope: scope.to_owned(),
            seq: entry.seq,
            prev_hash: entry.prev_hash.clone(),
            hash: entry.hash.clone(),
            content,
        };
        #[cfg(any(test, feature = "test-support"))]
        let observed = entry.recorded_here.then(|| entry.clone());
        let mut ring = self.ring.lock().unwrap_or_else(|e| e.into_inner());

        if restoring && ring.kept.iter().any(|kept| kept.identity == identity) {
            return;
        }
        // Placed as `place` places a Store read: at its chain's running instant over the chain in
        // (seq, hash) order, the latest of its own and its kept predecessors' (a same-seq fork with a
        // lower hash is a predecessor).
        fn chain_order(kept: &KeptAuditEntry) -> (u64, &str) {
            (kept.entry.seq, kept.entry.hash.as_str())
        }
        let own_order = (entry.seq, entry.hash.as_str());
        let at_ms = ring
            .kept
            .iter()
            .filter(|kept| kept.entry.chain == entry.chain && chain_order(kept) < own_order)
            .map(|kept| kept.at_ms)
            .fold(entry.order_ms(), u64::max);
        // A late fork (restored, or a sibling arriving out of order) lands before rows the chain
        // already placed: those are re-placed at the new running instant below, so the ring reads
        // in the Store's order. A re-placement only ever moves a row later, and a fleet cursor
        // compares by the instant it was handed, so a row moved past a held fleet cursor is served
        // to it again (at-least-once) and no row already after it is passed over.
        let replace_chain = ring
            .kept
            .iter()
            .any(|kept| kept.entry.chain == entry.chain && chain_order(kept) > own_order)
            .then(|| entry.chain.clone());
        let key = (at_ms, entry.chain.as_str(), entry.seq, entry.hash.as_str());
        let comes_before = |kept: &KeptAuditEntry| {
            (
                kept.at_ms,
                kept.entry.chain.as_str(),
                kept.entry.seq,
                kept.entry.hash.as_str(),
            ) <= key
        };
        let pos = if ring.kept.back().is_none_or(comes_before) {
            ring.kept.len()
        } else {
            ring.kept.partition_point(comes_before)
        };
        ring.retain_chain(&entry.chain);
        ring.kept.insert(
            pos,
            KeptAuditEntry {
                entry,
                identity,
                at_ms,
            },
        );
        if let Some(chain) = replace_chain {
            ring.replace_chain(&chain);
        }
        while ring.kept.len() > MAX_AUDIT_ENTRIES {
            if let Some(evicted) = ring.kept.pop_front() {
                let at = Placed {
                    at_ms: evicted.at_ms,
                    tied: ring.kept.front().is_some_and(|next| {
                        (next.at_ms, &next.entry.chain, next.entry.seq)
                            == (evicted.at_ms, &evicted.entry.chain, evicted.entry.seq)
                    }),
                    entry: &evicted.entry,
                }
                .position();
                ring.evict_chain(AuditPosition {
                    fork_hash: Some(evicted.entry.hash),
                    ..at.clone()
                });
                if ring.evicted_to.as_ref().is_none_or(|held| at > *held) {
                    ring.evicted_to = Some(at);
                }
            }
        }
        drop(ring);
        self.appended.notify_waiters();
        #[cfg(any(test, feature = "test-support"))]
        if core::ptr::eq(self, &*AUDIT_LOG) {
            if let Some(entry) = observed {
                if let Some(hook) = ACCEPTED_ENTRY_TEST_HOOK.get() {
                    hook(&entry);
                }
            }
        }
    }

    /// One bounded, same-lock observation of the live ring. Offsets are not snapshots.
    pub fn list_page(
        &self,
        offset: usize,
        limit: usize,
        action: Option<&str>,
        resource: Option<&str>,
    ) -> crate::audit_ring::AuditPage {
        let ring = self.ring.lock().unwrap_or_else(|e| e.into_inner());
        let limit = limit.clamp(1, MAX_AUDIT_ENTRIES);
        let mut items: Vec<_> = ring
            .kept
            .iter()
            .rev()
            .map(|kept| &kept.entry)
            .filter(|e| action.is_none_or(|a| e.action == a))
            .filter(|e| resource.is_none_or(|r| e.resource == r))
            .skip(offset)
            .take(limit + 1)
            .cloned()
            .collect();
        let has_more = items.len() > limit;
        items.truncate(limit);
        crate::audit_ring::AuditPage {
            returned_from: items.last().map(|e| e.seq.to_string()),
            returned_to: items.first().map(|e| e.seq.to_string()),
            retained_from: ring.kept.front().map(|e| e.entry.seq.to_string()),
            retained_to: ring.kept.back().map(|e| e.entry.seq.to_string()),
            chains: crate::audit_ring::chain_spans(ring.kept.iter().map(|kept| &kept.entry)),
            last_position: None,
            positions: Vec::new(),
            scanned_to: None,
            retention_limit: MAX_AUDIT_ENTRIES.to_string(),
            semantics: "live_offset".into(),
            // An offset/filter observation cannot establish complete audit coverage.
            complete: false,
            late: false,
            late_rows: "0".into(),
            overflow: false,
            missing: false,
            truncated: has_more,
            items,
        }
    }

    /// A future that completes at the next append. Create it (and `enable` it) before the read it
    /// guards, so an append between the read and the await is not missed.
    pub fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.appended.notified()
    }

    /// One bounded keyset read of the live ring: rows strictly after `query.after`.
    /// `Err(restart)` when an ascending read resumes below rows the ring evicted, so rows between
    /// were lost (the caller answers 410 `cursor_expired`); reading strictly after `restart` starts
    /// at the oldest retained row.
    pub fn list_after(
        &self,
        query: &AuditQuery<'_>,
    ) -> Result<crate::audit_ring::AuditPage, AuditPosition> {
        // The ring lock is taken by every audit append: it is held only to judge expiry and copy the
        // rows; the page (and its evidence: hash maps, SHA-256 per row) is computed outside it, as
        // the Store path does (Designer 2A 14:22 B1).
        let kept: Vec<(u64, AuditEntry)> = {
            let ring = self.ring.lock().unwrap_or_else(|e| e.into_inner());
            if let (false, Some(after)) = (query.descending, &query.after) {
                if let Some(evicted) = ring.expired_after(after, query.chain) {
                    return Err(evicted);
                }
            }
            ring.kept
                .iter()
                .map(|kept| (kept.at_ms, kept.entry.clone()))
                .collect()
        };
        Ok(page_of(
            kept.iter()
                .map(|(at_ms, entry)| Placed {
                    at_ms: *at_ms,
                    tied: false,
                    entry,
                })
                .collect(),
            query,
        ))
    }

    /// The roster as an audit read needs it (Designer 2A 14:20 ruling b): the chains whose node
    /// identity is retired (a node `stopped`: it released its lease, or its lease was closed), which
    /// write no row past their last, and how many nodes are `live`. A process with no boot node
    /// (tests, offline utilities) serves alone and knows of no ended chain.
    /// The scan is held for [`ROSTER_HOLD`] ([`ROSTER`]): every Store-path read and every stream
    /// wake asks it, and the scan takes the records gate boot identity shares (Designer 2A 15:10
    /// row 5).
    async fn roster() -> Result<Roster, AuditReadError> {
        let Some(live) = crate::persistence::boot_identity::live() else {
            return Ok((Arc::new(EndedChains::new()), 1));
        };
        ROSTER
            .get(std::time::Instant::now(), move || async move {
                let nodes = live
                    .nodes()
                    .await
                    .map_err(|_| AuditReadError::Unavailable)?;
                // A chain an incarnation named (an earlier 1.6 build's) ends with it; a stable
                // identity's chain ends only once every incarnation of it stopped, as a restart
                // continues it (a chain that resumes after it ended is re-read, never skipped).
                let mut ended: EndedChains = nodes
                    .iter()
                    .filter(|node| node.state == "stopped")
                    .map(|node| node.node_id.clone())
                    .collect();
                let mut open: std::collections::BTreeMap<&str, bool> =
                    std::collections::BTreeMap::new();
                for node in &nodes {
                    if let Some(stable) = node.stable_id.as_deref() {
                        *open.entry(stable).or_default() |= node.state != "stopped";
                    }
                }
                ended.extend(
                    open.into_iter()
                        .filter(|(_, held_open)| !*held_open)
                        .map(|(stable, _)| stable.to_owned()),
                );
                let serving = nodes.iter().filter(|node| node.state == "live").count();
                Ok::<_, AuditReadError>((ended, serving))
            })
            .await
    }

    /// Whether this node may hand out an audit cursor at all: `Err(Unshared)` where more than one
    /// node serves and no cursor key is shared (`409 cursor_key_unshared`). Asked before any cursor
    /// is minted, a restart cursor included (Designer 2A 15:10 row 4). A node without a Store serves
    /// alone.
    pub async fn cursor_key_shared(&self) -> Result<(), AuditReadError> {
        if native_owner(self.kind_id).is_none() {
            return Ok(());
        }
        let (_, serving) = Self::roster().await?;
        if cursor::serves_fleet(serving) {
            Ok(())
        } else {
            Err(AuditReadError::Unshared)
        }
    }

    /// `list_after`, answered from the Store (with the ring) when this node has one: the fleet view
    /// reads every node's chain, so a row another node appended, or one older than the ring's 1000
    /// rows or than this process, is served too. A node without a Store reads its ring.
    pub async fn list_after_store(
        &self,
        query: &AuditQuery<'_>,
    ) -> Result<crate::audit_ring::AuditPage, AuditReadError> {
        let Some(native) = native_owner(self.kind_id) else {
            return self.list_after(query).map_err(AuditReadError::Expired);
        };
        if !native.storage.ready.load(Ordering::Acquire) {
            return Err(AuditReadError::Unavailable);
        }
        // One live read of the audit history, bounded as one snapshot (`list_appended`): an
        // append landing during it (the boot's own queued rows drained by the serve tick as the
        // first admin read arrives, or another node appending its own chain) is read whole or not
        // at all, never a refusal. A removal (`purge`) racing it is answered `Corrupt`, never a gap;
        // any error it answers makes the read unavailable.
        let records = native
            .storage
            .history
            .list_appended(KIND_AUDIT)
            .await
            .map_err(|_| AuditReadError::Unavailable)?;
        let mut rows: Vec<AuditEntry> = records
            .iter()
            .filter(|record| record.kind == KIND_AUDIT)
            .map(|record| audit_entry_from_body(&record.id, &record.body))
            .collect::<Result<_, _>>()
            .map_err(|_| AuditReadError::Unavailable)?;
        // The ring holds what this process appended and restored. A record both hold is served once;
        // two different records at one position are both served (that is evidence, never hidden).
        rows.extend(
            self.ring
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .kept
                .iter()
                .map(|kept| kept.entry.clone()),
        );
        rows.sort_by(|a, b| {
            (a.chain.as_str(), a.seq, a.hash.as_str()).cmp(&(
                b.chain.as_str(),
                b.seq,
                b.hash.as_str(),
            ))
        });
        rows.dedup_by(|later, kept| {
            later.chain == kept.chain && later.seq == kept.seq && later.hash == kept.hash
        });
        let (ended, serving) = Self::roster().await?;
        read_page(place(&rows), query, &ended, cursor::serves_fleet(serving))
    }

    /// The ring's newest rows first (fleet order), after `offset`, filtered.
    pub fn list_filtered(
        &self,
        offset: usize,
        limit: usize,
        action: Option<&str>,
        resource: Option<&str>,
    ) -> Vec<AuditEntry> {
        let ring = self.ring.lock().unwrap_or_else(|e| e.into_inner());
        ring.kept
            .iter()
            .rev()
            .map(|kept| &kept.entry)
            .filter(|e| action.is_none_or(|a| e.action == a))
            .filter(|e| resource.is_none_or(|r| e.resource == r))
            .skip(offset)
            .take(limit)
            .cloned()
            .collect()
    }

    fn seed_chain(&self, scope: &str, bodies: &[Vec<u8>]) -> RecordStoreResult<Option<ChainBreak>> {
        let broke = stream_registry::seed(self.kind_id, scope, bodies).map_err(|()| {
            RecordStoreError::fixed("admin audit chain seed failed at the durable seam")
        })?;
        if !broke {
            return Ok(None);
        }
        let records: Vec<StreamRecord> = bodies
            .iter()
            .map(|b| reframe_audit(scope, b))
            .collect::<RecordStoreResult<_>>()?;
        Ok(verify_chain(&records).err())
    }
}
/// Shared bound for native audit originals and logical export first-loss reservations.
pub const MAX_PENDING_AUDIT: usize = 256;

/// Of that bound, the room kept for operator rows (PERF-1-AUDIT C.2): no other class ever uses
/// it, so data-path load cannot starve an operator's evidence.
pub const OPERATOR_AUDIT_ROOM: usize = MAX_PENDING_AUDIT / 4;

/// What an operator refused for want of an audit place is told to wait, in seconds
/// (`Retry-After` of the 503 `audit_unavailable` answer).
pub const AUDIT_RETRY_AFTER_S: u64 = 1;

/// The most queued originals one drain pass appends in one journal group (PERF-1-AUDIT C.3).
const DRAIN_GROUP: usize = 64;

/// The admin audit timeout: how long one background drain pass may take, and how long a
/// foreground send (an admin answer's `flush_pending`) found busy waits for the send of the same
/// original already in progress.
const AUDIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// The longest a background pass joins one busy send. Shorter than [`AUDIT_TIMEOUT`], so the pass
/// ends by its own decision, never by its outer timer.
const PASS_JOIN_CAP: std::time::Duration = std::time::Duration::from_secs(1);

/// The time a background pass keeps after a join for one more send before its deadline.
const PASS_SEND_ROOM: std::time::Duration = std::time::Duration::from_millis(500);

/// How long a send found busy may join the send of the same operation already in progress.
#[derive(Clone, Copy)]
enum JoinBound {
    /// An admin answer, shutdown flush or attach: one full [`AUDIT_TIMEOUT`] per send.
    Foreground,
    /// A background pass its outer timer drops at this instant: join for at most
    /// [`PASS_JOIN_CAP`] and never past the deadline less [`PASS_SEND_ROOM`], so the pass ends
    /// with a definite `Busy` (or moves on) before the timer can drop it mid-send.
    Pass(tokio::time::Instant),
}

impl JoinBound {
    fn until(self, now: tokio::time::Instant) -> tokio::time::Instant {
        match self {
            Self::Foreground => now + AUDIT_TIMEOUT,
            Self::Pass(deadline) => {
                (now + PASS_JOIN_CAP).min(deadline.checked_sub(PASS_SEND_ROOM).unwrap_or(now))
            }
        }
    }
}

/// How often, and how long apart, a request retries handing the rows it holds to the queue
/// before the queue's own hold takes them and the request reports its publication unconfirmed.
const HELD_TRANSFER_TRIES: u32 = 100;
const HELD_TRANSFER_PAUSE: std::time::Duration = std::time::Duration::from_millis(50);

/// WHO OWNS A ROW the bounded queue cannot take, and so what becomes of it (PERF-1-AUDIT C.2).
/// No class drops: an operator row is written on a place reserved before its mutation (no
/// place: the mutation is refused before it happens); every other row is HELD by its owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditClass {
    /// A row of an admin request (under [`confirmed_request`]): written on a reserved place.
    Operator,
    /// A row about a data-path unit ([`crate::plane_driver::CoreAudit`]): held, in order, and
    /// while held rows exceed their byte bound new units are refused at admission.
    Unit,
    /// An engine event: on refusal it stays due in its coalescer (`data.coalesced` counts).
    Engine,
    /// Any other host row (a plugin refusal, a key or session row): held, in order.
    Background,
}

impl AuditClass {
    /// The `class` label of `busbar_audit_queue_refusals_total`.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Operator => "operator",
            Self::Unit => "unit",
            Self::Engine => "engine",
            Self::Background => "background",
        }
    }
}

/// No operator audit place is free: the request is refused before anything is performed. The
/// door answers 503 `audit_unavailable` with `Retry-After: retry_after_s`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditUnavailable {
    pub retry_after_s: u64,
}

impl std::fmt::Display for AuditUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the admin audit has no room for this request's evidence; nothing was performed \
             (retry after {}s)",
            self.retry_after_s
        )
    }
}

/// What the queue did with an original it was offered. There is no third answer: it never
/// drops one.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offered {
    /// In the bounded queue, in line for the drain.
    Queued,
    /// Held by the queue owner outside the bound, in order; the drain moves it in as room frees.
    Held,
}

/// ONE RESERVED OPERATOR PLACE in the bounded queue, taken before a mutation (PERF-1-AUDIT C.2).
/// Writing the row consumes it ([`Self::fill`] cannot fail: the room was reserved); a place
/// dropped unused returns to the operator room.
#[must_use]
pub struct AuditPlace {
    queue: &'static PendingAuditQueue,
    spent: bool,
}

impl AuditPlace {
    /// Reserve one place in the operator room of the process's admin audit queue.
    ///
    /// # Errors
    /// [`AuditUnavailable`] when the operator room is spent: perform nothing.
    pub fn reserve() -> Result<Self, AuditUnavailable> {
        PENDING_AUDIT.reserve()
    }

    /// Write `p` on this place.
    fn fill(mut self, mut p: PendingAudit) {
        p.class = AuditClass::Operator;
        self.spent = true;
        let mut q = self.queue.lock_rows();
        q.operator_reserved = q.operator_reserved.saturating_sub(1);
        q.operator_queued += 1;
        q.queued.push_back(p);
    }
}

impl Drop for AuditPlace {
    fn drop(&mut self) {
        if !self.spent {
            let mut q = self.queue.lock_rows();
            q.operator_reserved = q.operator_reserved.saturating_sub(1);
        }
    }
}

/// Count one refusal of `class` (`busbar_audit_queue_refusals_total{class}`) and raise the
/// coalesced `audit.backpressure` engine event. Never called with the queue's lock held.
fn note_refusal(class: AuditClass) {
    metrics::counter!(crate::snapshot::AUDIT_QUEUE_REFUSALS_TOTAL, "class" => class.label())
        .increment(1);
    crate::audit::events::engine_event(crate::audit::events::audit_backpressure(class.label()));
}

/// Confirmation observers for one administrative execution, independent of queue custody.
#[derive(Default)]
pub struct AuditRequest {
    confirmations: Mutex<Vec<Arc<AtomicBool>>>,
    context: Mutex<RequestAudit>,
    failed: AtomicBool,
    /// The request has written an audit row (or tried to: an enqueue that failed fails the request).
    recorded: AtomicBool,
    /// The admin request id in scope when the request began: a row written on a task the request
    /// handed its work to (a spawned key mutation, a config transaction) carries it too.
    request_id: Option<String>,
    /// The caller's correlation in scope when the request began, carried the same way.
    correlation: Option<crate::admin::gate::Correlation>,
    /// Operator places reserved for this request's rows before its first effect (C.2).
    places: Mutex<Vec<AuditPlace>>,
    /// Rows the request wrote with no place left: HELD by the request, in order, and handed to
    /// the queue before it answers ([`confirmed_request`]); on drop, to the queue's own hold.
    held: Mutex<Vec<PendingAudit>>,
}

impl AuditRequest {
    /// Take custody of one of this request's rows: on a place (its own, else a fresh one), or
    /// held behind the rows it already holds.
    fn accept(&self, p: PendingAudit) {
        let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        if held.is_empty() {
            let own = self.places.lock().unwrap_or_else(|e| e.into_inner()).pop();
            let place = match own {
                Some(place) => Some(place),
                None => AuditPlace::reserve().ok(),
            };
            if let Some(place) = place {
                drop(held);
                place.fill(p);
                return;
            }
        }
        held.push(p);
    }

    /// The first row this request holds, if any.
    fn take_held(&self) -> Option<PendingAudit> {
        let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        (!held.is_empty()).then(|| held.remove(0))
    }

    fn return_held(&self, p: PendingAudit) {
        self.held
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(0, p);
    }

    /// Hand every held row to the queue's own hold, in order (they keep their observers).
    fn surrender_held(&self) {
        let held = std::mem::take(&mut *self.held.lock().unwrap_or_else(|e| e.into_inner()));
        for mut p in held {
            p.class = AuditClass::Background;
            match PENDING_AUDIT.offer(p) {
                Offered::Queued | Offered::Held => {}
            }
        }
    }
}

impl Drop for AuditRequest {
    /// A task that outlived its request may have written a row after it answered: that row
    /// is never lost with the request; the queue's own hold takes it.
    fn drop(&mut self) {
        self.surrender_held();
    }
}

/// Hand the rows `request` holds to the queue on places, draining between attempts; after
/// [`HELD_TRANSFER_TRIES`] the queue's own hold takes the rest and the request fails.
async fn transfer_held(request: &AuditRequest) {
    let mut tries = 0;
    while let Some(p) = request.take_held() {
        match AuditPlace::reserve() {
            Ok(place) => place.fill(p),
            Err(_) => {
                request.return_held(p);
                if tries >= HELD_TRANSFER_TRIES {
                    request.surrender_held();
                    request.failed.store(true, Ordering::Release);
                    return;
                }
                tries += 1;
                if let Err(error) = flush_pending().await {
                    tracing::debug!(%error, "admin audit drain did not free room yet");
                }
                tokio::time::sleep(HELD_TRANSFER_PAUSE).await;
            }
        }
    }
}

tokio::task_local! {
    static AUDIT_REQUEST: Arc<AuditRequest>;
}

/// Capture the current request when an existing owner transfers execution to another task.
pub fn current_request() -> Option<Arc<AuditRequest>> {
    AUDIT_REQUEST.try_with(Arc::clone).ok()
}

/// Carry the same audit observers across an owned asynchronous execution.
pub async fn scope_request<F: std::future::Future>(
    request: Option<Arc<AuditRequest>>,
    future: F,
) -> F::Output {
    match request {
        Some(request) => AUDIT_REQUEST.scope(request, future).await,
        None => future.await,
    }
}

/// Carry the same observers onto an existing blocking worker.
pub fn scope_request_sync<T>(request: Option<Arc<AuditRequest>>, work: impl FnOnce() -> T) -> T {
    match request {
        Some(request) => AUDIT_REQUEST.sync_scope(request, work),
        None => work(),
    }
}

/// What the rows of the admin request in flight read from its task: its id, its correlation and its
/// [`AuditRequest`]. Captured before the request's work moves onto a blocking worker, where task-locals
/// do not follow, so a row written there carries its request id and key and counts as the request's row.
pub struct RowScope {
    request_id: Option<String>,
    correlation: Option<crate::admin::gate::Correlation>,
    request: Option<Arc<AuditRequest>>,
}

impl RowScope {
    /// The scope of the request in flight (each part `None` outside one).
    #[must_use]
    pub fn current() -> Self {
        Self {
            request_id: crate::admin::gate::request_id_in_scope(),
            correlation: crate::admin::gate::correlation_in_scope(),
            request: current_request(),
        }
    }

    /// Run `work` inside this scope.
    pub fn enter<T>(self, work: impl FnOnce() -> T) -> T {
        let Self {
            request_id,
            correlation,
            request,
        } = self;
        crate::admin::gate::in_request_scope_sync(request_id, correlation, move || {
            scope_request_sync(request, work)
        })
    }
}

/// What one admin request tells the rows it causes (ADMIN-API-1.6 section 7.2).
#[derive(Default)]
struct RequestAudit {
    idempotency_key: Option<String>,
    /// The operation the request created (the admin API 1.6 single-shape design, section 6.4).
    operation_id: Option<String>,
    /// The request was admitted on `If-Match: *`.
    unconditional: bool,
    /// Reads the config generation the request's change published; called when an applied row is
    /// written, after the change committed.
    generation: Option<Arc<dyn Fn() -> u64 + Send + Sync>>,
    sections: Vec<String>,
}

fn with_context(set: impl FnOnce(&mut RequestAudit)) {
    if let Some(request) = current_request() {
        set(&mut request.context.lock().unwrap_or_else(|e| e.into_inner()));
    }
}

/// The `Idempotency-Key` of the request in flight; its rows carry it.
pub fn note_idempotency_key(key: &str) {
    with_context(|ctx| ctx.idempotency_key = Some(key.to_string()));
}

/// The operation the request in flight created; its rows carry its id
/// (the admin API 1.6 single-shape design, section 7.1).
pub fn note_operation_id(id: &str) {
    with_context(|ctx| ctx.operation_id = Some(id.to_string()));
}

/// The request in flight was admitted on `If-Match: *`: its rows are sealed as unconditional
/// (the admin API 1.6 single-shape design, section 6.2).
pub fn note_unconditional() {
    with_context(|ctx| ctx.unconditional = true);
}

/// Where the request in flight reads the config generation its change published. Set only for a
/// config-changing request: its applied rows then carry `config_generation`.
pub fn note_generation_source(source: Arc<dyn Fn() -> u64 + Send + Sync>) {
    with_context(|ctx| ctx.generation = Some(source));
}

/// The request in flight changes the configuration `handle` serves: its applied rows carry the
/// durable configuration generation `handle` holds when each row is written, after the change
/// committed: the value `GET /info` and the config ETag report, never the per-process
/// `config_version`.
pub fn note_config_generation_of(handle: Arc<crate::state::AppHandle>) {
    note_generation_source(Arc::new(move || {
        handle.load().config_generation.load(Ordering::Acquire)
    }));
}

/// The config sections the request in flight changed; its applied rows carry them.
pub fn note_sections_changed(sections: Vec<String>) {
    with_context(|ctx| ctx.sections = sections);
}

/// Fill what `row` leaves unset from the request in flight: its id, the caller's own id and trace id, its
/// `Idempotency-Key` and the operation it created, whether it was admitted on `If-Match: *`, and, on an applied row only (a rejected one changed nothing), the generation and sections it changed.
pub(crate) fn stamp_request_context(row: &mut AuditRowInput) {
    let request = current_request();
    if row.request_id.is_none() {
        row.request_id = crate::admin::gate::request_id_in_scope()
            .or_else(|| request.as_ref().and_then(|r| r.request_id.clone()));
    }
    let correlation = crate::admin::gate::correlation_in_scope()
        .or_else(|| request.as_ref().and_then(|r| r.correlation.clone()));
    if let Some(correlation) = correlation {
        if row.client_request_id.is_none() {
            row.client_request_id = correlation.client_request_id;
        }
        if row.trace_id.is_none() {
            row.trace_id = correlation.trace.map(|trace| trace.trace_id);
        }
    }
    let Some(request) = request else {
        return;
    };
    let (key, operation, unconditional, generation, sections) = {
        let ctx = request.context.lock().unwrap_or_else(|e| e.into_inner());
        (
            ctx.idempotency_key.clone(),
            ctx.operation_id.clone(),
            ctx.unconditional,
            ctx.generation.clone(),
            ctx.sections.clone(),
        )
    };
    row.unconditional |= unconditional;
    if row.idempotency_key.is_none() {
        row.idempotency_key = key;
    }
    if row.operation_id.is_none() {
        row.operation_id = operation;
    }
    if row.outcome == busbar_contract::vocab::OUTCOME_APPLIED {
        if row.config_generation.is_none() {
            row.config_generation = generation.map(|read| read().to_string());
        }
        if row.sections_changed.is_empty() {
            row.sections_changed = sections;
        }
    }
}

/// Write one row under hash scheme 4, stamped with the request in flight.
pub fn emit_row_now(row: AuditRowInput) {
    emit_row_at(row, busbar_kernel::store::now_ms());
}

/// [`emit_row_now`], stamped `at_ms` (the op's one wall reading, milliseconds).
pub fn emit_row_at(mut row: AuditRowInput, at_ms: u64) {
    stamp_request_context(&mut row);
    let suffix = row4_suffix(at_ms, &row);
    submit_row(ADMIN_LOG, suffix, EventOrigin::Mutation, class_in_scope());
}

/// The class of a row written here: an operator row inside an admin request, else a host row.
fn class_in_scope() -> AuditClass {
    if current_request().is_some() {
        AuditClass::Operator
    } else {
        AuditClass::Background
    }
}

/// Hand one row to its owner (PERF-1-AUDIT C.1): an operator row to its request (a place, or
/// the request's hold); any other to the queue, which queues or holds it. Nothing here drops.
fn submit_row(scope: &str, suffix: Vec<u8>, origin: EventOrigin, class: AuditClass) {
    drain_pending_audit();
    let pending = pending_audit_of(scope, suffix, origin, class);
    match (class, current_request()) {
        (AuditClass::Operator, Some(request)) => request.accept(pending),
        _ => match PENDING_AUDIT.offer(pending) {
            Offered::Queued | Offered::Held => {}
        },
    }
    drain_pending_audit();
}

/// An engine event's row: queued, or refused back to the caller (its coalescer keeps it due).
/// `true` when the queue took it.
#[must_use]
pub(crate) fn try_emit_engine_row(mut row: AuditRowInput) -> bool {
    stamp_request_context(&mut row);
    let suffix = row4_suffix(busbar_kernel::store::now_ms(), &row);
    drain_pending_audit();
    let pending = pending_audit_of(ADMIN_LOG, suffix, EventOrigin::Mutation, AuditClass::Engine);
    let queued = PENDING_AUDIT.try_enqueue_original(pending).is_ok();
    drain_pending_audit();
    queued
}

fn note_request_row() {
    if let Some(request) = current_request() {
        request.recorded.store(true, Ordering::Release);
    }
}

/// Whether the request in flight has written an admin audit row: a write that wrote none records
/// its one row before it answers (one row per authorized write, docs/admin-api.md "Audit").
pub fn request_recorded_row() -> bool {
    current_request().is_some_and(|request| request.recorded.load(Ordering::Acquire))
}

fn request_failed() {
    if let Some(request) = current_request() {
        request.failed.store(true, Ordering::Release);
    }
}

fn request_confirmation() -> Option<Arc<AtomicBool>> {
    let request = current_request()?;
    let mut confirmations = request
        .confirmations
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if confirmations.len() >= MAX_PENDING_AUDIT {
        request.failed.store(true, Ordering::Release);
        return None;
    }
    let confirmation = Arc::new(AtomicBool::new(false));
    confirmations.push(confirmation.clone());
    Some(confirmation)
}

/// Run one request and confirm its exact emitted events before publishing the result.
/// Cancellation drops only observers: queued originals retain their native replay custody.
///
/// THE ADMIN GATE'S AUDIT PLACE (PERF-1-AUDIT C.2): one operator place is reserved BEFORE
/// `future` runs; a handler writing more rows takes more as it writes them, and a row that finds
/// none is held by the request and handed over before it answers.
///
/// # Errors
/// [`AuditUnavailable`] when no operator place is free: `future` never ran, nothing was
/// performed; the door answers 503 `audit_unavailable` with `Retry-After`.
pub async fn confirmed_request<F: std::future::Future>(
    future: F,
) -> Result<(F::Output, RecordStoreResult<()>), AuditUnavailable> {
    // Nested in a request that already holds its place (a router behind the admin unit), this
    // one takes places as its rows are written, and holds what finds none.
    let place = if current_request().is_some() {
        None
    } else {
        Some(AuditPlace::reserve()?)
    };
    let request = Arc::new(AuditRequest {
        confirmations: Mutex::default(),
        context: Mutex::default(),
        failed: AtomicBool::new(false),
        recorded: AtomicBool::new(false),
        request_id: crate::admin::gate::request_id_in_scope(),
        correlation: crate::admin::gate::correlation_in_scope(),
        places: Mutex::new(place.into_iter().collect()),
        held: Mutex::default(),
    });
    let result = scope_request(Some(request.clone()), future).await;
    transfer_held(&request).await;
    // A place the request did not use returns to the operator room.
    request
        .places
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clear();
    let confirmations = request
        .confirmations
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    let confirmed = || {
        confirmations
            .iter()
            .all(|event| event.load(Ordering::Acquire))
    };
    let drained = if confirmed() {
        Ok(())
    } else {
        flush_pending().await
    };
    let publication = if request.failed.load(Ordering::Acquire) {
        Err(RecordStoreError(
            "request audit enqueue was not confirmed".into(),
        ))
    } else if confirmed() {
        Ok(())
    } else {
        drained.and(Err(RecordStoreError(
            "request audit publication remains unconfirmed".into(),
        )))
    };
    Ok((result, publication))
}

/// One admin-audit mutation waiting for its durable write. `scope` plus the
/// already pre-framed `suffix` are everything a retry needs to replay the write byte-identically to
/// what would have been sent the first time — nothing is re-derived, so a recovered record is
/// indistinguishable from one that landed on the first try.
/// Only host-originated export-operation failures are excluded from Events redispatch. This
/// transient tag never comes from record text and never changes the persisted audit format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EventOrigin {
    Mutation,
    ExportFailure,
}

impl EventOrigin {
    fn for_plugin_refusal(refusal: PluginRefusal, kind: &str) -> Self {
        if refusal == PluginRefusal::Op && kind == busbar_contract::plugin::Kind::Export.root() {
            Self::ExportFailure
        } else {
            Self::Mutation
        }
    }

    fn redispatch(self) -> bool {
        self != Self::ExportFailure
    }
}

#[derive(Clone)]
struct PendingAudit {
    scope: String,
    suffix: Vec<u8>,
    origin: EventOrigin,
    /// Logical identity is installed before any native planning or send. All zero when entropy
    /// failed at creation: the drain mints it before it plans (never a loss, C.4).
    operation: [u8; 16],
    /// Exact source envelope survives unknown outcomes and cancelled drains.
    prepared: Option<PreparedAudit>,
    /// Observers never own, cancel or replace this queued original.
    confirmation: Option<Arc<AtomicBool>>,
    /// Whose room the original takes in the bounded queue.
    class: AuditClass,
}

/// THE ADMIN AUDIT QUEUE: `cap` originals in line for the native drain, of which
/// `operator_room` are kept for operator rows on reserved places. There is no dropping entry
/// (PERF-1-AUDIT C.1): [`Self::try_enqueue_original`] returns the exact original on refusal,
/// [`Self::offer`] queues or HOLDS it, [`AuditPlace::fill`] writes on reserved room.
struct PendingAuditQueue {
    rows: Mutex<PendingAuditRows>,
    /// `held_bytes`, readable without the lock (the admission check reads it per unit).
    held_bytes: std::sync::atomic::AtomicUsize,
    cap: usize,
    operator_room: usize,
}

struct PendingAuditRows {
    queued: VecDeque<PendingAudit>,
    draining: bool,
    /// Operator originals in `queued`.
    operator_queued: usize,
    /// Operator places reserved and not yet written or returned.
    operator_reserved: usize,
    /// Originals the bound refused, held in order outside it; the drain moves them in.
    held: VecDeque<PendingAudit>,
    /// Suffix bytes of `held` (the unit-row backpressure bound reads it).
    held_bytes: usize,
    /// The journal group in flight (C.3): its logical operation and how many front originals
    /// it covers. Pinned before the store is asked; replayed until a definite answer.
    group: Option<([u8; 16], usize)>,
}

struct PendingAuditDrain<'a> {
    queue: &'a PendingAuditQueue,
    active: bool,
}

impl PendingAuditDrain<'_> {
    async fn run(self, drain: impl std::future::Future<Output = ()>) {
        let _owner = self;
        drain.await;
    }
}

impl Drop for PendingAuditDrain<'_> {
    fn drop(&mut self) {
        if self.active {
            self.queue.lock_rows().draining = false;
        }
    }
}

impl PendingAuditQueue {
    const fn new(cap: usize) -> Self {
        Self {
            rows: Mutex::new(PendingAuditRows {
                queued: VecDeque::new(),
                draining: false,
                operator_queued: 0,
                operator_reserved: 0,
                held: VecDeque::new(),
                held_bytes: 0,
                group: None,
            }),
            held_bytes: std::sync::atomic::AtomicUsize::new(0),
            cap,
            operator_room: cap / 4,
        }
    }

    fn lock_rows(&self) -> std::sync::MutexGuard<'_, PendingAuditRows> {
        self.rows.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether one more original of `class` fits its room.
    fn fits(&self, q: &PendingAuditRows, class: AuditClass) -> bool {
        if class == AuditClass::Operator {
            q.operator_queued + q.operator_reserved < self.operator_room
        } else {
            q.queued.len().saturating_sub(q.operator_queued)
                < self.cap.saturating_sub(self.operator_room)
        }
    }

    fn admit(q: &mut PendingAuditRows, p: PendingAudit) {
        if p.class == AuditClass::Operator {
            q.operator_queued += 1;
        }
        q.queued.push_back(p);
    }

    /// Move held originals into the bound while they fit, oldest first.
    fn refill(&self, q: &mut PendingAuditRows) {
        while let Some(class) = q.held.front().map(|p| p.class) {
            if !self.fits(q, class) {
                break;
            }
            let Some(p) = q.held.pop_front() else { break };
            q.held_bytes = q.held_bytes.saturating_sub(p.suffix.len());
            Self::admit(q, p);
        }
        self.held_bytes.store(q.held_bytes, Ordering::Relaxed);
    }

    /// The confirmed front original leaves; held ones move into the room it freed.
    fn pop_confirmed(&self, q: &mut PendingAuditRows) {
        if let Some(p) = q.queued.pop_front() {
            if p.class == AuditClass::Operator {
                q.operator_queued = q.operator_queued.saturating_sub(1);
            }
        }
        self.refill(q);
    }

    /// Reserve one operator place (PERF-1-AUDIT C.2).
    fn reserve(&'static self) -> Result<AuditPlace, AuditUnavailable> {
        {
            let mut q = self.lock_rows();
            if q.operator_queued + q.operator_reserved < self.operator_room {
                q.operator_reserved += 1;
                return Ok(AuditPlace {
                    queue: self,
                    spent: false,
                });
            }
        }
        note_refusal(AuditClass::Operator);
        Err(AuditUnavailable {
            retry_after_s: AUDIT_RETRY_AFTER_S,
        })
    }

    /// Transfer a background original without borrowing an unrelated request's audit context.
    /// A refused original is returned to the caller, which keeps it (or fails its request).
    fn try_enqueue(&self, p: PendingAudit) -> RecordStoreResult<()> {
        self.try_enqueue_original(p).map_err(|refused| {
            request_failed();
            refused.1
        })
    }

    /// THE ONE TRANSFER THAT CAN REFUSE. A known no-effect refusal returns the exact original;
    /// it has not entered the queue or crossed storage. Its owner holds it, or retries this
    /// transfer without reminting it. A held original of a class never lets a later one pass.
    fn try_enqueue_original(
        &self,
        p: PendingAudit,
    ) -> Result<(), Box<(PendingAudit, RecordStoreError)>> {
        let refused = {
            let mut q = self.lock_rows();
            if self.fits(&q, p.class) && (p.class == AuditClass::Operator || q.held.is_empty()) {
                Self::admit(&mut q, p);
                return Ok(());
            }
            p
        };
        note_refusal(refused.class);
        Err(Box::new((
            refused,
            RecordStoreError("the admin audit recovery queue is full".into()),
        )))
    }

    /// Queue `p`, or HOLD it in order outside the bound. Never drops.
    fn offer(&self, p: PendingAudit) -> Offered {
        match self.try_enqueue_original(p) {
            Ok(()) => Offered::Queued,
            Err(refused) => {
                let (p, _) = *refused;
                let mut q = self.lock_rows();
                q.held_bytes = q.held_bytes.saturating_add(p.suffix.len());
                q.held.push_back(p);
                self.held_bytes.store(q.held_bytes, Ordering::Relaxed);
                Offered::Held
            }
        }
    }

    #[cfg(test)]
    fn drain_with(
        &self,
        mint: impl Fn(&str, &[u8]) -> Result<(u64, String, String), ()>,
        mut on_recovered: impl FnMut(&PendingAudit, u64, String, String),
    ) {
        {
            let mut q = self.lock_rows();
            if q.draining {
                return;
            }
            q.draining = true;
        }
        let mut owner = PendingAuditDrain {
            queue: self,
            active: true,
        };
        loop {
            let p = {
                let mut q = self.lock_rows();
                self.refill(&mut q);
                let Some(p) = q.queued.front().cloned() else {
                    q.draining = false;
                    owner.active = false;
                    return;
                };
                p
            };
            match mint(&p.scope, &p.suffix) {
                Ok((seq, prev_hash, hash)) => {
                    on_recovered(&p, seq, prev_hash, hash);
                    let mut q = self.lock_rows();
                    self.pop_confirmed(&mut q);
                }
                Err(()) => {
                    // The failed original stays at the front: nothing is evicted.
                    let mut q = self.lock_rows();
                    q.draining = false;
                    owner.active = false;
                    return;
                }
            }
        }
    }

    /// Test-only: offer `p` (queued or held; never dropped).
    #[cfg(test)]
    fn push_test(&self, p: PendingAudit) {
        match self.offer(p) {
            Offered::Queued | Offered::Held => {}
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.lock_rows().queued.len()
    }

    #[cfg(test)]
    fn held_len(&self) -> usize {
        self.lock_rows().held.len()
    }
}

/// Bytes of held unit and host rows past which new data-path units are refused at admission
/// (`GatewayFull`), so held evidence is bounded by backpressure, never by loss.
pub const HELD_AUDIT_BYTES_BOUND: usize = 8 * 1024 * 1024;

/// Whether the admin audit holds more than [`HELD_AUDIT_BYTES_BOUND`] outside its bound: the
/// data path then refuses new units before they act (PERF-1-AUDIT C.2, I4).
#[must_use]
pub fn audit_backpressured() -> bool {
    PENDING_AUDIT.held_bytes.load(Ordering::Relaxed) > HELD_AUDIT_BYTES_BOUND
}

static PENDING_AUDIT: PendingAuditQueue = PendingAuditQueue::new(MAX_PENDING_AUDIT);

/// An observer of one original. Dropping this receipt never abandons queued evidence.
#[derive(Clone, Debug)]
pub struct ExportAuditReceipt(Arc<AtomicBool>);

impl ExportAuditReceipt {
    #[must_use]
    pub fn is_confirmed(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// Transfer first-loss evidence once. On refusal the caller retains its facts for retry;
/// on success the native queue owns the exact operation until confirmation. This synchronous
/// transfer neither starts I/O nor inherits the current request's principal or confirmation.
pub fn try_enqueue_export_failure(
    facts: &ExportLossFacts,
) -> RecordStoreResult<ExportAuditReceipt> {
    enqueue_export_failure(&PENDING_AUDIT, facts)
}

fn enqueue_export_failure(
    queue: &PendingAuditQueue,
    facts: &ExportLossFacts,
) -> RecordStoreResult<ExportAuditReceipt> {
    let (class, reason) = match facts.kind {
        ExportLossKind::Dropped(reason) => ("dropped", reason.as_str()),
        ExportLossKind::CaptureRefused => ("capture_refused", "admission_rejected"),
        ExportLossKind::IntegrityFailed => ("integrity_failed", "audit_unavailable"),
    };
    let row = AuditRowInput {
        action: "export.loss".into(),
        resource: format!("{class}.{reason}.count_{}", facts.count),
        outcome: busbar_contract::vocab::OUTCOME_DEGRADED.into(),
        principal: PLUGIN_REFUSAL_PRINCIPAL.into(),
        kind: Some(busbar_contract::plugin::Kind::Export.root().into()),
        instance: Some(facts.instance.clone()),
        severity: "error".into(),
        ..AuditRowInput::default()
    };
    // The loss is observed in whole seconds; its scheme 4 instant is that second.
    let suffix = row4_suffix(facts.observed_at.saturating_mul(1000), &row);
    let mut operation = [0; 16];
    busbar_contract::crypto::fill(&mut operation).map_err(|error| {
        RecordStoreError::from(format!("export audit operation entropy: {error}"))
    })?;
    let confirmed = Arc::new(AtomicBool::new(false));
    // Refused: the exporter keeps its facts and offers them again (its own HOLD).
    queue
        .try_enqueue_original(PendingAudit {
            scope: ADMIN_LOG.into(),
            suffix,
            origin: EventOrigin::ExportFailure,
            operation,
            prepared: None,
            confirmation: Some(confirmed.clone()),
            class: AuditClass::Background,
        })
        .map_err(|refused| refused.1)?;
    Ok(ExportAuditReceipt(confirmed))
}

/// One original of `class`. Only an operator row joins its request's observers. An entropy
/// failure is no loss: the original carries the all-zero identity and the drain mints it.
fn pending_audit_of(
    scope: &str,
    suffix: Vec<u8>,
    origin: EventOrigin,
    class: AuditClass,
) -> PendingAudit {
    let observed = class == AuditClass::Operator;
    if observed {
        note_request_row();
    }
    let mut operation = [0; 16];
    if busbar_contract::crypto::fill(&mut operation).is_err() {
        operation = [0; 16];
    }
    PendingAudit {
        scope: scope.to_string(),
        suffix,
        origin,
        operation,
        prepared: None,
        confirmation: if observed {
            request_confirmation()
        } else {
            None
        },
        class,
    }
}

/// [`pending_audit_of`] for the class of the scope it is written in.
#[cfg(test)]
fn pending_audit(
    scope: &str,
    suffix: Vec<u8>,
    origin: EventOrigin,
) -> RecordStoreResult<PendingAudit> {
    Ok(pending_audit_of(scope, suffix, origin, class_in_scope()))
}

#[cfg(test)]
fn normalize_queued_append(
    result: RecordStoreResult<(u64, String, String)>,
) -> Result<(u64, String, String), ()> {
    result.map_err(|_| ())
}

/// Test-only: while set, `drain_pending_audit` spawns no drain, so a full-queue test keeps the
/// queue exactly as it filled it. `flush_pending` is an explicit drain and is not held.
#[cfg(test)]
static ADMIN_DRAIN_HELD: AtomicBool = AtomicBool::new(false);

/// Test-only: the hold on the admin audit queue's background drain, released on drop. Taken only
/// under `ledger_test_guard`, which makes it the single holder.
#[cfg(test)]
pub(crate) struct AdminDrainHold(());

#[cfg(test)]
pub(crate) fn hold_admin_drain() -> AdminDrainHold {
    ADMIN_DRAIN_HELD.store(true, Ordering::SeqCst);
    AdminDrainHold(())
}

#[cfg(test)]
impl Drop for AdminDrainHold {
    fn drop(&mut self) {
        ADMIN_DRAIN_HELD.store(false, Ordering::SeqCst);
    }
}

/// Test-only: holds the native audit owner's drive lock (the one every drain and `flush_pending`
/// takes first) on a task of its own until the returned sender is dropped or sent, so a flush
/// started meanwhile cannot finish. Answers once the lock is held. Taken only under
/// `ledger_test_guard`.
#[cfg(test)]
pub(crate) async fn hold_native_audit_drive() -> tokio::sync::oneshot::Sender<()> {
    let native = native_owner(KIND_ID_AUDIT).expect("the native audit owner is installed");
    let (held_tx, held_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let _driving = native.storage.driving.lock().await;
        let _ = held_tx.send(());
        let _ = release_rx.await;
    });
    held_rx.await.expect("the drive lock is taken");
    release_tx
}

fn drain_pending_audit() {
    #[cfg(test)]
    if ADMIN_DRAIN_HELD.load(Ordering::SeqCst) {
        return;
    }
    let Some(native) = native_owner(KIND_ID_AUDIT) else {
        return;
    };
    if !native.storage.ready.load(Ordering::Acquire) {
        return;
    }
    {
        let mut queue = PENDING_AUDIT
            .rows
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if queue.draining || (queue.queued.is_empty() && queue.held.is_empty()) {
            return;
        }
        queue.draining = true;
    }
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        PENDING_AUDIT
            .rows
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .draining = false;
        return;
    };
    let owner = PendingAuditDrain {
        queue: &PENDING_AUDIT,
        active: true,
    };
    // The drain is the process's own background work, never the request it happens to run
    // beside on the shared runtime (`work_count::upkeep`): its commit and history scan are not a
    // request's store round trips (work_budget run_create, 40876).
    runtime.spawn(busbar_contract::work_count::upkeep(async move {
        let mut drained = false;
        owner
            .run(async {
                drained = match drain_pass(&PENDING_AUDIT, &AUDIT_LOG, native).await {
                    Ok(Ok(())) => true,
                    Ok(Err(error)) => {
                        tracing::warn!("{error}");
                        false
                    }
                    Err(_) => {
                        tracing::warn!(
                            "native audit drain timed out; original operation and envelope remain queued"
                        );
                        false
                    }
                };
            })
            .await;
        // The drain owner is released (a new drain may start); room freed, so the engine events
        // their coalescer holds are due again (PERF-1-AUDIT C.2).
        if drained {
            crate::audit::events::retry_held_events();
        }
    }));
}

/// One background drain pass, bounded by [`AUDIT_TIMEOUT`]. Its joins of a busy send end before
/// that deadline ([`JoinBound::Pass`]), so a pass that meets a busy front returns `Busy` itself.
async fn drain_pass(
    queue: &PendingAuditQueue,
    log: &PlaneAuditLog,
    native: Arc<NativeAudit>,
) -> Result<RecordStoreResult<()>, tokio::time::error::Elapsed> {
    let deadline = tokio::time::Instant::now() + AUDIT_TIMEOUT;
    tokio::time::timeout_at(
        deadline,
        drain_native_bounded(queue, log, native, JoinBound::Pass(deadline)),
    )
    .await
}

/// Resolve retained audit originals during orderly shutdown or an explicit retry.
/// Success means this observed queue drained; new callers may enqueue afterwards.
pub async fn flush_pending() -> RecordStoreResult<()> {
    let native = native_owner(KIND_ID_AUDIT)
        .ok_or_else(|| RecordStoreError("native audit owner is not installed".into()))?;
    drain_native(&PENDING_AUDIT, &AUDIT_LOG, native).await
}

/// The core flusher's tick (`advanced.usage_flush_interval_ms`, and its stop pass): start the
/// drain of rows queued where no runtime could start one, such as the plugin watchdog's thread
/// (`plugin.health`, cause `hung`), so such a row is written within one flush interval of being
/// queued rather than on the next row some runtime thread writes. Nothing queued, or a drain
/// already running: returns at once. Never awaits, never calls the Store itself.
pub fn drain_queued_audit() {
    drain_pending_audit();
}

/// Recheck after producers have stopped and `flush_pending` has succeeded.
pub fn has_unsettled_audit() -> bool {
    let queue = PENDING_AUDIT
        .rows
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    !queue.queued.is_empty() || !queue.held.is_empty()
}

fn deliver_audit_event(exports: &crate::export::plugin::Exports, entry: &AuditEntry) {
    use busbar_contract::export_stream::ExportStream;

    crate::export::plugin::deliver_on(exports, ExportStream::Events, &entry.action, |projection| {
        project_audit_event(projection, entry)
    });
}

fn project_audit_event(
    projection: crate::export::projection::Projection,
    entry: &AuditEntry,
) -> crate::export::projection::Rendered {
    use busbar_contract::export_calls::codes::ExportField as F;
    use busbar_contract::export_stream::ExportStream;

    let mut record =
        crate::export::projection::ProjectedRecord::new(projection, ExportStream::Events);
    record
        .set(F::NodeId, entry.chain.as_str())
        .set(F::Seq, entry.seq)
        .set(F::Ts, entry.ts)
        .set(F::PrevHash, entry.prev_hash.as_str())
        .set(F::Kind, entry.action.as_str())
        .set(F::Actor, entry.principal.as_str())
        .set(F::Resource, entry.resource.as_str())
        .set(F::Outcome, entry.outcome.as_str());
    record.finish()
}

pub(crate) async fn register_and_restore(
    app: &Arc<crate::state::App>,
    store: Arc<CoreStore>,
) -> RecordStoreResult<()> {
    register_audit_stream(app);
    let native = install_native(KIND_ID_AUDIT, store)?;
    if native.storage.ready.load(Ordering::Acquire) {
        return drain_native(&PENDING_AUDIT, &AUDIT_LOG, native).await;
    }
    let restored = restore_native(&AUDIT_LOG, &native).await?;
    native.storage.ready.store(true, Ordering::Release);
    if restored.records == 0 && restored.unreadable == 0 && restored.chain_breaks.is_empty() {
        tracing::debug!(
            records = restored.records,
            unreadable = restored.unreadable,
            chain_breaks = restored.chain_breaks.len(),
            "admin audit restored from canonical native storage"
        );
    } else {
        tracing::info!(
            records = restored.records,
            unreadable = restored.unreadable,
            chain_breaks = restored.chain_breaks.len(),
            "admin audit restored from canonical native storage"
        );
    }
    open_plugin_refusals();
    drain_pending_audit();
    Ok(())
}

pub(crate) fn emit_admin_hostless(
    ts: u64,
    action: &str,
    resource: &str,
    outcome: &str,
    principal: &str,
) {
    emit_admin_hostless_from(
        ts,
        action,
        resource,
        outcome,
        principal,
        EventOrigin::Mutation,
    );
}

fn emit_admin_hostless_from(
    ts: u64,
    action: &str,
    resource: &str,
    outcome: &str,
    principal: &str,
    origin: EventOrigin,
) {
    let (suffix, _) = admin_suffix(ts, action, resource, outcome, principal);
    submit_row(ADMIN_LOG, suffix, origin, class_in_scope());
}

/// One audit row about a data-path unit (`CoreAudit`): the unit class, queued or HELD in order
/// (PERF-1-AUDIT C.2). While held rows pass [`HELD_AUDIT_BYTES_BOUND`] the data path refuses new
/// units at admission ([`audit_backpressured`]), so this row is never lost and never waits.
pub fn emit_unit_row_now(action: &str, resource: &str, outcome: &str, principal: &str) {
    let (suffix, _) = admin_suffix(
        busbar_kernel::store::now(),
        action,
        resource,
        outcome,
        principal,
    );
    submit_row(ADMIN_LOG, suffix, EventOrigin::Mutation, AuditClass::Unit);
}

/// ONE AUDIT ROW ABOUT A UNIT, IN THAT UNIT'S CUSTODY (PERF-1-AUDIT C.2): its facts and the
/// moment it was written are final when it is made, so the row it becomes when the unit's
/// retirement hands it to the queue is the row it would have been at once. It is sealed under
/// scheme 4 with the unit's id as its `request_id` (ADMIN-API-1.6 §3.4 C5: the unit id IS the
/// request id), stamped once by the root that keeps the unit ([`Self::of_unit`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitAuditRow {
    at_ms: u64,
    action: String,
    resource: String,
    outcome: &'static str,
    principal: String,
    request_id: Option<String>,
}

impl UnitAuditRow {
    /// The row `action` on `resource`, written now.
    #[must_use]
    pub fn new(action: &str, resource: &str, outcome: &'static str, principal: &str) -> Self {
        Self {
            at_ms: busbar_kernel::store::now_ms(),
            action: action.into(),
            resource: resource.into(),
            outcome,
            principal: principal.into(),
            request_id: None,
        }
    }

    /// The row as the unit `request_id` wrote it: the root that keeps the unit names it once,
    /// when it takes the row into the unit's custody (`None`: no node seals the unit yet).
    #[must_use]
    pub fn of_unit(mut self, request_id: Option<String>) -> Self {
        self.request_id = request_id;
        self
    }

    #[must_use]
    pub fn action(&self) -> &str {
        &self.action
    }

    #[must_use]
    pub fn resource(&self) -> &str {
        &self.resource
    }

    #[must_use]
    pub const fn outcome(&self) -> &'static str {
        self.outcome
    }

    #[must_use]
    pub fn principal(&self) -> &str {
        &self.principal
    }

    /// The bytes the row keeps in its unit's custody.
    #[must_use]
    pub fn bytes(&self) -> usize {
        self.action.len()
            + self.resource.len()
            + self.principal.len()
            + self.request_id.as_ref().map_or(0, String::len)
    }

    fn original(&self) -> PendingAudit {
        let suffix = row4_suffix(
            self.at_ms,
            &AuditRowInput {
                action: self.action.clone(),
                resource: self.resource.clone(),
                outcome: self.outcome.to_string(),
                principal: self.principal.clone(),
                request_id: self.request_id.clone(),
                ..Default::default()
            },
        );
        pending_audit_of(ADMIN_LOG, suffix, EventOrigin::Mutation, AuditClass::Unit)
    }

    /// No unit keeps it (the unit is gone, or the sink has no units): the queue's own hold
    /// takes it, in order. Never dropped.
    pub fn hold(self) {
        drain_pending_audit();
        match PENDING_AUDIT.offer(self.original()) {
            Offered::Queued | Offered::Held => {}
        }
        drain_pending_audit();
    }
}

/// THE AUDIT ROWS ONE UNIT HOLDS, in the order it wrote them: the fifth join of its retirement
/// (PERF-1-AUDIT C.2). [`Self::transfer`] hands them to the queue; the unit may retire only once
/// it answers `true`. Dropped with rows still in it (a unit removed by another path than its
/// retirement), it hands them to the queue's hold: a unit never takes its evidence with it.
#[derive(Debug, Default)]
pub struct UnitAuditRows {
    rows: VecDeque<UnitAuditRow>,
}

impl UnitAuditRows {
    pub fn push(&mut self, row: UnitAuditRow) {
        self.rows.push_back(row);
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Hand every row to the bounded queue, oldest first. `false` when the queue refused one:
    /// it and the rows after it stay here, the join does not hold and the unit stays retained.
    /// Takes only the queue's own lock (safe under the unit's book lock); never waits.
    #[must_use]
    pub fn transfer(&mut self) -> bool {
        let mut moved = false;
        while let Some(row) = self.rows.front() {
            if PENDING_AUDIT.try_enqueue_original(row.original()).is_err() {
                return false;
            }
            self.rows.pop_front();
            moved = true;
        }
        if moved {
            drain_pending_audit();
        }
        true
    }
}

impl Drop for UnitAuditRows {
    fn drop(&mut self) {
        for row in std::mem::take(&mut self.rows) {
            row.hold();
        }
    }
}

pub fn emit_admin_hostless_now(action: &str, resource: &str, outcome: &str, principal: &str) {
    let ts = busbar_kernel::store::now();
    emit_admin_hostless(ts, action, resource, outcome, principal);
}

/// `emit_admin_hostless_now` that reports the queue's answer (SHUTDOWN-HANG §5): a full queue or
/// is returned to the caller, which keeps and names the refused record (its own HOLD), instead
/// of becoming an anonymous gap. Sync; takes only the queue's own lock.
pub(crate) fn try_emit_admin_hostless_now(
    action: &str,
    resource: &str,
    outcome: &str,
    principal: &str,
) -> RecordStoreResult<()> {
    let (suffix, _) = admin_suffix(
        busbar_kernel::store::now(),
        action,
        resource,
        outcome,
        principal,
    );
    drain_pending_audit();
    let pending = pending_audit_of(
        ADMIN_LOG,
        suffix,
        EventOrigin::Mutation,
        AuditClass::Background,
    );
    PENDING_AUDIT.try_enqueue(pending)?;
    drain_pending_audit();
    Ok(())
}

/// What the host refused, or flagged, while a plugin started, bound or served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PluginRefusal {
    /// The trust policy left a plugin in the plugins directory unloaded.
    Trust,
    /// The trust policy LOADED a plugin no key vouches for (unsigned, tampered, third-party or
    /// signed by a retired release key), under an explicit `plugins.trust` opt-in: it serves,
    /// UNVERIFIED.
    Unverified,
    /// The connection table refused a need the instance declared at `open` or `refresh`.
    Need,
    /// The instance's `open` or `refresh` answered with a diagnostic its Statement declares, at
    /// warn or error: it loaded, flagged.
    Open,
    /// Another op of the instance answered with a diagnostic its Statement declares, at error: a
    /// refusal it met while serving (an IdP destination it refused, say).
    Op,
    /// A FIPS-mode engine admitted a plugin classified as `known_non_fips` or `unverified`.
    FipsNonCompliant,
}

impl PluginRefusal {
    #[must_use]
    pub const fn action(self) -> &'static str {
        match self {
            Self::Trust | Self::Unverified => "plugin.trust",
            Self::Need => "plugin.need",
            Self::Open => "plugin.open",
            Self::Op => "plugin.op",
            Self::FipsNonCompliant => "plugin.fips.non_compliant",
        }
    }

    #[must_use]
    pub const fn outcome(self) -> &'static str {
        match self {
            Self::Trust | Self::Need | Self::Op => busbar_contract::vocab::OUTCOME_REJECTED,
            Self::Open | Self::Unverified | Self::FipsNonCompliant => {
                busbar_contract::vocab::OUTCOME_DEGRADED
            }
        }
    }
}

pub const PLUGIN_REFUSAL_PRINCIPAL: &str = "host";

const REFUSAL_PART_MAX: usize = 64;

const MAX_HELD_REFUSALS: usize = 256;

const HELD_OVER_ACTION: &str = "plugin.refusals";

#[must_use]
pub fn plugin_refusal_resource(kind: &str, subject: &str, reason: &str) -> String {
    fn word(part: &str) -> String {
        let clamped: String = part
            .chars()
            .take(REFUSAL_PART_MAX)
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        if clamped.is_empty() {
            "_".to_string()
        } else {
            clamped
        }
    }
    format!("plugin:{}/{}#{}", word(kind), word(subject), word(reason))
}

/// One refusal waiting for the chain: when it was raised, and the record it seals as.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HeldRefusal {
    ts: u64,
    action: &'static str,
    outcome: &'static str,
    resource: String,
    origin: EventOrigin,
}

struct RefusalHold {
    held: Mutex<Hold>,
}

struct Hold {
    rows: Vec<HeldRefusal>,

    over: u64,
    phase: Phase,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// The chain is not open: every refusal is held.
    Closed,
    /// An open is sealing the held rows: every refusal is held behind them.
    Sealing,
    /// The chain is open: every refusal is sealed at once.
    Open,
}

impl RefusalHold {
    const fn new() -> Self {
        Self {
            held: Mutex::new(Hold {
                rows: Vec::new(),
                over: 0,
                phase: Phase::Closed,
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Hold> {
        self.held.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn raise(&self, row: HeldRefusal, seal: impl FnOnce(&HeldRefusal)) {
        let mut held = self.lock();
        if held.phase != Phase::Open {
            if held.rows.len() < MAX_HELD_REFUSALS {
                held.rows.push(row);
            } else {
                held.over += 1;
            }
            return;
        }
        drop(held);
        seal(&row);
    }

    fn open(&self, mut seal: impl FnMut(&HeldRefusal), mut over: impl FnMut(u64)) {
        let mut held = self.lock();
        if held.phase != Phase::Closed {
            return;
        }
        held.phase = Phase::Sealing;

        let opened = OpenOnDrop(self);
        loop {
            let rows = std::mem::take(&mut held.rows);
            let dropped = std::mem::take(&mut held.over);
            if rows.is_empty() && dropped == 0 {
                held.phase = Phase::Open;
                break;
            }
            drop(held);
            rows.iter().for_each(&mut seal);
            if dropped > 0 {
                over(dropped);
            }
            held = self.lock();
        }
        drop(held);
        std::mem::forget(opened);
    }
}

struct OpenOnDrop<'a>(&'a RefusalHold);

impl Drop for OpenOnDrop<'_> {
    fn drop(&mut self) {
        self.0.lock().phase = Phase::Open;
    }
}

static PLUGIN_REFUSALS: RefusalHold = RefusalHold::new();

fn seal_refusal(row: &HeldRefusal) {
    emit_admin_hostless_from(
        row.ts,
        row.action,
        &row.resource,
        row.outcome,
        PLUGIN_REFUSAL_PRINCIPAL,
        row.origin,
    );
}

pub fn record_plugin_refusal(refusal: PluginRefusal, kind: &str, subject: &str, reason: &str) {
    let origin = EventOrigin::for_plugin_refusal(refusal, kind);
    PLUGIN_REFUSALS.raise(
        HeldRefusal {
            ts: busbar_kernel::store::now(),
            action: refusal.action(),
            outcome: refusal.outcome(),
            resource: plugin_refusal_resource(kind, subject, reason),
            origin,
        },
        seal_refusal,
    );
}

pub(crate) fn open_plugin_refusals() {
    open_operator_rows();
    PLUGIN_REFUSALS.open(seal_refusal, |over| {
        emit_admin_hostless_now(
            HELD_OVER_ACTION,
            &format!("plugin:held/over#{over}"),
            busbar_contract::vocab::OUTCOME_REJECTED,
            PLUGIN_REFUSAL_PRINCIPAL,
        );
    });
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn fresh_test_kind_id() -> u32 {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(300_000);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
}

#[cfg(any(test, feature = "test-support"))]
pub async fn register_test_audit_stream(app: &Arc<crate::state::App>) {
    let store = app
        .governance
        .as_ref()
        .expect("native audit test governance")
        .core_store_handle()
        .expect("native audit test Store");
    if let Some(previous) = native_owner(KIND_ID_AUDIT) {
        if !Arc::ptr_eq(&previous.storage.store, &store) {
            // A test's new deployment must finish the prior deployment's real
            // native queue before replacing its global test registration.
            flush_pending()
                .await
                .expect("prior native audit originals resolve");
            native_owners()
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .remove(&KIND_ID_AUDIT);
        }
    }
    register_and_restore(app, store)
        .await
        .expect("native audit test restore");
    flush_pending()
        .await
        .expect("native audit test setup drains");
}

/// Register the process-wide audit stream over a fresh in-memory store (once), so rows written by a
/// test reach the ring.
#[cfg(any(test, feature = "test-support"))]
pub async fn ensure_global_audit_stream_registered() {
    static REGISTERED: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
    REGISTERED
        .get_or_init(|| async {
            stream_registry::register(
                KIND_ID_AUDIT,
                KIND_AUDIT.to_string(),
                AUDIT_FRAMING,
                AUDIT_DIGESTS_SCOPE,
                Decode::Native(reframe_audit),
                usize::MAX,
            );
            let native = match native_owner(KIND_ID_AUDIT) {
                Some(native) => native,
                None => install_native(KIND_ID_AUDIT, crate::real_store::core().await)
                    .expect("native audit test owner"),
            };
            if !native.storage.ready.load(Ordering::Acquire) {
                restore_native(&AUDIT_LOG, &native)
                    .await
                    .expect("native audit test restore");
                native.storage.ready.store(true, Ordering::Release);
            }
            open_plugin_refusals();
        })
        .await;
    flush_pending()
        .await
        .expect("native audit test setup drains");
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/auditlog_tests.rs"]
mod tests;

struct NativeAudit {
    storage: Arc<NativeAuditStorage>,
    exports: Option<Arc<crate::export::plugin::Exports>>,
}

/// The attachment identity and durable state survive bootstrap-to-serving observer assembly.
/// A pending original always retains this exact owner, never a newly opened attachment.
struct NativeAuditStorage {
    store: Arc<CoreStore>,
    history: AsyncHistory,
    /// The chain this node appends the admin log to: its own, so no node's write ever waits on,
    /// retries against or interleaves with another node's.
    chain: String,
    heads: Mutex<std::collections::BTreeMap<String, (u64, String)>>,
    driving: tokio::sync::Mutex<()>,
    ready: AtomicBool,
}
impl NativeAuditStorage {
    /// The stored chain a row queued for `scope` is appended to: the admin log goes to this node's
    /// chain.
    fn chain_of<'a>(&'a self, scope: &'a str) -> &'a str {
        if scope == ADMIN_LOG {
            self.chain.as_str()
        } else {
            scope
        }
    }
}
#[derive(Clone)]
struct PreparedAudit {
    native: Arc<NativeAuditStorage>,
    envelope: PlaneRecord,
    entry: AuditEntry,
}
fn native_owners() -> &'static Mutex<std::collections::HashMap<u32, Arc<NativeAudit>>> {
    static OWNERS: std::sync::OnceLock<Mutex<std::collections::HashMap<u32, Arc<NativeAudit>>>> =
        std::sync::OnceLock::new();
    OWNERS.get_or_init(Mutex::default)
}
fn native_owner(kind: u32) -> Option<Arc<NativeAudit>> {
    native_owners()
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .get(&kind)
        .cloned()
}
/// The chain this process appends its admin audit to: its STABLE node identity (`node.id`, or the
/// identity its data directory keeps), so a restart continues the chain from the head the boot
/// restored ([`restore_native`]) instead of opening one per incarnation. One live incarnation holds
/// a stable identity at a time (its store claim, BUSBAR-1056) and every append is conditional on
/// the chain's head, so the chain never forks. A stable identity never takes the `node_` spelling
/// of the per-incarnation chains an earlier 1.6 build wrote, nor `admin` (BUSBAR-1058): those stay
/// closed chains, each verified on its own. A process with no boot node (tests, offline utilities)
/// writes the single chain `admin`, under the same conditional append.
fn node_chain() -> String {
    crate::persistence::boot_identity::live().map_or_else(
        || ADMIN_LOG.to_owned(),
        |live| live.identity().stable.to_string(),
    )
}

/// The chain this process appends its admin audit to (its stable node id, or `admin` with no boot
/// node): the chain a live audit stream reads by default.
#[must_use]
pub fn own_chain() -> String {
    node_chain()
}
fn install_native(kind: u32, store: Arc<CoreStore>) -> RecordStoreResult<Arc<NativeAudit>> {
    install_native_as(kind, store, node_chain())
}
fn install_native_as(
    kind: u32,
    store: Arc<CoreStore>,
    chain: String,
) -> RecordStoreResult<Arc<NativeAudit>> {
    let mut owners = native_owners()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    if let Some(held) = owners.get(&kind) {
        if !Arc::ptr_eq(&held.storage.store, &store) {
            return Err(RecordStoreError(
                "audit owner cannot retarget retained operations to another CoreStore attachment"
                    .into(),
            ));
        }
        return Ok(held.clone());
    }
    let history = AsyncHistory::authorized(
        store.clone(),
        PERSISTENCE_OWNER,
        [HistoryCollection {
            kind: KIND_AUDIT,
            mode: HistoryMode::Append,
            retention: Retention::Age,
            parent: None,
        }],
    )
    .map_err(native_error)?;
    let native = Arc::new(NativeAudit {
        storage: Arc::new(NativeAuditStorage {
            store,
            history,
            chain,
            heads: Mutex::default(),
            driving: tokio::sync::Mutex::new(()),
            ready: AtomicBool::new(false),
        }),
        exports: None,
    });
    owners.insert(kind, native.clone());
    Ok(native)
}
/// Publish completed audit observers without retargeting any durable original. Bootstrap
/// owners and already-running drains retain the same storage, locks, heads and operation IDs.
pub(crate) fn publish_export_observers(app: &crate::state::App) -> Result<(), String> {
    let Some(governance) = &app.governance else {
        return Ok(());
    };
    let store = governance
        .core_store_handle()
        .map_err(|error| error.to_string())?;
    let mut owners = native_owners()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    publish_export_observers_on(&mut owners, &store, &app.exports)
}

fn publish_export_observers_on(
    owners: &mut std::collections::HashMap<u32, Arc<NativeAudit>>,
    store: &Arc<CoreStore>,
    exports: &Arc<crate::export::plugin::Exports>,
) -> Result<(), String> {
    for native in owners
        .values()
        .filter(|native| Arc::ptr_eq(&native.storage.store, store))
    {
        if native
            .exports
            .as_ref()
            .is_some_and(|held| !Arc::ptr_eq(held, exports))
        {
            return Err("audit export observers already belong to another serving registry".into());
        }
    }
    for native in owners
        .values_mut()
        .filter(|native| Arc::ptr_eq(&native.storage.store, store))
    {
        *native = Arc::new(NativeAudit {
            storage: Arc::clone(&native.storage),
            exports: Some(Arc::clone(exports)),
        });
    }
    Ok(())
}

fn native_error(error: crate::host_records_async::HistoryError) -> RecordStoreError {
    RecordStoreError::from(format!("native audit persistence: {error:?}"))
}

/// Read both canonical representations. Old pipe-record fields keep their exact
/// preimages; modern neutral bodies keep their original suffix recipe. This
/// performs no migration writes, resealing, or hash repair.
async fn restore_native(
    log: &PlaneAuditLog,
    native: &NativeAudit,
) -> RecordStoreResult<AuditRestored> {
    let mut scopes: std::collections::BTreeMap<String, Vec<Vec<u8>>> =
        std::collections::BTreeMap::new();
    let legacy =
        crate::persistence::history::Audit::authorized(&native.storage.store, PERSISTENCE_OWNER)
            .list()
            .await
            .map_err(native_error)?;
    for record in legacy {
        scopes
            .entry(ADMIN_LOG.into())
            .or_default()
            .push(encode(&NeutralBody {
                seq: record.seq,
                prev_hash: record.prev_hash,
                hash: record.hash,
                content: audit_suffix(
                    record.ts,
                    &record.action,
                    &record.resource,
                    &record.outcome,
                    &record.principal,
                ),
            })?);
    }
    for record in native
        .storage
        .history
        .list(KIND_AUDIT, &PlaneSelector::All)
        .await
        .map_err(native_error)?
    {
        if record.kind != KIND_AUDIT || record.parent.as_deref() != Some(record.id.as_str()) {
            return Err(RecordStoreError(
                "canonical audit envelope has an invalid scope identity".into(),
            ));
        }
        if let Ok(body) = decode_audit_body(&record.body) {
            if body.seq != record.seq {
                return Err(RecordStoreError(
                    "canonical audit envelope and original sequence disagree".into(),
                ));
            }
        }
        scopes.entry(record.id).or_default().push(record.body);
    }
    let mut restored = AuditRestored::default();
    let mut heads = std::collections::BTreeMap::new();
    let mut ambiguous = false;
    for (scope, bodies) in scopes {
        let mut decoded: std::collections::BTreeMap<u64, Vec<(Vec<u8>, NeutralBody)>> =
            std::collections::BTreeMap::new();
        for body in bodies {
            match decode_audit_body(&body) {
                Ok(neutral) => {
                    let rows = decoded.entry(neutral.seq).or_default();
                    if !rows.iter().any(|(_, held)| {
                        held.prev_hash == neutral.prev_hash
                            && held.hash == neutral.hash
                            && held.content == neutral.content
                    }) {
                        rows.push((body, neutral));
                    }
                }
                Err(error) => {
                    restored.unreadable += 1;
                    crate::diagnostics::diag_error!(crate::diagnostics::PLANE_AUDIT_ROW_UNREADABLE,error=%error,"canonical audit body is unreadable; its original remains stored and continuation is refused");
                }
            }
        }
        let mut accepted = Vec::new();
        for rows in decoded.values() {
            if rows.len() > 1 {
                ambiguous = true;
            }
            for (body, neutral) in rows {
                let entry = audit_entry_from_body(&scope, body)?;
                log.push_entry(entry, &scope, neutral.content.clone(), true);
                accepted.push(body.clone());
                restored.records += 1;
            }
        }
        if let Some((_, rows)) = decoded.last_key_value() {
            if rows.len() == 1 {
                let neutral = &rows[0].1;
                heads.insert(scope.clone(), (neutral.seq, neutral.hash.clone()));
            }
        }
        if let Some(broken) = log.seed_chain(&scope, &accepted)? {
            crate::diagnostics::diag_error!(crate::diagnostics::PLANE_AUDITLOG_CHAIN_VERIFY_FAILED,break_detail=%broken,"canonical audit chain does not verify; original records are retained as evidence");
            restored.chain_breaks.push(broken);
        }
    }
    if ambiguous || restored.unreadable != 0 {
        return Err(RecordStoreError("canonical audit evidence has ambiguous positions or unreadable bodies; continuation requires explicit recovery".into()));
    }
    *native
        .storage
        .heads
        .lock()
        .unwrap_or_else(|error| error.into_inner()) = heads;
    Ok(restored)
}

fn prepare_native(
    pending: &PendingAudit,
    native: Arc<NativeAudit>,
) -> RecordStoreResult<PreparedAudit> {
    let chain = native.storage.chain_of(&pending.scope).to_owned();
    let head = native
        .storage
        .heads
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .get(&chain)
        .cloned()
        .unwrap_or_default();
    prepare_native_on(pending, native, head)
}

/// [`prepare_native`] chained on `head`: the stored head, or the provisional head a journal
/// group's previous member leaves (PERF-1-AUDIT C.3). Frames are byte-identical either way.
fn prepare_native_on(
    pending: &PendingAudit,
    native: Arc<NativeAudit>,
    (previous, prev_hash): (u64, String),
) -> RecordStoreResult<PreparedAudit> {
    let chain = native.storage.chain_of(&pending.scope).to_owned();
    let seq = previous
        .checked_add(1)
        .ok_or_else(|| RecordStoreError("audit sequence overflow".into()))?;
    let framed = StreamRecord::from_parts(
        chain.clone(),
        seq,
        prev_hash.clone(),
        String::new(),
        pending.suffix.clone(),
        AUDIT_FRAMING,
        AUDIT_DIGESTS_SCOPE,
    );
    let hash = crate::audit::digest(&framed);
    let parsed = parse_suffix_entry(&pending.suffix);
    let ts = parsed.ts;
    let body = encode(&NeutralBody {
        seq,
        prev_hash: prev_hash.clone(),
        hash: hash.clone(),
        content: pending.suffix.clone(),
    })?;
    let mut entry = entry_of(seq, prev_hash, hash, parsed, true);
    entry.chain.clone_from(&chain);
    Ok(PreparedAudit {
        native: Arc::clone(&native.storage),
        envelope: PlaneRecord {
            kind: KIND_AUDIT.into(),
            id: chain.clone(),
            parent: Some(chain),
            seq,
            ts,
            disposition: PlaneDisposition::Active,
            body,
        },
        entry,
    })
}

/// Deliver a confirmed original to the Events exporters, when it is redispatched at all.
fn redispatch_confirmed(native: &NativeAudit, prepared: &PreparedAudit, origin: EventOrigin) {
    if !origin.redispatch() {
        return;
    }
    // A drain may have captured its bootstrap wrapper before S9. Resolve only an
    // observer published over the exact same durable attachment; never retarget it.
    let exports = native.exports.clone().or_else(|| {
        native_owners()
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .values()
            .find(|owner| Arc::ptr_eq(&owner.storage, &native.storage))
            .and_then(|owner| owner.exports.clone())
    });
    if let Some(exports) = exports {
        deliver_audit_event(&exports, &prepared.entry);
    }
}

/// Send one audit original (or pinned group) under its retained operation, joining a send of
/// that same operation already in progress. `Busy` means another sender holds this exact
/// operation mid-send (a cancelled drain left it in doubt and the store's settler took it):
/// re-sending the same operation and envelope is the store's idempotent re-check, which finds the
/// retained attempt or the stored record and never writes a second one. Wait for that send,
/// re-checking at 10 ms doubling to 100 ms, until `bound` (one [`AUDIT_TIMEOUT`] in the
/// foreground; less than the time left in a background pass), then re-check once more. Every
/// other outcome returns at once; still `Busy` at the cap returns `Busy`, which the caller
/// refuses exactly as before. No lock is taken here.
///
/// The store guarantee this relies on (crates/busbar-kernel/src/persistence, at this commit):
/// - logical.rs:75-103: a claim of an operation already registered with the SAME request digest
///   returns `Retained(pending id)` (or `Busy` while its planner has not bound an attempt); a
///   different digest is `OperationConflict`, never a new plan.
/// - history.rs:748 (`append_with_id`, via `write`) and history.rs:679 (`append_group_with_id`):
///   `Retained(id)` goes straight to `retry(id)`; nothing is planned or written anew. The group
///   digest covers every member's metadata and body (history.rs:658-670), so the group append
///   has the same guarantee and the group path joins too.
/// - facade.rs:699-737: `retry` re-drives the one retained `Attempt`; while another sender drives
///   it the answer is `SubmitResult::Busy` with no backend call.
/// - commit.rs:276-286: an attempt makes at most one native commit with the exact original
///   candidate and key; in flight it answers `Busy`, resolved it answers its stored decision.
/// - Once resolved, the entry is removed (facade.rs:758-772) and a re-send replans: an identical
///   stored row is an exact replay that puts no record (history.rs:789-797, group 686-699).
async fn send_joining<F, Fut>(bound: JoinBound, mut send: F) -> Result<HistoryOutcome, HistoryError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<HistoryOutcome, HistoryError>>,
{
    let deadline = bound.until(tokio::time::Instant::now());
    let mut pause = std::time::Duration::from_millis(10);
    loop {
        let outcome = send().await;
        if !matches!(outcome, Ok(HistoryOutcome::Busy(_))) {
            return outcome;
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return outcome;
        }
        tokio::time::sleep(pause.min(deadline - now)).await;
        pause = (pause * 2).min(std::time::Duration::from_millis(100));
    }
}

/// What one journal-group attempt did (PERF-1-AUDIT C.3).
enum GroupPass {
    /// No group at the front (fewer than two fresh originals of one chain): one-by-one.
    None,
    /// Every member is confirmed, published and released.
    Applied,
    /// The group definitely had no effect (Conflict or Fork): its `n` members take the
    /// one-by-one rebase path.
    FellBack(usize),
}

/// Append up to [`DRAIN_GROUP`] fresh front originals of one chain as ONE candidate, framed
/// against the provisional head. The group is pinned in the queue (its operation and size)
/// before the store is asked, so an unknown outcome or a cancelled drain replays the exact
/// group under the same operation; only a definite no-effect answer unpins it.
async fn drain_group(
    queue: &PendingAuditQueue,
    log: &PlaneAuditLog,
    native: &Arc<NativeAudit>,
    bound: JoinBound,
) -> RecordStoreResult<GroupPass> {
    let changed = || RecordStoreError("audit queue original changed".into());
    let (pinned, mut members) = {
        let q = queue.lock_rows();
        match q.group {
            Some((operation, n)) => (
                Some(operation),
                q.queued.iter().take(n).cloned().collect::<Vec<_>>(),
            ),
            None => {
                let Some(first) = q.queued.front() else {
                    return Ok(GroupPass::None);
                };
                let chain = native.storage.chain_of(&first.scope);
                let members: Vec<PendingAudit> = q
                    .queued
                    .iter()
                    .take(DRAIN_GROUP)
                    .take_while(|p| {
                        p.prepared.is_none() && native.storage.chain_of(&p.scope) == chain
                    })
                    .cloned()
                    .collect();
                if members.len() < 2 {
                    return Ok(GroupPass::None);
                }
                (None, members)
            }
        }
    };
    let operation = match pinned {
        Some(operation) => operation,
        None => {
            let chain = native.storage.chain_of(&members[0].scope).to_owned();
            let mut head = native
                .storage
                .heads
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .get(&chain)
                .cloned()
                .unwrap_or_default();
            for member in &mut members {
                let prepared = prepare_native_on(member, native.clone(), head)?;
                head = (prepared.entry.seq, prepared.entry.hash.clone());
                member.prepared = Some(prepared);
            }
            let mut operation = [0; 16];
            busbar_contract::crypto::fill(&mut operation)
                .map_err(|_| RecordStoreError("audit operation entropy unavailable".into()))?;
            let mut q = queue.lock_rows();
            let rows = &mut *q;
            if rows.group.is_some() || rows.queued.len() < members.len() {
                return Err(changed());
            }
            for (member, held) in members.iter().zip(rows.queued.iter_mut()) {
                if held.operation != member.operation || held.suffix != member.suffix {
                    return Err(changed());
                }
                held.prepared.clone_from(&member.prepared);
            }
            rows.group = Some((operation, members.len()));
            operation
        }
    };
    let mut views = Vec::with_capacity(members.len());
    for member in &members {
        let prepared = member.prepared.as_ref().ok_or_else(changed)?;
        if !Arc::ptr_eq(&prepared.native, &native.storage) {
            return Err(RecordStoreError(
                "audit attempt belongs to another native attachment".into(),
            ));
        }
        views.push(prepared.envelope.view());
    }
    let history = &native.storage.history;
    let members_views = &views;
    let outcome = send_joining(bound, move || {
        history.append_group_with_id(operation, members_views)
    })
    .await;
    drop(views);
    match outcome {
        Ok(HistoryOutcome::Applied) => {}
        Ok(HistoryOutcome::Conflict | HistoryOutcome::OpIdConflict)
        | Err(
            crate::host_records_async::HistoryError::Fork
            | crate::host_records_async::HistoryError::Conflict
            | crate::host_records_async::HistoryError::Invalid,
        ) => {
            // This group definitely had no effect. Refresh the canonical head; its members
            // take today's one-by-one rebase path, suffixes preserved.
            restore_native(log, native).await?;
            let mut q = queue.lock_rows();
            q.group = None;
            let n = members.len();
            for held in q.queued.iter_mut().take(n) {
                held.prepared = None;
            }
            return Ok(GroupPass::FellBack(n));
        }
        Ok(outcome) => {
            return Err(RecordStoreError::from(format!(
                "audit group remains pending or refused (replayed next pass): {outcome:?}"
            )));
        }
        Err(error) => return Err(native_error(error)),
    }
    if let Some(last) = members.last().and_then(|member| member.prepared.as_ref()) {
        native
            .storage
            .heads
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .insert(
                last.entry.chain.clone(),
                (last.entry.seq, last.entry.hash.clone()),
            );
    }
    for member in &members {
        let prepared = member.prepared.as_ref().ok_or_else(changed)?;
        log.push_entry(
            prepared.entry.clone(),
            &prepared.entry.chain,
            member.suffix.clone(),
            false,
        );
        redispatch_confirmed(native, prepared, member.origin);
    }
    {
        let mut q = queue.lock_rows();
        q.group = None;
        for member in &members {
            if q.queued.front().is_none_or(|first| {
                first.operation != member.operation || first.suffix != member.suffix
            }) {
                return Err(RecordStoreError(
                    "confirmed audit original lost queue ownership".into(),
                ));
            }
            queue.pop_confirmed(&mut q);
        }
    }
    for member in &members {
        if let Some(confirmation) = &member.confirmation {
            confirmation.store(true, Ordering::Release);
        }
    }
    log.appended.notify_waiters();
    Ok(GroupPass::Applied)
}

/// Drain in the foreground (admin answer, shutdown flush, attach): a busy send is joined for one
/// full [`AUDIT_TIMEOUT`].
async fn drain_native(
    queue: &PendingAuditQueue,
    log: &PlaneAuditLog,
    native: Arc<NativeAudit>,
) -> RecordStoreResult<()> {
    drain_native_bounded(queue, log, native, JoinBound::Foreground).await
}

async fn drain_native_bounded(
    queue: &PendingAuditQueue,
    log: &PlaneAuditLog,
    native: Arc<NativeAudit>,
    bound: JoinBound,
) -> RecordStoreResult<()> {
    let _driving = native.storage.driving.lock().await;
    if !native.storage.ready.load(Ordering::Acquire) {
        return Err(RecordStoreError(
            "canonical audit restore has not completed".into(),
        ));
    }
    // Originals still to take the one-by-one path after a group's definite no-effect answer.
    let mut singles = 0usize;
    loop {
        let front = {
            let mut q = queue.lock_rows();
            queue.refill(&mut q);
            q.queued.front().cloned()
        };
        let Some(mut pending) = front else {
            return Ok(());
        };
        if singles == 0 {
            match drain_group(queue, log, &native, bound).await? {
                GroupPass::Applied => continue,
                GroupPass::FellBack(n) => {
                    singles = n;
                    continue;
                }
                GroupPass::None => {}
            }
        }
        singles = singles.saturating_sub(1);
        if pending.operation == [0; 16] {
            // Entropy failed when the original was written: mint its identity before planning.
            let mut operation = [0; 16];
            busbar_contract::crypto::fill(&mut operation)
                .map_err(|_| RecordStoreError("audit operation entropy unavailable".into()))?;
            let mut held = queue.lock_rows();
            let first = held
                .queued
                .front_mut()
                .ok_or_else(|| RecordStoreError("audit queue ownership changed".into()))?;
            if first.operation != [0; 16] || first.suffix != pending.suffix {
                return Err(RecordStoreError("audit queue original changed".into()));
            }
            first.operation = operation;
            pending.operation = operation;
        }
        if pending.prepared.is_none() {
            pending.prepared = Some(prepare_native(&pending, native.clone())?);
            let mut held = queue.lock_rows();
            let first = held
                .queued
                .front_mut()
                .ok_or_else(|| RecordStoreError("audit queue ownership changed".into()))?;
            if first.operation != pending.operation {
                return Err(RecordStoreError("audit queue original changed".into()));
            }
            first.prepared.clone_from(&pending.prepared);
        }
        let prepared = pending.prepared.as_ref().expect("retained audit original");
        if !Arc::ptr_eq(&prepared.native, &native.storage) {
            return Err(RecordStoreError(
                "audit attempt belongs to another native attachment".into(),
            ));
        }
        let history = &native.storage.history;
        let operation = pending.operation;
        let outcome = send_joining(bound, move || {
            history.append_with_id(operation, prepared.envelope.view())
        })
        .await;
        match outcome {
            Ok(HistoryOutcome::Applied) => {}
            Ok(HistoryOutcome::Conflict) | Err(crate::host_records_async::HistoryError::Fork) => {
                // This original definitely had no effects. Rebase only its
                // framing after refreshing the canonical head; preserve suffix.
                restore_native(log, &native).await?;
                let mut operation = [0; 16];
                busbar_contract::crypto::fill(&mut operation)
                    .map_err(|_| RecordStoreError("audit operation entropy unavailable".into()))?;
                let mut held = queue.lock_rows();
                let first = held
                    .queued
                    .front_mut()
                    .ok_or_else(|| RecordStoreError("audit queue ownership changed".into()))?;
                if first.operation != pending.operation {
                    return Err(RecordStoreError("audit queue original changed".into()));
                }
                first.operation = operation;
                first.prepared = None;
                return Err(RecordStoreError(
                    "audit head changed; original event retained for another guarded attempt"
                        .into(),
                ));
            }
            Ok(outcome) => {
                return Err(RecordStoreError::from(format!(
                    "audit original remains pending or refused: {outcome:?}"
                )));
            }
            Err(error) => return Err(native_error(error)),
        }
        native
            .storage
            .heads
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .insert(
                prepared.entry.chain.clone(),
                (prepared.entry.seq, prepared.entry.hash.clone()),
            );
        log.push_entry(
            prepared.entry.clone(),
            &prepared.entry.chain,
            pending.suffix.clone(),
            false,
        );
        redispatch_confirmed(&native, prepared, pending.origin);
        {
            let mut held = queue.lock_rows();
            if held
                .queued
                .front()
                .is_none_or(|first| first.operation != pending.operation)
            {
                return Err(RecordStoreError(
                    "confirmed audit original lost queue ownership".into(),
                ));
            }
            queue.pop_confirmed(&mut held);
        }
        if let Some(confirmation) = &pending.confirmation {
            confirmation.store(true, Ordering::Release);
        }
        // Ring publication precedes queue capacity release and exact confirmation. Wake the
        // same existing signal afterwards, including background rows without observers.
        log.appended.notify_waiters();
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/auditlog_native_tests.rs"]
mod native_tests;

/// THE `auth.operator` AUDIT FAMILY (OPERATOR-FROM-ADMITTED-AUTH §3.10): which operator credential a
/// boot accepted or a reload changed, which claimant it ignored, and every refusal. Held like a
/// plugin refusal until the audit chain opens, so process start can raise them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorAudit {
    /// The first boot build accepted the operator credential (one row per backed definition).
    Accepted,
    /// A rebuild applied a change to the operator credential (one row per rebuild, naming the
    /// definition and `changed`, `added` or `removed`; never its settings).
    Reloaded,
    /// A claimant that is not first-party and that nothing references: ignored.
    Inert,
    /// A referenced claimant that is not first-party.
    RefusedThirdParty,
    /// Two first-party claimants.
    RefusedAmbiguous,
    /// A row whose Statement does not read.
    RefusedUnreadable,
    /// A reload that would remove an operator definition (a restart removes it).
    RefusedRemoved,
    /// An operator-backed definition held anywhere but config.yaml.
    RefusedFilePolicy,
    /// A 1.5 `token:` on the operator credential.
    RefusedToken,
}

/// The `auth.operator.refused` action: every refusal of the family, and the held-over row.
const OPERATOR_REFUSED: &str = "auth.operator.refused";

impl OperatorAudit {
    const fn action(self) -> &'static str {
        match self {
            Self::Accepted | Self::Reloaded => "auth.operator.accepted",
            Self::Inert => "auth.operator.inert",
            _ => OPERATOR_REFUSED,
        }
    }

    const fn outcome(self) -> &'static str {
        match self {
            Self::Accepted | Self::Reloaded => busbar_contract::vocab::OUTCOME_APPLIED,
            Self::Inert => busbar_contract::vocab::OUTCOME_DEGRADED,
            _ => busbar_contract::vocab::OUTCOME_REFUSED,
        }
    }

    const fn reason(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Reloaded => "reloaded",
            Self::Inert => "inert",
            Self::RefusedThirdParty => "third_party",
            Self::RefusedAmbiguous => "ambiguous",
            Self::RefusedUnreadable => "unreadable",
            Self::RefusedRemoved => "removed",
            Self::RefusedFilePolicy => "file_policy",
            Self::RefusedToken => "token",
        }
    }
}

static OPERATOR_ROWS: RefusalHold = RefusalHold::new();

/// Raise one `auth.operator` row naming `subject` (a row, a definition or `operator`) and `detail`
/// (the referrer, the door, the principal and signer): held until the audit chain opens.
pub fn record_operator(event: OperatorAudit, subject: &str, detail: &str) {
    OPERATOR_ROWS.raise(
        HeldRefusal {
            ts: busbar_kernel::store::now(),
            action: event.action(),
            outcome: event.outcome(),
            resource: plugin_refusal_resource(event.reason(), subject, detail).replacen(
                "plugin:",
                "operator:",
                1,
            ),
            origin: EventOrigin::Mutation,
        },
        seal_refusal,
    );
}

fn open_operator_rows() {
    OPERATOR_ROWS.open(seal_refusal, |over| {
        emit_admin_hostless_now(
            OPERATOR_REFUSED,
            &format!("operator:held/over#{over}"),
            busbar_contract::vocab::OUTCOME_REJECTED,
            PLUGIN_REFUSAL_PRINCIPAL,
        );
    });
}

/// The `auth.operator` rows still held for the audit chain, as `"<action> <resource>"`. Tests of the
/// admin write doors (core-admin) read them through `test-support`.
#[cfg(any(test, feature = "test-support"))]
pub fn held_operator_rows() -> Vec<String> {
    OPERATOR_ROWS
        .lock()
        .rows
        .iter()
        .map(|row| format!("{} {}", row.action, row.resource))
        .collect()
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/audit_keyset_tests.rs"]
mod keyset_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/audit_row_tests.rs"]
mod row_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
mod limit_bounds {
    use super::*;

    fn original(class: AuditClass, suffix: Vec<u8>) -> PendingAudit {
        PendingAudit {
            origin: EventOrigin::Mutation,
            scope: ADMIN_LOG.to_string(),
            suffix,
            operation: [1; 16],
            prepared: None,
            confirmation: None,
            class,
        }
    }

    #[test]
    fn audit_retry_after_s_is_the_retry_after_of_a_refused_operator() {
        assert_eq!(AUDIT_RETRY_AFTER_S, 1);
        // A queue of 4 keeps an operator room of exactly 1: the first place is admitted.
        let q: &'static PendingAuditQueue = Box::leak(Box::new(PendingAuditQueue::new(4)));
        let place = q.reserve().expect("the one operator place is admitted");
        // The next is refused and told to wait exactly AUDIT_RETRY_AFTER_S seconds.
        let refused = q.reserve().err().expect("no operator place is left");
        assert_eq!(refused, AuditUnavailable { retry_after_s: 1 });
        assert!(refused.to_string().contains("retry after 1s"));
        // A returned place is admitted again.
        drop(place);
        drop(q.reserve().expect("a returned place is reservable"));
    }

    #[test]
    fn held_audit_bytes_bound_admits_n_and_refuses_n_plus_one() {
        assert_eq!(HELD_AUDIT_BYTES_BOUND, 8 * 1024 * 1024);
        // Held unit rows are counted by their suffix bytes: exactly the bound is held.
        let q = PendingAuditQueue::new(0);
        assert_eq!(
            q.offer(original(
                AuditClass::Unit,
                vec![0; HELD_AUDIT_BYTES_BOUND - 1]
            )),
            Offered::Held
        );
        assert_eq!(
            q.offer(original(AuditClass::Unit, vec![0; 1])),
            Offered::Held
        );
        assert_eq!(q.held_bytes.load(Ordering::Relaxed), HELD_AUDIT_BYTES_BOUND);
        assert_eq!(q.lock_rows().held_bytes, HELD_AUDIT_BYTES_BOUND);
        assert_eq!(
            q.offer(original(AuditClass::Unit, vec![0; 1])),
            Offered::Held
        );
        assert_eq!(
            q.held_bytes.load(Ordering::Relaxed),
            HELD_AUDIT_BYTES_BOUND + 1
        );

        // The admission check on the process queue. Every store of its held byte count is made
        // under its rows lock, so holding that lock pins the count for this check.
        let rows = PENDING_AUDIT.lock_rows();
        let before = PENDING_AUDIT.held_bytes.load(Ordering::Relaxed);
        PENDING_AUDIT
            .held_bytes
            .store(HELD_AUDIT_BYTES_BOUND, Ordering::Relaxed);
        let at_bound = audit_backpressured();
        PENDING_AUDIT
            .held_bytes
            .store(HELD_AUDIT_BYTES_BOUND + 1, Ordering::Relaxed);
        let over_bound = audit_backpressured();
        PENDING_AUDIT.held_bytes.store(before, Ordering::Relaxed);
        drop(rows);
        assert!(
            !at_bound,
            "exactly the bound held: units are still admitted"
        );
        assert!(over_bound, "one byte over the bound: units are refused");
    }

    fn chain_row(seq: u64, at_ms: u64, hash: &str, prev_hash: &str) -> AuditEntry {
        AuditEntry {
            chain: "node_a".into(),
            seq,
            ts: at_ms / 1000,
            at_ms: Some(at_ms),
            action: "a.row".into(),
            resource: "r".into(),
            outcome: "applied".into(),
            principal: "test".into(),
            hash: hash.into(),
            prev_hash: prev_hash.into(),
            scheme: crate::audit_ring::AUDIT_SCHEME_ROW4,
            ..Default::default()
        }
    }

    /// The page a reader holding a cursor past `node_a`'s line reads after `forks` forks of its
    /// seq 1 arrived behind that cursor.
    fn page_after_forks(forks: usize) -> crate::audit_ring::AuditPage {
        let log = PlaneAuditLog::new();
        for entry in [chain_row(1, 1000, "m", ""), chain_row(2, 1500, "n", "m")] {
            log.push_entry(entry, "node_a", Vec::new(), false);
        }
        let scoped = AuditQuery {
            limit: 100,
            chain: Some("node_a"),
            ..Default::default()
        };
        let cursor = log
            .list_after(&scoped)
            .expect("the line reads")
            .last_position
            .expect("a page with rows names its position");
        for i in 0..forks {
            log.push_entry(
                chain_row(1, 500, &format!("f{i:04}"), ""),
                "node_a",
                Vec::new(),
                true,
            );
        }
        log.list_after(&AuditQuery {
            after: Some(cursor),
            limit: 100,
            chain: Some("node_a"),
            ..Default::default()
        })
        .expect("the late page reads")
    }

    #[test]
    fn fork_bound_admits_n_and_refuses_n_plus_one() {
        assert_eq!(cursor::FORK_BOUND, 32);
        // Exactly 32 off-line rows behind the cursor: re-read one by one, the line not repeated.
        let at_bound = page_after_forks(32);
        assert!(at_bound.late, "the forks are served late");
        assert!(!at_bound.overflow, "32 forks are within the bound");
        assert_eq!(at_bound.items.len(), 32, "only the forks are re-read");
        assert_eq!(at_bound.late_rows, "32");
        // 33: past the bound, the chain is served complete (its line too), flagged overflow.
        let over = page_after_forks(33);
        assert!(over.late, "the forks are served late");
        assert!(over.overflow, "33 forks pass the bound");
        assert!(
            over.items.iter().any(|row| row.hash == "m"),
            "an overflowed chain is served with its line"
        );
        assert_eq!(
            over.items
                .iter()
                .filter(|row| row.hash.starts_with('f'))
                .count(),
            33
        );
    }
}
