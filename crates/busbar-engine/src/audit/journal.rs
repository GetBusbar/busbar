// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The admin audit chain (rc1's `admin` chain): one row per admin write, accepted or refused, each hashed over the
//! one before it, read by `GET /audit` in rc1's `AuditEntry` and `AuditPageView` shapes. Held in memory for the
//! process's life (the memory store's lifetime), oldest first.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex, MutexGuard, RwLock};

use super::{lock, now_ms, quote, Ledger};

/// The most rows held; the oldest goes first.
const ROWS_MAX: usize = 100_000;
/// rc1's list page size, by default and at most.
const LIMIT_DEFAULT: usize = 100;
const LIMIT_MAX: usize = 1000;
/// The hash the first row chains from.
const GENESIS: &str = "";

/// One row: its position, and its `AuditEntry` text without the closing brace (the hash names the text).
#[derive(Debug)]
struct Row {
    seq: u64,
    chain: String,
    action: String,
    resource: String,
    text: String,
}

impl Row {
    /// Whether the filters admit the row: `action` names its action or its family (`key` admits `key.create`),
    /// `resource` names its resource, `chain` names its chain.
    fn admitted(&self, action: Option<&str>, resource: Option<&str>, chain: Option<&str>) -> bool {
        let family = action.is_none_or(|want| {
            self.action == want
                || self
                    .action
                    .strip_prefix(want)
                    .is_some_and(|rest| rest.starts_with('.'))
        });
        family
            && resource.is_none_or(|want| self.resource == want)
            && chain.is_none_or(|want| self.chain == want)
    }
}

/// The position an audit stream's `Last-Event-ID` (or an `/audit` cursor) names: the row it follows.
pub fn audit_position(id: &str) -> Option<u64> {
    id.strip_prefix("a1.")?.parse().ok()
}

const AUDIT_STORE_INSTANCE: &str = "busbar.audit-journal";
const AUDIT_STORE_SCHEMA: &str = "journal.v1";

/// The rows, and the hash of the newest.
#[derive(Debug, Default)]
pub(super) struct Journal {
    rows: Mutex<(VecDeque<Row>, u64, String)>,
    chain: RwLock<String>,
    store: Mutex<Option<Arc<crate::store::CoreStore>>>,
}

impl Journal {
    fn rows(&self) -> MutexGuard<'_, (VecDeque<Row>, u64, String)> {
        lock(&self.rows)
    }

    fn chain_name(&self) -> String {
        let guard = self
            .chain
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.is_empty() {
            "admin".to_owned()
        } else {
            guard.clone()
        }
    }

    pub(super) fn set_chain_name(&self, name: &str) {
        let mut guard = self
            .chain
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.clear();
        guard.push_str(name);
    }

    pub(super) fn attach_store(&self, store: Arc<crate::store::CoreStore>) -> Result<(), String> {
        let chain_schema = format!("{AUDIT_STORE_SCHEMA}.{}", self.chain_name());
        let (scanned, scanned_last, scanned_head) = crate::store::host_scan_fold_sync(
            &store,
            AUDIT_STORE_INSTANCE,
            &chain_schema,
            (VecDeque::new(), 0u64, String::new()),
            |(held, last, head), key_bytes, val_bytes| {
                let (row, hash) = parse_stored_row(key_bytes, val_bytes)?;
                *last = (*last).max(row.seq);
                *head = hash;
                if held.len() >= ROWS_MAX {
                    held.pop_front();
                }
                held.push_back(row);
                Ok(())
            },
        )?;
        {
            let mut rows = self.rows();
            let (held, last, head) = &mut *rows;
            for row in scanned {
                if held.len() >= ROWS_MAX {
                    held.pop_front();
                }
                held.push_back(row);
            }
            *last = (*last).max(scanned_last);
            if !scanned_head.is_empty() {
                *head = scanned_head;
            }
        }
        *lock(&self.store) = Some(store);
        Ok(())
    }

    fn persist_row(&self, row: &Row) -> Result<(), String> {
        let Some(store) = lock(&self.store).clone() else {
            return Ok(());
        };
        let chain_schema = format!("{AUDIT_STORE_SCHEMA}.{}", row.chain);
        let key = row.seq.to_be_bytes();
        let payload = busbar_plugin_sdk::json::json!({
            "chain": row.chain,
            "action": row.action,
            "resource": row.resource,
            "text": row.text,
        });
        let bytes = busbar_plugin_sdk::json::to_vec(&payload)
            .map_err(|e| format!("audit journal encode failed: {e}"))?;
        crate::store::host_put_sync(&store, AUDIT_STORE_INSTANCE, &chain_schema, &key, &bytes)
    }
}

fn parse_stored_row(key_bytes: &[u8], val_bytes: &[u8]) -> Result<(Row, String), String> {
    use busbar_plugin_sdk::json::{self, JsonValueTrait as _};
    let arr = <[u8; 8]>::try_from(key_bytes)
        .map_err(|_| format!("corrupt audit journal key length {}", key_bytes.len()))?;
    let seq = u64::from_be_bytes(arr);
    let doc = json::parse_value(val_bytes)
        .map_err(|e| format!("corrupt audit journal row {seq} JSON: {e}"))?;
    let (Some(ch), Some(act), Some(res), Some(body)) = (
        doc.get("chain").and_then(json::Value::as_str),
        doc.get("action").and_then(json::Value::as_str),
        doc.get("resource").and_then(json::Value::as_str),
        doc.get("text").and_then(json::Value::as_str),
    ) else {
        return Err(format!("corrupt audit journal row {seq}: missing fields"));
    };
    let hash = body
        .rsplit_once(r#","hash":""#)
        .and_then(|(_, h)| h.strip_suffix('"'))
        .filter(|h| !h.is_empty())
        .ok_or_else(|| format!("corrupt audit journal row {seq}: missing hash"))?;
    Ok((
        Row {
            seq,
            chain: ch.to_owned(),
            action: act.to_owned(),
            resource: res.to_owned(),
            text: body.to_owned(),
        },
        hash.to_owned(),
    ))
}

/// One typed admin audit row ([`Ledger::admin_typed`]).
#[derive(Clone, Copy, Debug, Default)]
pub struct AdminRow<'a> {
    pub action: &'a str,
    pub resource: &'a str,
    pub outcome: &'a str,
    pub actor: &'a str,
    pub request_id: Option<&'a str>,
    pub idempotency_key: Option<&'a str>,
    pub kind: Option<&'a str>,
    pub instance: Option<&'a str>,
    pub data: &'a str,
    /// The row's `severity` (`None`: `info`).
    pub severity: Option<&'a str>,
    /// The row's `message` (empty by default).
    pub message: &'a str,
}

impl Ledger {
    /// Appends one admin audit row: `action` (`key.create`, `config.rollback`), on `resource` (`key:<id>`,
    /// `config:v3`), its `outcome` (`applied`, `rejected`), by `actor` (the admin principal).
    pub fn admin(&self, action: &str, resource: &str, outcome: &str, actor: &str) {
        self.admin_typed(&AdminRow {
            action,
            resource,
            outcome,
            actor,
            ..AdminRow::default()
        });
    }

    /// Durable-checked [`Ledger::admin`]: returns `Err` without advancing in-memory state if store append fails.
    pub fn try_admin(
        &self,
        action: &str,
        resource: &str,
        outcome: &str,
        actor: &str,
    ) -> Result<(), String> {
        self.try_admin_typed(&AdminRow {
            action,
            resource,
            outcome,
            actor,
            ..AdminRow::default()
        })
    }

    /// [`Ledger::admin`] with a typed row's request context and members: its `idempotency_key`, its `kind` and
    /// `instance` (`core`, `trust`), and its `data` (one JSON object's text; empty: `{}`).
    pub fn admin_typed(&self, row: &AdminRow<'_>) {
        if let Err(why) = self.try_admin_typed(row) {
            eprintln!(
                "busbar: audit journal persist failed for action '{}': {why}",
                row.action
            );
        }
    }

    /// Durable-checked [`Ledger::admin_typed`]: only advances in-memory `seq` and `head` after durable append succeeds.
    pub fn try_admin_typed(&self, row: &AdminRow<'_>) -> Result<(), String> {
        let AdminRow {
            action,
            resource,
            outcome,
            actor,
            request_id,
            idempotency_key,
            kind,
            instance,
            data,
            severity,
            message,
        } = *row;
        let opt = |v: Option<&str>| v.map_or_else(|| "null".to_owned(), quote);
        let data = if data.is_empty() { "{}" } else { data };
        let at_ms = now_ms();
        let mut rows = self.journal.rows();
        let (held, last, head) = &mut *rows;
        let seq = *last + 1;
        let prev = if head.is_empty() {
            GENESIS
        } else {
            head.as_str()
        };
        let chain = self.journal.chain_name();
        let mut text = String::with_capacity(512);
        let _ = write!(
            text,
            r#"{{"chain":{},"seq":{seq},"ts":{},"at_ms":{at_ms},"action":{},"resource":{},"outcome":{},"principal":{},"prev_hash":"{prev}","scheme":1,"config_generation":null,"sections_changed":[],"request_id":{},"client_request_id":null,"idempotency_key":{},"operation_id":null,"trace_id":null,"kind":{},"instance":{},"severity":{},"message":{},"unconditional":null,"data":{data}"#,
            quote(&chain),
            at_ms / 1000,
            quote(action),
            quote(resource),
            quote(outcome),
            quote(actor),
            opt(request_id),
            opt(idempotency_key),
            opt(kind),
            opt(instance),
            quote(severity.unwrap_or("info")),
            quote(message),
        );
        let mut hash = String::with_capacity(64);
        for byte in busbar_crypto::sha256(text.as_bytes()) {
            let _ = write!(hash, "{byte:02x}");
        }
        let _ = write!(text, r#","hash":"{hash}""#);
        let row = Row {
            seq,
            chain,
            action: action.to_owned(),
            resource: resource.to_owned(),
            text,
        };
        self.journal.persist_row(&row)?;
        if held.len() >= ROWS_MAX {
            held.pop_front();
        }
        held.push_back(row);
        *last = seq;
        *head = hash;
        Ok(())
    }

    /// `GET /verify` (rc1's `VerifyView`): every held admin audit row re-hashes to the hash it states and names the
    /// hash of the row before it, every audit line links and every page stamp verifies; one finding per fault. This node seals no ledger checkpoint (the
    /// memory store), so none is counted and nothing is measured against one.
    pub fn verify(&self) -> String {
        let mut findings: Vec<String> = Vec::new();
        if let Some(broken) = self.state().amendments.verify() {
            findings.push(format!("amendment chain: {broken}"));
        }
        let rows = self.journal.rows();
        let mut prev: Option<&str> = None;
        for row in &rows.0 {
            let (body, hash) = match row.text.rsplit_once(r#","hash":""#) {
                Some((body, hash)) => (body, hash.trim_end_matches('"')),
                None => (row.text.as_str(), ""),
            };
            let mut recomputed = String::with_capacity(64);
            for byte in busbar_crypto::sha256(body.as_bytes()) {
                let _ = write!(recomputed, "{byte:02x}");
            }
            if recomputed != hash {
                findings.push(format!(
                    "audit row {} does not re-hash to its stated hash",
                    row.seq
                ));
            }
            if let Some(prev) = prev {
                if !body.contains(&format!(r#""prev_hash":"{prev}""#)) {
                    findings.push(format!(
                        "audit row {} does not link to the row before it",
                        row.seq
                    ));
                }
            }
            prev = Some(hash);
        }
        drop(rows);
        self.verify_chain(&mut findings);
        let mut listed = String::new();
        for (n, finding) in findings.iter().enumerate() {
            if n > 0 {
                listed.push(',');
            }
            listed.push_str(&quote(finding));
        }
        format!(
            r#"{{"checkpoints":0,"since":null,"book_verified":true,"findings":[{listed}],"identity_holds":true,"discrepancies":0,"ok":{}}}"#,
            findings.is_empty()
        )
    }

    /// The live audit stream: the admin chain's rows past position `after` that `query`'s `action` and `resource`
    /// admit, oldest first, at most `max`, each with its position, its event id and its text.
    pub fn audit_from(&self, query: &str, after: u64, max: usize) -> Vec<(u64, String, String)> {
        let (mut action, mut resource, mut chain) = (None, None, None);
        for pair in query.split('&') {
            match pair.split_once('=') {
                Some(("action", value)) => action = Some(value),
                Some(("resource", value)) => resource = Some(value),
                Some(("chain", value)) => chain = Some(value),
                _ => {}
            }
        }
        let rows = self.journal.rows();
        let admitted = rows
            .0
            .iter()
            .filter(|row| row.seq > after && row.admitted(action, resource, chain));
        let mut out = Vec::new();
        for row in admitted.take(max) {
            out.push((
                row.seq,
                format!("a1.{}", row.seq),
                format!("{}}}", row.text),
            ));
        }
        out
    }

    /// `GET /audit`: one page of the admin chain's rows the query admits (`action`: the action or its family,
    /// `key` admits `key.create`; `resource`; `chain`), in `order` (`desc` by default), from its `cursor`, at most its
    /// `limit`. `Err`: the query is refused (rc1's reason, its message).
    pub fn audit(&self, query: &str) -> Result<String, (&'static str, &'static str)> {
        let (mut action, mut resource, mut chain) = (None, None, None);
        let (mut limit, mut after, mut descending) = (LIMIT_DEFAULT, None, true);
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            match name {
                "action" => action = Some(value),
                "resource" => resource = Some(value),
                "chain" => chain = Some(value),
                "order" => {
                    descending = match value {
                        "desc" => true,
                        "asc" => false,
                        _ => {
                            return Err((
                                "invalid_query_value",
                                "invalid `order: expected asc|desc`",
                            ))
                        }
                    };
                }
                "limit" => {
                    limit = value
                        .parse::<usize>()
                        .ok()
                        .filter(|n| (1..=LIMIT_MAX).contains(n))
                        .ok_or(("invalid_query_value", "invalid `limit`"))?;
                }
                "cursor" => {
                    let at = audit_position(value);
                    after = Some(at.ok_or(("malformed_cursor", "invalid pagination cursor"))?);
                }
                _ => {}
            }
        }
        let admits = |row: &Row| row.admitted(action, resource, chain);
        let rows = self.journal.rows();
        let held = &rows.0;
        let past = |row: &Row| {
            after.is_none_or(|at| {
                if descending {
                    row.seq < at
                } else {
                    row.seq > at
                }
            })
        };
        let mut items = String::new();
        let (mut count, mut first, mut last, mut more) = (0usize, None, None, false);
        let mut take = |row: &Row| {
            if !past(row) || !admits(row) {
                return true;
            }
            if count == limit {
                more = true;
                return false;
            }
            if count > 0 {
                items.push(',');
            }
            items.push_str(&row.text);
            items.push('}');
            first = first.or(Some(row.seq));
            last = Some(row.seq);
            count += 1;
            true
        };
        if descending {
            for row in held.iter().rev() {
                if !take(row) {
                    break;
                }
            }
        } else {
            for row in held {
                if !take(row) {
                    break;
                }
            }
        }
        let retained = (
            held.front().map(|row| row.seq),
            held.back().map(|row| row.seq),
        );
        drop(rows);
        let text =
            |seq: Option<u64>| seq.map_or_else(|| "null".to_owned(), |seq| format!(r#""{seq}""#));
        let next = match (more, last) {
            (true, Some(seq)) => format!(r#""a1.{seq}""#),
            _ => "null".to_owned(),
        };
        Ok(format!(
            r#"{{"items":[{items}],"next_cursor":{next},"returned_from":{},"returned_to":{},"retained_from":{},"retained_to":{},"chains":[],"retention_limit":"{ROWS_MAX}","semantics":"exact","complete":{},"late":false,"late_rows":[],"overflow":false,"missing":[],"truncated":{more}}}"#,
            text(first),
            text(last),
            text(retained.0),
            text(retained.1),
            !more,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_stored_row_fails_closed_on_corrupt_key_json_or_hash() {
        let key = 7u64.to_be_bytes();
        let ok = br#"{"chain":"admin","action":"key.create","resource":"key:1","text":"{\"seq\":7,\"hash\":\"abcd\""}"#;
        let (row, hash) = parse_stored_row(&key, ok).expect("valid row");
        assert_eq!(row.seq, 7);
        assert_eq!(hash, "abcd");

        assert!(parse_stored_row(&[1, 2, 3], ok).is_err(), "short key");
        assert!(parse_stored_row(&key, b"{bad-json").is_err(), "bad json");
        assert!(
            parse_stored_row(&key, br#"{"chain":"admin","action":"a","resource":"r"}"#).is_err(),
            "missing text"
        );
        assert!(
            parse_stored_row(
                &key,
                br#"{"chain":"admin","action":"a","resource":"r","text":"{\"seq\":7}"}"#
            )
            .is_err(),
            "missing hash"
        );
        assert!(
            parse_stored_row(
                &key,
                br#"{"chain":"admin","action":"a","resource":"r","text":"{\"seq\":7,\"hash\":\"\""}"#
            )
            .is_err(),
            "empty hash"
        );
    }
}
