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
#[cfg(test)]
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

pub(crate) const AUDIT_STORE_INSTANCE: &str = "busbar.audit-journal";
const AUDIT_STORE_SCHEMA: &str = "journal.v1";

fn sha256_hex(bytes: &[u8]) -> String {
    busbar_plugin_sdk::codec::hex_lower(&busbar_crypto::sha256(bytes))
}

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
            |state, key_bytes, val_bytes| {
                let (row, hash) = parse_stored_row(key_bytes, val_bytes, &state.2)?;
                if row.seq <= state.1 {
                    return Err(format!("corrupt audit journal: seq {}", row.seq));
                }
                push_row(state, row, hash);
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
}

fn encode_stored_row(row: &Row) -> Result<Vec<u8>, String> {
    let payload = busbar_plugin_sdk::json::json!({
        "chain": row.chain,
        "action": row.action,
        "resource": row.resource,
        "text": row.text,
    });
    busbar_plugin_sdk::json::to_vec(&payload)
        .map_err(|e| format!("audit journal encode failed: {e}"))
}

fn row_hash(scheme: u64, prev: &str, seq: u64, ts: u64, f: [&str; 4]) -> Result<String, String> {
    match scheme {
        1 if f[..3].iter().any(|s| s.contains('|')) => Err("scheme 1 pipe in field".into()),
        1 => Ok(sha256_hex(
            format!("{prev}|{seq}|{ts}|{}|{}|{}|{}", f[0], f[1], f[2], f[3]).as_bytes(),
        )),
        2 => {
            let mut b = format!("{prev}|{seq}").into_bytes();
            b.push(0);
            b.extend_from_slice(&8u64.to_be_bytes());
            b.extend_from_slice(&ts.to_be_bytes());
            for s in f {
                b.extend_from_slice(&(s.len() as u64).to_be_bytes());
                b.extend_from_slice(s.as_bytes());
            }
            Ok(sha256_hex(&b))
        }
        _ => Err(format!("unsupported scheme {scheme}")),
    }
}

fn build_row(chain: String, seq: u64, prev: &str, row: &AdminRow<'_>, at_ms: u64) -> (Row, String) {
    let opt = |v: Option<&str>| v.map_or_else(|| "null".to_owned(), quote);
    let data = if row.data.is_empty() { "{}" } else { row.data };
    let (ts, f) = (
        at_ms / 1000,
        [row.action, row.resource, row.outcome, row.actor],
    );
    let scheme = if f[..3].iter().any(|s| s.contains('|')) {
        2
    } else {
        1
    };
    let hash = row_hash(scheme, prev, seq, ts, f).unwrap_or_default();
    let mut text = String::with_capacity(512);
    let _ = write!(
        text,
        r#"{{"chain":{},"seq":{seq},"ts":{ts},"at_ms":{at_ms},"action":{},"resource":{},"outcome":{},"principal":{},"prev_hash":"{prev}","scheme":{scheme},"config_generation":null,"sections_changed":[],"request_id":{},"client_request_id":null,"idempotency_key":{},"operation_id":null,"trace_id":null,"kind":{},"instance":{},"severity":{},"message":{},"unconditional":null,"data":{data},"hash":"{hash}""#,
        quote(&chain),
        quote(row.action),
        quote(row.resource),
        quote(row.outcome),
        quote(row.actor),
        opt(row.request_id),
        opt(row.idempotency_key),
        opt(row.kind),
        opt(row.instance),
        quote(row.severity.unwrap_or("info")),
        quote(row.message),
    );
    (
        Row {
            seq,
            chain,
            action: row.action.to_owned(),
            resource: row.resource.to_owned(),
            text,
        },
        hash,
    )
}

fn json_str<'a>(d: &'a busbar_plugin_sdk::json::Value, k: &str) -> Option<&'a str> {
    use busbar_plugin_sdk::json::JsonValueTrait as _;
    d.get(k).and_then(busbar_plugin_sdk::json::Value::as_str)
}

fn verify_row_body(
    body: &str,
    expected_seq: u64,
    expected_prev: Option<&str>,
    expected_meta: Option<(&str, &str, &str)>,
) -> Result<String, String> {
    use busbar_plugin_sdk::json::{self, JsonValueTrait as _};
    let d = json::parse_value(format!("{body}}}").as_bytes()).map_err(|e| format!("body: {e}"))?;
    let u64_of = |k| {
        d.get(k)
            .and_then(json::Value::as_u64)
            .ok_or_else(|| format!("missing {k}"))
    };
    let req_s = |k| json_str(&d, k).ok_or_else(|| format!("missing {k}"));
    let (seq, ts, scheme) = (u64_of("seq")?, u64_of("ts")?, u64_of("scheme")?);
    let (ch, prev, act, res, out, actor, hash) = (
        req_s("chain")?,
        req_s("prev_hash")?,
        req_s("action")?,
        req_s("resource")?,
        req_s("outcome")?,
        req_s("principal")?,
        req_s("hash")?,
    );
    if seq != expected_seq
        || expected_prev.is_some_and(|p| prev != p)
        || expected_meta.is_some_and(|m| (ch, act, res) != m)
        || hash.len() != 64
        || !hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        || row_hash(scheme, prev, seq, ts, [act, res, out, actor])? != hash
    {
        return Err("integrity check failed".into());
    }
    Ok(hash.to_owned())
}

fn parse_stored_row(
    key_bytes: &[u8],
    val_bytes: &[u8],
    expected_prev: &str,
) -> Result<(Row, String), String> {
    let arr = <[u8; 8]>::try_from(key_bytes)
        .map_err(|_| format!("corrupt audit journal key length {}", key_bytes.len()))?;
    let seq = u64::from_be_bytes(arr);
    let err = |why: &str| format!("corrupt audit journal row {seq}: {why}");
    let doc =
        busbar_plugin_sdk::json::parse_value(val_bytes).map_err(|e| err(&format!("JSON: {e}")))?;
    let (Some(ch), Some(act), Some(res), Some(body)) = (
        json_str(&doc, "chain"),
        json_str(&doc, "action"),
        json_str(&doc, "resource"),
        json_str(&doc, "text"),
    ) else {
        return Err(err("missing fields"));
    };
    let hash = verify_row_body(body, seq, Some(expected_prev), Some((ch, act, res)))
        .map_err(|why| err(&why))?;
    Ok((
        Row {
            seq,
            chain: ch.to_owned(),
            action: act.to_owned(),
            resource: res.to_owned(),
            text: body.to_owned(),
        },
        hash,
    ))
}

fn push_row(state: &mut (VecDeque<Row>, u64, String), row: Row, hash: String) {
    if state.0.len() >= ROWS_MAX {
        state.0.pop_front();
    }
    state.1 = row.seq;
    state.2 = hash;
    state.0.push_back(row);
}

/// One staged audit row held under the journal lock for atomic multi-record commit with a key mutation.
pub(crate) struct PreparedAudit<'a> {
    guard: MutexGuard<'a, (VecDeque<Row>, u64, String)>,
    pub(crate) schema: String,
    pub(crate) key: [u8; 8],
    pub(crate) bytes: Vec<u8>,
    pub(crate) has_store: bool,
    row: Row,
    hash: String,
}

impl PreparedAudit<'_> {
    pub(crate) fn commit(mut self) {
        push_row(&mut self.guard, self.row, self.hash);
    }

    pub(crate) fn resync_if_present(
        mut self,
        store: &Arc<crate::store::CoreStore>,
    ) -> Result<bool, String> {
        let Some(existing) =
            crate::store::host_get_sync(store, AUDIT_STORE_INSTANCE, &self.schema, &self.key)?
        else {
            return Ok(false);
        };
        let (prior, prior_hash) = parse_stored_row(&self.key, &existing, &self.guard.2)?;
        push_row(&mut self.guard, prior, prior_hash);
        Ok(true)
    }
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

    /// Prepares an `"applied"` admin audit row under the journal lock for atomic store commit with another mutation.
    pub(crate) fn prepare_audit(
        &self,
        action: &str,
        resource: &str,
        actor: &str,
    ) -> Result<PreparedAudit<'_>, String> {
        self.prepare_audit_row(
            &AdminRow {
                action,
                resource,
                outcome: "applied",
                actor,
                ..AdminRow::default()
            },
            now_ms(),
        )
    }

    fn prepare_audit_row(
        &self,
        spec: &AdminRow<'_>,
        at_ms: u64,
    ) -> Result<PreparedAudit<'_>, String> {
        let guard = self.journal.rows();
        let (row, hash) = build_row(
            self.journal.chain_name(),
            guard.1 + 1,
            &guard.2,
            spec,
            at_ms,
        );
        let schema = format!("{AUDIT_STORE_SCHEMA}.{}", row.chain);
        let (key, bytes) = (row.seq.to_be_bytes(), encode_stored_row(&row)?);
        let has_store = lock(&self.journal.store).is_some();
        Ok(PreparedAudit {
            guard,
            schema,
            key,
            bytes,
            has_store,
            row,
            hash,
        })
    }

    /// Durable-checked [`Ledger::admin_typed`]: create-only CAS append; only advances in-memory state after durable commit.
    pub fn try_admin_typed(&self, row: &AdminRow<'_>) -> Result<(), String> {
        let (at_ms, store) = (now_ms(), lock(&self.journal.store).clone());
        for _ in 0..8 {
            let staged = self.prepare_audit_row(row, at_ms)?;
            if let Some(ref store) = store {
                if !crate::store::host_cas_sync(
                    store,
                    AUDIT_STORE_INSTANCE,
                    &staged.schema,
                    &staged.key,
                    None,
                    &staged.bytes,
                )? {
                    let seq = staged.row.seq;
                    if !staged.resync_if_present(store)? {
                        return Err(format!("audit journal seq {seq} conflicted but is missing"));
                    }
                    continue;
                }
            }
            staged.commit();
            return Ok(());
        }
        Err("audit journal write conflict after retries".to_owned())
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
        let mut prev = rows.0.front().is_some_and(|r| r.seq == 1).then(String::new);
        for row in &rows.0 {
            match verify_row_body(
                &row.text,
                row.seq,
                prev.as_deref(),
                Some((&row.chain, &row.action, &row.resource)),
            ) {
                Ok(hash) => prev = Some(hash),
                Err(why) => {
                    findings.push(format!("audit row {} failed verification: {why}", row.seq));
                    prev = None;
                }
            }
        }
        drop(rows);
        self.verify_chain(&mut findings);
        let listed = findings
            .iter()
            .map(|f| quote(f))
            .collect::<Vec<_>>()
            .join(",");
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
        rows.0
            .iter()
            .filter(|row| row.seq > after && row.admitted(action, resource, chain))
            .take(max)
            .map(|row| {
                (
                    row.seq,
                    format!("a1.{}", row.seq),
                    format!("{}}}", row.text),
                )
            })
            .collect()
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
            held.iter().rev().all(&mut take);
        } else {
            held.iter().all(&mut take);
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
    fn parse_stored_row_fails_closed_on_corrupt_key_json_hash_or_link() {
        let spec = AdminRow {
            action: "key.create",
            resource: "key:1",
            outcome: "applied",
            actor: "admin",
            ..AdminRow::default()
        };
        let (r1, h1) = build_row("admin".into(), 1, GENESIS, &spec, 1_000);
        let (r2, h2) = build_row("admin".into(), 2, &h1, &spec, 2_000);
        let (k1, v1) = (1u64.to_be_bytes(), encode_stored_row(&r1).expect("enc1"));
        let (k2, v2) = (2u64.to_be_bytes(), encode_stored_row(&r2).expect("enc2"));
        let (p1, ph1) = parse_stored_row(&k1, &v1, GENESIS).expect("valid row 1");
        assert_eq!((p1.seq, ph1.as_str()), (1, h1.as_str()));
        let (p2, ph2) = parse_stored_row(&k2, &v2, &ph1).expect("valid row 2");
        assert_eq!((p2.seq, ph2.as_str()), (2, h2.as_str()));

        assert!(
            parse_stored_row(&[1, 2, 3], &v1, GENESIS).is_err(),
            "short key"
        );
        assert!(
            parse_stored_row(&k1, b"{bad-json", GENESIS).is_err(),
            "bad json"
        );
        assert!(
            parse_stored_row(
                &k1,
                br#"{"chain":"admin","action":"a","resource":"r"}"#,
                GENESIS
            )
            .is_err(),
            "missing text"
        );
        assert!(
            parse_stored_row(
                &k1,
                br#"{"chain":"admin","action":"a","resource":"r","text":"{\"seq\":1,\"prev_hash\":\"\",\"hash\":\"abcd\""}"#,
                GENESIS
            )
            .is_err(),
            "short non-64-hex hash"
        );
        assert!(
            parse_stored_row(&k2, &v2, GENESIS).is_err(),
            "broken prev_hash link"
        );
        let tampered = Row {
            text: r1.text.replace("key:1", "key:9"),
            ..r1
        };
        let tv = encode_stored_row(&tampered).expect("enc tampered");
        assert!(
            parse_stored_row(&k1, &tv, GENESIS).is_err(),
            "tampered body hash mismatch"
        );
        let mv = encode_stored_row(&Row {
            seq: 2,
            chain: "admin".into(),
            action: "group.delete".into(),
            resource: "key:1".into(),
            text: r2.text,
        })
        .expect("enc meta");
        assert!(
            parse_stored_row(&k2, &mv, &ph1).is_err(),
            "outer metadata mismatch must fail closed"
        );
        assert!(parse_stored_row(&k2, &v1, GENESIS).is_err(), "seq mismatch");
        // Verify documented Scheme 1 recipe: sha256(prev_hash|seq|ts|action|resource|outcome|principal).
        assert_eq!(
            h1,
            sha256_hex(b"|1|1|key.create|key:1|applied|admin"),
            "scheme 1 hash must match documented recipe"
        );
        // Verify Scheme 2 auto-selection when resource contains '|'.
        let piped = AdminRow {
            resource: "key:a|b",
            ..spec
        };
        let (rp, hp) = build_row("admin".into(), 3, &h2, &piped, 3_000);
        assert!(rp.text.contains(r#""scheme":2"#));
        let vp = encode_stored_row(&rp).expect("enc piped");
        let (_, php) = parse_stored_row(&3u64.to_be_bytes(), &vp, &ph2).expect("valid scheme 2");
        assert_eq!(php, hp);
    }
}
