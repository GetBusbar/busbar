// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The admin audit chain (rc1's `admin` chain): one row per admin write, accepted or refused, each hashed over the
//! one before it, read by `GET /audit` in rc1's `AuditEntry` and `AuditPageView` shapes. Held in memory for the
//! process's life (the memory store's lifetime), oldest first.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::sync::{Mutex, MutexGuard};

use super::{lock, now_ms, quote, Ledger};

/// The most rows held; the oldest goes first.
const ROWS_MAX: usize = 100_000;
/// rc1's list page size, by default and at most.
const LIMIT_DEFAULT: usize = 100;
const LIMIT_MAX: usize = 1000;
/// The hash the first row chains from.
const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// One row: its position, and its `AuditEntry` text without the closing brace (the hash names the text).
#[derive(Debug)]
struct Row {
    seq: u64,
    action: String,
    resource: String,
    text: String,
}

impl Row {
    /// Whether the filters admit the row: `action` names its action or its family (`key` admits `key.create`),
    /// `resource` names its resource.
    fn admitted(&self, action: Option<&str>, resource: Option<&str>) -> bool {
        let family = action.is_none_or(|want| {
            self.action == want
                || self
                    .action
                    .strip_prefix(want)
                    .is_some_and(|rest| rest.starts_with('.'))
        });
        family && resource.is_none_or(|want| self.resource == want)
    }
}

/// The position an audit stream's `Last-Event-ID` (or an `/audit` cursor) names: the row it follows.
pub fn audit_position(id: &str) -> Option<u64> {
    id.strip_prefix("a1.")?.parse().ok()
}

/// The rows, and the hash of the newest.
#[derive(Debug, Default)]
pub(super) struct Journal {
    rows: Mutex<(VecDeque<Row>, u64, String)>,
}

impl Journal {
    fn rows(&self) -> MutexGuard<'_, (VecDeque<Row>, u64, String)> {
        lock(&self.rows)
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

    /// [`Ledger::admin`] with a typed row's request context and members: its `idempotency_key`, its `kind` and
    /// `instance` (`core`, `trust`), and its `data` (one JSON object's text; empty: `{}`).
    pub fn admin_typed(&self, row: &AdminRow<'_>) {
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
        *last += 1;
        let prev = if head.is_empty() {
            GENESIS
        } else {
            head.as_str()
        };
        let mut text = String::with_capacity(512);
        let _ = write!(
            text,
            r#"{{"chain":"admin","seq":{last},"ts":{},"at_ms":{at_ms},"action":{},"resource":{},"outcome":{},"principal":{},"prev_hash":"{prev}","scheme":1,"config_generation":null,"sections_changed":[],"request_id":{},"client_request_id":null,"idempotency_key":{},"operation_id":null,"trace_id":null,"kind":{},"instance":{},"severity":{},"message":{},"unconditional":null,"data":{data}"#,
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
        if held.len() >= ROWS_MAX {
            held.pop_front();
        }
        held.push_back(Row {
            seq: *last,
            action: action.to_owned(),
            resource: resource.to_owned(),
            text,
        });
        *head = hash;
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
        let (mut action, mut resource) = (None, None);
        for pair in query.split('&') {
            match pair.split_once('=') {
                Some(("action", value)) => action = Some(value),
                Some(("resource", value)) => resource = Some(value),
                _ => {}
            }
        }
        let rows = self.journal.rows();
        let admitted = rows
            .0
            .iter()
            .filter(|row| row.seq > after && row.admitted(action, resource));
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
    /// `key` admits `key.create`; `resource`), in `order` (`desc` by default), from its `cursor`, at most its
    /// `limit`. `Err`: the query is refused (rc1's reason, its message).
    pub fn audit(&self, query: &str) -> Result<String, (&'static str, &'static str)> {
        let (mut action, mut resource) = (None, None);
        let (mut limit, mut after, mut descending) = (LIMIT_DEFAULT, None, true);
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            match name {
                "action" => action = Some(value),
                "resource" => resource = Some(value),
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
        let admits = |row: &Row| row.admitted(action, resource);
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
