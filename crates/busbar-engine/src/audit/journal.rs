// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The admin audit chain (rc1's `admin` chain): one row per admin write, accepted or refused, each hashed over the
//! one before it, read by `GET /audit` in rc1's `AuditEntry` and `AuditPageView` shapes. Held in memory for the
//! process's life (the memory store's lifetime), oldest first.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};

use busbar_plugin_sdk::json::{self, JsonContainerTrait as _, JsonValueTrait as _};

use super::{lock, now_ms, quote, Ledger};
use crate::store::{self as st, CoreStore};

/// The most rows held; the oldest goes first.
const ROWS_MAX: usize = 100_000;
/// rc1's list page size, by default and at most.
const LIMIT_DEFAULT: usize = 200;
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
    severity: String,
    kind: String,
    instance: String,
    text: String,
}

#[derive(Default)]
struct AuditFilter {
    actions: Option<Vec<String>>,
    resource: Option<String>,
    chain: Option<String>,
    severity: Option<String>,
    kind: Option<String>,
    instance: Option<String>,
}

impl Row {
    /// Whether the filters admit the row: `action` names its action or its family (`key` admits `key.create`),
    /// plus `resource`, `chain`, `severity`, `kind`, and `instance`.
    fn admitted(&self, f: &AuditFilter) -> bool {
        let family = f.actions.as_ref().is_none_or(|wants| {
            wants.iter().any(|want| {
                self.action == *want
                    || self
                        .action
                        .strip_prefix(want.as_str())
                        .is_some_and(|rest| rest.starts_with('.'))
            })
        });
        family
            && f.resource.as_deref().is_none_or(|want| self.resource == want)
            && f.chain.as_deref().is_none_or(|want| self.chain == want)
            && f.severity.as_deref().is_none_or(|want| self.severity == want)
            && f.kind.as_deref().is_none_or(|want| self.kind == want)
            && f.instance.as_deref().is_none_or(|want| self.instance == want)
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
    write_lock: tokio::sync::Mutex<()>,
    chain: RwLock<String>,
    store: Mutex<Option<Arc<CoreStore>>>,
    dirty_gen: AtomicU64,
    synced_gen: AtomicU64,
    notify: tokio::sync::Notify,
}

fn fold_resync_row(
    state: &mut (VecDeque<Row>, u64, String),
    last_known: u64,
    kb: &[u8],
    vb: &[u8],
) -> Result<(), String> {
    let seq = <[u8; 8]>::try_from(kb)
        .map(u64::from_be_bytes)
        .map_err(|_| format!("corrupt audit journal key length {}", kb.len()))?;
    if seq <= last_known {
        return Ok(());
    }
    let (row, hash) = parse_stored_row(kb, vb, &state.2)?;
    if row.seq <= state.1 {
        return Err(format!("corrupt audit journal: seq {}", row.seq));
    }
    push_row(state, row, hash);
    Ok(())
}

impl Journal {
    impl_one! {
        fn rows(&self) -> MutexGuard<'_, (VecDeque<Row>, u64, String)> { lock(&self.rows) }
        pub(super) fn mark_dirty(&self) { self.dirty_gen.fetch_add(1, Ordering::AcqRel); }
        fn is_dirty(&self) -> bool { self.dirty_gen.load(Ordering::Acquire) != self.synced_gen.load(Ordering::Acquire) }
        fn resync_if_dirty(&self) -> Result<(), String> { if !self.is_dirty() { return Ok(()); } block_on(move || self.resync_if_dirty_async()) }
        pub(super) fn set_chain_name(&self, name: &str) { let mut guard = super::write(&self.chain); guard.clear(); guard.push_str(name); }
    }

    fn apply_resync(&self, added: VecDeque<Row>, gen: u64) -> Result<(), String> {
        let mut guard = self.rows();
        let mut added_any = false;
        for row in added {
            if row.seq <= guard.1 {
                continue;
            }
            let h = verify_row_body(
                &row.text,
                row.seq,
                Some(&guard.2),
                Some((&row.chain, &row.action, &row.resource)),
            )?;
            push_row(&mut guard, row, h);
            added_any = true;
        }
        self.synced_gen.fetch_max(gen, Ordering::Release);
        drop(guard);
        if added_any {
            self.notify.notify_waiters();
        }
        Ok(())
    }

    fn resync_prep(&self) -> Option<(u64, Arc<CoreStore>, String, u64, String)> {
        if !self.is_dirty() {
            return None;
        }
        let gen = self.dirty_gen.load(Ordering::Acquire);
        let Some(store) = lock(&self.store).clone() else {
            self.synced_gen.fetch_max(gen, Ordering::Release);
            return None;
        };
        let schema = format!("{AUDIT_STORE_SCHEMA}.{}", self.chain_name());
        let g = self.rows();
        Some((gen, store, schema, g.1, g.2.clone()))
    }

    async fn resync_if_dirty_async(&self) -> Result<(), String> {
        let Some((gen, store, schema, last, head)) = self.resync_prep() else {
            return Ok(());
        };
        let init = (VecDeque::new(), last, head);
        let fold = |st: &mut _, kb: &[u8], vb: &[u8]| fold_resync_row(st, last, kb, vb);
        let (added, _, _) =
            st::host_scan_fold(&store, AUDIT_STORE_INSTANCE, &schema, init, fold).await?;
        self.apply_resync(added, gen)
    }

    fn chain_name(&self) -> String {
        let guard = super::read(&self.chain);
        if guard.is_empty() {
            "admin".to_owned()
        } else {
            guard.clone()
        }
    }

    pub(super) fn attach_store(&self, store: Arc<CoreStore>) -> Result<(), String> {
        let schema = format!("{AUDIT_STORE_SCHEMA}.{}", self.chain_name());
        let (scanned, scanned_last, scanned_head) = st::host_scan_fold_sync(
            &store,
            AUDIT_STORE_INSTANCE,
            &schema,
            (VecDeque::new(), 0u64, String::new()),
            |state, kb, vb| fold_resync_row(state, 0, kb, vb),
        )?;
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
        drop(rows);
        *lock(&self.store) = Some(store);
        Ok(())
    }
}

fn encode_stored_row(row: &Row) -> Result<Vec<u8>, String> {
    let payload = json::json!({
        "chain": row.chain,
        "action": row.action,
        "resource": row.resource,
        "text": row.text,
    });
    json::to_vec(&payload).map_err(|e| format!("audit journal encode failed: {e}"))
}

fn push_len(b: &mut Vec<u8>, bytes: &[u8]) {
    b.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    b.extend_from_slice(bytes);
}

fn push_opt(b: &mut Vec<u8>, opt: Option<&[u8]>) {
    match opt {
        Some(bytes) => {
            b.push(1);
            push_len(b, bytes);
        }
        None => b.push(0),
    }
}

fn canonical_val(v: &json::Value, out: &mut String) -> Result<(), String> {
    if let Some(obj) = v.as_object() {
        let mut pairs: Vec<_> = obj.iter().collect();
        pairs.sort_by_key(|(k, _)| *k);
        out.push('{');
        for (i, (k, val)) in pairs.into_iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&json::to_string(k).map_err(|e| format!("audit key: {e}"))?);
            out.push(':');
            canonical_val(val, out)?;
        }
        out.push('}');
    } else if let Some(arr) = v.as_array() {
        out.push('[');
        for (i, val) in arr.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            canonical_val(val, out)?;
        }
        out.push(']');
    } else {
        out.push_str(&json::to_string(v).map_err(|e| format!("audit data: {e}"))?);
    }
    Ok(())
}

fn canonical_json(raw: &str) -> Result<String, String> {
    let val = json::parse_value(raw.as_bytes()).map_err(|e| format!("audit data: {e}"))?;
    let mut out = String::new();
    canonical_val(&val, &mut out)?;
    Ok(out)
}

struct SealFields<'a> {
    prev: &'a str,
    seq: u64,
    ts: u64,
    at_ms: u64,
    core: [&'a str; 4],
    opts: [Option<&'a str>; 5],
    sections: &'a [&'a str],
    severity: &'a str,
    message: &'a str,
    data_canon: &'a str,
    s4_opts: [Option<&'a str>; 6],
    unconditional: bool,
}

fn seal_hash(scheme: u64, s: &SealFields<'_>) -> Result<String, String> {
    match scheme {
        1 if s.core[..3].iter().any(|x| x.contains('|')) => Err("scheme 1 pipe in field".into()),
        1 => Ok(sha256_hex(
            format!(
                "{}|{}|{}|{}|{}|{}|{}",
                s.prev, s.seq, s.ts, s.core[0], s.core[1], s.core[2], s.core[3]
            )
            .as_bytes(),
        )),
        2..=4 => {
            let mut b = format!("{}|{}", s.prev, s.seq).into_bytes();
            b.push(match scheme {
                2 => 0,
                3 => 3,
                _ => 4,
            });
            push_len(&mut b, &s.ts.to_be_bytes());
            for f in s.core {
                push_len(&mut b, f.as_bytes());
            }
            if scheme >= 3 {
                for opt in s.opts {
                    push_opt(&mut b, opt.map(str::as_bytes));
                }
                b.extend_from_slice(&(s.sections.len() as u64).to_be_bytes());
                for sec in s.sections {
                    push_len(&mut b, sec.as_bytes());
                }
                push_len(&mut b, s.severity.as_bytes());
                push_len(&mut b, s.message.as_bytes());
                push_len(&mut b, s.data_canon.as_bytes());
            }
            if scheme == 4 {
                b.extend_from_slice(&s.at_ms.to_be_bytes());
                for opt in &s.s4_opts[..4] {
                    push_opt(&mut b, opt.map(str::as_bytes));
                }
                b.push(u8::from(s.unconditional));
                for opt in &s.s4_opts[4..] {
                    push_opt(&mut b, opt.map(str::as_bytes));
                }
            }
            Ok(sha256_hex(&b))
        }
        _ => Err(format!("unsupported scheme {scheme}")),
    }
}

fn build_row(chain: String, seq: u64, prev: &str, row: &AdminRow<'_>, at_ms: u64) -> (Row, String) {
    let opt = |v: Option<&str>| v.map_or_else(|| "null".to_owned(), quote);
    let raw_data = if row.data.is_empty() { "{}" } else { row.data };
    let data = canonical_json(raw_data).unwrap_or_else(|_| "{}".to_owned());
    let (ts, severity) = (at_ms / 1000, row.severity.unwrap_or("info"));
    let seal = SealFields {
        prev,
        seq,
        ts,
        at_ms,
        core: [row.action, row.resource, row.outcome, row.actor],
        opts: [
            None,
            row.request_id,
            row.idempotency_key,
            row.kind,
            row.instance,
        ],
        sections: &[],
        severity,
        message: row.message,
        data_canon: &data,
        s4_opts: [None; 6],
        unconditional: false,
    };
    let hash = seal_hash(4, &seal).unwrap_or_default();
    let mut text = String::with_capacity(512);
    let _ = write!(
        text,
        r#"{{"chain":{},"seq":{seq},"ts":{ts},"at_ms":{at_ms},"action":{},"resource":{},"outcome":{},"principal":{},"prev_hash":"{prev}","scheme":4,"config_generation":null,"sections_changed":[],"request_id":{},"client_request_id":null,"idempotency_key":{},"operation_id":null,"trace_id":null,"kind":{},"instance":{},"severity":{},"message":{},"unconditional":null,"data":{data},"hash":"{hash}""#,
        quote(&chain),
        quote(row.action),
        quote(row.resource),
        quote(row.outcome),
        quote(row.actor),
        opt(row.request_id),
        opt(row.idempotency_key),
        opt(row.kind),
        opt(row.instance),
        quote(severity),
        quote(row.message),
    );
    let row = Row {
        seq,
        chain,
        action: row.action.into(),
        resource: row.resource.into(),
        severity: severity.into(),
        kind: row.kind.unwrap_or("").into(),
        instance: row.instance.unwrap_or("").into(),
        text,
    };
    (row, hash)
}

fn json_str<'a>(d: &'a json::Value, k: &str) -> Option<&'a str> {
    d.get(k).and_then(json::Value::as_str)
}

/// Rejects duplicate keys anywhere in an already-parsed RFC 8259 JSON document.
fn check_no_dup_keys(src: &[u8]) -> Result<(), String> {
    let mut stack: Vec<Option<std::collections::HashSet<String>>> = Vec::new();
    let (mut i, mut expect_key) = (0, false);
    while let Some(&b) = src.get(i) {
        i += 1;
        match b {
            b'{' => {
                stack.push(Some(std::collections::HashSet::new()));
                expect_key = true;
            }
            b'[' => {
                stack.push(None);
                expect_key = false;
            }
            b'}' | b']' => {
                stack.pop();
                expect_key = false;
            }
            b',' => expect_key = matches!(stack.last(), Some(Some(_))),
            b':' => expect_key = false,
            b'"' => {
                let start = i - 1;
                while let Some(&c) = src.get(i) {
                    i += 1;
                    if c == b'\\' {
                        i += 1;
                    } else if c == b'"' {
                        break;
                    }
                }
                if expect_key {
                    let key = json::parse_value(&src[start..i.min(src.len())])
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .ok_or("invalid JSON key")?;
                    if stack
                        .last_mut()
                        .and_then(Option::as_mut)
                        .is_some_and(|s| !s.insert(key))
                    {
                        return Err("duplicate JSON key".into());
                    }
                    expect_key = false;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn verify_row_body(
    body: &str,
    expected_seq: u64,
    expected_prev: Option<&str>,
    expected_meta: Option<(&str, &str, &str)>,
) -> Result<String, String> {
    const KNOWN_FIELDS: &str = "chain seq ts at_ms action resource outcome principal prev_hash scheme config_generation sections_changed request_id client_request_id idempotency_key operation_id trace_id on_behalf_of before_digest after_digest kind instance severity message unconditional data hash";
    let full = format!("{body}}}");
    let d = json::parse_value(full.as_bytes()).map_err(|e| format!("body: {e}"))?;
    check_no_dup_keys(full.as_bytes())?;
    if d.as_object().is_none_or(|o| {
        !o.iter()
            .all(|(k, _)| KNOWN_FIELDS.split(' ').any(|w| w == k))
    }) {
        return Err("unknown audit field".into());
    }
    let u64_of = |k| {
        d.get(k)
            .and_then(json::Value::as_u64)
            .ok_or_else(|| format!("missing {k}"))
    };
    let req_s = |k| json_str(&d, k).ok_or_else(|| format!("missing {k}"));
    let opt_s = |k| match d.get(k) {
        None => Ok(None),
        Some(v) if v.is_null() => Ok(None),
        Some(v) => v.as_str().map(Some).ok_or_else(|| format!("invalid {k}")),
    };
    let scheme = d
        .get("scheme")
        .map_or(Ok(1), |v| v.as_u64().ok_or("invalid scheme"))?;
    let (seq, ts) = (u64_of("seq")?, u64_of("ts")?);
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
    {
        return Err("integrity check failed".into());
    }
    let sections: Vec<&str> = match d.get("sections_changed") {
        None => Vec::new(),
        Some(v) if v.is_null() && scheme < 3 => Vec::new(),
        Some(v) => v
            .as_array()
            .ok_or("invalid sections_changed")?
            .iter()
            .map(|e| e.as_str().ok_or("invalid sections_changed"))
            .collect::<Result<Vec<_>, _>>()?,
    };
    let mut data_canon = String::new();
    match d.get("data") {
        Some(v) => canonical_val(v, &mut data_canon)?,
        None if scheme < 3 => data_canon.push_str("{}"),
        None => return Err("missing data".into()),
    }
    let at_ms = match d.get("at_ms") {
        None if scheme < 4 => ts.saturating_mul(1000),
        Some(v) if v.is_null() && scheme < 4 => ts.saturating_mul(1000),
        Some(v) => v.as_u64().ok_or("invalid at_ms")?,
        None => return Err("missing at_ms".into()),
    };
    let str_or = |k, def| match d.get(k) {
        None if scheme < 3 => Ok(def),
        Some(v) => v.as_str().ok_or_else(|| format!("invalid {k}")),
        None => Err(format!("missing {k}")),
    };
    let unconditional = match d.get("unconditional") {
        None => false,
        Some(v) if v.is_null() => false,
        Some(v) => v.as_bool().ok_or("invalid unconditional")?,
    };
    let seal = SealFields {
        prev,
        seq,
        ts,
        at_ms,
        core: [act, res, out, actor],
        opts: [
            opt_s("config_generation")?,
            opt_s("request_id")?,
            opt_s("idempotency_key")?,
            opt_s("kind")?,
            opt_s("instance")?,
        ],
        sections: &sections,
        severity: str_or("severity", "info")?,
        message: str_or("message", "")?,
        data_canon: &data_canon,
        s4_opts: [
            opt_s("client_request_id")?,
            opt_s("trace_id")?,
            opt_s("operation_id")?,
            opt_s("on_behalf_of")?,
            opt_s("before_digest")?,
            opt_s("after_digest")?,
        ],
        unconditional,
    };
    let legacy_ok = scheme == 1
        && body
            .strip_suffix(&format!(r#","hash":"{hash}""#))
            .is_some_and(|prefix| sha256_hex(prefix.as_bytes()) == hash);
    if !legacy_ok && seal_hash(scheme, &seal)? != hash {
        return Err("hash mismatch".into());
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
    check_no_dup_keys(val_bytes).map_err(|why| err(&why))?;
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
    let full = format!("{body}}}");
    let body_doc = json::parse_value(full.as_bytes()).unwrap_or_default();
    let row = Row {
        seq,
        chain: ch.into(),
        action: act.into(),
        resource: res.into(),
        severity: json_str(&body_doc, "severity").unwrap_or("info").into(),
        kind: json_str(&body_doc, "kind").unwrap_or("").into(),
        instance: json_str(&body_doc, "instance").unwrap_or("").into(),
        text: body.into(),
    };
    Ok((row, hash))
}

fn push_row(state: &mut (VecDeque<Row>, u64, String), row: Row, hash: String) {
    if state.0.len() >= ROWS_MAX {
        state.0.pop_front();
    }
    state.1 = row.seq;
    state.2 = hash;
    state.0.push_back(row);
}

/// One staged audit row for atomic multi-record commit with a key mutation; holds no std mutex across store I/O.
pub(crate) struct PreparedAudit<'a> {
    journal: &'a Journal,
    prev_seq: u64,
    prev_hash: String,
    pub(crate) schema: String,
    pub(crate) key: [u8; 8],
    pub(crate) bytes: Vec<u8>,
    pub(crate) has_store: bool,
    row: Row,
    hash: String,
}

impl PreparedAudit<'_> {
    pub(crate) fn commit(self) {
        let mut guard = self.journal.rows();
        if guard.1 == self.prev_seq && guard.2 == self.prev_hash {
            push_row(&mut guard, self.row, self.hash);
            drop(guard);
            self.journal.notify.notify_waiters();
        } else if self.has_store {
            self.journal.mark_dirty();
        }
    }

    impl_one! {
        pub(crate) fn mark_dirty(self) { self.journal.mark_dirty(); }
        pub(crate) fn resync_if_present(self, store: &Arc<CoreStore>) -> Result<bool, String> { block_on(move || self.resync_if_present_async(store)) }
    }

    fn apply_existing(self, existing: Option<Vec<u8>>) -> Result<bool, String> {
        let Some(existing) = existing else {
            return Ok(false);
        };
        let mut guard = self.journal.rows();
        if guard.1 >= self.row.seq {
            return Ok(true);
        }
        if guard.1 != self.prev_seq || guard.2 != self.prev_hash {
            self.journal.mark_dirty();
            return Ok(true);
        }
        let (prior, prior_hash) = parse_stored_row(&self.key, &existing, &guard.2)?;
        push_row(&mut guard, prior, prior_hash);
        Ok(true)
    }

    async fn resync_if_present_async(self, store: &CoreStore) -> Result<bool, String> {
        let existing = st::host_get(store, AUDIT_STORE_INSTANCE, &self.schema, &self.key).await?;
        self.apply_existing(existing)
    }
}

/// Runs a journal Store round trip to completion from sync code, on a scoped thread with its own runtime (as
/// `store::run_sync` does), so the sync and async paths share one implementation.
fn block_on<T: Send, F: std::future::Future<Output = Result<T, String>>>(
    task: impl FnOnce() -> F + Send,
) -> Result<T, String> {
    let run =
        || busbar_host::rt::current_thread().map_err(|e| format!("store runtime failed: {e}"));
    std::thread::scope(|s| s.spawn(|| run()?.block_on(task())).join())
        .map_err(|_| "store worker panicked".to_owned())?
}

/// Marks the journal dirty when dropped armed (an async append cancelled or failed after its CAS may have landed).
struct DirtyOnDrop<'a>(&'a Journal, bool);

impl Drop for DirtyOnDrop<'_> {
    fn drop(&mut self) {
        if self.1 {
            self.0.mark_dirty();
        }
    }
}

fn validate_audit_data(data: &str) -> Result<(), String> {
    if data.is_empty() {
        return Ok(());
    }
    let raw = data.as_bytes();
    if json::exceeds_max_depth(raw, 127) {
        return Err("audit data nesting exceeds limit".into());
    }
    let v = json::parse_value(raw).map_err(|e| format!("audit data JSON: {e}"))?;
    check_no_dup_keys(raw)?;
    if v.as_object().is_none() {
        return Err("audit data must be a JSON object".into());
    }
    Ok(())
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

fn parse_filter(name: &str, value: &str, filter: &mut AuditFilter) -> bool {
    let bytes = busbar_plugin_sdk::codec::percent_decode_lossy(value.as_bytes(), true);
    let val = String::from_utf8_lossy(&bytes).into_owned();
    match name {
        "action" => {
            let list: Vec<String> = val
                .split(',')
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            if list.is_empty() {
                return false;
            }
            filter.actions = Some(list);
            true
        }
        "resource" => {
            filter.resource = Some(val);
            true
        }
        "chain" => {
            filter.chain = Some(val);
            true
        }
        "severity" => {
            filter.severity = Some(val);
            true
        }
        "kind" => {
            filter.kind = Some(val);
            true
        }
        "instance" => {
            filter.instance = Some(val);
            true
        }
        _ => false,
    }
}

impl Ledger {
    fn admin_row<'a>(
        action: &'a str,
        resource: &'a str,
        outcome: &'a str,
        actor: &'a str,
    ) -> AdminRow<'a> {
        AdminRow {
            action,
            resource,
            outcome,
            actor,
            ..AdminRow::default()
        }
    }

    impl_one! {
        pub fn admin(&self, action: &str, resource: &str, outcome: &str, actor: &str) { self.admin_typed(&Self::admin_row(action, resource, outcome, actor)); }
        fn log_audit_err(action: &str, res: Result<(), String>) { if let Err(why) = res { eprintln!("busbar: audit journal persist failed for action '{action}': {why}"); } }
        pub fn admin_typed(&self, row: &AdminRow<'_>) { Self::log_audit_err(row.action, self.try_admin_typed(row)); }
        pub(crate) fn journal_has_store(&self) -> bool { lock(&self.journal.store).is_some() }
        /// Durable-checked [`Ledger::admin_typed`]: create-only CAS append; only advances in-memory state after durable
        /// commit. It never waits on `write_lock` (a sync caller may block the runtime thread of the task holding it).
        pub fn try_admin_typed(&self, row: &AdminRow<'_>) -> Result<(), String> { block_on(move || self.append(row)) }
    }

    pub async fn admin_async(&self, action: &str, resource: &str, outcome: &str, actor: &str) {
        self.admin_typed_async(&Self::admin_row(action, resource, outcome, actor))
            .await;
    }

    pub fn try_admin(
        &self,
        action: &str,
        resource: &str,
        outcome: &str,
        actor: &str,
    ) -> Result<(), String> {
        self.try_admin_typed(&Self::admin_row(action, resource, outcome, actor))
    }

    pub async fn admin_typed_async(&self, row: &AdminRow<'_>) {
        Self::log_audit_err(row.action, self.try_admin_typed_async(row).await);
    }

    fn begin_write(&self, row: &AdminRow<'_>) -> Result<Option<(u64, Arc<CoreStore>)>, String> {
        validate_audit_data(row.data)?;
        let (at_ms, store) = (now_ms(), lock(&self.journal.store).clone());
        match store {
            Some(store) => Ok(Some((at_ms, store))),
            None => {
                let chain = self.journal.chain_name();
                let mut guard = self.journal.rows();
                let (r, hash) = build_row(chain, guard.1 + 1, &guard.2, row, at_ms);
                push_row(&mut guard, r, hash);
                drop(guard);
                self.journal.notify.notify_waiters();
                Ok(None)
            }
        }
    }

    pub(crate) fn prepare_audit(
        &self,
        action: &str,
        resource: &str,
        actor: &str,
    ) -> Result<PreparedAudit<'_>, String> {
        let spec = Self::admin_row(action, resource, "applied", actor);
        validate_audit_data(spec.data)?;
        self.journal.resync_if_dirty()?;
        self.stage_audit_row(&spec, now_ms(), self.journal_has_store())
    }

    fn stage_audit_row(
        &self,
        spec: &AdminRow<'_>,
        at_ms: u64,
        has_store: bool,
    ) -> Result<PreparedAudit<'_>, String> {
        let chain = self.journal.chain_name();
        let (prev_seq, prev_hash) = {
            let guard = self.journal.rows();
            (guard.1, guard.2.clone())
        };
        let (row, hash) = build_row(chain, prev_seq + 1, &prev_hash, spec, at_ms);
        let schema = format!("{AUDIT_STORE_SCHEMA}.{}", row.chain);
        let (key, bytes) = (row.seq.to_be_bytes(), encode_stored_row(&row)?);
        Ok(PreparedAudit {
            journal: &self.journal,
            prev_seq,
            prev_hash,
            schema,
            key,
            bytes,
            has_store,
            row,
            hash,
        })
    }

    /// Async durable-checked [`Ledger::admin_typed`]: serializes writers on `write_lock`, awaits create-only CAS
    /// commit without holding std mutexes across I/O, and takes `rows` only for the final `push_row`.
    pub async fn try_admin_typed_async(&self, row: &AdminRow<'_>) -> Result<(), String> {
        let _write = self.journal.write_lock.lock().await;
        self.append(row).await
    }

    async fn append(&self, row: &AdminRow<'_>) -> Result<(), String> {
        let Some((at_ms, store)) = self.begin_write(row)? else {
            return Ok(());
        };
        // Dropped mid-CAS (cancelled), the row may be durable yet unpublished: the journal resyncs on next read.
        let mut unsure = DirtyOnDrop(&self.journal, true);
        for _ in 0..8 {
            self.journal.resync_if_dirty_async().await?;
            let s = self.stage_audit_row(row, at_ms, true)?;
            let i = AUDIT_STORE_INSTANCE;
            if st::host_cas(&store, i, &s.schema, &s.key, None, &s.bytes).await? {
                s.commit();
                unsure.1 = false;
                return Ok(());
            }
            let seq = s.row.seq;
            if !s.resync_if_present_async(&store).await? {
                return Err(format!("audit journal seq {seq} conflicted but is missing"));
            }
        }
        Err("audit journal write conflict after retries".to_owned())
    }

    pub fn verify(&self) -> String {
        let mut findings: Vec<String> = self
            .state()
            .amendments
            .verify()
            .map(|b| format!("amendment chain: {b}"))
            .into_iter()
            .collect();
        if let Err(why) = self.journal.resync_if_dirty() {
            findings.push(format!("audit journal resync failed: {why}"));
        }
        let rows = self.journal.rows();
        let mut prev = rows.0.front().is_some_and(|r| r.seq == 1).then(String::new);
        for r in &rows.0 {
            let meta = Some((r.chain.as_str(), r.action.as_str(), r.resource.as_str()));
            match verify_row_body(&r.text, r.seq, prev.as_deref(), meta) {
                Ok(hash) => prev = Some(hash),
                Err(why) => {
                    findings.push(format!("audit row {} failed verification: {why}", r.seq));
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

    pub fn audit_check(&self, after: Option<u64>) -> Result<u64, (&'static str, String)> {
        self.try_drain_plane_rows()
            .map_err(|_| ("store_unavailable", "audit journal resync failed".to_owned()))?;
        self.journal
            .resync_if_dirty()
            .map_err(|_| ("store_unavailable", "audit journal resync failed".to_owned()))?;
        let rows = self.journal.rows();
        if let Some(a) = after {
            if let Some(front) = rows.0.front() {
                if front.seq > a.saturating_add(1) {
                    return Err(("cursor_expired", format!("a1.{}", front.seq.saturating_sub(1))));
                }
            }
            return Ok(a);
        }
        Ok(rows.0.front().map_or(0, |r| r.seq.saturating_sub(1)))
    }

    pub fn audit_from(
        &self,
        query: &str,
        after: u64,
        max: usize,
    ) -> Result<Vec<(u64, String, String)>, (&'static str, String)> {
        let mut f = AuditFilter::default();
        for (k, v) in query.split('&').filter(|p| !p.is_empty()).filter_map(|p| p.split_once('=')) {
            if !matches!(k, "limit" | "cursor") && !parse_filter(k, v, &mut f) {
                return Err(("invalid_query_value", format!("unknown filter `{k}`")));
            }
        }
        self.try_drain_plane_rows()
            .map_err(|_| ("store_unavailable", "audit journal resync failed".to_owned()))?;
        self.journal
            .resync_if_dirty()
            .map_err(|_| ("store_unavailable", "audit journal resync failed".to_owned()))?;
        let rows = self.journal.rows();
        if after > 0 {
            if let Some(front) = rows.0.front() {
                if front.seq > after.saturating_add(1) {
                    return Err(("cursor_expired", format!("a1.{}", front.seq.saturating_sub(1))));
                }
            }
        }
        Ok(rows
            .0
            .iter()
            .filter(|r| r.seq > after && r.admitted(&f))
            .take(max)
            .map(|r| (r.seq, format!("a1.{}", r.seq), format!("{}}}", r.text)))
            .collect())
    }

    pub async fn audit_wait(
        &self,
        query: &str,
        wait_secs: u64,
    ) -> Result<String, (&'static str, &'static str)> {
        let deadline =
            tokio::time::Instant::now() + std::time::Duration::from_secs(wait_secs.min(30));
        loop {
            let notified = self.journal.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let page = self.audit(query)?;
            if !page.contains(r#""items":[]"#) || tokio::time::Instant::now() >= deadline {
                return Ok(page);
            }
            let left = deadline
                .saturating_duration_since(tokio::time::Instant::now())
                .min(std::time::Duration::from_millis(200));
            let _ = tokio::time::timeout(left, notified).await;
        }
    }

    /// `GET /audit`: one page of the admin chain's rows the query admits (`action`: comma-separated
    /// actions or families, `resource`, `chain`, `severity`, `kind`, `instance`), in `order`
    /// (`desc` by default), from its `cursor`, at most its `limit`.
    pub fn audit(&self, query: &str) -> Result<String, (&'static str, &'static str)> {
        let mut f = AuditFilter::default();
        let (mut limit, mut after, mut descending) = (LIMIT_DEFAULT, None, true);
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            if parse_filter(name, value, &mut f) {
                continue;
            }
            match name {
                "order" if value == "desc" => descending = true,
                "order" if value == "asc" => descending = false,
                "order" => {
                    return Err(("invalid_query_value", "invalid `order: expected asc|desc`"))
                }
                "limit" => {
                    limit = value
                        .parse::<usize>()
                        .ok()
                        .filter(|n| (1..=LIMIT_MAX).contains(n))
                        .ok_or(("invalid_query_value", "invalid `limit`"))?;
                }
                "cursor" => {
                    after = Some(
                        audit_position(value)
                            .ok_or(("malformed_cursor", "invalid pagination cursor"))?,
                    );
                }
                "wait" => {
                    let _ = value
                        .parse::<u64>()
                        .ok()
                        .filter(|&w| w <= 30)
                        .ok_or(("invalid_query_value", "wait: expected 0..30 seconds"))?;
                }
                _ => return Err(("invalid_query_value", "unknown query parameter")),
            }
        }
        self.try_drain_plane_rows()
            .map_err(|_| ("store_unavailable", "plane audit drain failed"))?;
        if self.journal.resync_if_dirty().is_err() {
            return Err(("store_unavailable", "audit journal resync failed"));
        }
        let rows = self.journal.rows();
        let held = &rows.0;
        let past =
            |r: &Row| after.is_none_or(|at| if descending { r.seq < at } else { r.seq > at });
        let (mut items, mut count, mut first, mut last, mut scanned, mut more) =
            (String::new(), 0usize, None, None, None, false);
        let mut take = |row: &Row| {
            if !past(row) {
                return true;
            }
            if !row.admitted(&f) {
                scanned = Some(scanned.map_or(row.seq, |s: u64| s.max(row.seq)));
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
            scanned = Some(scanned.map_or(row.seq, |s: u64| s.max(row.seq)));
            count += 1;
            true
        };
        if descending {
            held.iter().rev().all(&mut take);
        } else {
            held.iter().all(&mut take);
        }
        let retained = (held.front().map(|r| r.seq), held.back().map(|r| r.seq));
        drop(rows);
        let text = |seq: Option<u64>| seq.map_or_else(|| "null".into(), |s| format!(r#""{s}""#));
        let next_seq = if descending {
            last.filter(|_| more)
        } else if more {
            last
        } else {
            last.or(scanned).or(after).or(Some(0))
        };
        let next = next_seq.map_or_else(|| "null".into(), |s| format!(r#""a1.{s}""#));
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
            severity: r2.severity,
            kind: r2.kind,
            instance: r2.instance,
            text: r2.text,
        })
        .expect("enc meta");
        assert!(
            parse_stored_row(&k2, &mv, &ph1).is_err(),
            "outer metadata mismatch must fail closed"
        );
        assert!(parse_stored_row(&k2, &v1, GENESIS).is_err(), "seq mismatch");
        let typed = AdminRow {
            data: r#"{"b":2,"a":1}"#,
            message: "minted",
            ..spec
        };
        let (rt, ht) = build_row("admin".into(), 3, &h2, &typed, 3_000);
        assert!(rt.text.contains(r#""scheme":4"#) && rt.text.contains(r#""data":{"a":1,"b":2}"#));
        let vt = encode_stored_row(&rt).expect("enc typed");
        assert_eq!(
            parse_stored_row(&3u64.to_be_bytes(), &vt, &ph2)
                .expect("valid scheme 4")
                .1,
            ht
        );
        // R4-02 / R5-02 / R6-03: tampering data, message, typed fields, unknown keys, or duplicate keys must fail closed.
        for bad_text in [
            rt.text.replace(r#""a":1"#, r#""a":9"#),
            rt.text
                .replace(r#""message":"minted""#, r#""message":"forged""#),
            rt.text
                .replace(r#""sections_changed":[]"#, r#""sections_changed":[123]"#),
            rt.text.replace(
                r#""sections_changed":[]"#,
                r#""sections_changed":[123],"sections_changed":[]"#,
            ),
            rt.text.replace(
                r#""sections_changed":[]"#,
                r#""\u0073ections_changed":[123],"sections_changed":[]"#,
            ),
            rt.text
                .replace(r#""data":{"a":1,"b":2}"#, r#""data":{"a":9,"a":1,"b":2}"#),
            rt.text
                .replace(r#""request_id":null"#, r#""request_id":123"#),
            rt.text
                .replace(r#""unconditional":null"#, r#""unconditional":"yes""#),
            rt.text.replace(
                r#""data":{"a":1,"b":2}"#,
                r#""data":{"a":1,"b":2},"evil":1"#,
            ),
        ] {
            let bv = encode_stored_row(&Row {
                text: bad_text,
                ..Row {
                    seq: rt.seq,
                    chain: rt.chain.clone(),
                    action: rt.action.clone(),
                    resource: rt.resource.clone(),
                    severity: rt.severity.clone(),
                    kind: rt.kind.clone(),
                    instance: rt.instance.clone(),
                    text: String::new(),
                }
            })
            .expect("enc bad");
            assert!(
                parse_stored_row(&3u64.to_be_bytes(), &bv, &ph2).is_err(),
                "tampered data/message/dup-key must fail closed"
            );
        }
        // R6-02: try_admin_typed rejects non-object JSON data, while pre-upgrade non-object data still verifies on replay.
        let ledger = Ledger::new(Vec::new(), Vec::new());
        assert!(ledger
            .try_admin_typed(&AdminRow {
                data: "[1,2]",
                ..spec
            })
            .is_err());
        let (arr_row, arr_hash) = build_row(
            "admin".into(),
            3,
            &h2,
            &AdminRow {
                data: "[1,2]",
                ..spec
            },
            3_000,
        );
        let arr_v = encode_stored_row(&arr_row).expect("enc arr");
        assert_eq!(
            parse_stored_row(&3u64.to_be_bytes(), &arr_v, &ph2)
                .expect("pre-upgrade non-object data replays")
                .1,
            arr_hash
        );
        // R6-03: duplicate key in outer stored envelope must also fail closed.
        let dup_outer = String::from_utf8(vt.clone()).expect("utf8").replacen(
            r#""action":"#,
            r#""action":"forged","action":"#,
            1,
        );
        assert!(parse_stored_row(&3u64.to_be_bytes(), dup_outer.as_bytes(), &ph2).is_err());
        // R7-01: depth-128 data (129 with row envelope) is rejected on write; depth-127 succeeds and replays.
        let deep = |n: usize| format!(r#"{{"a":{}{}}}"#, "[".repeat(n), "]".repeat(n));
        assert!(ledger
            .try_admin_typed(&AdminRow {
                data: &deep(127),
                ..spec
            })
            .is_err());
        let ok_data = deep(126);
        assert!(ledger
            .try_admin_typed(&AdminRow {
                data: &ok_data,
                ..spec
            })
            .is_ok());
        let (d_row, d_hash) = build_row(
            "admin".into(),
            3,
            &h2,
            &AdminRow {
                data: &ok_data,
                ..spec
            },
            3_000,
        );
        let d_v = encode_stored_row(&d_row).expect("enc deep");
        assert_eq!(
            parse_stored_row(&3u64.to_be_bytes(), &d_v, &ph2)
                .expect("depth-127 data replays cleanly")
                .1,
            d_hash
        );
        // R4-01: legacy Round-3 scheme-1 JSON-prefix row must replay cleanly, and fail closed if tampered.
        let legacy_pre = r#"{"chain":"admin","seq":1,"ts":1,"at_ms":1000,"action":"key.create","resource":"key:1","outcome":"applied","principal":"admin","prev_hash":"","scheme":1,"config_generation":null,"sections_changed":[],"request_id":null,"client_request_id":null,"idempotency_key":null,"operation_id":null,"trace_id":null,"kind":null,"instance":null,"severity":"info","message":"","unconditional":null,"data":{}"#;
        let legacy_hash = sha256_hex(legacy_pre.as_bytes());
        let legacy_row = Row {
            seq: 1,
            chain: "admin".into(),
            action: "key.create".into(),
            resource: "key:1".into(),
            severity: "info".into(),
            kind: String::new(),
            instance: String::new(),
            text: format!(r#"{legacy_pre},"hash":"{legacy_hash}""#),
        };
        let lv = encode_stored_row(&legacy_row).expect("enc legacy");
        assert_eq!(
            parse_stored_row(&k1, &lv, GENESIS)
                .expect("legacy r3 row")
                .1,
            legacy_hash
        );
        let bad_lv = encode_stored_row(&Row {
            text: legacy_row.text.replace(r#""data":{}"#, r#""data":{"x":1}"#),
            ..legacy_row
        })
        .expect("enc bad legacy");
        assert!(parse_stored_row(&k1, &bad_lv, GENESIS).is_err());
        // Documented Scheme 1 pipe-delimited row also verifies.
        let s1_hash = sha256_hex(b"|1|1|key.create|key:1|applied|admin");
        let s1_v = encode_stored_row(&Row {
            seq: 1,
            chain: "admin".into(),
            action: "key.create".into(),
            resource: "key:1".into(),
            severity: "info".into(),
            kind: String::new(),
            instance: String::new(),
            text: format!(r#"{legacy_pre},"hash":"{s1_hash}""#),
        })
        .expect("enc s1");
        assert_eq!(
            parse_stored_row(&k1, &s1_v, GENESIS)
                .expect("scheme 1 row")
                .1,
            s1_hash
        );
    }

    #[test]
    fn audit_and_audit_from_percent_decode_filter_values() {
        let ledger = Ledger::default();
        ledger.admin("key.create", "key:1", "applied", "admin");
        ledger.admin("key.delete", "key:2", "applied", "admin");

        let page = ledger
            .audit("resource=key%3A1")
            .expect("percent-encoded resource query");
        assert!(page.contains(r#""resource":"key:1""#), "{page}");
        assert!(!page.contains(r#""resource":"key:2""#), "{page}");

        let streamed = ledger
            .audit_from("resource=key%3A1", 0, 10)
            .expect("audit_from");
        assert_eq!(streamed.len(), 1);
        assert!(streamed[0].2.contains(r#""resource":"key:1""#));

        let by_action = ledger
            .audit("action=key%2Ecreate&chain=adm%69n")
            .expect("encoded action and chain");
        assert!(by_action.contains(r#""resource":"key:1""#), "{by_action}");
        assert!(!by_action.contains(r#""resource":"key:2""#), "{by_action}");

        let stream_action = ledger
            .audit_from("action=key%2Ecreate&chain=adm%69n", 0, 10)
            .expect("audit_from");
        assert_eq!(stream_action.len(), 1);

        let wrong_chain = ledger
            .audit("action=key%2Ecreate&chain=other%2Dchain")
            .expect("wrong chain");
        assert!(wrong_chain.contains(r#""items":[]"#), "{wrong_chain}");
        assert!(ledger
            .audit_from("action=key%2Ecreate&chain=other%2Dchain", 0, 10)
            .expect("audit_from")
            .is_empty());

        let missing = ledger.audit("resource=key%3A999").expect("empty");
        assert!(missing.contains(r#""items":[]"#), "{missing}");
        assert!(ledger
            .audit_from("resource=key%3A999", 0, 10)
            .expect("audit_from")
            .is_empty());
    }

    #[test]
    fn try_admin_typed_async_releases_rows_lock_during_io_and_recovers_cas_conflict() {
        let (store, held) = crate::journal::fixture::store("journal-async-cas");
        let ledger = Arc::new(Ledger::new(Vec::new(), Vec::new()));
        ledger
            .attach_journal_store(Arc::clone(&store))
            .expect("attach");
        let (arrived, go) = lock(&held).hold();
        let l2 = Arc::clone(&ledger);
        let t = std::thread::spawn(move || {
            crate::journal::fixture::run(l2.try_admin_typed_async(&AdminRow {
                action: "egress.insecure_transport_refused",
                resource: "provider:alpha",
                outcome: "rejected",
                actor: "kernel",
                ..AdminRow::default()
            }))
        });
        arrived.recv().expect("commit reached store");
        assert!(
            ledger.journal.rows.try_lock().is_ok(),
            "journal.rows mutex must not be held across store I/O"
        );
        assert!(
            ledger.audit_from("", 0, 10).expect("audit_from").is_empty(),
            "uncommitted row must not be exposed before CAS commit completes"
        );
        go.send(()).expect("release commit");
        t.join().expect("join").expect("row 1 committed");
        assert_eq!(ledger.audit_from("", 0, 10).expect("audit_from").len(), 1);

        // Simulate a peer node committing seq 2 directly to the shared Store so our local journal hits CAS conflict.
        let prev_hash = ledger.journal.rows().2.clone();
        let (peer_row, _) = build_row(
            "admin".into(),
            2,
            &prev_hash,
            &AdminRow {
                action: "key.create",
                resource: "key:peer",
                outcome: "applied",
                actor: "peer",
                ..AdminRow::default()
            },
            now_ms(),
        );
        let peer_bytes = encode_stored_row(&peer_row).expect("encode peer row");
        assert!(crate::journal::fixture::run(st::host_cas(
            &store,
            AUDIT_STORE_INSTANCE,
            "journal.v1.admin",
            &2u64.to_be_bytes(),
            None,
            &peer_bytes,
        ))
        .expect("peer cas"));

        crate::journal::fixture::run(ledger.try_admin_typed_async(&AdminRow {
            action: "egress.insecure_transport_refused",
            resource: "provider:beta",
            outcome: "rejected",
            actor: "kernel",
            ..AdminRow::default()
        }))
        .expect("async retry after peer conflict succeeds at seq 3");
        let rows = ledger.audit_from("", 0, 10).expect("audit_from");
        assert_eq!(rows.len(), 3);
        assert!(ledger.verify().contains(r#""ok":true"#));
    }

    #[test]
    fn audit_filters_comma_actions_severity_kind_instance_and_asc_cursor_and_200_default() {
        let ledger = Ledger::default();
        ledger.admin_typed(&AdminRow {
            action: "plane.a",
            resource: "r:1",
            outcome: "applied",
            actor: "k1",
            kind: Some("plane"),
            instance: Some("llm"),
            severity: Some("warn"),
            ..AdminRow::default()
        });
        ledger.admin_typed(&AdminRow {
            action: "group.create",
            resource: "r:2",
            outcome: "applied",
            actor: "k2",
            kind: Some("admin"),
            instance: Some("admin"),
            severity: Some("info"),
            ..AdminRow::default()
        });
        let multi = ledger
            .audit("action=plane.a,group.create")
            .expect("comma action");
        assert!(multi.contains("r:1") && multi.contains("r:2"), "{multi}");

        let filtered = ledger
            .audit("severity=warn&kind=plane&instance=llm")
            .expect("severity+kind+instance");
        assert!(filtered.contains("r:1") && !filtered.contains("r:2"), "{filtered}");

        let asc = ledger.audit("order=asc").expect("asc");
        assert!(
            asc.contains(r#""next_cursor":"a1.2""#),
            "ascending caught-up page must retain next_cursor: {asc}"
        );
        let asc_empty = ledger.audit("order=asc&cursor=a1.2").expect("asc empty");
        assert!(
            asc_empty.contains(r#""next_cursor":"a1.2""#),
            "ascending empty page must retain next_cursor: {asc_empty}"
        );

        let bulk = Ledger::default();
        for i in 0..205 {
            bulk.admin("key.create", &format!("k:{i}"), "applied", "op");
        }
        let page = bulk.audit("").expect("default 200");
        assert_eq!(
            page.matches(r#""action":"key.create""#).count(),
            200,
            "default /audit limit must be 200"
        );
    }
}
