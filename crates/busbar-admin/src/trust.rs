// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The operator's trust verbs (rc1's `GET /trust`, `POST /trust/approve|revoke` and `member_approve`): the trust
//! keys of every linked plane's book (`<instance>/<counterparty>[/<item>]`), and the operator's decision about one,
//! made against the digest the operator reviewed. Deciding is core's and only core's: the trust book is never a
//! plane's to write.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Mutex;

use busbar_engine::audit::{instance_of, AdminRow};
use busbar_engine::trust::{KeyRow, Reviewed, Ruling, Undecided};
use busbar_engine::{Node, Serving};
use busbar_host::carriers::Request;
use busbar_host::kinds::method_and_target;
use busbar_plugin_sdk::codec;
use busbar_plugin_sdk::records::Records;
use busbar_plugin_sdk::yaml::{self, prelude::*};

use crate::{header, quote, Answer};

/// The field a trust ruling's answer states whether it was applied (`applied`, `not_applied`).
const EFFECT: &str = "x-busbar-trust-effect";
/// The field of an answer replayed for a repeated `Idempotency-Key`.
const REPLAYED: &str = "idempotent-replayed";
/// How long an applied ruling's answer is replayed for its `Idempotency-Key` (rc1's `IDEMPOTENCY_TTL_SECS`).
const REPLAY_SECS: u64 = 600;
/// rc1's list page sizes (`LIST_LIMIT_DEFAULT`, `LIST_LIMIT_MAX`) and the longest cursor a URL carries.
const LIMIT_DEFAULT: usize = 200;
const LIMIT_MAX: usize = 1000;
const URL_CURSOR_MAX: usize = 2048;
/// The longest cursor the `X-Busbar-Cursor` header carries (rc1's `HEADER_CURSOR_MAX`).
const HEADER_CURSOR_MAX: usize = 11 * 1024 + 512;
/// The operation a `GET /trust` cursor is bound to.
const LIST_OP: &str = "trust";

/// One applied ruling's answer, replayed for its `Idempotency-Key`: when, the bytes the key bound, the answer.
#[derive(Clone)]
pub(crate) struct Held {
    pub(crate) at: u64,
    pub(crate) digest: [u8; 32],
    pub(crate) status: u16,
    body: String,
    fields: Vec<(&'static str, String)>,
}

impl Held {
    fn stub(at: u64, digest: [u8; 32], status: u16) -> Self {
        Self {
            at,
            digest,
            status,
            body: String::new(),
            fields: Vec::new(),
        }
    }

    pub(crate) fn pending(at: u64, digest: [u8; 32]) -> Self {
        Self::stub(at, digest, 0)
    }

    /// Sentinel status for an indeterminate/5xx write whose outcome cannot be proven applied or rolled back.
    pub(crate) fn indeterminate(at: u64, digest: [u8; 32]) -> Self {
        Self::stub(at, digest, 1)
    }

    pub(crate) fn from_answer(at: u64, digest: [u8; 32], answer: &Answer) -> Self {
        Self {
            at,
            digest,
            status: answer.status,
            body: answer.body.to_string(),
            fields: answer.fields.clone(),
        }
    }

    pub(crate) fn replay(&self) -> Answer {
        let mut answer = Answer::new(self.status, self.body.clone());
        answer.fields.clone_from(&self.fields);
        answer.with(REPLAYED, "true")
    }
}

/// The replay window: by (principal, `<verb>:<Idempotency-Key>`). Held across a decision, so one key decides once.
static REPLAYS: Mutex<BTreeMap<(String, String), Held>> = Mutex::new(BTreeMap::new());

/// `GET /operations/{key}` (`OperationView`): the caller's own idempotent operation under `key`, read from the replay
/// windows; a `principal` naming another is refused `403 foreign_principal`, for a known key and an unknown alike.
pub(crate) fn operation(actor: &str, route: &str, query: &str) -> Option<Answer> {
    let key = route.strip_prefix("/operations/")?;
    if crate::query_param(query, "principal").is_some_and(|p| p != actor) {
        let msg = "GET /operations/{key} refused: `principal` names another principal";
        return Some(Answer::refuse(403, "foreign_principal", msg));
    }
    let tail = format!(":{key}");
    let found = [&REPLAYS, &*crate::keys::KEY_REPLAYS].into_iter().find_map(|table| {
        let held = crate::lock_of(table);
        let (_, h) = held.iter().find(|((a, s), _)| a == actor && s.ends_with(&tail))?;
        let state = ["in_flight", "rejected"].get(usize::from(h.status)).unwrap_or(&"applied");
        let done = (h.status > 1).then(|| (h.status.to_string(), h.at.to_string()));
        let (status, at) = done.unwrap_or_else(|| ("null".into(), "null".into()));
        let resp = ["null", h.body.as_str()][usize::from(h.status > 1 && !h.body.is_empty())];
        let (k, a, d, got) = (quote(key), quote(actor), crate::hex(&h.digest), h.at);
        Some(format!(
            r#"{{"idempotency_key":{k},"principal":{a},"operation_id":"op_{d}","state":"{state}","status":{status},"request_sha256":"{d}","received_at":{got},"completed_at":{at},"config_generation":null,"audit_seq":null,"response":{resp},"result":null}}"#
        ))
    });
    let missing = || Answer::unknown(format!("operation `{key}` not found"));
    Some(found.map_or_else(missing, |body| Answer::new(200, body)))
}

/// The answer to `method` on `route` (with `request`) when it is a trust verb, decided for the admin principal
/// `actor` (`full`: of full admin scope; a read-only caller is refused every decision).
pub(crate) async fn route(
    node: &Node,
    (actor, full): (&str, bool),
    method: &str,
    route: &str,
    request: &Request,
) -> Option<Answer> {
    let servings = node.servings();
    let head = Records::new(&request.head);
    let body = request.body.as_slice();
    let (verb, ruling) = match (method, route) {
        ("GET" | "HEAD", "/trust") => {
            let (_, target) = method_and_target(head);
            let query = target.split_once('?').map_or("", |(_, query)| query);
            return Some(list(&servings, query, header(head, "x-busbar-cursor")));
        }
        ("POST", "/trust/approve") => ("trust_approve", Some(Ruling::Approve)),
        ("POST", "/trust/revoke") => ("trust_revoke", Some(Ruling::Revoke)),
        ("POST", _) if member_of(&servings, route).is_some() => ("member_approve", None),
        _ => return None,
    };
    if !full {
        return Some(Answer::new(403, ""));
    }
    // A path-addressed verb's key binds its target too: the same key and body for another member is another request.
    let mut bound = Vec::with_capacity(route.len() + 1 + body.len());
    if ruling.is_none() {
        bound.extend_from_slice(route.as_bytes());
        bound.push(0);
    }
    bound.extend_from_slice(body);
    let by = By::of(node, actor, request);
    let decision = async {
        match ruling {
            Some(ruling) => decide(&by, &servings, ruling, body).await,
            None => approve(&by, &servings, route, body).await,
        }
    };
    Some(replayable(&by, verb, &bound, decision, replayed).await)
}

pub(crate) struct IdempCfg<'a> {
    pub(crate) table: &'a Mutex<BTreeMap<(String, String), Held>>,
    pub(crate) schema: &'a str,
    pub(crate) replay_secs: u64,
    pub(crate) replayed_msg: &'a str,
}

/// Shared async durable idempotency gate (used by both trust rulings and key mint/rotate).
/// Never holds `cfg.table` across Store I/O; coordinates concurrent in-flight keys per `(actor, key)`.
pub(crate) async fn idemp_guard(
    store: Option<&std::sync::Arc<busbar_engine::store::CoreStore>>,
    cfg: IdempCfg<'_>,
    (slot, skey, digest): ((String, String), [u8; 32], [u8; 32]),
    run: impl std::future::Future<Output = (Answer, bool, bool)>,
) -> (Answer, Option<Held>) {
    const INST: &str = "busbar.idemp";
    const MISMATCH: &str = "this Idempotency-Key was already used with a different request body";
    const IN_FLIGHT: &str = "a request with this Idempotency-Key is already in flight";
    const INDET: &str = "previous attempt with this Idempotency-Key had an indeterminate outcome; inspect state before retrying with a new key";
    use busbar_engine::store::{host_cas, host_del_if, host_get};
    let not_applied = |answer: Answer| answer.with(EFFECT, "not_applied");
    let (dh, now) = (crate::hex(&digest), crate::now_secs());
    let (in_val, done_val, indet_val) = (
        format!("in_flight|{dh}").into_bytes(),
        format!("applied|{dh}").into_bytes(),
        format!("not_applied|{dh}").into_bytes(),
    );
    let conflict = |code, msg| (not_applied(Answer::conflict(code, msg)), None);
    let mismatch = || conflict("idempotency_mismatch", MISMATCH);
    let in_flight = || conflict("idempotency_in_flight", IN_FLIGHT);
    let indet = || conflict("outcome_not_applied", INDET);
    type Slot = (String, String);
    struct IdempGuard<'a>(&'a Mutex<BTreeMap<Slot, Held>>, Slot, [u8; 32], u8);
    impl Drop for IdempGuard<'_> {
        fn drop(&mut self) {
            if self.3 == 2 {
                return;
            }
            let mut held = crate::lock_of(self.0);
            if self.3 == 0 {
                held.remove(&self.1);
            } else {
                let row = Held::indeterminate(crate::now_secs(), self.2);
                held.insert(self.1.clone(), row);
            }
        }
    }
    {
        let mut held = crate::lock_of(cfg.table);
        held.retain(|_, h| h.status == 0 || now.saturating_sub(h.at) < cfg.replay_secs);
        if let Some(first) = held.get(&slot) {
            return match first.status {
                _ if first.digest != digest => mismatch(),
                0 => in_flight(),
                1 => indet(),
                _ => (first.replay(), Some(first.clone())),
            };
        }
        held.insert(slot.clone(), Held::pending(now, digest));
    }
    let mut guard = IdempGuard(cfg.table, slot.clone(), digest, 0);
    if let Some(s) = store {
        let unavail = |m: &str| {
            let answer = Answer::refuse(503, "store_unavailable", m);
            (not_applied(answer), None)
        };
        match host_get(s, INST, cfg.schema, &skey).await {
            Ok(Some(prev)) => {
                let txt = String::from_utf8_lossy(&prev);
                let (state, hx) = txt.split_once('|').unwrap_or(("", ""));
                return match state {
                    _ if hx != dh => mismatch(),
                    "applied" => (
                        Answer::conflict("idempotency_replayed", cfg.replayed_msg)
                            .with(EFFECT, "applied"),
                        None,
                    ),
                    "not_applied" => indet(),
                    _ => in_flight(),
                };
            }
            Ok(None) => match host_cas(s, INST, cfg.schema, &skey, None, &in_val).await {
                Ok(true) => {}
                Ok(false) => return in_flight(),
                Err(_) => return unavail("cannot claim Idempotency-Key in store"),
            },
            Err(_) => return unavail("cannot check Idempotency-Key in store"),
        }
    }
    guard.3 = 1;
    let (answer, applied, is_indet) = run.await;
    let store_failed = if let Some(s) = store {
        let res = if applied {
            host_cas(s, INST, cfg.schema, &skey, Some(&in_val), &done_val).await
        } else if is_indet {
            host_cas(s, INST, cfg.schema, &skey, Some(&in_val), &indet_val).await
        } else {
            host_del_if(s, INST, cfg.schema, &skey, &in_val).await
        };
        if let Err(ref why) = res {
            eprintln!("busbar: warning: failed to finalize Idempotency-Key in store: {why}");
        }
        res.is_err()
    } else {
        false
    };
    {
        let mut held = crate::lock_of(cfg.table);
        if applied {
            held.insert(slot, Held::from_answer(crate::now_secs(), digest, &answer));
        } else if is_indet || store_failed {
            held.insert(slot, Held::indeterminate(crate::now_secs(), digest));
        } else {
            held.remove(&slot);
        }
    }
    guard.3 = 2;
    (answer, None)
}

/// rc1's `replayable`: with no `Idempotency-Key` the ruling runs; a key seen within the window with the same bytes
/// answers what the first ruling answered (`idempotent-replayed: true`), with other bytes `idempotency_mismatch`,
/// and while the first is still deciding `idempotency_in_flight`. Only an applied ruling's answer is kept.
pub(crate) async fn replayable(
    by: &By<'_>,
    verb: &str,
    bound: &[u8],
    decide: impl std::future::Future<Output = (Answer, bool)>,
    replayed: fn(&By<'_>, &str, &Held),
) -> Answer {
    let Some(key) = by.operation else {
        return decide.await.0;
    };
    let valid = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-');
    if key.len() > 128 || !key.bytes().all(valid) {
        return Answer::bad(
            "malformed_body",
            "Idempotency-Key must be 1 to 128 of A-Z a-z 0-9 . _ : -",
        )
        .with(EFFECT, "not_applied");
    }
    let digest = busbar_crypto::sha256(bound);
    let slot = (by.actor.to_owned(), format!("{verb}:{key}"));
    let skey = busbar_crypto::sha256(format!("{}\0{verb}\0{key}", by.actor).as_bytes());
    let (answer, first) = idemp_guard(
        by.node.store(),
        IdempCfg {
            table: &REPLAYS,
            schema: "trust.v1",
            replay_secs: REPLAY_SECS,
            replayed_msg: "this Idempotency-Key was already applied",
        },
        (slot, skey, digest),
        async move {
            let (ans, applied) = decide.await;
            let indet = !applied && ans.status >= 500;
            (ans, applied, indet)
        },
    )
    .await;
    if let Some(first) = first {
        replayed(by, verb, &first);
    }
    answer
}

/// Who decides: the node whose ledger keeps the rows, the admin principal, and the request's `Idempotency-Key`.
pub(crate) struct By<'a> {
    pub(crate) node: &'a Node,
    pub(crate) actor: &'a str,
    pub(crate) operation: Option<&'a str>,
}

impl<'a> By<'a> {
    /// `actor` deciding on `node` under `request`'s `Idempotency-Key` (an empty one is none).
    pub(crate) fn of(node: &'a Node, actor: &'a str, request: &'a Request) -> Self {
        let operation = header(Records::new(&request.head), "idempotency-key");
        let operation = operation.filter(|key| !key.is_empty());
        Self {
            node,
            actor,
            operation,
        }
    }
}

/// What a decision was asked about, for its audit row (rc1's `DecisionAttempt`): the key, its instance, counterparty
/// and item as resolved (empty while unresolved), and the digest the operator reviewed (`None`: never sighted).
struct Asked<'a> {
    key: &'a str,
    instance: &'a str,
    counterparty: &'a str,
    item: Option<&'a str>,
    reviewed: Reviewed<'a>,
}

/// `text` as a JSON string, or null.
fn opt(text: Option<&str>) -> String {
    text.map_or_else(|| "null".to_owned(), quote)
}

/// The action and path a decision is audited under (a member approval is the book's approve decision).
fn audited_as(approve: bool) -> (&'static str, &'static str) {
    if approve {
        ("trust_approve", "/api/v1/admin/trust/approve")
    } else {
        ("trust_revoke", "/api/v1/admin/trust/revoke")
    }
}

/// One typed trust row (rc1's `trust_audit_row`: kind `core`, instance `trust`, the request's `Idempotency-Key`).
fn trust_row(by: &By<'_>, approve: bool, outcome: &str, data: &str) {
    let (action, resource) = audited_as(approve);
    by.node.ledger().admin_typed(&AdminRow {
        action,
        resource,
        outcome,
        actor: by.actor,
        idempotency_key: by.operation,
        kind: Some("core"),
        instance: Some("trust"),
        data,
        ..AdminRow::default()
    });
}

/// rc1's `trust_replay_audit`: a replayed answer writes its own typed row (`replayed: true`), the outcome read from the
/// kept answer's status, the key from its body.
fn replayed(by: &By<'_>, verb: &str, first: &Held) {
    let outcome = match first.status {
        200..=299 => "applied",
        503 => "degraded",
        _ => "rejected",
    };
    let kept = crate::object(first.body.as_bytes());
    let key = kept
        .as_ref()
        .and_then(|body| body.get("key"))
        .and_then(Value::as_str);
    let approve = verb != "trust_revoke";
    let data = format!(
        r#"{{"key":{},"ruling":"{}","decided_by":{{"kind":"principal","id":{}}},"decided_at":null,"replayed":true}}"#,
        opt(key),
        audited_as(approve).0,
        quote(by.actor),
    );
    trust_row(by, approve, outcome, &data);
}

/// The typed audit row of one decision the book was asked to make (rc1's `audit_decision`: `trust_approve` or
/// `trust_revoke` on its verb's path, `applied` or `rejected` with its reason, the key, what was reviewed and what it
/// is approved at now), and the admin unit an applied one seals; the answer stating its effect.
fn decided(
    by: &By<'_>,
    ruling: Ruling,
    asked: &Asked<'_>,
    result: Result<Option<&str>, Undecided>,
    answer: Answer,
) -> (Answer, bool) {
    let approve = ruling == Ruling::Approve;
    let (applied, approved, reason) = match result {
        Ok(approved) => (true, approved, ""),
        Err(why) => (false, None, reason_of(why)),
    };
    let data = format!(
        r#"{{"key":{},"instance":{},"counterparty":{},"item":{},"ruling":"{}","reviewed":{},"approved":{},"decided_by":{{"kind":"principal","id":{}}},"decided_at":null,"attempt":null,"reason":{}}}"#,
        quote(asked.key),
        quote(asked.instance),
        quote(asked.counterparty),
        opt(asked.item),
        audited_as(approve).0,
        opt(asked.reviewed),
        opt(approved),
        quote(by.actor),
        quote(reason),
    );
    let verdict = if applied { "applied" } else { "rejected" };
    trust_row(by, approve, verdict, &data);
    if applied {
        by.node.ledger().seal_admin(answer.status);
    }
    let effect = if applied { "applied" } else { "not_applied" };
    (answer.with(EFFECT, effect), applied)
}

/// A refusal's closed reason word (rc1's `TrustRefused::reason`).
fn reason_of(why: Undecided) -> &'static str {
    refusal_of(why).1
}

/// The `(term, member)` of a `/{term}/{name}/approve` path whose term a linked plane declares.
fn member_of<'r>(servings: &[Serving], route: &'r str) -> Option<(&'r str, &'r str)> {
    let mut segments = route.strip_prefix('/')?.split('/');
    let (Some(term), Some(member), Some("approve"), None) = (
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    ) else {
        return None;
    };
    let declared = servings.iter().any(|s| s.snapshot.term == term);
    (declared && !member.is_empty()).then_some((term, member))
}

/// One key row as `TrustKeyRow`.
fn row_json(out: &mut String, instance: &str, row: &KeyRow) {
    let opt = |v: Option<&str>| v.map_or_else(|| "null".to_owned(), quote);
    let key = match &row.item {
        Some(item) => format!("{instance}/{}/{item}", row.counterparty),
        None => format!("{instance}/{}", row.counterparty),
    };
    let _ = write!(
        out,
        r#"{{"key":{},"instance":{},"counterparty":{},"item":{},"state":"{}","approved":{},"seen":{}}}"#,
        quote(&key),
        quote(instance),
        quote(&row.counterparty),
        opt(row.item.as_deref()),
        row.state,
        opt(row.approved.as_deref()),
        opt(row.seen.as_deref()),
    );
}

/// `GET /trust` (rc1's `trust_list_body`): one keyset page of every key, ordered by instance, counterparty and item
/// (each counterparty before its items), `limit` rows (default 200, at most 1,000) after the key `cursor` names
/// (`k1.trust..<hex sort key>`), and the cursor of the next page while one follows.
fn list(servings: &[Serving], query: &str, in_header: Option<&str>) -> Answer {
    let invalid = |reason: &'static str, why: &str| Answer::refuse(400, reason, why);
    let (mut limit, mut cursor) = (LIMIT_DEFAULT, None);
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        match name {
            "limit" if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) => {
                let why = format!("invalid `limit`: expected an integer (max {LIMIT_MAX})");
                return invalid("invalid_query_value", &why);
            }
            "limit" => limit = value.parse().unwrap_or(LIMIT_MAX).clamp(1, LIMIT_MAX),
            "cursor" => cursor = Some(value),
            _ => {}
        }
    }
    let cursor = match (cursor, in_header) {
        (Some(_), Some(_)) => {
            return invalid(
                "malformed_cursor",
                "send the pagination cursor in the `cursor` query or the `X-Busbar-Cursor` header, not both",
            )
        }
        (None, Some(raw)) if raw.len() > HEADER_CURSOR_MAX => {
            return invalid("malformed_cursor", "invalid pagination cursor")
        }
        (None, Some(raw)) => Some(raw),
        (query, None) => query,
    };
    let after = match cursor {
        None => None,
        Some(raw) if raw.len() > URL_CURSOR_MAX && in_header.is_none() => {
            return invalid(
                "malformed_cursor",
                "a pagination cursor longer than 2048 bytes is sent in the `X-Busbar-Cursor` header, never in the URL",
            )
        }
        Some(raw) => {
            let decoded = raw.strip_prefix("k1.").and_then(|rest| {
                let (bound, hex) = rest.rsplit_once('.')?;
                let (op, filter) = bound.rsplit_once('.')?;
                let key = codec::hex_decode(hex.as_bytes())?;
                let key = String::from_utf8(key.as_slice().to_vec()).ok()?;
                (!op.is_empty()).then_some((op, filter, key))
            });
            let Some((op, filter, key)) = decoded else {
                return invalid("malformed_cursor", "invalid pagination cursor");
            };
            if op != LIST_OP || !filter.is_empty() {
                return invalid(
                    "cursor_mismatch",
                    "this `cursor` was issued for another operation or another set of filters",
                );
            }
            Some(key)
        }
    };
    let mut rows: Vec<(String, &str, KeyRow)> = Vec::new();
    for serving in servings {
        let instance = instance_of(&serving.snapshot.term);
        for row in serving.trust.rows() {
            let sort = match &row.item {
                None => format!("{instance}\u{0}{}", row.counterparty),
                Some(item) => format!("{instance}\u{0}{}\u{0}{item}", row.counterparty),
            };
            rows.push((sort, instance, row));
        }
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    rows.retain(|(sort, ..)| after.as_ref().is_none_or(|after| sort > after));
    let more = rows.len() > limit;
    rows.truncate(limit);
    let mut out = String::from(r#"{"items":["#);
    for (n, (_, instance, row)) in rows.iter().enumerate() {
        if n > 0 {
            out.push(',');
        }
        row_json(&mut out, instance, row);
    }
    let next = rows.last().filter(|_| more).map_or_else(
        || "null".to_owned(),
        |(s, ..)| quote(&format!("k1.{LIST_OP}..{}", crate::hex(s.as_bytes()))),
    );
    let _ = write!(out, r#"],"next_cursor":{next}}}"#);
    Answer::new(200, out)
}

/// A refused decision, in rc1's reason and words.
fn undecided(key: &str, why: Undecided) -> Answer {
    let (status, reason, text) = refusal_of(why);
    Answer::refuse(status, reason, text.replace("{key}", key))
}

/// rc1's refusal of an undecided key (`TrustRefused`): its status, reason word and message (`{key}`: the key).
fn refusal_of(why: Undecided) -> (u16, &'static str, &'static str) {
    match why {
        Undecided::Unknown => (404, "unknown_resource", "trust key `{key}` not found"),
        Undecided::Ambiguous => (409, "state_conflict", "trust key `{key}` names more than one trust row; a registration name containing `/` makes it ambiguous, so rename the registration"),
        Undecided::NothingSighted => (409, "state_conflict", "trust key `{key}` was never sighted"),
        Undecided::Stale => (409, "reviewed_digest_stale", "trust key `{key}` changed since it was reviewed; read it again and review its current digest"),
        Undecided::Unavailable => (503, "service_unavailable", "native trust custody cannot keep a trust ruling on this node; nothing was decided"),
        Undecided::Unkept => (503, "service_unavailable", "the store did not keep the decision; nothing was decided"),
    }
}

/// `POST /trust/approve|revoke`: the closed body `{key, expected_digest}` (null: a key never sighted), decided by
/// the book of the instance the key names. A body refused before the book is asked writes no audit row.
async fn decide(by: &By<'_>, servings: &[Serving], ruling: Ruling, body: &[u8]) -> (Answer, bool) {
    let refused = |answer: Answer| (answer.with(EFFECT, "not_applied"), false);
    let malformed = |message: String| refused(Answer::refuse(400, "malformed_body", message));
    let doc = match closed(body, "{key, expected_digest}", &["key", "expected_digest"]) {
        Ok(doc) => doc,
        Err(why) => return malformed(why),
    };
    let Some(key) = doc
        .get("key")
        .and_then(Value::as_str)
        .filter(|k| !k.trim().is_empty())
    else {
        return malformed("key is required".to_owned());
    };
    let reviewed: Reviewed<'_> = match doc.get("expected_digest") {
        None => return refused(Answer::refuse(428, "reviewed_digest_required", "expected_digest is required: send the digest reviewed from GET /trust, or null for a key never sighted")),
        Some(d) if d.is_null() => None,
        Some(d) => match d.as_str().filter(|s| !s.trim().is_empty()) {
            Some(s) => Some(s),
            None => return malformed("expected_digest must be a non-empty string or null".to_owned()),
        },
    };
    let (instance, rest) = key.split_once('/').unwrap_or((key, ""));
    let resolved = servings
        .iter()
        .find(|s| instance_of(&s.snapshot.term) == instance)
        .ok_or(Undecided::Unknown)
        .and_then(|s| Ok((s, s.trust.key(rest)?)));
    let ruled = match &resolved {
        Ok((s, (p, i))) => {
            let who = (by.actor, by.operation);
            s.trust
                .decide((p, i.as_deref()), ruling, reviewed, who)
                .await
        }
        Err(why) => Err(*why),
    };
    let (counterparty, item) = resolved
        .as_ref()
        .map_or(("", None), |(_, (p, i))| (p.as_str(), i.as_deref()));
    let asked = Asked {
        key,
        instance: if resolved.is_ok() { instance } else { "" },
        counterparty,
        item,
        reviewed,
    };
    match ruled {
        Ok(row) => {
            let mut out = String::new();
            row_json(&mut out, instance, &row);
            decided(
                by,
                ruling,
                &asked,
                Ok(row.approved.as_deref()),
                Answer::new(200, out),
            )
        }
        Err(why) => decided(by, ruling, &asked, Err(why), undecided(key, why)),
    }
}

/// `POST /{term}/{name}/approve` (rc1's `member_approve`): the operator approves the one item a plane sighted at
/// member `{name}` of the plane whose root term is `{term}`, at the fingerprint the operator reviewed, through the
/// same decision as `POST /trust/approve`.
async fn approve(by: &By<'_>, servings: &[Serving], route: &str, body: &[u8]) -> (Answer, bool) {
    let refused = |answer: Answer| (answer.with(EFFECT, "not_applied"), false);
    let Some((term, member, serving)) = member_of(servings, route).and_then(|(t, m)| {
        servings
            .iter()
            .find(|s| s.snapshot.term == t)
            .map(|s| (t, m, s))
    }) else {
        return refused(Answer::unknown("the path names no member"));
    };
    let fingerprint = match fingerprint_of(body) {
        Ok(fp) => fp,
        Err(why) => return refused(Answer::bad("malformed_body", why)),
    };
    let item = match serving.trust.sighted_item(member) {
        Ok(item) => item,
        Err(Undecided::Ambiguous) => return refused(Answer::conflict("state_conflict", format!("`{term}` member `{member}` names more than one sighted item key: approve the one you reviewed through POST /api/v1/admin/trust/approve"))),
        Err(_) => return refused(Answer::refuse(404, "unknown_resource", format!("no item of `{term}` member `{member}` has been sighted"))),
    };
    let instance = instance_of(term);
    let key = format!("{instance}/{member}/{item}");
    let reviewed = format!("sha256:{fingerprint}");
    let asked = Asked {
        key: &key,
        instance,
        counterparty: member,
        item: Some(&item),
        reviewed: Some(&reviewed),
    };
    let (t, who, ruling) = (&serving.trust, (by.actor, by.operation), Ruling::Approve);
    match t
        .decide((member, Some(&item)), ruling, Some(&reviewed), who)
        .await
    {
        Ok(row) => {
            let body = format!(
                r#"{{"member":{},"key":{},"fingerprint":{},"state":"approved"}}"#,
                quote(member),
                quote(&key),
                quote(&fingerprint)
            );
            decided(
                by,
                Ruling::Approve,
                &asked,
                Ok(row.approved.as_deref()),
                Answer::new(200, body),
            )
        }
        Err(why) => decided(by, Ruling::Approve, &asked, Err(why), undecided(&key, why)),
    }
}

/// The fingerprint a body carries: `{"fingerprint": "<64 lowercase hex>"}` and nothing else (rc1's texts).
fn fingerprint_of(body: &[u8]) -> Result<String, String> {
    let doc = closed(body, "{fingerprint}", &["fingerprint"])?;
    let fingerprint = doc
        .get("fingerprint")
        .and_then(Value::as_str)
        .ok_or("fingerprint is required: send the one the sighting reported")?;
    let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    if fingerprint.len() != 64 || !fingerprint.bytes().all(hex) {
        return Err("fingerprint is the 64 lowercase hex digits the sighting reported".to_owned());
    }
    Ok(fingerprint.to_owned())
}

/// A closed body (rc1's): one JSON object of the `allowed` members, `shape` naming its form in each refusal.
fn closed(body: &[u8], shape: &str, allowed: &[&str]) -> Result<Value, String> {
    let doc = std::str::from_utf8(body)
        .ok()
        .and_then(|text| yaml::from_str::<Value>(text).ok())
        .ok_or_else(|| format!("the body must be JSON `{shape}`"))?;
    let members = doc
        .as_mapping()
        .ok_or_else(|| format!("the body must be an object `{shape}`"))?;
    let other = members
        .iter()
        .map(|(k, _)| k.as_str().unwrap_or_default())
        .find(|k| !allowed.contains(k));
    match other {
        Some(other) => Err(format!("unknown member `{other}`: the body is `{shape}`")),
        None => Ok(doc),
    }
}
