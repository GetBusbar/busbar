// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The operator's trust verbs (rc1's `GET /trust`, `POST /trust/approve|revoke` and `member_approve`): the trust
//! keys of every linked plane's book (`<instance>/<counterparty>[/<item>]`), and the operator's decision about one,
//! made against the digest the operator reviewed. Deciding is core's and only core's: the trust book is never a
//! plane's to write.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Mutex;

use busbar_config::load::DocExt as _;
use busbar_engine::audit::{instance_of, AdminRow};
use busbar_engine::trust::{KeyRow, Reviewed, Ruling, Undecided};
use busbar_engine::{Node, Serving};
use busbar_host::carriers::Request;
use busbar_host::kinds::method_and_target;
use busbar_plugin_sdk::codec;
use busbar_plugin_sdk::records::Records;
use busbar_plugin_sdk::yaml::{self, prelude::*};

use crate::{header, opt_quote as opt, quote, Answer};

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

type LegFin = (&'static str, [u8; 32], Vec<u8>, Vec<u8>);
type LegRel = (&'static str, [u8; 32], Vec<u8>);
#[derive(Clone)]
enum PendingOp {
    Finalize(Vec<u8>, Vec<u8>, Option<LegFin>),
    Release(Vec<u8>, Option<LegRel>),
}

/// One applied ruling's answer, replayed for its `Idempotency-Key`: when, the bytes the key bound, the answer.
#[derive(Clone)]
pub(crate) struct Held {
    pub(crate) received_at: u64,
    pub(crate) at: u64,
    pub(crate) digest: [u8; 32],
    pub(crate) status: u16,
    body: String,
    etag: Option<String>,
    fields: Vec<(&'static str, String)>,
    config_generation: Option<u64>,
    response_visible: bool,
    pending_op: Option<PendingOp>,
    repairing: bool,
}

impl Held {
    busbar_engine::impl_one! {
        fn stub(received_at: u64, at: u64, digest: [u8; 32], status: u16, pending_op: Option<PendingOp>) -> Self { Self { received_at, at, digest, status, body: String::new(), etag: None, fields: Vec::new(), config_generation: None, response_visible: false, pending_op, repairing: false } }
        pub(crate) fn pending(at: u64, digest: [u8; 32]) -> Self { Self::stub(at, at, digest, 0, None) }
        pub(crate) fn unresolved(received_at: u64, at: u64, digest: [u8; 32]) -> Self { Self::stub(received_at, at, digest, 1, None) }
        fn from_answer(received_at: u64, at: u64, digest: [u8; 32], answer: &Answer, config_generation: Option<u64>, response_visible: bool, pending_op: Option<PendingOp>) -> Self { Self { received_at, at, digest, status: answer.status, body: answer.body.to_string(), etag: answer.etag.as_deref().map(str::to_owned), fields: answer.fields.clone(), config_generation, response_visible, pending_op, repairing: false } }
        fn clear_cached_response(&mut self) { self.status = 0; self.body.clear(); self.etag = None; self.fields.clear(); self.response_visible = false; }
        pub(crate) fn replay(&self) -> Answer { let mut answer = Answer::new(self.status, self.body.clone()); if let Some(ref et) = self.etag { answer = answer.tagged(et.clone()); } answer.fields.clone_from(&self.fields); answer.with(REPLAYED, "true") }
    }
}

struct StoredClaim {
    state: String,
    digest: String,
    received_at: u64,
    completed_at: Option<u64>,
    status: Option<u16>,
    config_generation: Option<u64>,
    answer: Option<Answer>,
    legacy_mirror: Option<(String, String, String)>,
}

busbar_engine::impl_one! {
    fn answer_config_gen(answer: &Answer, fallback: Option<u64>) -> Option<u64> { answer.etag.as_deref().and_then(|e| e.trim_matches('"').rsplit_once('.')).and_then(|(_, g)| g.parse::<u64>().ok()).or_else(|| { let doc = crate::object(answer.body.as_bytes())?; doc.u64_of("config_generation").or_else(|| doc.u64_of("config_version")) }).or(fallback) }
    fn encode_stored_claim((state, dh, cid): (&str, &str, Option<&str>), (received_at, completed_at): (u64, Option<u64>), status: Option<u16>, config_generation: Option<u64>, answer: Option<&Answer>, leg_mirror: Option<(&str, &str, &str)>) -> Vec<u8> { let opt_u64 = |v: Option<u64>| v.map_or_else(|| "null".into(), |n| n.to_string()); let st = status.map_or_else(|| "null".into(), |n| n.to_string()); let (at, cg) = (opt_u64(completed_at), opt_u64(config_generation)); let cf = cid.map_or_else(String::new, |c| format!(r#","claim_id":{}"#, quote(c))); let lm = leg_mirror.map_or_else(String::new, |(ls, lk, ld)| format!(r#","legacy_mirror":[{},{},{}]"#, quote(ls), quote(lk), quote(ld))); if let Some(a) = answer { let mut fs = String::from("["); for (i, (k, v)) in a.fields.iter().enumerate() { if i > 0 { fs.push(','); } let _ = write!(fs, "[{},{}]", quote(k), quote(v)); } fs.push(']'); format!(r#"{{"state":{},"digest":{},"received_at":{received_at},"completed_at":{at},"status":{st},"config_generation":{cg},"response_stored":true,"body":{},"etag":{},"fields":{fs}{cf}{lm}}}"#, quote(state), quote(dh), quote(&a.body), opt(a.etag.as_deref())).into_bytes() } else { format!(r#"{{"state":{},"digest":{},"received_at":{received_at},"completed_at":{at},"status":{st},"config_generation":{cg},"response_stored":false{cf}{lm}}}"#, quote(state), quote(dh)).into_bytes() } }
    fn decode_stored_claim(raw: &[u8]) -> Option<StoredClaim> { use busbar_plugin_sdk::json::{self, JsonContainerTrait as _, JsonValueTrait as _}; if let Ok(doc) = json::parse_value(raw) { if let (Some(state), Some(digest)) = (doc.get("state").and_then(|v| v.as_str()), doc.get("digest").and_then(|v| v.as_str())) { let received_at = doc.get("received_at").and_then(|v| v.as_u64()).unwrap_or(0); let completed_at = doc.get("completed_at").and_then(|v| v.as_u64()); let status = doc.get("status").and_then(|v| v.as_u64()).and_then(|n| u16::try_from(n).ok()); let config_generation = doc.get("config_generation").and_then(|v| v.as_u64()); let legacy_mirror = doc.get("legacy_mirror").and_then(|v| v.as_array()).and_then(|a| Some((a.first()?.as_str()?.to_owned(), a.get(1)?.as_str()?.to_owned(), a.get(2)?.as_str()?.to_owned()))); let has_resp = doc.get("response_stored").and_then(|v| v.as_bool()).unwrap_or_else(|| state == "applied" && doc.get("body").is_some()); let answer = if state == "applied" && has_resp { let mut ans = Answer::new(status?, doc.get("body").and_then(|v| v.as_str())?.to_owned()); if let Some(et) = doc.get("etag").and_then(|v| v.as_str()) { ans = ans.tagged(et.to_owned()); } for pair in doc.get("fields").and_then(|v| v.as_array()).into_iter().flatten() { if let Some(items) = pair.as_array() { if let (Some(k), Some(v)) = (items.first().and_then(|x| x.as_str()), items.get(1).and_then(|x| x.as_str())) { if let Some(sk) = match k { EFFECT => Some(EFFECT), REPLAYED => Some(REPLAYED), _ => None } { ans = ans.with(sk, v); } } } } Some(ans) } else { None }; return Some(StoredClaim { state: state.to_owned(), digest: digest.to_owned(), received_at, completed_at, status, config_generation, answer, legacy_mirror }); } } let txt = String::from_utf8(raw.to_vec()).ok()?; let mut parts = txt.split('|'); let (st_tag, d) = (parts.next()?, parts.next()?); let got = parts.next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0); let state = match st_tag { "applied" => "applied", "not_applied" => "unknown", _ => "in_flight" }; Some(StoredClaim { state: state.to_owned(), digest: d.to_owned(), received_at: got, completed_at: (state == "applied" && got > 0).then_some(got), status: None, config_generation: None, answer: None, legacy_mirror: None }) }
    fn parse_hex32(h: &str) -> Option<[u8; 32]> { if h.len() != 64 || !h.is_ascii() { return None; } let mut out = [0u8; 32]; for (dst, pair) in out.iter_mut().zip(h.as_bytes().chunks_exact(2)) { *dst = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?; } Some(out) }
    fn is_own_mirror(c: &StoredClaim, ls: &str, lk: &[u8; 32], cl: &StoredClaim) -> bool { c.legacy_mirror.as_ref().is_some_and(|(ms, mk, md)| ms == ls && mk == &crate::hex(lk) && md == &cl.digest && cl.state == c.state) }
    fn claim_expired(c: &StoredClaim, now: u64, ttl: u64) -> bool { let ts = c.completed_at.unwrap_or(c.received_at); ts > 0 && c.state == "applied" && now.saturating_sub(ts) >= ttl }
    fn legacy_probes(actor: &str, key: &str, key_ids: &[String]) -> Vec<(&'static str, [u8; 32])> { let mut out: Vec<_> = ["trust_approve", "trust_revoke", "member_approve", "group_write", "commit_upgrade", "amend_rate_history", "POST", "PUT", "PATCH", "DELETE"].into_iter().map(|v| ("trust.v1", busbar_crypto::sha256(format!("{actor}\0{v}\0{key}").as_bytes()))).chain(std::iter::once(("key.v1", busbar_crypto::sha256(format!("{actor}\0POST\0/keys\0{key}").as_bytes())))).collect(); for id in key_ids { out.push(("key.v1", busbar_crypto::sha256(format!("{actor}\0POST\0/keys/{id}/rotate\0{key}").as_bytes()))); } out }
    fn member_leg_dh(verb: &str, target: &str, body: &[u8]) -> String { if matches!(verb, "member_approve" | "POST" | "PUT" | "PATCH" | "DELETE") { let p = target.split_once('?').map_or(target, |(p, _)| p); let r = p.strip_prefix("/api/v1/admin").unwrap_or(p); crate::hex(&busbar_crypto::sha256(&[r.as_bytes(), b"\0", body].concat())) } else { crate::hex(&busbar_crypto::sha256(body)) } }
    fn adopted_claim(c: &StoredClaim, dh: &str, now: u64, leg: (&str, &str)) -> Vec<u8> { let got = if c.received_at > 0 { c.received_at } else { now }; let done = (c.state == "applied").then(|| c.completed_at.filter(|&t| t > 0).unwrap_or(now)); encode_stored_claim((&c.state, dh, None), (got, done), c.status, c.config_generation, c.answer.as_ref(), Some((leg.0, leg.1, &c.digest))) }
    fn replay_applied(c: StoredClaim, digest: [u8; 32], now: u64, replayed_msg: &str) -> (Answer, Option<Held>, IdempOutcome) { if let Some(ans) = c.answer { let replayed_ans = ans.with(REPLAYED, "true"); let held_row = Held::from_answer(c.received_at, c.completed_at.unwrap_or(now), digest, &replayed_ans, c.config_generation, true, None); (replayed_ans, Some(held_row), IdempOutcome::Replayed) } else { (Answer::conflict("idempotency_replayed", replayed_msg).with(EFFECT, "applied"), None, IdempOutcome::Replayed) } }
    fn resolve_claim(c: StoredClaim, digest: [u8; 32], dh: &str, leg_dh: Option<&str>, now: u64, ttl: u64, replayed_msg: &str) -> (Answer, Option<Held>, IdempOutcome) { let bad = |code, msg| (Answer::conflict(code, msg).with(EFFECT, "not_applied"), None, IdempOutcome::Refused); if c.digest != dh && leg_dh.is_none_or(|ld| c.digest != ld) { return bad("idempotency_mismatch", "this Idempotency-Key was already used with a different request"); } match c.state.as_str() { "applied" => replay_applied(c, digest, now, replayed_msg), "unknown" | "not_applied" => (Answer::refuse(503, "store_unavailable", "previous attempt with this Idempotency-Key had an unknown outcome; inspect state before retrying"), None, IdempOutcome::Unknown), _ if c.received_at > 0 && now.saturating_sub(c.received_at) >= ttl => (Answer::refuse(503, "store_unavailable", "Idempotency-Key outcome is unknown; inspect state before retrying"), None, IdempOutcome::Unknown), _ => (Answer::conflict("idempotency_in_flight", "a request with this Idempotency-Key is already in flight").with("retry-after", "1"), None, IdempOutcome::Refused) } }
}

busbar_engine::impl_one! {
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum IdempOutcome { Executed, Replayed, RepairApplied, Unknown, Refused }
enum FinState { Confirmed, Superseded, Retry }

async fn confirm_finalize(s: &std::sync::Arc<busbar_engine::store::CoreStore>, inst: &str, schema: &str, skey: &[u8], (in_val, done_val, legacy): (&[u8], &[u8], Option<&LegFin>)) -> FinState {
    use busbar_engine::store::{host_cas_mut_batch, host_get};
    let mut batch = vec![(inst, schema, skey, Some(in_val), Some(done_val))];
    if let Some((ls, lk, li, ld)) = legacy { batch.push((inst, *ls, lk.as_slice(), Some(li.as_slice()), Some(ld.as_slice()))); }
    if matches!(host_cas_mut_batch(s, &batch).await, Ok(true)) { return FinState::Confirmed; }
    match host_get(s, inst, schema, skey).await {
        Ok(Some(c)) if c == done_val => FinState::Confirmed,
        Ok(Some(c)) if c == in_val => match host_cas_mut_batch(s, &batch).await {
            Ok(true) => FinState::Confirmed,
            Ok(false) => match legacy {
                Some((s0, lk, li, _)) if matches!(host_get(s, inst, s0, lk).await, Ok(lcur) if lcur.as_deref() != Some(li.as_slice())) && matches!(host_cas_mut_batch(s, &[(inst, schema, skey, Some(in_val), Some(done_val))]).await, Ok(true)) => FinState::Confirmed,
                _ => FinState::Retry,
            },
            Err(_) => FinState::Retry,
        },
        Ok(Some(_)) | Ok(None) => FinState::Superseded,
        Err(_) => FinState::Retry,
    }
}

async fn confirm_release(s: &std::sync::Arc<busbar_engine::store::CoreStore>, inst: &str, schema: &str, skey: &[u8], (in_val, legacy): (&[u8], Option<&LegRel>)) -> bool {
    use busbar_engine::store::{host_cas_mut_batch, host_del_if, host_get};
    let mut batch = vec![(inst, schema, skey, Some(in_val), None)];
    if let Some((ls, lk, li)) = legacy { batch.push((inst, *ls, lk.as_slice(), Some(li.as_slice()), None)); }
    if matches!(host_cas_mut_batch(s, &batch).await, Ok(true)) { return true; }
    match host_get(s, inst, schema, skey).await {
        Ok(None) => true,
        Ok(Some(c)) if c != in_val => true,
        Ok(Some(_)) => match host_cas_mut_batch(s, &batch).await {
            Ok(true) => true,
            Ok(false) => match legacy {
                Some((s0, lk, li)) if matches!(host_get(s, inst, s0, lk).await, Ok(lcur) if lcur.as_deref() != Some(li.as_slice())) => {
                    matches!(host_del_if(s, inst, schema, skey, in_val).await, Ok(true))
                }
                _ => false,
            },
            Err(_) => false,
        },
        Err(_) => false,
    }
}

busbar_engine::impl_one! {
    /// Length-delimited SHA-256 over exact HTTP method, original request target (including query), and body (M10).
    pub(crate) fn request_digest(method: &str, target: &str, body: &[u8]) -> [u8; 32] { let mut buf = Vec::with_capacity(24 + method.len() + target.len() + body.len()); for p in [method.as_bytes(), target.as_bytes(), body] { buf.extend_from_slice(&(p.len() as u64).to_be_bytes()); buf.extend_from_slice(p); } busbar_crypto::sha256(&buf) }
    /// Store key for an idempotency claim, keyed strictly by `(principal, key)` (M10).
    pub(crate) fn idemp_store_key(actor: &str, key: &str) -> [u8; 32] { let mut buf = Vec::with_capacity(16 + actor.len() + key.len()); for p in [actor.as_bytes(), key.as_bytes()] { buf.extend_from_slice(&(p.len() as u64).to_be_bytes()); buf.extend_from_slice(p); } busbar_crypto::sha256(&buf) }
    fn render_local_op(key: &str, actor: &str, now: u64, h: &Held) -> Option<String> { if h.status > 1 && h.pending_op.is_none() && now.saturating_sub(h.at) >= REPLAY_SECS { return None; } let (state, done, cg, resp) = if h.pending_op.is_some() || h.status <= 1 { ("in_flight", None, None, "null") } else { ("applied", Some((h.status.to_string(), h.at.to_string())), h.config_generation, if h.response_visible && !h.body.is_empty() { h.body.as_str() } else { "null" }) }; let (status, at) = done.unwrap_or_else(|| ("null".into(), "null".into())); Some(op_view_json(key, actor, state, &crate::hex(&h.digest), &status, h.received_at, &at, cg, resp)) }
    fn render_stored_op(key: &str, actor: &str, now: u64, raw: &[u8]) -> Option<String> { let c = decode_stored_claim(raw)?; if claim_expired(&c, now, REPLAY_SECS) { return None; } let state = if c.state == "applied" { "applied" } else { "in_flight" }; let status = c.status.map_or_else(|| "null".into(), |v| v.to_string()); let at = c.completed_at.map_or_else(|| "null".into(), |v| v.to_string()); let resp = c.answer.as_ref().map(|a| a.body.as_ref()).filter(|b| !b.is_empty()).unwrap_or("null"); Some(op_view_json(key, actor, state, &c.digest, &status, c.received_at, &at, c.config_generation, resp)) }
    fn op_view_json(key: &str, actor: &str, state: &str, d: &str, status: &str, got: u64, at: &str, cg: Option<u64>, resp: &str) -> String { let cg_j = cg.map_or_else(|| "null".into(), |v| v.to_string()); let res_j = if state == "applied" { cg.map_or_else(|| "null".into(), |v| format!(r#"{{"incarnation":null,"config_generation":{v}}}"#)) } else { "null".into() }; format!(r#"{{"idempotency_key":{},"principal":{},"operation_id":"op_{d}","state":"{state}","status":{status},"request_sha256":"{d}","received_at":{got},"completed_at":{at},"config_generation":{cg_j},"audit_seq":null,"response":{resp},"result":{res_j}}}"#, quote(key), quote(actor)) }
}

/// The replay window: by `(principal, Idempotency-Key)`. Held across a decision, so one key decides once.
static REPLAYS: Mutex<BTreeMap<(String, String), Held>> = Mutex::new(BTreeMap::new());

/// `GET /operations/{key}` (`OperationView`): the caller's own idempotent operation under `key`, read from local
/// replay windows or durable Store on cache miss; a `principal` naming another is refused `403 foreign_principal` (RM9).
pub(crate) async fn operation(
    node: &Node,
    actor: &str,
    route: &str,
    query: &str,
) -> Option<Answer> {
    let key = route.strip_prefix("/operations/")?;
    if crate::query_param(query, "principal").is_some_and(|p| p != actor) {
        let msg = "GET /operations/{key} refused: `principal` names another principal";
        return Some(Answer::refuse(403, "foreign_principal", msg));
    }
    let now = crate::now_secs();
    let found = [&REPLAYS, &*crate::keys::KEY_REPLAYS]
        .into_iter()
        .find_map(|table| {
            let held = crate::lock_of(table);
            render_local_op(key, actor, now, held.get(&(actor.to_owned(), key.to_owned()))?)
        });
    if let Some(body) = found {
        return Some(Answer::new(200, body));
    }
    if let Some(store) = node.store() {
        let skey = idemp_store_key(actor, key);
        let unavail = || Some(Answer::refuse(503, "store_unavailable", "cannot read operation state from store"));
        let expired_modern = match busbar_engine::store::host_get(store, "busbar.idemp", "idemp.v1", &skey).await {
            Ok(Some(raw)) => { if let Some(body) = render_stored_op(key, actor, now, &raw) { return Some(Answer::new(200, body)); } decode_stored_claim(&raw) }
            Ok(None) => None,
            Err(_) => return unavail(),
        };
        let Ok(key_ids) = node.keys().authoritative_key_ids_async().await else { return unavail(); };
        for (schema, lkey) in legacy_probes(actor, key, &key_ids) {
            match busbar_engine::store::host_get(store, "busbar.idemp", schema, &lkey).await {
                Ok(Some(raw)) => {
                    if decode_stored_claim(&raw).is_some_and(|cl| expired_modern.as_ref().is_some_and(|em| is_own_mirror(em, schema, &lkey, &cl))) { continue; }
                    if let Some(body) = render_stored_op(key, actor, now, &raw) { return Some(Answer::new(200, body)); }
                }
                Ok(None) => {}
                Err(_) => return unavail(),
            }
        }
    }
    Some(Answer::unknown(format!("operation `{key}` not found")))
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
    let by = By::of(node, actor, request);
    let decision = async {
        match ruling {
            Some(ruling) => decide(&by, &servings, ruling, body).await,
            None => approve(&by, &servings, route, body).await,
        }
    };
    Some(replayable(&by, verb, request, decision, replayed).await)
}

pub(crate) struct IdempCfg<'a> {
    pub(crate) table: &'a Mutex<BTreeMap<(String, String), Held>>,
    pub(crate) schema: &'a str,
    pub(crate) replay_secs: u64,
    pub(crate) replayed_msg: &'a str,
    pub(crate) persist_response: bool,
    /// Pre-upgrade legacy `(schema, store_key, digest_hex)` checked on `idemp.v1` miss (P3-H9).
    pub(crate) legacy: Option<(&'static str, [u8; 32], String)>,
}

/// Shared async durable idempotency gate (used by trust, config, group, rate, and key mutations).
/// Never holds `cfg.table` across Store I/O; coordinates concurrent in-flight keys per `(actor, key)`.
pub(crate) async fn idemp_guard(
    store: Option<&std::sync::Arc<busbar_engine::store::CoreStore>>,
    cfg: IdempCfg<'_>,
    (slot, skey, digest): ((String, String), [u8; 32], [u8; 32]),
    run: impl std::future::Future<Output = (Answer, bool, bool, Option<u64>)>,
) -> (Answer, Option<Held>, IdempOutcome) {
    const INST: &str = "busbar.idemp";
    const MISMATCH: &str = "this Idempotency-Key was already used with a different request";
    const IN_FLIGHT: &str = "a request with this Idempotency-Key is already in flight";
    const UNKNOWN: &str = "previous attempt with this Idempotency-Key had an unknown outcome; inspect state before retrying";
    use busbar_engine::store::{host_cas, host_cas_mut_batch, host_get};
    let not_applied = |answer: Answer| answer.with(EFFECT, "not_applied");
    let Some(s) = store else {
        return (
            not_applied(Answer::refuse(
                503,
                "store_unavailable",
                "Idempotency-Key requires a configured store",
            )),
            None,
            IdempOutcome::Refused,
        );
    };
    let (dh, mut now) = (crate::hex(&digest), crate::now_secs());
    let unavail = |m: &str| (not_applied(Answer::refuse(503, "store_unavailable", m)), None, IdempOutcome::Refused);
    let conflict = |code, msg| (not_applied(Answer::conflict(code, msg)), None, IdempOutcome::Refused);
    let mismatch = || conflict("idempotency_mismatch", MISMATCH);
    let in_flight = || (Answer::conflict("idempotency_in_flight", IN_FLIGHT).with("retry-after", "1"), None, IdempOutcome::Refused);
    let unknown = || (Answer::refuse(503, "store_unavailable", UNKNOWN), None, IdempOutcome::Unknown);
    let unconfirmed_fin = |o: IdempOutcome| (Answer::refuse(503, "store_unavailable", "operation applied but durable idempotency finalization could not be confirmed").with(EFFECT, "applied"), None, o);
    type Slot = (String, String);
    struct IdempGuard<'a>(&'a Mutex<BTreeMap<Slot, Held>>, Slot, [u8; 32], u64, u8);
    impl Drop for IdempGuard<'_> {
        busbar_engine::impl_one! { fn drop(&mut self) { if self.4 == 2 { return; } let mut held = crate::lock_of(self.0); if self.4 == 0 { held.remove(&self.1); } else { held.insert(self.1.clone(), Held::unresolved(self.3, crate::now_secs(), self.2)); } } }
    }
    struct RepairGuard<'a>(&'a Mutex<BTreeMap<Slot, Held>>, Slot, bool);
    impl Drop for RepairGuard<'_> {
        busbar_engine::impl_one! { fn drop(&mut self) { if self.2 { if let Some(h) = crate::lock_of(self.0).get_mut(&self.1) { h.repairing = false; } } } }
    }
    let repair = {
        let mut held = crate::lock_of(cfg.table);
        held.retain(|_, h| h.status <= 1 || h.pending_op.is_some() || now.saturating_sub(h.at) < cfg.replay_secs);
        for h in held.values_mut() {
            if h.pending_op.is_some() && now.saturating_sub(h.at) >= cfg.replay_secs { h.clear_cached_response(); }
        }
        if let Some(first) = held.get_mut(&slot) {
            if first.repairing {
                return if matches!(first.pending_op, Some(PendingOp::Finalize(..))) { if first.digest == digest && now.saturating_sub(first.at) < cfg.replay_secs { unconfirmed_fin(IdempOutcome::RepairApplied) } else { (Answer::conflict("idempotency_in_flight", IN_FLIGHT).with("retry-after", "1"), None, IdempOutcome::RepairApplied) } } else { in_flight() };
            }
            if let Some(PendingOp::Release(iv, lg)) = &first.pending_op {
                let out = (iv.clone(), lg.clone());
                first.repairing = true;
                Some(Err(out))
            } else if let Some(PendingOp::Finalize(iv, dv, lg)) = &first.pending_op {
                let expired = now.saturating_sub(first.at) >= cfg.replay_secs;
                if !expired && first.digest != digest { return mismatch(); }
                let out = (first.clone(), (iv.clone(), dv.clone(), lg.clone()));
                first.repairing = true;
                Some(Ok(out))
            } else if first.digest != digest {
                return mismatch();
            } else {
                return match first.status { 0 => in_flight(), 1 => unknown(), _ => (first.replay(), Some(first.clone()), IdempOutcome::Replayed) };
            }
        } else {
            held.insert(slot.clone(), Held::pending(now, digest));
            None
        }
    };
    match repair {
        Some(Ok((mut first, (iv, dv, lg)))) => {
            let mut rg = RepairGuard(cfg.table, slot.clone(), true);
            match confirm_finalize(s, INST, cfg.schema, &skey, (&iv, &dv, lg.as_ref())).await {
                FinState::Retry => return if first.digest == digest && now.saturating_sub(first.at) < cfg.replay_secs { unconfirmed_fin(IdempOutcome::RepairApplied) } else { (Answer::refuse(503, "store_unavailable", "expired Idempotency-Key finalization could not be confirmed"), None, IdempOutcome::RepairApplied) },
                state => {
                    let mut held = crate::lock_of(cfg.table);
                    rg.2 = false;
                    now = crate::now_secs();
                    if matches!(state, FinState::Confirmed) && first.status > 1 && now.saturating_sub(first.at) < cfg.replay_secs {
                        (first.pending_op, first.repairing) = (None, false);
                        if let Some(cur) = held.get_mut(&slot).filter(|h| h.digest == digest) { (cur.pending_op, cur.repairing) = (None, false); }
                        return (first.replay(), Some(first), IdempOutcome::Replayed);
                    }
                    held.insert(slot.clone(), Held::pending(now, digest));
                }
            }
        }
        Some(Err((iv, lg))) => {
            let mut rg = RepairGuard(cfg.table, slot.clone(), true);
            if !confirm_release(s, INST, cfg.schema, &skey, (&iv, lg.as_ref())).await {
                return unavail("previous refused Idempotency-Key release could not be confirmed");
            }
            let mut held = crate::lock_of(cfg.table);
            rg.2 = false;
            now = crate::now_secs();
            held.insert(slot.clone(), Held::pending(now, digest));
        }
        None => {}
    }
    let mut guard = IdempGuard(cfg.table, slot.clone(), digest, now, 0);
    let Ok(cid_raw) = busbar_crypto::random::<16>() else { return unavail("CSPRNG unavailable for Idempotency-Key"); };
    let cid = crate::hex(&cid_raw);
    let leg_claimed = cfg.legacy.as_ref().map(|(ls, lk, ld)| (*ls, *lk, format!("in_flight|{ld}").into_bytes(), crate::hex(lk), ld.as_str()));
    let leg_meta = leg_claimed.as_ref().map(|(ls, _, _, lkh, ld)| (*ls, lkh.as_str(), *ld));
    let in_val = encode_stored_claim(("in_flight", &dh, Some(&cid)), (now, None), None, None, None, leg_meta);
    let mut legacy_active = false;
    match host_get(s, INST, cfg.schema, &skey).await {
        Ok(Some(prev)) => {
            let Some(c) = decode_stored_claim(&prev) else { return unavail("corrupt durable Idempotency-Key record"); };
            if !claim_expired(&c, now, cfg.replay_secs) {
                return resolve_claim(c, digest, &dh, None, now, cfg.replay_secs, cfg.replayed_msg);
            }
            let mut old_del: Option<(String, [u8; 32], Vec<u8>)> = None;
            if let Some((ref ms, ref mkh, _)) = c.legacy_mirror {
                if let Some(mk) = parse_hex32(mkh).filter(|mk| leg_claimed.as_ref().is_none_or(|(ls, lk, ..)| *ls != ms.as_str() || lk != mk)) {
                    match host_get(s, INST, ms, &mk).await {
                        Ok(Some(r)) if decode_stored_claim(&r).is_some_and(|cl| is_own_mirror(&c, ms, &mk, &cl)) => old_del = Some((ms.clone(), mk, r)),
                        Ok(_) => {}
                        Err(_) => return unavail("cannot check expired legacy mirror in store"),
                    }
                }
            }
            let leg_cur = if let Some((ls, lk, _, _, ld)) = leg_claimed.as_ref() {
                let Ok(cur) = host_get(s, INST, ls, lk).await else { return unavail("cannot check legacy Idempotency-Key in store"); };
                if let Some(ref leg_raw) = cur {
                    let Some(cl) = decode_stored_claim(leg_raw) else { return unavail("corrupt legacy Idempotency-Key record"); };
                    if !is_own_mirror(&c, ls, lk, &cl) && (cl.state == "in_flight" || !claim_expired(&cl, now, cfg.replay_secs)) {
                        return resolve_claim(cl, digest, &dh, Some(ld), now, cfg.replay_secs, cfg.replayed_msg);
                    }
                }
                Some(cur)
            } else { None };
            let mut muts = vec![(INST, cfg.schema, skey.as_slice(), Some(prev.as_slice()), Some(in_val.as_slice()))];
            if let Some((ref ms, ref mk, ref r)) = old_del { muts.push((INST, ms.as_str(), mk.as_slice(), Some(r.as_slice()), None)); }
            if let (Some((ls, ref lk, ref li, ..)), Some(ref cur)) = (leg_claimed.as_ref(), leg_cur.as_ref()) { muts.push((INST, *ls, lk.as_slice(), cur.as_deref(), Some(li.as_slice()))); }
            match host_cas_mut_batch(s, &muts).await {
                Ok(true) => legacy_active = leg_claimed.is_some(),
                Ok(false) => return in_flight(),
                Err(_) => return unavail("cannot replace expired Idempotency-Key in store"),
            }
        }
        Ok(None) => {
            if let Some((ls, lk, li, lkh, ld)) = leg_claimed.as_ref() {
                let leg_exp = match host_get(s, INST, ls, lk).await {
                    Ok(Some(leg_raw)) => {
                        let Some(c) = decode_stored_claim(&leg_raw) else { return unavail("corrupt legacy Idempotency-Key record"); };
                        if claim_expired(&c, now, cfg.replay_secs) { Some(leg_raw) } else {
                            if c.digest != *ld && c.digest != dh { return mismatch(); }
                            if c.state != "applied" { return resolve_claim(c, digest, &dh, Some(ld), now, cfg.replay_secs, cfg.replayed_msg); }
                            match host_cas(s, INST, cfg.schema, &skey, None, &adopted_claim(&c, &dh, now, (ls, lkh))).await {
                                Ok(true) => return resolve_claim(c, digest, &dh, Some(ld), now, cfg.replay_secs, cfg.replayed_msg),
                                Ok(false) => return match host_get(s, INST, cfg.schema, &skey).await {
                                    Ok(Some(cur)) => decode_stored_claim(&cur).map_or_else(|| unavail("corrupt durable Idempotency-Key record"), |cc| resolve_claim(cc, digest, &dh, None, now, cfg.replay_secs, cfg.replayed_msg)),
                                    _ => unavail("cannot reread adopted Idempotency-Key"),
                                },
                                Err(_) => return unavail("cannot adopt legacy Idempotency-Key"),
                            }
                        }
                    }
                    Ok(None) => None,
                    Err(_) => return unavail("cannot check legacy Idempotency-Key in store"),
                };
                match host_cas_mut_batch(s, &[(INST, cfg.schema, &skey, None, Some(in_val.as_slice())), (INST, *ls, lk.as_slice(), leg_exp.as_deref(), Some(li.as_slice()))]).await {
                    Ok(true) => legacy_active = true,
                    Ok(false) => return in_flight(),
                    Err(_) => return unavail("cannot claim Idempotency-Key in store"),
                }
            } else {
                match host_cas(s, INST, cfg.schema, &skey, None, &in_val).await {
                    Ok(true) => {}
                    Ok(false) => return in_flight(),
                    Err(_) => return unavail("cannot claim Idempotency-Key in store"),
                }
            }
        }
        Err(_) => return unavail("cannot check Idempotency-Key in store"),
    }
    guard.4 = 1;
    let (mut answer, applied, is_indet, fallback_gen) = run.await;
    let (completed, config_gen) = (crate::now_secs(), answer_config_gen(&answer, fallback_gen));
    let leg_act = leg_claimed.filter(|_| legacy_active);
    if applied {
        let leg_meta_done = leg_act.as_ref().map(|(ls, _, _, lkh, ld)| (*ls, lkh.as_str(), *ld));
        let done_val = encode_stored_claim(("applied", &dh, Some(&cid)), (now, Some(completed)), Some(answer.status), config_gen, cfg.persist_response.then_some(&answer), leg_meta_done);
        let lg = leg_act.map(|(ls, lk, li, _, ld)| (ls, lk, li, format!("applied|{ld}").into_bytes()));
        let out = match confirm_finalize(s, INST, cfg.schema, &skey, (&in_val, &done_val, lg.as_ref())).await {
            FinState::Confirmed => { crate::lock_of(cfg.table).insert(slot, Held::from_answer(now, completed, digest, &answer, config_gen, cfg.persist_response, None)); (answer, None, IdempOutcome::Executed) }
            FinState::Superseded => { crate::lock_of(cfg.table).remove(&slot); (answer, None, IdempOutcome::Executed) }
            FinState::Retry => { crate::lock_of(cfg.table).insert(slot, Held::from_answer(now, completed, digest, &answer, config_gen, cfg.persist_response, Some(PendingOp::Finalize(in_val, done_val, lg)))); unconfirmed_fin(IdempOutcome::Executed) }
        };
        guard.4 = 2;
        out
    } else if is_indet {
        answer.fields.retain(|(k, _)| *k != EFFECT);
        crate::lock_of(cfg.table).insert(slot, Held::unresolved(now, completed, digest));
        guard.4 = 2;
        (answer, None, IdempOutcome::Executed)
    } else {
        let lg = leg_act.map(|(ls, lk, li, _, _)| (ls, lk, li));
        if confirm_release(s, INST, cfg.schema, &skey, (&in_val, lg.as_ref())).await {
            crate::lock_of(cfg.table).remove(&slot);
        } else {
            crate::lock_of(cfg.table).insert(slot, Held::stub(now, completed, digest, 0, Some(PendingOp::Release(in_val, lg))));
        }
        guard.4 = 2;
        (answer, None, IdempOutcome::Executed)
    }
}
}

/// rc1's `replayable`: with no `Idempotency-Key` the ruling runs; a key seen within the window with the same
/// method/target/body answers what the first ruling answered (`idempotent-replayed: true`), with other bytes
/// `idempotency_mismatch`, and while the first is still deciding `idempotency_in_flight`.
pub(crate) async fn replayable(
    by: &By<'_>,
    verb: &str,
    request: &Request,
    decide: impl std::future::Future<Output = (Answer, bool)>,
    replayed: fn(&By<'_>, &str, &Held),
) -> Answer {
    // RM7: validate raw header bytes before UTF-8 conversion so non-UTF-8 keys are rejected, never silently dropped.
    let Some(raw) = by.raw_operation else {
        return decide.await.0;
    };
    let valid = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-');
    if raw.is_empty() || raw.len() > 128 || !raw.iter().all(valid) {
        return Answer::bad(
            "malformed_idempotency_key",
            "Idempotency-Key must be 1 to 128 of A-Z a-z 0-9 . _ : -",
        )
        .with(EFFECT, "not_applied");
    }
    let key = std::str::from_utf8(raw).unwrap_or_default();
    let (method, target) = method_and_target(Records::new(&request.head));
    let digest = request_digest(method, target, request.body.as_slice());
    let slot = (by.actor.to_owned(), key.to_owned());
    let skey = idemp_store_key(by.actor, key);
    let leg_key = busbar_crypto::sha256(format!("{}\0{verb}\0{key}", by.actor).as_bytes());
    let leg_dh = member_leg_dh(verb, target, request.body.as_slice());
    let (answer, first, _) = idemp_guard(
        by.node.store(),
        IdempCfg {
            table: &REPLAYS,
            schema: "idemp.v1",
            replay_secs: REPLAY_SECS,
            replayed_msg: "this Idempotency-Key was already applied",
            persist_response: true,
            legacy: Some(("trust.v1", leg_key, leg_dh)),
        },
        (slot, skey, digest),
        async move {
            let (ans, applied) = decide.await;
            let indet = !applied && (ans.status >= 500 || crate::keys::is_indeterminate(&ans));
            (ans, applied, indet, Some(by.node.ledger().generation()))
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
    pub(crate) raw_operation: Option<&'a [u8]>,
}

impl<'a> By<'a> {
    busbar_engine::impl_one! {
        pub(crate) fn of(node: &'a Node, actor: &'a str, request: &'a Request) -> Self { let raw_operation = crate::raw_header(Records::new(&request.head), "idempotency-key"); let operation = raw_operation.and_then(|v| std::str::from_utf8(v).ok()); Self { node, actor, operation, raw_operation } }
    }
}

struct Asked<'a> {
    key: &'a str,
    instance: &'a str,
    counterparty: &'a str,
    item: Option<&'a str>,
    reviewed: Reviewed<'a>,
}

busbar_engine::impl_one! {
    fn audited_as(approve: bool) -> (&'static str, &'static str) { if approve { ("trust_approve", "/api/v1/admin/trust/approve") } else { ("trust_revoke", "/api/v1/admin/trust/revoke") } }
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
    let is_indet = matches!(result, Err(Undecided::Unkept));
    let verdict = if applied {
        "applied"
    } else if is_indet {
        "degraded"
    } else {
        "rejected"
    };
    trust_row(by, approve, verdict, &data);
    if applied {
        by.node.ledger().seal_admin(answer.status);
    }
    if is_indet {
        (answer, false)
    } else {
        (
            answer.with(EFFECT, if applied { "applied" } else { "not_applied" }),
            applied,
        )
    }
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
        Undecided::Unkept => (503, "service_unavailable", "the store commit outcome is unknown; inspect state before retrying"),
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
