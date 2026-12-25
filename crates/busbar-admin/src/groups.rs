// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The group routes (rc1's `/api/v1/admin/groups` family) and the configuration generation every config write
//! publishes. The base groups are config.yaml's `groups:` block (read-only over the API: rc1's `base_defined`); the
//! rest are created, replaced, patched and deleted here, or auto-provisioned as a leaf by a key mint naming a
//! `parent`. Every refused change answers rc1's coded envelope and changes nothing.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use busbar_engine::store::{
    host_cas_guarded_sync, host_get_sync, host_scan_fold, CoreStore, HostCasGuard, Op, Outcome,
    Scope, StoreError,
};
use busbar_engine::Keys;
use busbar_plugin_sdk::json;
use busbar_plugin_sdk::yaml::{self, prelude::*};

use crate::{object, quote, Answer};

const GEN_INSTANCE: &str = "busbar.config.generation.v1";
const GEN_SCHEMA: &str = "generation";
const GEN_KEY: &[u8] = b"generation";
const OVERLAY_INSTANCE: &str = "admin-overlay";
const OVERLAY_SCHEMA: &str = "overlay";
const GROUPS_KEY: &[u8] = b"groups";
const CONFIG_DIGEST_KEY: &[u8] = b"config_digest";
const TRANSITION_PENDING_KEY: &[u8] = b"transition_pending";
const BOOT_CLAIMS_KEY: &[u8] = b"boot_claims";
const BOOT_CLAIM_TTL_MS: u64 = 15_000;
const TRANSITION_TTL_MS: u64 = 30_000;

/// Persistent state of an active two-phase Store transition (`H10`).
#[derive(Clone, Debug)]
pub struct TransitionState {
    pub payload: Vec<u8>,
    pub prev: [Option<Vec<u8>>; 4],
    pub staged: [Option<Vec<u8>>; 3],
    pub prev_notary: NotarySnap,
}

/// Staged Store bytes (`gen`, `dig`, `grp`, optional updated transition payload) captured during boot registration (`H10`).
pub type StagedBootBytes = (Vec<u8>, Vec<u8>, Vec<u8>, Option<Vec<u8>>);
/// Planned plugin anti-downgrade high-water CAS update: `(name, prev_hw, next_hw, prev_orig, is_first_party)` (`H10`/`H26`).
pub type HighWaterUpdate = (String, Option<String>, String, Option<Vec<u8>>, bool);

impl TransitionState {
    busbar_engine::impl_one! {
        pub fn record_staged(&mut self, staged: Option<StagedBootBytes>) { if let Some((g, d, gr, next_payload)) = staged { self.staged = [Some(g), Some(d), Some(gr)]; if let Some(p) = next_payload { self.payload = p; } } }
    }
}

/// Result of boot group/digest registration: active boot-claim token (`H1`) and exact staged Store bytes (`H10`).
pub type BootRegistration = (Option<String>, Option<StagedBootBytes>);
type OptBytes4 = [Option<Vec<u8>>; 4];
type OptBytes3 = [Option<Vec<u8>>; 3];
pub(crate) type BootGuard<'a> = (Option<&'a [u8]>, Option<&'a [u8]>);
type NotaryNamespace = ([u8; 16], Vec<(Vec<u8>, Vec<u8>)>);
type NotarySnap = Vec<NotaryNamespace>;
type DecodedTransition = (String, u64, OptBytes4, OptBytes3, NotarySnap);
type DecodedTransitionPhase = (String, u64, OptBytes4, OptBytes3, NotarySnap, bool);

busbar_engine::impl_one! {
    fn store_now_ms(store: &Arc<CoreStore>) -> Result<u64, String> { busbar_engine::store::run_sync(store, |s| async move { s.now().await.map(|t| t.saturating_mul(1000)).map_err(|e| format!("store clock: {e:?}")) }) }
    fn opt_hex(v: Option<&[u8]>) -> String { v.map_or_else(|| "null".to_owned(), |b| quote(&crate::hex(b))) }
    fn dec_opt_hex(v: &json::Value, k: &str) -> Option<Option<Vec<u8>>> { match v.get(k)? { x if x.is_null() => Some(None), x => Some(Some(busbar_plugin_sdk::codec::hex_decode(x.as_str()?.as_bytes())?.as_slice().to_vec())) } }
    fn encode_notary(snap: &[NotaryNamespace]) -> String { format!("[{}]", snap.iter().map(|(ns, rows)| format!("[{},[{}]]", quote(&crate::hex(ns)), rows.iter().map(|(k, v)| format!("[{},{}]", quote(&crate::hex(k)), quote(&crate::hex(v)))).collect::<Vec<_>>().join(","))).collect::<Vec<_>>().join(",")) }
    fn decode_notary(v: &json::Value) -> Option<NotarySnap> { let Some(arr) = v.get("notary") else { return Some(Vec::new()); }; let mut out = Vec::new(); for item in arr.as_array()? { let pair = item.as_array()?; if pair.len() != 2 { return None; } let ns: [u8; 16] = busbar_plugin_sdk::codec::hex_decode(pair[0].as_str()?.as_bytes())?.as_slice().try_into().ok()?; let mut rows = Vec::new(); for row in pair[1].as_array()? { let kv = row.as_array()?; if kv.len() != 2 { return None; } rows.push((busbar_plugin_sdk::codec::hex_decode(kv[0].as_str()?.as_bytes())?.as_slice().to_vec(), busbar_plugin_sdk::codec::hex_decode(kv[1].as_str()?.as_bytes())?.as_slice().to_vec())); } out.push((ns, rows)); } Some(out) }
    fn encode_tx(tid_hex: &str, exp_ms: u64, prev: [Option<&[u8]>; 4], stg: [Option<&[u8]>; 3], notary: &[NotaryNamespace]) -> Vec<u8> { encode_tx_phase(tid_hex, exp_ms, prev, stg, notary, false) }
    fn encode_tx_phase(tid_hex: &str, exp_ms: u64, prev: [Option<&[u8]>; 4], stg: [Option<&[u8]>; 3], notary: &[NotaryNamespace], staging: bool) -> Vec<u8> { format!(r#"{{"tid":{},"exp_ms":{exp_ms},"staging":{staging},"gen":{},"dig":{},"grp":{},"cfg":{},"sgen":{},"sdig":{},"sgrp":{},"notary":{}}}"#, quote(tid_hex), opt_hex(prev[0]), opt_hex(prev[1]), opt_hex(prev[2]), opt_hex(prev[3]), opt_hex(stg[0]), opt_hex(stg[1]), opt_hex(stg[2]), encode_notary(notary)).into_bytes() }
    fn decode_tx(raw: &[u8]) -> Option<DecodedTransition> { let (tid, exp, prev, stg, notary, _) = decode_tx_phase(raw)?; Some((tid, exp, prev, stg, notary)) }
    fn decode_tx_phase(raw: &[u8]) -> Option<DecodedTransitionPhase> { let v = json::parse_value(raw).ok()?; let prev = [dec_opt_hex(&v, "gen")?, dec_opt_hex(&v, "dig")?, dec_opt_hex(&v, "grp")?, dec_opt_hex(&v, "cfg")?]; let stg = [dec_opt_hex(&v, "sgen")?, dec_opt_hex(&v, "sdig")?, dec_opt_hex(&v, "sgrp")?]; let staging = v.get("staging").and_then(json::Value::as_bool).unwrap_or(false); Some((v.get("tid")?.as_str()?.to_owned(), v.get("exp_ms")?.as_u64()?, prev, stg, decode_notary(&v)?, staging)) }
    fn parse_boot_claims(raw: Option<&[u8]>, now_ms: u64) -> BTreeMap<String, u64> { let mut out = BTreeMap::new(); if let Some(b) = raw { if let Ok(v) = json::parse_value(b) { if let Some(obj) = v.as_object() { for (k, val) in obj.iter() { if let Some(exp) = val.as_u64().filter(|&e| e > now_ms) { out.insert(k.to_owned(), exp); } } } } } out }
    fn encode_boot_claims(claims: &BTreeMap<String, u64>) -> Vec<u8> { format!("{{{}}}", claims.iter().map(|(k, v)| format!("{}:{v}", quote(k))).collect::<Vec<_>>().join(",")).into_bytes() }
    /// Releases this node's transient boot claim from `store` once its notary lease is registered or boot fails (`H1`).
    pub fn release_boot_claim(store: &Arc<CoreStore>, token: &str) { let Ok(now_ms) = store_now_ms(store) else { return; }; for _ in 0..16 { let Ok(cur) = host_get_sync(store, OVERLAY_INSTANCE, OVERLAY_SCHEMA, BOOT_CLAIMS_KEY) else { return; }; let mut claims = parse_boot_claims(cur.as_deref(), now_ms); if claims.remove(token).is_none() { return; } let enc = encode_boot_claims(&claims); if matches!(host_cas_guarded_sync(store, &[], &[(OVERLAY_INSTANCE, OVERLAY_SCHEMA, BOOT_CLAIMS_KEY, cur.as_deref(), enc.as_slice())]), Ok(true)) { return; } } }
    /// Rolls back an expired/crashed Store transition conditioned on exact fence + intermediate state atomically with notary/rate-card namespaces (`H10`).
    pub(crate) fn recover_expired_transition(store: &Arc<CoreStore>, raw: &[u8]) -> Result<bool, String> { let Some((_, exp_ms, prev, stg, prev_notary, staging)) = decode_tx_phase(raw) else { return Err("corrupt store transition fence in destination store".to_owned()); }; let now_ms = store_now_ms(store)?; if now_ms < exp_ms { return Ok(false); } let raw_v = raw.to_vec(); busbar_engine::store::run_sync(store, move |s| async move { let (gs, os) = (Scope::host_private(GEN_INSTANCE).map_err(|e| format!("{e:?}"))?, Scope::host_private(OVERLAY_INSTANCE).map_err(|e| format!("{e:?}"))?); if s.get(&os, OVERLAY_SCHEMA, TRANSITION_PENDING_KEY).await.map_err(|e| format!("{e:?}"))?.as_deref() != Some(raw_v.as_slice()) { return Ok(true); }; if staging { let ops = [Op::Exact { scope: &os, schema: OVERLAY_SCHEMA, key: TRANSITION_PENDING_KEY, value: &raw_v }, Op::Delete { scope: &os, schema: OVERLAY_SCHEMA, key: TRANSITION_PENDING_KEY }]; return match s.commit(&ops).await.map_err(|e| format!("failed to clear expired staging fence: {e:?}"))? { Outcome::Applied => Ok(true), Outcome::Conflict => if s.get(&os, OVERLAY_SCHEMA, TRANSITION_PENDING_KEY).await.map_err(|e| format!("{e:?}"))?.as_deref() != Some(raw_v.as_slice()) { Ok(true) } else { Err("expired staging transition recovery conflicted".to_owned()) } }; } let mut ops = vec![Op::Exact { scope: &os, schema: OVERLAY_SCHEMA, key: TRANSITION_PENDING_KEY, value: &raw_v }, Op::Delete { scope: &os, schema: OVERLAY_SCHEMA, key: TRANSITION_PENDING_KEY }]; for (sc, sch, k, cur) in [(&gs, GEN_SCHEMA, GEN_KEY, stg[0].as_deref()), (&os, OVERLAY_SCHEMA, CONFIG_DIGEST_KEY, stg[1].as_deref()), (&os, OVERLAY_SCHEMA, GROUPS_KEY, stg[2].as_deref()), (&os, OVERLAY_SCHEMA, b"config".as_slice(), prev[3].as_deref())] { ops.push(match cur { Some(v) => Op::Exact { scope: sc, schema: sch, key: k, value: v }, None => Op::Absent { scope: sc, schema: sch, key: k } }); } for (sc, sch, k, p) in [(&gs, GEN_SCHEMA, GEN_KEY, prev[0].as_deref()), (&os, OVERLAY_SCHEMA, CONFIG_DIGEST_KEY, prev[1].as_deref()), (&os, OVERLAY_SCHEMA, GROUPS_KEY, prev[2].as_deref()), (&os, OVERLAY_SCHEMA, b"config".as_slice(), prev[3].as_deref())] { ops.push(match p { Some(v) => Op::Put { scope: sc, schema: sch, key: k, value: v }, None => Op::Delete { scope: sc, schema: sch, key: k } }); } match s.restore_raw_ns_ops(&prev_notary, &ops).await.map_err(|e| format!("failed to roll back destination notary state: {e:?}"))? { Outcome::Applied => Ok(true), Outcome::Conflict => if s.get(&os, OVERLAY_SCHEMA, TRANSITION_PENDING_KEY).await.map_err(|e| format!("{e:?}"))?.as_deref() != Some(raw_v.as_slice()) { Ok(true) } else { Err("expired store transition recovery conflicted with unexpected destination records".to_owned()) } } }) }
    /// Verifies `CONFIG_DIGEST_KEY` in `store` still matches this node's published config identity after lease registration (`H1`).
    pub fn verify_boot_digest(store: &Arc<CoreStore>, desired_source: &str, providers: &str, root_settings_json: &str) -> Result<(), String> { let want = config_identity(desired_source, providers, root_settings_json); let got = host_get_sync(store, OVERLAY_INSTANCE, OVERLAY_SCHEMA, CONFIG_DIGEST_KEY).map_err(|e| format!("failed to verify boot config digest: {e}"))?; if got.as_deref() != Some(want.as_bytes()) { return Err("authoritative config digest changed concurrently before lease registration; retry".to_owned()); } Ok(()) }
    /// Begins a two-phase crash-recoverable Store transition on destination `store`, acquiring the fence BEFORE snapshotting notary and rate-card namespaces (`H10`).
    pub fn begin_store_transition(store: &Arc<CoreStore>, node_num: u64) -> Result<TransitionState, String> { let nss = CoreStore::notary_namespaces(node_num); for _ in 0..8 { if let Some(pend) = host_get_sync(store, OVERLAY_INSTANCE, OVERLAY_SCHEMA, TRANSITION_PENDING_KEY).map_err(|e| format!("failed to read transition fence: {e}"))? { if recover_expired_transition(store, &pend)? { continue; } return Err("store transition already pending on destination store; retry".to_owned()); } let prev_gen = host_get_sync(store, GEN_INSTANCE, GEN_SCHEMA, GEN_KEY).map_err(|e| format!("failed to snapshot destination generation: {e}"))?; let prev_dig = host_get_sync(store, OVERLAY_INSTANCE, OVERLAY_SCHEMA, CONFIG_DIGEST_KEY).map_err(|e| format!("failed to snapshot destination digest: {e}"))?; let prev_grp = host_get_sync(store, OVERLAY_INSTANCE, OVERLAY_SCHEMA, GROUPS_KEY).map_err(|e| format!("failed to snapshot destination groups: {e}"))?; let prev_cfg = host_get_sync(store, OVERLAY_INSTANCE, OVERLAY_SCHEMA, b"config").map_err(|e| format!("failed to snapshot destination config: {e}"))?; let exp_ms = store_now_ms(store)?.saturating_add(TRANSITION_TTL_MS); let tid = crate::hex(&busbar_crypto::random::<16>().map_err(|_| "CSPRNG unavailable for transition fence".to_owned())?); let prev_r = [prev_gen.as_deref(), prev_dig.as_deref(), prev_grp.as_deref(), prev_cfg.as_deref()]; let stg_r = [prev_gen.as_deref(), prev_dig.as_deref(), prev_grp.as_deref()]; let staging_payload = encode_tx_phase(&tid, exp_ms, prev_r, stg_r, &[], true); let guards = [(GEN_INSTANCE, GEN_SCHEMA, GEN_KEY, prev_gen.as_deref()), (OVERLAY_INSTANCE, OVERLAY_SCHEMA, CONFIG_DIGEST_KEY, prev_dig.as_deref()), (OVERLAY_INSTANCE, OVERLAY_SCHEMA, GROUPS_KEY, prev_grp.as_deref()), (OVERLAY_INSTANCE, OVERLAY_SCHEMA, b"config".as_slice(), prev_cfg.as_deref())]; if !host_cas_guarded_sync(store, &guards, &[(OVERLAY_INSTANCE, OVERLAY_SCHEMA, TRANSITION_PENDING_KEY, None, staging_payload.as_slice())]).map_err(|e| format!("failed to stage store transition fence: {e}"))? { continue; } let clear_staging = |sp: &[u8]| { let sp_v = sp.to_vec(); let _ = busbar_engine::store::run_sync(store, move |s| async move { let os = Scope::host_private(OVERLAY_INSTANCE).map_err(|e| format!("{e:?}"))?; let _ = s.commit(&[Op::Exact { scope: &os, schema: OVERLAY_SCHEMA, key: TRANSITION_PENDING_KEY, value: &sp_v }, Op::Delete { scope: &os, schema: OVERLAY_SCHEMA, key: TRANSITION_PENDING_KEY }]).await; Ok::<_, String>(()) }); }; let nss_c = nss.clone(); let prev_notary = match busbar_engine::store::run_sync(store, move |s| async move { s.snapshot_raw_ns(&nss_c).await.map_err(|e| format!("failed to snapshot destination notary state: {e:?}")) }) { Ok(snap) => snap, Err(e) => { clear_staging(&staging_payload); return Err(e); } }; let payload = encode_tx(&tid, exp_ms, prev_r, stg_r, &prev_notary); if host_cas_guarded_sync(store, &guards, &[(OVERLAY_INSTANCE, OVERLAY_SCHEMA, TRANSITION_PENDING_KEY, Some(staging_payload.as_slice()), payload.as_slice())]).map_err(|e| { clear_staging(&staging_payload); format!("failed to finalize store transition fence: {e}") })? { let staged = [prev_gen.clone(), prev_dig.clone(), prev_grp.clone()]; return Ok(TransitionState { payload, prev: [prev_gen, prev_dig, prev_grp, prev_cfg], staged, prev_notary }); } clear_staging(&staging_payload); } Err("destination store changed concurrently while staging store transition; retry".to_owned()) }
    /// Finalizes a Store transition atomically: verifies `CONFIG_DIGEST_KEY` and all prior high-water/origin/floor preconditions, clears `TRANSITION_PENDING_KEY`, and writes any staged deployment ID, plugin pins, and release-keys floor in one Store commit (`H10`/`H26`).
    pub fn commit_store_transition(store: &Arc<CoreStore>, st: &TransitionState, pending_dep_id: Option<[u8; 16]>, hw_updates: &[HighWaterUpdate], keys_floor: Option<(u64, u64)>, expected_digest: Option<&str>) -> Result<(), String> { let (payload, hw_own, want_dig) = (st.payload.clone(), hw_updates.to_vec(), expected_digest.map(|s| s.as_bytes().to_vec())); busbar_engine::store::run_sync(store, move |s| async move { let (os, ds, ps) = (Scope::host_private(OVERLAY_INSTANCE).map_err(|e| format!("{e:?}"))?, Scope::host_private("busbar.deployment.v1").map_err(|e| format!("{e:?}"))?, Scope::host_private("plugins").map_err(|e| format!("{e:?}"))?); let kf_prev = keys_floor.and_then(|(old, _)| (old > 0).then(|| old.to_string().into_bytes())); let kf_next = keys_floor.map(|(_, new)| new.to_string().into_bytes()); let mut ops = vec![Op::Exact { scope: &os, schema: OVERLAY_SCHEMA, key: TRANSITION_PENDING_KEY, value: &payload }, Op::Delete { scope: &os, schema: OVERLAY_SCHEMA, key: TRANSITION_PENDING_KEY }]; ops.extend(want_dig.as_ref().map(|wd| Op::Exact { scope: &os, schema: OVERLAY_SCHEMA, key: CONFIG_DIGEST_KEY, value: wd })); if let Some(ref dep) = pending_dep_id { ops.push(Op::Absent { scope: &ds, schema: "id", key: b"id" }); ops.push(Op::Put { scope: &ds, schema: "id", key: b"id", value: dep.as_slice() }); } for (name, phw, ver, porig, fp) in &hw_own { ops.push(match phw.as_deref() { Some(p) => Op::Exact { scope: &ps, schema: "high_water", key: name.as_bytes(), value: p.as_bytes() }, None => Op::Absent { scope: &ps, schema: "high_water", key: name.as_bytes() } }); ops.push(match porig.as_deref() { Some(p) => Op::Exact { scope: &ps, schema: "pin_origin", key: name.as_bytes(), value: p }, None => Op::Absent { scope: &ps, schema: "pin_origin", key: name.as_bytes() } }); ops.push(Op::Put { scope: &ps, schema: "high_water", key: name.as_bytes(), value: ver.as_bytes() }); ops.push(Op::Put { scope: &ps, schema: "pin_origin", key: name.as_bytes(), value: if *fp { b"first_party" } else { b"third_party" } }); } if let Some(ref kn) = kf_next { ops.push(match kf_prev.as_deref() { Some(p) => Op::Exact { scope: &ps, schema: "keys_floor", key: b"release", value: p }, None => Op::Absent { scope: &ps, schema: "keys_floor", key: b"release" } }); ops.push(Op::Put { scope: &ps, schema: "keys_floor", key: b"release", value: kn }); } match s.commit(&ops).await.map_err(|e| format!("{e:?}"))? { Outcome::Applied => Ok(()), Outcome::Conflict => Err("store transition fence, digest, deployment id, or floor changed concurrently; retry".to_owned()) } }) }
    /// Rolls back destination `store` notary/rate-card namespaces atomically with transition fence, generation, digest, groups, and config (`H10`).
    pub fn abort_store_transition(store: &Arc<CoreStore>, st: &TransitionState) -> Result<(), String> { let st = st.clone(); busbar_engine::store::run_sync(store, move |s| async move { let (gs, os) = (Scope::host_private(GEN_INSTANCE).map_err(|e| format!("{e:?}"))?, Scope::host_private(OVERLAY_INSTANCE).map_err(|e| format!("{e:?}"))?); let mut ops = vec![Op::Exact { scope: &os, schema: OVERLAY_SCHEMA, key: TRANSITION_PENDING_KEY, value: &st.payload }, Op::Delete { scope: &os, schema: OVERLAY_SCHEMA, key: TRANSITION_PENDING_KEY }]; for (sc, sch, k, cur) in [(&gs, GEN_SCHEMA, GEN_KEY, st.staged[0].as_deref()), (&os, OVERLAY_SCHEMA, CONFIG_DIGEST_KEY, st.staged[1].as_deref()), (&os, OVERLAY_SCHEMA, GROUPS_KEY, st.staged[2].as_deref()), (&os, OVERLAY_SCHEMA, b"config".as_slice(), st.prev[3].as_deref())] { ops.push(match cur { Some(v) => Op::Exact { scope: sc, schema: sch, key: k, value: v }, None => Op::Absent { scope: sc, schema: sch, key: k } }); } for (sc, sch, k, prev) in [(&gs, GEN_SCHEMA, GEN_KEY, st.prev[0].as_deref()), (&os, OVERLAY_SCHEMA, CONFIG_DIGEST_KEY, st.prev[1].as_deref()), (&os, OVERLAY_SCHEMA, GROUPS_KEY, st.prev[2].as_deref()), (&os, OVERLAY_SCHEMA, b"config".as_slice(), st.prev[3].as_deref())] { ops.push(match prev { Some(v) => Op::Put { scope: sc, schema: sch, key: k, value: v }, None => Op::Delete { scope: sc, schema: sch, key: k } }); } match s.restore_raw_ns_ops(&st.prev_notary, &ops).await.map_err(|e| format!("failed to roll back destination notary state: {e:?}"))? { Outcome::Applied => Ok(()), Outcome::Conflict => Err("abort_store_transition conflicted with concurrent destination change".to_owned()) } }) }
}

/// rc1's `MAX_GROUP_NAME_LEN`.
const MAX_NAME: usize = 256;
/// The fields of a group definition (rc1's `GroupCfg`, `deny_unknown_fields`).
const FIELDS: &str = "`parent`, `enabled`, `limits`, `child_default`";
/// The words of a limit that qualify its metric rather than name it.
const QUALIFIERS: &str =
    "per of member_set on_exhaust on_exhaustion downgrade_to on_session_exhaust";
/// Non-metric tuning keys ignored when locating a limit's metric key.
const LIMIT_META: &str = "hard soft burst reserve action on_exceeded mode window currency";
/// The locked group table.
type Rows<'a> = MutexGuard<'a, BTreeMap<String, Group>>;

/// One group definition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Group {
    parent: Option<String>,
    enabled: bool,
    /// The limits, each as its JSON view.
    limits: Vec<String>,
    /// The `child_default` template's limits, when the group sets one.
    child_default: Option<Vec<String>>,
    /// Creation instance token for auto-provisioned leaves so stale rollbacks cannot delete independently recreated groups.
    rev: Option<u64>,
}

impl Default for Group {
    fn default() -> Self {
        Self {
            parent: None,
            enabled: true,
            limits: Vec::new(),
            child_default: None,
            rev: None,
        }
    }
}

fn next_group_rev() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let seq = NEXT.fetch_add(1, Ordering::Relaxed);
    let rand = busbar_crypto::random::<8>()
        .map(u64::from_le_bytes)
        .unwrap_or(0);
    let v = (rand ^ seq.rotate_left(17)).wrapping_add(seq);
    if v == 0 {
        1
    } else {
        v
    }
}

impl Group {
    busbar_engine::impl_one! {
        fn read(value: &Value) -> Result<Self, String> { Self::read_raw(value, None) }
        fn read_with_sets(value: &Value, known_sets: &[&str]) -> Result<Self, String> { Self::read_raw(value, Some(known_sets)) }
        fn read_raw(value: &Value, known_sets: Option<&[&str]>) -> Result<Self, String> { let mut group = Self::default(); if value.is_null() { return Ok(group); } let pairs = value.as_mapping().ok_or("invalid type: expected struct GroupCfg")?; for (key, value) in pairs { match key.as_str().unwrap_or_default() { "parent" if value.is_null() => group.parent = None, "parent" => { group.parent = Some(value.as_str().ok_or("invalid type for `parent`: expected a string")?.to_owned()); } "enabled" if value.is_null() => {} "enabled" => { group.enabled = value.as_bool().ok_or("invalid type for `enabled`: expected a boolean")?; } "limits" => group.limits = limits(value, known_sets)?, "child_default" if value.is_null() => group.child_default = None, "child_default" => { let pairs = value.as_mapping().ok_or("invalid type for `child_default`: expected struct ChildDefault")?; let mut template = Vec::new(); for (k, v) in pairs { match k.as_str().unwrap_or_default() { "limits" => template = limits(v, known_sets)?, other => return Err(format!("unknown field `{other}`, expected `limits`")) } } group.child_default = Some(template); } other => return Err(format!("unknown field `{other}`, expected one of {FIELDS}")) } } Ok(group) }
    }

    fn view(&self, name: &str) -> String {
        let mut out = format!(r#"{{"name":{}"#, quote(name));
        if let Some(p) = &self.parent {
            let _ = write!(out, r#","parent":{}"#, quote(p));
        }
        let lims = self.limits.join(",");
        let _ = write!(out, r#","enabled":{},"limits":[{lims}]"#, self.enabled);
        if let Some(t) = &self.child_default {
            let _ = write!(out, r#","child_default":[{}]"#, t.join(","));
        }
        out.push('}');
        out
    }

    busbar_engine::impl_one! {
        fn encode_json(&self) -> String { let mut out = format!(r#"{{"parent":{},"enabled":{},"limits":[{}],"child_default":"#, crate::opt_quote(self.parent.as_deref()), self.enabled, self.limits.join(",")); match &self.child_default { Some(t) => { let _ = write!(out, "[{}]", t.join(",")); } None => out.push_str("null") } if let Some(rev) = self.rev { let _ = write!(out, r#","rev":{rev}"#); } out.push('}'); out }
        fn decode_json(v: &json::Value) -> Option<Self> { let _ = v.as_object()?; let parent = match v.get("parent") { None => None, Some(p) if p.is_null() => None, Some(p) => Some(p.as_str()?.to_owned()) }; let enabled = v.get("enabled")?.as_bool()?; let read_lims = |arr: &json::Value| -> Option<Vec<String>> { arr.as_array()?.iter().map(|x| { let s = json::to_string(x).ok()?; busbar_config::Limit::of_view(&s)?; Some(s) }).collect() }; let limits = read_lims(v.get("limits")?)?; let child_default = match v.get("child_default") { None => None, Some(c) if c.is_null() => None, Some(c) => Some(read_lims(c)?) }; let rev = match v.get("rev") { None => None, Some(r) if r.is_null() => None, Some(r) => Some(r.as_u64()?) }; Some(Self { parent, enabled, limits, child_default, rev }) }
    }
}

busbar_engine::impl_one! {
    fn limits(value: &Value, known_sets: Option<&[&str]>) -> Result<Vec<String>, String> { if value.is_null() { return Ok(Vec::new()); } let items = value.as_sequence().ok_or("invalid type for `limits`: expected a sequence")?; let mut out = Vec::with_capacity(items.len()); for item in items { let pairs = item.as_mapping().ok_or("invalid type for a limit: expected a mapping")?; let alias = busbar_config::frozen_customer_text::METRIC_LABEL_GROUP; let mut metrics = pairs.iter().filter_map(|(k, v)| k.as_str().filter(|k| !k.is_empty() && *k != alias && !QUALIFIERS.split(' ').any(|w| w == *k) && !LIMIT_META.split(' ').any(|w| w == *k)).map(|k| (k, v))).filter(|(_, v)| !v.is_null()); let Some((metric, amount)) = metrics.next().and_then(|(k, v)| Some((k, v.as_u64()?))) else { return Err("a limit names no metric with an amount".into()); }; if metrics.next().is_some() { return Err("a limit must name at most one metric".into()); } let field = |w: &str| pairs.iter().find(|(k, _)| k.as_str() == Some(w)).map(|(_, v)| v); if field("per").is_some_and(|v| !v.is_null() && v.as_str().and_then(busbar_config::Per::parse).is_none()) { return Err("invalid `per`: expected minute, hour, day, month, or total".into()); } let str_opt = |w: &str| -> Result<Option<&str>, String> { match field(w).filter(|v| !v.is_null()) { None => Ok(None), Some(v) => v.as_str().filter(|s| !s.is_empty()).map(Some).ok_or_else(|| format!("`{w}` must be a non-empty string")) } }; let scope = match (str_opt("member_set")?, str_opt(alias)?) { (Some(a), Some(b)) if a != b => return Err(format!("`member_set` and `{alias}` conflict")), (a, b) => a.or(b) }; if let (Some(set), Some(sets)) = (scope, known_sets) { if !sets.contains(&set) { return Err(format!("unknown member_set `{set}`")); } } let of = str_opt("of")?; if metric == "amount" && of.is_none() { return Err("a limit using `amount` requires a non-empty `of`".into()); }; if let Some(why) = busbar_config::limit_refusal(item) { return Err(why.to_owned()); } let mut view = format!(r#"{{"metric":{}"#, quote(metric)); if let Some(of) = of { let _ = write!(view, r#","of":{}"#, quote(of)); } let _ = write!(view, r#","amount":{amount}"#); for word in QUALIFIERS.split(' ').filter(|w| !matches!(*w, "of" | "member_set")) { if let Some(text) = str_opt(word)? { let _ = write!(view, r#",{}:{}"#, quote(word), quote(text)); } } if let Some(set) = scope { let _ = write!(view, r#","member_set":{}"#, quote(set)); } view.push('}'); if busbar_config::Limit::of_view(&view).is_none() { return Err("invalid limit".into()); } out.push(view); } Ok(out) }
    fn check_overlay_sets(cand: &BTreeMap<String, Group>, known_sets: &[&str]) -> Result<(), String> { for (name, g) in cand { for raw in g.limits.iter().chain(g.child_default.iter().flatten()) { if let Some(ms) = busbar_config::Limit::of_view(raw).and_then(|l| l.member_set) { if !known_sets.contains(&ms.as_str()) { return Err(format!("group `{name}` references unknown member_set `{ms}`")); } } } } Ok(()) }
    pub fn config_identity(desired_source: &str, providers: &str, root_settings_json: &str) -> String { let rs = if root_settings_json.is_empty() { "{}" } else { root_settings_json }; let src = match yaml::from_str::<Value>(desired_source) { Ok(mut v) if v.is_mapping() => { if let Some(m) = v.as_mapping_mut() { m.retain(|(k, _)| k.as_str() != Some("node")); } crate::control::to_json(&v) } _ => desired_source.to_owned() }; crate::hex(&busbar_crypto::sha256(format!("{src}\0{providers}\0{rs}").as_bytes())) }
}

busbar_engine::impl_one! {
    /// The base groups `source` defines, refused when one states a field or a limit the group tree cannot read.
    fn base_of(source: &str) -> Result<(BTreeMap<String, Group>, BaseGroups), String> { let doc = yaml::from_str::<Value>(source).unwrap_or(Value::Null); let (mut rows, mut names) = (BTreeMap::new(), Vec::new()); let stated = doc.get("groups").and_then(Value::as_mapping); for (name, cfg) in stated.into_iter().flatten() { let Some(name) = name.as_str() else { continue; }; let group = Group::read(cfg).map_err(|why| format!("groups.{name}: {why}"))?; names.push(name.to_owned()); rows.insert(name.to_owned(), group); } let metered = busbar_config::parse_limit_groups(source); Ok((rows, (names, metered, busbar_config::parse_frozen_groups(source)),)) }
}

/// Why the `groups:` block of `source` cannot be run, when it cannot.
pub(crate) fn judge(source: &str) -> Option<String> {
    base_of(source).err()
}

type BaseGroups = (Vec<String>, Vec<busbar_config::Group>, Vec<String>);
type RebasedGroups = (Option<(BTreeMap<String, Group>, BaseGroups)>, String);
/// A leaf a mint provisioned, and the generation that committed it.
type Provisioned = (Group, u64);
type StoredBase = ([u8; 32], BTreeMap<String, Group>);

/// The groups, and the configuration generation (rc1's `config_generation`): every config write publishes the next.
#[derive(Debug, Default)]
pub(crate) struct Groups {
    generation: AtomicU64,
    /// Monotonic floor of generations committed in Store (updated on CAS commit before snapshot publish).
    committed_gen: AtomicU64,
    /// Generation of the currently installed `rows` map (prevents stale `install_rebased` from overwriting newer rows; M4).
    rows_gen: AtomicU64,
    rows: Mutex<BTreeMap<String, Group>>,
    /// Base groups defined by config.yaml's `groups:` (names + boot-identical metered/frozen parse).
    base: Mutex<BaseGroups>,
    /// Authoritative full configuration identity `(source, providers)` this node's local base reflects (H1 + H3).
    local_digest: Mutex<String>,
    /// In-flight mint/patch references per group name, with the leaf one of them provisioned until it is recorded.
    /// Always updated under `rows`.
    pins: Mutex<BTreeMap<String, (usize, Option<Provisioned>)>>,
    /// Unconfirmed auto-provisioned leaf rollbacks retained until Store deletion succeeds or group acquires dependants.
    pending_rollbacks: Mutex<BTreeMap<String, Group>>,
    /// `limits.max_auto_provisioned_groups`: the most leaves mints may provision; 0 is unlimited.
    max_auto: AtomicU64,
    /// The base groups of the stored configuration overlay, by the digest of its bytes.
    stored_base: Mutex<Option<StoredBase>>,
    /// Set whenever `rows` changes so `meter_groups()` always republishes even if generation was already bumped.
    rows_dirty: AtomicBool,
    store: Option<Arc<CoreStore>>,
}

enum MutOut {
    Apply(u16, String),
    Noop(u16, String),
}

/// Active reference pinning a group across an in-flight key mutation so concurrent rollbacks or deletes cannot remove it.
pub(crate) struct GroupPin<'a> {
    groups: &'a Groups,
    name: String,
    pub(crate) provisioned: bool,
    pub(crate) committed_gen: Option<u64>,
    gen_raw: Option<Vec<u8>>,
    released: bool,
}

impl GroupPin<'_> {
    busbar_engine::impl_one! {
        pub(crate) fn gen_guard(&self) -> Option<HostCasGuard<'_>> { self.groups.store.is_some().then_some((GEN_INSTANCE, GEN_SCHEMA, GEN_KEY, self.gen_raw.as_deref())) }
        /// Releases the pin and keeps the group. Answers the generation that provisioned it when this is the first of its mints to commit, so the creation is recorded once even when the mint that made it failed.
        pub(crate) fn commit(mut self) -> Option<u64> { let _rows = self.groups.rows(); let (_, made) = self.groups.unpin_locked(&self.name, true); crate::lock_of(&self.groups.pending_rollbacks).remove(&self.name); self.released = true; made.map(|(_, gen)| gen) }
        pub(crate) fn rollback(mut self, keys: &Keys) -> Result<Option<u64>, Answer> { let mut rows = self.groups.rows(); let (rem, auto) = self.groups.unpin_locked(&self.name, false); self.released = true; let Some((expected, _)) = auto.filter(|_| rem == 0) else { return Ok(None); }; let name = self.name.clone(); let (res, gen) = self.groups.mutate_cas_guarded(&mut rows, None, Some(keys), None, |cand, auth| { let ks = auth.unwrap_or(&[]); if cand.get(&name) != Some(&expected) || cand.values().any(|g| g.parent.as_deref() == Some(name.as_str())) || ks.iter().any(|k| k.deleted_at.is_none() && k.group.as_deref() == Some(name.as_str())) { return Ok(MutOut::Noop(200, String::new())); } cand.remove(&name); if cand.iter().any(|(n, g)| tree_error(cand, n, g).is_some()) { return Ok(MutOut::Noop(200, String::new())); } Ok(MutOut::Apply(204, String::new())) }); if res.status >= 300 { crate::lock_of(&self.groups.pending_rollbacks).insert(name.clone(), expected); busbar_host::say!(2, "busbar: warning: failed to roll back auto-provisioned group `{name}` in store (status {}); queued for retry", res.status); return Err(res); } crate::lock_of(&self.groups.pending_rollbacks).remove(&name); Ok(gen) }
    }
}

impl Drop for GroupPin<'_> {
    busbar_engine::impl_one! { fn drop(&mut self) { if !self.released { let _rows = self.groups.rows(); let (rem, auto) = self.groups.unpin_locked(&self.name, false); if let Some((expected, _)) = auto.filter(|_| rem == 0) { crate::lock_of(&self.groups.pending_rollbacks).insert(self.name.clone(), expected); } } } }
}

busbar_engine::impl_one! {
    fn malformed(what: &str, why: &str) -> Answer { Answer::refuse(400, "malformed_body", format!("malformed {what} body: {why}")) }
    fn not_found(name: &str) -> Answer { Answer::refuse(404, "unknown_resource", format!("group `{name}` not found")) }
    fn base_owned(name: &str) -> Answer { Answer::refuse(409, "base_defined", format!("group `{name}` is defined in the base config file; edit config.yaml (the API cannot silently shadow operator file config)")) }
}

busbar_engine::impl_one! {
    fn parse_generation(raw: Option<&[u8]>) -> Result<u64, String> { match raw { None => Ok(0), Some(b) => std::str::from_utf8(b).map_err(|_| "corrupt durable config generation".to_owned())?.trim().parse::<u64>().map_err(|_| "corrupt durable config generation".to_owned()) } }
    fn encode_overlay(map: &BTreeMap<String, Group>, base_names: &[String]) -> Vec<u8> { let mut out = String::from("{"); for (name, g) in map.iter().filter(|(n, _)| !base_names.iter().any(|b| b == *n)) { if out.len() > 1 { out.push(','); } let _ = write!(out, "{}:{}", quote(name), g.encode_json()); } out.push('}'); out.into_bytes() }
    fn raw_overlay_non_empty(raw: &[u8]) -> Result<bool, String> { let val = json::parse_value(raw).map_err(|e| format!("corrupt durable groups overlay JSON: {e}"))?; let obj = val.as_object().ok_or_else(|| "corrupt durable groups overlay: expected JSON object".to_owned())?; Ok(!obj.is_empty()) }
    fn decode_overlay_into(raw: &[u8], base_names: &[String], rows: &mut BTreeMap<String, Group>) -> Result<(), String> { let val = json::parse_value(raw).map_err(|e| format!("corrupt durable groups overlay JSON: {e}"))?; let obj = val.as_object().ok_or_else(|| "corrupt durable groups overlay: expected JSON object".to_owned())?; let mut added = Vec::new(); for (k, v) in obj.iter() { if base_names.iter().any(|b| b == k) { continue; } let g = Group::decode_json(v).ok_or_else(|| format!("corrupt durable group entry `{k}` in overlay, or one holding a limit this release refuses (no `per`, or `on_exhaust: downgrade`)"))?; rows.insert(k.to_owned(), g); added.push(k.to_owned()); } for name in &added { if let Some(why) = rows.get(name).and_then(|g| tree_error(rows, name, g)) { return Err(format!("corrupt durable group tree for `{name}`: {why}")); } } Ok(()) }
    fn store_unavail(why: impl std::fmt::Display) -> Answer { Answer::refuse(503, "store_unavailable", format!("failed to persist configuration state: {why}")) }
    fn store_indet(why: impl std::fmt::Display) -> Answer { Answer::refuse(503, "store_indeterminate", format!("configuration commit outcome unknown: {why}")) }
    fn cas_err(why: String) -> Answer { if why.contains("Unavailable(") || why.contains("Corrupt") || why.contains("panicked") { store_indet(why) } else { store_unavail(why) } }
    fn stale_gen() -> Answer { Answer::refuse(409, "stale_if_match", "configuration generation changed before this write") }
    fn stale_cfg() -> Answer { Answer::conflict("stale_config", "authoritative configuration changed in Store; reload this node before mutating") }
}

impl Groups {
    busbar_engine::impl_one! {
        /// Installs the base an apply or reload published at `next_gen`. Groups a mint committed after it keep their
        /// place over the new base.
        pub(crate) fn install_rebased(&self, rebased: Option<RebasedGroups>, next_gen: u64) { if let Some((rows_base, next_digest)) = rebased { let (mut rows, mut base) = (self.rows(), crate::lock_of(&self.base)); let newer = self.rows_gen.load(Ordering::Acquire) > next_gen; if let Some((mut next_rows, next_base)) = rows_base { if newer { next_rows.retain(|name, _| next_base.0.contains(name)); for (name, group) in rows.iter() { if !base.0.contains(name) && !next_base.0.contains(name) { next_rows.insert(name.clone(), group.clone()); } } } (*rows, *base) = (next_rows, next_base); self.rows_dirty.store(true, Ordering::Release); }; if !newer { self.rows_gen.store(next_gen, Ordering::Release); } *crate::lock_of(&self.local_digest) = next_digest; } self.publish_generation(next_gen); }
    }

    busbar_engine::impl_one! {
        #[cfg(test)]
        pub(crate) fn from_config(source: &str) -> Self { Self::from_config_in(source, None) }
        #[cfg(test)]
        pub(crate) fn from_config_in(source: &str, store: Option<Arc<CoreStore>>) -> Self { Self::try_from_config_in(source, source, "", "{}", None, true, store, false, &[]).unwrap_or_else(|why| panic!("{why}")) }
        fn rows(&self) -> Rows<'_> { crate::lock_of(&self.rows) }
        pub(crate) fn generation(&self) -> u64 { self.generation.load(Ordering::Acquire) }
        pub(crate) fn publish_generation(&self, next: u64) { self.committed_gen.fetch_max(next, Ordering::AcqRel); self.generation.fetch_max(next, Ordering::AcqRel); }
    }

    busbar_engine::impl_one! {
        #[cfg(test)]
        pub(crate) fn try_from_config_in(source: &str, desired_source: &str, providers: &str, root_settings_json: &str, boot_guard: Option<BootGuard<'_>>, allow_digest_replace: bool, store: Option<Arc<CoreStore>>, config_only: bool, known_sets: &[&str]) -> Result<Self, String> { Self::try_from_config_boot(source, desired_source, providers, root_settings_json, boot_guard, None, allow_digest_replace, store, config_only, known_sets).map(|(g, _)| g) }
        pub(crate) fn try_from_config_boot(source: &str, desired_source: &str, providers: &str, root_settings_json: &str, boot_guard: Option<BootGuard<'_>>, tx_guard: Option<&[u8]>, allow_digest_replace: bool, store: Option<Arc<CoreStore>>, config_only: bool, known_sets: &[&str]) -> Result<(Self, BootRegistration), String> { let (base_rows, base) = base_of(source)?; let names = &base.0; let local_digest = config_identity(desired_source, providers, root_settings_json); let (rows, boot_gen, reg) = if let Some(ref s) = store { let mut loaded = None; for _ in 0..32 { let pend_cur = host_get_sync(s, OVERLAY_INSTANCE, OVERLAY_SCHEMA, TRANSITION_PENDING_KEY).map_err(|e| format!("failed to read transition fence: {e}"))?; if let Some(want_tx) = tx_guard { if pend_cur.as_deref() != Some(want_tx) { return Err("store transition fence changed concurrently; retry".to_owned()); } } else if let Some(ref raw_tx) = pend_cur { if recover_expired_transition(s, raw_tx)? { continue; } return Err("store transition in progress; retry".to_owned()); } let gen_cur = host_get_sync(s, GEN_INSTANCE, GEN_SCHEMA, GEN_KEY).map_err(|e| format!("failed to read durable config generation: {e}"))?; let dig_cur = host_get_sync(s, OVERLAY_INSTANCE, OVERLAY_SCHEMA, CONFIG_DIGEST_KEY).map_err(|e| format!("failed to read durable config digest: {e}"))?; let cfg_cur = host_get_sync(s, OVERLAY_INSTANCE, OVERLAY_SCHEMA, b"config").map_err(|e| format!("failed to read durable config overlay: {e}"))?; let claims_cur = host_get_sync(s, OVERLAY_INSTANCE, OVERLAY_SCHEMA, BOOT_CLAIMS_KEY).map_err(|e| format!("failed to read boot claims: {e}"))?; let now_ms = store_now_ms(s)?; let mut active_claims = parse_boot_claims(claims_cur.as_deref(), now_ms); let mut foreign = false; if let Some((exp_cfg, exp_gen)) = boot_guard { if cfg_cur.as_deref() != exp_cfg { return Err("config overlay changed concurrently during boot; retry".to_owned()); } else if dig_cur.as_deref().is_some_and(|d| d != local_digest.as_bytes()) { let live = busbar_engine::audit::has_live_peers_sync(s).unwrap_or(true) || !active_claims.is_empty(); if gen_cur.as_deref() != exp_gen || !allow_digest_replace || live { foreign = true; } } } let write_dig = if foreign { dig_cur.as_deref().unwrap_or(local_digest.as_bytes()) } else { local_digest.as_bytes() }; let stored = parse_generation(gen_cur.as_deref())?; let next = stored.saturating_add(1); let nb = next.to_string().into_bytes(); if config_only { let guards = [(OVERLAY_INSTANCE, OVERLAY_SCHEMA, TRANSITION_PENDING_KEY, tx_guard), (OVERLAY_INSTANCE, OVERLAY_SCHEMA, b"config".as_slice(), cfg_cur.as_deref()), (OVERLAY_INSTANCE, OVERLAY_SCHEMA, CONFIG_DIGEST_KEY, dig_cur.as_deref())]; if host_cas_guarded_sync(s, &guards, &[(GEN_INSTANCE, GEN_SCHEMA, GEN_KEY, gen_cur.as_deref(), nb.as_slice())]).map_err(|e| format!("failed to advance boot config generation: {e}"))? { loaded = Some((base_rows.clone(), next, (None, None))); break; } } else { let boot_tok = crate::hex(&busbar_crypto::random::<16>().map_err(|_| "CSPRNG unavailable for boot claim".to_owned())?); active_claims.insert(boot_tok.clone(), now_ms.saturating_add(BOOT_CLAIM_TTL_MS)); let next_claims = encode_boot_claims(&active_claims); let grp_cur = host_get_sync(s, OVERLAY_INSTANCE, OVERLAY_SCHEMA, GROUPS_KEY).map_err(|e| format!("failed to read durable groups overlay: {e}"))?; let mut cand = base_rows.clone(); if let Some(ref raw) = grp_cur { decode_overlay_into(raw, names, &mut cand)?; check_overlay_sets(&cand, known_sets)?; } let keep_grp = grp_cur.as_deref().unwrap_or(b"{}"); let next_tx = if let Some(want_tx) = tx_guard { let Some((tid, exp_ms, prev, _, prev_notary)) = decode_tx(want_tx) else { return Err("corrupt store transition fence".to_owned()); }; Some(encode_tx(&tid, exp_ms, [prev[0].as_deref(), prev[1].as_deref(), prev[2].as_deref(), prev[3].as_deref()], [Some(nb.as_slice()), Some(write_dig), Some(keep_grp)], &prev_notary)) } else { None }; let mut guards = vec![(OVERLAY_INSTANCE, OVERLAY_SCHEMA, b"config".as_slice(), cfg_cur.as_deref())]; if next_tx.is_none() { guards.push((OVERLAY_INSTANCE, OVERLAY_SCHEMA, TRANSITION_PENDING_KEY, None)); } let mut writes = vec![(GEN_INSTANCE, GEN_SCHEMA, GEN_KEY, gen_cur.as_deref(), nb.as_slice()), (OVERLAY_INSTANCE, OVERLAY_SCHEMA, GROUPS_KEY, grp_cur.as_deref(), keep_grp), (OVERLAY_INSTANCE, OVERLAY_SCHEMA, CONFIG_DIGEST_KEY, dig_cur.as_deref(), write_dig), (OVERLAY_INSTANCE, OVERLAY_SCHEMA, BOOT_CLAIMS_KEY, claims_cur.as_deref(), next_claims.as_slice())]; writes.extend(next_tx.as_ref().map(|nt| (OVERLAY_INSTANCE, OVERLAY_SCHEMA, TRANSITION_PENDING_KEY, tx_guard, nt.as_slice()))); if host_cas_guarded_sync(s, &guards, &writes).map_err(|e| format!("failed to advance boot config generation: {e}"))? { if foreign { busbar_host::say!(2, " WARN busbar: authoritative config digest in Store differs from boot config; keeping Store digest while peers are live (admin writes stay refused as stale_config until reload)"); } loaded = Some((cand, next, (Some(boot_tok), Some((nb, write_dig.to_vec(), keep_grp.to_vec(), next_tx))))); break; } } } loaded.ok_or_else(|| "boot config generation CAS conflict after retries".to_owned())? } else { (base_rows, 0, (None, None)) }; Ok((Self { generation: AtomicU64::new(boot_gen), committed_gen: AtomicU64::new(boot_gen), rows_gen: AtomicU64::new(boot_gen), base: Mutex::new(base), max_auto: AtomicU64::new(0), stored_base: Mutex::default(), local_digest: Mutex::new(local_digest), rows: Mutex::new(rows), pins: Mutex::default(), pending_rollbacks: Mutex::default(), rows_dirty: AtomicBool::new(true), store }, reg)) }
    }

    busbar_engine::impl_one! {
        fn bump_local_gen(&self, expected_gen: Option<u64>) -> Result<u64, Answer> { match expected_gen { Some(exp) => self.committed_gen.compare_exchange(exp, exp.saturating_add(1), Ordering::AcqRel, Ordering::Acquire).map(|p| p.saturating_add(1)).map_err(|_| stale_gen()), None => Ok(self.committed_gen.fetch_add(1, Ordering::AcqRel).saturating_add(1)) } }
        pub(crate) fn try_publish_checked(&self, expected_gen: Option<u64>) -> Result<u64, Answer> { let Some(ref store) = self.store else { let next = self.bump_local_gen(expected_gen)?; self.generation.fetch_max(next, Ordering::AcqRel); return Ok(next); }; for _ in 0..32 { let gen_cur = host_get_sync(store, GEN_INSTANCE, GEN_SCHEMA, GEN_KEY).map_err(store_unavail)?; let stored = parse_generation(gen_cur.as_deref()).map_err(store_unavail)?; if expected_gen.is_some_and(|e| stored != e) { return Err(stale_gen()); } let next = stored.max(self.committed_gen.load(Ordering::Acquire)).saturating_add(1); let nb = next.to_string().into_bytes(); let guards = [(OVERLAY_INSTANCE, OVERLAY_SCHEMA, TRANSITION_PENDING_KEY, None)]; let applied = host_cas_guarded_sync(store, &guards, &[(GEN_INSTANCE, GEN_SCHEMA, GEN_KEY, gen_cur.as_deref(), nb.as_slice())]).map_err(cas_err)?; if applied { self.publish_generation(next); return Ok(next); } } Err(store_unavail("CAS conflict after retries")) }
    /// Reports whether durable `(groups_overlay, plugin_version_pins)` overlays currently exist for shadowing checks (`M27`).
    pub(crate) async fn has_overlay_sections(&self) -> Result<(bool, bool), Answer> {
        let Some(ref store) = self.store else {
            return Ok((false, false));
        };
        let os = Scope::host_private(OVERLAY_INSTANCE).map_err(|e| store_unavail(format!("{e:?}")))?;
        let grp_raw = store.get(&os, OVERLAY_SCHEMA, GROUPS_KEY).await.map_err(|e| store_unavail(format!("{e:?}")))?;
        let has_grp = grp_raw.as_deref().map(raw_overlay_non_empty).transpose().map_err(store_unavail)?.unwrap_or(false);
        let has_pins = host_scan_fold(store, "plugins", "high_water", false, |acc, _, _| { *acc = true; Ok(()) }).await.map_err(store_unavail)?;
        Ok((has_grp, has_pins))
    }

    /// Atomically clears ONLY first-party `plugins/high_water/*` pins while preserving `third_party` and untagged legacy pins (`H26`/`H32`).
    pub(crate) async fn clear_plugin_versions_durable(&self, expected_gen: Option<u64>) -> Result<(bool, u64), Answer> {
        let Some(ref store) = self.store else { return self.verify_gen_noop(expected_gen).await.map(|g| (false, g)); };
        let (gs, os, ps) = (Scope::host_private(GEN_INSTANCE).map_err(|e| store_unavail(format!("{e:?}")))?, Scope::host_private(OVERLAY_INSTANCE).map_err(|e| store_unavail(format!("{e:?}")))?, Scope::host_private("plugins").map_err(|e| store_unavail(format!("{e:?}")))?);
        for _ in 0..32 {
            let cur = store.get(&gs, GEN_SCHEMA, GEN_KEY).await.map_err(|e| store_unavail(format!("{e:?}")))?;
            let stored = parse_generation(cur.as_deref()).map_err(store_unavail)?;
            if expected_gen.is_some_and(|e| stored != e) { return Err(stale_gen()); }
            let all_hw = host_scan_fold(store, "plugins", "high_water", Vec::new(), |acc, k, v| { acc.push((k.to_vec(), v.to_vec())); Ok(()) }).await.map_err(store_unavail)?;
            let origins = host_scan_fold(store, "plugins", "pin_origin", BTreeMap::new(), |acc, k, v| { acc.insert(k.to_vec(), v.to_vec()); Ok(()) }).await.map_err(store_unavail)?;
            let mut hw_del = Vec::new();
            let mut orig_del = Vec::new();
            for (k, v) in all_hw {
                if origins.get(&k).map(Vec::as_slice) == Some(b"first_party") {
                    hw_del.push((k.clone(), v));
                    orig_del.push((k, b"first_party".to_vec()));
                }
            }
            for (k, ov) in &origins { if ov.as_slice() == b"first_party" && !orig_del.iter().any(|(ek, _)| ek == k) { orig_del.push((k.clone(), ov.clone())); } }
            if hw_del.is_empty() && orig_del.is_empty() {
                if store.get(&gs, GEN_SCHEMA, GEN_KEY).await.map_err(|e| store_unavail(format!("{e:?}")))?.as_deref() != cur.as_deref() { continue; }
                self.generation.fetch_max(stored, Ordering::AcqRel); return Ok((false, stored));
            }
            let next = stored.max(self.committed_gen.load(Ordering::Acquire)).saturating_add(1);
            let nb = next.to_string().into_bytes();
            let mut ops = Vec::with_capacity(3 + hw_del.len() * 2 + orig_del.len() * 2);
            ops.push(Op::Absent { scope: &os, schema: OVERLAY_SCHEMA, key: TRANSITION_PENDING_KEY });
            ops.push(match cur.as_deref() { Some(value) => Op::Exact { scope: &gs, schema: GEN_SCHEMA, key: GEN_KEY, value }, None => Op::Absent { scope: &gs, schema: GEN_SCHEMA, key: GEN_KEY } });
            ops.push(Op::Put { scope: &gs, schema: GEN_SCHEMA, key: GEN_KEY, value: &nb });
            for (k, v) in &hw_del { ops.push(Op::Exact { scope: &ps, schema: "high_water", key: k, value: v }); ops.push(Op::Delete { scope: &ps, schema: "high_water", key: k }); }
            for (k, v) in &orig_del { ops.push(Op::Exact { scope: &ps, schema: "pin_origin", key: k, value: v }); ops.push(Op::Delete { scope: &ps, schema: "pin_origin", key: k }); }
            if store.commit(&ops).await.map_err(|e| if matches!(e, StoreError::Unavailable(_) | StoreError::Corrupt) { store_indet(format!("{e:?}")) } else { store_unavail(format!("{e:?}")) })? == Outcome::Applied { self.publish_generation(next); return Ok((true, next)); }
        }
        Err(store_unavail("CAS conflict after retries"))
    }

    pub(crate) async fn verify_gen_noop(&self, expected_gen: Option<u64>) -> Result<u64, Answer> {
        let Some(ref store) = self.store else {
            let g = self.generation();
            return if expected_gen.is_some_and(|e| g != e) { Err(stale_gen()) } else { Ok(g) };
        };
        let gs = Scope::host_private(GEN_INSTANCE).map_err(|e| store_unavail(format!("{e:?}")))?;
        let cur = store.get(&gs, GEN_SCHEMA, GEN_KEY).await.map_err(|e| store_unavail(format!("{e:?}")))?;
        let stored = parse_generation(cur.as_deref()).map_err(store_unavail)?;
        if expected_gen.is_some_and(|e| stored != e) {
            return Err(stale_gen());
        }
        self.generation.fetch_max(stored, Ordering::AcqRel);
        Ok(stored)
    }

    /// Atomically validates candidate base groups against durable overlay (H1), enforces authoritative config identity (H3),
    /// and commits overlay writes/deletes and generation CAS without prematurely advancing the reader-visible generation.
    pub(crate) async fn publish_with_overlay(
        &self,
        next_source: Option<&str>,
        next_identity: Option<(&str, &str, &str)>,
        require_local_digest: bool,
        known_sets: &[&str],
        guards: &[(&[u8], Option<&[u8]>)],
        entries: &[(&[u8], Option<&[u8]>)],
        expected_gen: Option<u64>,
        expected_gen_raw: Option<Option<&[u8]>>,
    ) -> Result<(u64, Option<RebasedGroups>), Answer> {
        let parsed_next = next_source.map(base_of).transpose().map_err(|why| Answer::refuse(400, "invalid_config", why))?;
        let next_dig_str = next_identity.map(|(d, p, r)| config_identity(d, p, r));
        let Some(ref store) = self.store else {
            let (mut rows, mut base, mut dig) = (self.rows(), crate::lock_of(&self.base), crate::lock_of(&self.local_digest));
            if let Some((next_base_rows, next_base)) = parsed_next {
                let mut cand = next_base_rows;
                for (name, g) in rows.iter() {
                    if !base.0.iter().any(|b| b == name) && !next_base.0.iter().any(|b| b == name) {
                        cand.insert(name.clone(), g.clone());
                    }
                }
                for (name, g) in &cand {
                    if let Some(why) = tree_error(&cand, name, g) {
                        return Err(Answer::conflict("invalid_tree", format!("candidate config would orphan or break group overlay: {why}")));
                    }
                }
                check_overlay_sets(&cand, known_sets).map_err(|w| Answer::conflict("invalid_tree", w))?;
                let next = self.bump_local_gen(expected_gen)?;
                *rows = cand;
                *base = next_base;
                if let Some(nd) = next_dig_str { *dig = nd; }
                self.rows_gen.store(next, Ordering::Release);
                self.rows_dirty.store(true, Ordering::Release);
                self.publish_generation(next);
                return Ok((next, None));
            }
            let next = self.bump_local_gen(expected_gen)?;
            if let Some(nd) = next_dig_str { *dig = nd; }
            self.rows_gen.fetch_max(next, Ordering::AcqRel);
            self.publish_generation(next);
            return Ok((next, None));
        };
        let gs = Scope::host_private(GEN_INSTANCE).map_err(|e| store_unavail(format!("{e:?}")))?;
        let os = Scope::host_private(OVERLAY_INSTANCE).map_err(|e| store_unavail(format!("{e:?}")))?;
        let cur_local_digest = crate::lock_of(&self.local_digest).clone();
        for _ in 0..32 {
            let cur = store.get(&gs, GEN_SCHEMA, GEN_KEY).await.map_err(|e| store_unavail(format!("{e:?}")))?;
            let stored = parse_generation(cur.as_deref()).map_err(store_unavail)?;
            if expected_gen.is_some_and(|e| stored != e) {
                return Err(stale_gen());
            }
            if expected_gen_raw.is_some_and(|e| cur.as_deref() != e) {
                return Err(stale_cfg());
            }
            let dig_cur = store.get(&os, OVERLAY_SCHEMA, CONFIG_DIGEST_KEY).await.map_err(|e| store_unavail(format!("{e:?}")))?;
            if require_local_digest && dig_cur.as_deref().is_some_and(|d| d != cur_local_digest.as_bytes()) {
                return Err(stale_cfg());
            }
            for &(gk, gv) in guards {
                let actual = store.get(&os, OVERLAY_SCHEMA, gk).await.map_err(|e| store_unavail(format!("{e:?}")))?;
                if actual.as_deref() != gv { return Err(stale_cfg()); }
            }
            let (grp_cur, rebased) = if let Some((ref next_base_rows, ref next_base)) = parsed_next {
                let raw = store.get(&os, OVERLAY_SCHEMA, GROUPS_KEY).await.map_err(|e| store_unavail(format!("{e:?}")))?;
                let mut cand = next_base_rows.clone();
                if let Some(ref b) = raw {
                    decode_overlay_into(b, &next_base.0, &mut cand).map_err(|why| Answer::conflict("invalid_tree", format!("candidate config would orphan or break durable group overlay: {why}")))?;
                }
                for (name, g) in next_base_rows {
                    if let Some(why) = tree_error(&cand, name, g) {
                        return Err(Answer::conflict("invalid_tree", why));
                    }
                }
                check_overlay_sets(&cand, known_sets).map_err(|w| Answer::conflict("invalid_tree", w))?;
                let dig = next_dig_str.clone().unwrap_or_else(|| cur_local_digest.clone());
                (Some(raw), Some((Some((cand, next_base.clone())), dig)))
            } else {
                (None, next_dig_str.clone().map(|dig| (None, dig)))
            };
            let next = stored.max(self.committed_gen.load(Ordering::Acquire)).saturating_add(1);
            let nb = next.to_string().into_bytes();
            let mut ops = Vec::with_capacity(6 + guards.len() + entries.len());
            ops.push(Op::Absent { scope: &os, schema: OVERLAY_SCHEMA, key: TRANSITION_PENDING_KEY });
            ops.push(match cur.as_deref() {
                Some(value) => Op::Exact { scope: &gs, schema: GEN_SCHEMA, key: GEN_KEY, value },
                None => Op::Absent { scope: &gs, schema: GEN_SCHEMA, key: GEN_KEY },
            });
            ops.push(match dig_cur.as_deref() {
                Some(value) => Op::Exact { scope: &os, schema: OVERLAY_SCHEMA, key: CONFIG_DIGEST_KEY, value },
                None => Op::Absent { scope: &os, schema: OVERLAY_SCHEMA, key: CONFIG_DIGEST_KEY },
            });
            for &(gk, gv) in guards {
                ops.push(match gv {
                    Some(value) => Op::Exact { scope: &os, schema: OVERLAY_SCHEMA, key: gk, value },
                    None => Op::Absent { scope: &os, schema: OVERLAY_SCHEMA, key: gk },
                });
            }
            if let Some(ref raw_opt) = grp_cur {
                ops.push(match raw_opt.as_deref() {
                    Some(value) => Op::Exact { scope: &os, schema: OVERLAY_SCHEMA, key: GROUPS_KEY, value },
                    None => Op::Absent { scope: &os, schema: OVERLAY_SCHEMA, key: GROUPS_KEY },
                });
            }
            ops.push(Op::Put { scope: &gs, schema: GEN_SCHEMA, key: GEN_KEY, value: &nb });
            if let Some(ref nd) = next_dig_str {
                ops.push(Op::Put { scope: &os, schema: OVERLAY_SCHEMA, key: CONFIG_DIGEST_KEY, value: nd.as_bytes() });
            }
            for &(key, val) in entries {
                ops.push(match val {
                    Some(value) => Op::Put { scope: &os, schema: OVERLAY_SCHEMA, key, value },
                    None => Op::Delete { scope: &os, schema: OVERLAY_SCHEMA, key },
                });
            }
            if store
                .commit(&ops)
                .await
                .map_err(|e| if matches!(e, StoreError::Unavailable(_) | StoreError::Corrupt) { store_indet(format!("{e:?}")) } else { store_unavail(format!("{e:?}")) })?
                == Outcome::Applied
            {
                self.committed_gen.fetch_max(next, Ordering::AcqRel);
                return Ok((next, rebased));
            }
        }
        Err(store_unavail("CAS conflict after retries"))
    }

    busbar_engine::impl_one! {
        /// Refuses an overlay the stored configuration `raw_cfg` could not boot: a group kept under a parent only a live
        /// `/config/apply` defines would leave the tree broken at the next start.
        fn keeps_on_restart(&self, raw_cfg: &[u8], overlay: &[u8]) -> Result<(), Answer> { let digest = busbar_crypto::sha256(raw_cfg); let mut kept = crate::lock_of(&self.stored_base); if kept.as_ref().is_none_or(|(d, _)| *d != digest) { let text = crate::control::decode_overlay_config_text(raw_cfg).ok_or_else(|| store_unavail("corrupt durable config overlay"))?; let (rows, _) = base_of(&text).map_err(store_unavail)?; *kept = Some((digest, rows)); } let Some((_, rows)) = kept.as_ref() else { return Ok(()); }; let names: Vec<String> = rows.keys().cloned().collect(); decode_overlay_into(overlay, &names, &mut rows.clone()).map_err(|why| Answer::conflict("invalid_tree", format!("this group tree stands only on groups a live /config/apply defines; write them to config.yaml and reload first: {why}"))) }
    }

    /// Rebuilds the authoritative group overlay from Store on each CAS attempt, validates `expected_gen`,
    /// applies `op`, atomically CAS-commits both overlay and generation, and installs `cand` directly (H7 + F7 + RH2/RH7/RM3).
    fn mutate_cas_locked(
        &self,
        rows: &mut BTreeMap<String, Group>,
        expected_gen: Option<u64>,
        mut op: impl FnMut(&mut BTreeMap<String, Group>) -> Result<MutOut, Answer>,
    ) -> (Answer, Option<u64>) {
        self.mutate_cas_guarded(rows, expected_gen, None, None, |cand, _| {
            let out = op(cand)?;
            // A move deepens every descendant, so judge the overlay groups the durable decoder will.
            let broken = cand
                .iter()
                .find_map(|(n, g)| tree_error(cand, n, g).filter(|_| !self.base(n)));
            match broken {
                Some(why) if matches!(out, MutOut::Apply(..)) => Err(Answer::bad("invalid_tree", why)),
                _ => Ok(out),
            }
        })
    }

    fn mutate_cas_guarded(
        &self,
        rows: &mut BTreeMap<String, Group>,
        expected_gen: Option<u64>,
        keys_check: Option<&Keys>,
        mut out_gen: Option<&mut Option<Vec<u8>>>,
        mut op: impl FnMut(
            &mut BTreeMap<String, Group>,
            Option<&[busbar_engine::authn::Key]>,
        ) -> Result<MutOut, Answer>,
    ) -> (Answer, Option<u64>) {
        let Some(ref store) = self.store else {
            if expected_gen.is_some_and(|e| self.generation() != e) {
                return (stale_gen(), None);
            }
            let auth = match keys_check.map(|k| k.authoritative_table_snapshot().map_err(store_unavail)).transpose() {
                Ok(v) => v.map(|(ks, _)| ks),
                Err(e) => return (e, None),
            };
            let mut cand = rows.clone();
            return match op(&mut cand, auth.as_deref()) {
                Ok(MutOut::Apply(st, view)) => match self.bump_local_gen(expected_gen) {
                    Ok(next) => { *rows = cand; self.rows_gen.fetch_max(next, Ordering::AcqRel); self.rows_dirty.store(true, Ordering::Release); self.publish_generation(next); (Answer::new(st, view), Some(next)) }
                    Err(e) => (e, None),
                },
                Ok(MutOut::Noop(st, view)) => (Answer::new(st, view), None),
                Err(refused) => (refused, None),
            };
        };
        let local_base_names = crate::lock_of(&self.base).0.clone();
        let local_digest = crate::lock_of(&self.local_digest).clone();
        let local_base_rows: BTreeMap<String, Group> = rows.iter().filter(|(k, _)| local_base_names.iter().any(|b| b == *k)).map(|(k, v)| (k.clone(), v.clone())).collect();
        let mut run = || -> Result<(Answer, Option<u64>), Answer> {
            for _ in 0..32 {
                let gen_cur = host_get_sync(store, GEN_INSTANCE, GEN_SCHEMA, GEN_KEY).map_err(store_unavail)?;
                let stored = parse_generation(gen_cur.as_deref()).map_err(store_unavail)?;
                if expected_gen.is_some_and(|e| stored != e) { return Err(stale_gen()); }
                let dig_cur = host_get_sync(store, OVERLAY_INSTANCE, OVERLAY_SCHEMA, CONFIG_DIGEST_KEY).map_err(store_unavail)?;
                if dig_cur.as_deref().is_some_and(|d| d != local_digest.as_bytes()) {
                    return Err(stale_cfg());
                }
                let cfg_cur = host_get_sync(store, OVERLAY_INSTANCE, OVERLAY_SCHEMA, b"config").map_err(store_unavail)?;
                // The digest above holds the Store to the configuration this node read. A `/config/apply` since then
                // changes only this node's base groups, never the stored document.
                let (base_rows, base_names) = (local_base_rows.clone(), local_base_names.clone());
                let grp_cur = host_get_sync(store, OVERLAY_INSTANCE, OVERLAY_SCHEMA, GROUPS_KEY).map_err(store_unavail)?;
                let key_snap = keys_check.map(|k| k.authoritative_table_snapshot().map_err(store_unavail)).transpose()?;
                let (auth_keys, key_guard_raw) = match key_snap {
                    Some((ks, tr)) => (Some(ks), tr),
                    None => (None, None),
                };
                let mut cand = base_rows;
                if let Some(ref raw) = grp_cur { decode_overlay_into(raw, &base_names, &mut cand).map_err(store_unavail)?; }
                let (status, view) = match op(&mut cand, auth_keys.as_deref())? {
                    MutOut::Apply(s, v) => (s, v),
                    MutOut::Noop(s, v) => {
                        let gen_after = host_get_sync(store, GEN_INSTANCE, GEN_SCHEMA, GEN_KEY).map_err(store_unavail)?;
                        if gen_after != gen_cur { continue; }
                        if *rows != cand { *rows = cand; self.rows_dirty.store(true, Ordering::Release); }
                        self.rows_gen.fetch_max(stored, Ordering::AcqRel);
                        self.generation.fetch_max(stored, Ordering::AcqRel);
                        if let Some(slot) = out_gen.as_deref_mut() { *slot = gen_cur; }
                        return Ok((Answer::new(s, v), None));
                    }
                };
                let next = stored.max(self.committed_gen.load(Ordering::Acquire)).saturating_add(1);
                let nb = next.to_string().into_bytes();
                let ob = encode_overlay(&cand, &base_names);
                if let Some(raw_cfg) = cfg_cur.as_deref() {
                    self.keeps_on_restart(raw_cfg, &ob)?;
                }
                let writes = [
                    (GEN_INSTANCE, GEN_SCHEMA, GEN_KEY, gen_cur.as_deref(), nb.as_slice()),
                    (OVERLAY_INSTANCE, OVERLAY_SCHEMA, GROUPS_KEY, grp_cur.as_deref(), ob.as_slice()),
                ];
                let mut guards: Vec<HostCasGuard<'_>> = vec![
                    (OVERLAY_INSTANCE, OVERLAY_SCHEMA, TRANSITION_PENDING_KEY, None),
                    (OVERLAY_INSTANCE, OVERLAY_SCHEMA, CONFIG_DIGEST_KEY, dig_cur.as_deref()),
                    (OVERLAY_INSTANCE, OVERLAY_SCHEMA, b"config".as_slice(), cfg_cur.as_deref()),
                ];
                if let Some(r) = key_guard_raw.as_ref() { guards.push(("busbar.keys", "keys.v1", b"table".as_slice(), r.as_deref())); }
                if host_cas_guarded_sync(store, &guards, &writes).map_err(cas_err)? {
                    *rows = cand;
                    self.rows_gen.fetch_max(next, Ordering::AcqRel);
                    self.rows_dirty.store(true, Ordering::Release);
                    self.publish_generation(next);
                    if let Some(slot) = out_gen.as_deref_mut() { *slot = Some(nb); }
                    return Ok((Answer::new(status, view), Some(next)));
                }
            }
            Err(store_unavail("CAS conflict after retries"))
        };
        run().unwrap_or_else(|e| (e, None))
    }

        fn base(&self, name: &str) -> bool { crate::lock_of(&self.base).0.iter().any(|b| b == name) }
        fn check_clear_allowed(&self, live_keys: &[busbar_engine::authn::Key], removed: &[&str]) -> Result<(), Answer> { let mut bound: BTreeMap<&str, usize> = BTreeMap::new(); for group in live_keys.iter().filter(|k| !k.revoked && k.deleted_at.is_none()).filter_map(|k| k.group.as_deref()) { *bound.entry(group).or_default() += 1; } let pins = crate::lock_of(&self.pins); for &name in removed { let held = pins.get(name).map_or(0, |(n, _)| *n) + bound.get(name).copied().unwrap_or(0); if held > 0 { return Err(Answer::conflict("bound_keys", format!("cannot clear groups overlay: group `{name}` still has {held} bound or pinned key(s)"))); } } Ok(()) }
        pub(crate) fn clear_overlay_durable(&self, keys: &Keys, source: &str, expected_gen: Option<u64>) -> Result<(bool, u64), Answer> { let (next_rows, next_base) = base_of(source).map_err(|why| Answer::refuse(400, "invalid_config", why))?; let (mut rows, mut base) = (self.rows(), crate::lock_of(&self.base)); let local_digest = crate::lock_of(&self.local_digest).clone(); let Some(ref store) = self.store else { if *rows == next_rows && *base == next_base { let g = self.generation(); return if expected_gen.is_some_and(|e| g != e) { Err(stale_gen()) } else { Ok((false, g)) }; } let removed: Vec<&str> = rows.keys().filter(|k| !next_base.0.iter().any(|b| b == *k)).map(String::as_str).collect(); let (auth_keys, _) = keys.authoritative_table_snapshot().map_err(store_unavail)?; self.check_clear_allowed(&auth_keys, &removed)?; let gen = self.bump_local_gen(expected_gen)?; (*rows, *base) = (next_rows, next_base); crate::lock_of(&self.pending_rollbacks).clear(); self.rows_gen.fetch_max(gen, Ordering::AcqRel); self.rows_dirty.store(true, Ordering::Release); self.publish_generation(gen); return Ok((true, gen)); }; for _ in 0..32 { let gen_cur = host_get_sync(store, GEN_INSTANCE, GEN_SCHEMA, GEN_KEY).map_err(store_unavail)?; let stored = parse_generation(gen_cur.as_deref()).map_err(store_unavail)?; if expected_gen.is_some_and(|e| stored != e) { return Err(stale_gen()); } let dig_cur = host_get_sync(store, OVERLAY_INSTANCE, OVERLAY_SCHEMA, CONFIG_DIGEST_KEY).map_err(store_unavail)?; if dig_cur.as_deref().is_some_and(|d| d != local_digest.as_bytes()) { return Err(stale_cfg()); } let grp_cur = host_get_sync(store, OVERLAY_INSTANCE, OVERLAY_SCHEMA, GROUPS_KEY).map_err(store_unavail)?; let raw_non_empty = grp_cur.as_deref().map(raw_overlay_non_empty).transpose().map_err(store_unavail)?.unwrap_or(false); let mut auth_rows = next_rows.clone(); if let Some(ref raw) = grp_cur { decode_overlay_into(raw, &next_base.0, &mut auth_rows).map_err(store_unavail)?; } let empty_ov = !raw_non_empty; if empty_ov { let gen_after = host_get_sync(store, GEN_INSTANCE, GEN_SCHEMA, GEN_KEY).map_err(store_unavail)?; if gen_after != gen_cur { continue; } else if *rows != next_rows || *base != next_base { (*rows, *base) = (next_rows, next_base); crate::lock_of(&self.pending_rollbacks).clear(); self.rows_gen.fetch_max(stored, Ordering::AcqRel); self.rows_dirty.store(true, Ordering::Release); } self.publish_generation(stored); return Ok((false, stored)); } let removed: Vec<&str> = auth_rows.keys().filter(|k| !next_base.0.iter().any(|b| b == *k)).map(String::as_str).collect(); let (auth_keys, table_raw) = keys.authoritative_table_snapshot().map_err(store_unavail)?; self.check_clear_allowed(&auth_keys, &removed)?; let next = stored.max(self.committed_gen.load(Ordering::Acquire)).saturating_add(1); let nb = next.to_string().into_bytes(); let ob = encode_overlay(&next_rows, &next_base.0); let mut guards: Vec<HostCasGuard<'_>> = vec![(OVERLAY_INSTANCE, OVERLAY_SCHEMA, TRANSITION_PENDING_KEY, None), (OVERLAY_INSTANCE, OVERLAY_SCHEMA, CONFIG_DIGEST_KEY, dig_cur.as_deref())]; guards.extend(table_raw.as_ref().map(|r| ("busbar.keys", "keys.v1", b"table".as_slice(), r.as_deref()))); if host_cas_guarded_sync(store, &guards, &[(GEN_INSTANCE, GEN_SCHEMA, GEN_KEY, gen_cur.as_deref(), nb.as_slice()), (OVERLAY_INSTANCE, OVERLAY_SCHEMA, GROUPS_KEY, grp_cur.as_deref(), ob.as_slice())]).map_err(cas_err)? { (*rows, *base) = (next_rows, next_base); crate::lock_of(&self.pending_rollbacks).clear(); self.rows_gen.fetch_max(next, Ordering::AcqRel); self.rows_dirty.store(true, Ordering::Release); self.publish_generation(next); return Ok((true, next)); } } Err(store_unavail("CAS conflict after retries")) }
        /// The group reads: `GET /groups` and `GET /groups/{name}`.
        pub(crate) fn route_read(&self, method: &str, route: &str, query: &str) -> Option<Answer> { if !matches!(method, "GET" | "HEAD") { return None; } else if route == "/groups" { return Some(self.list(query)); } let name = route.strip_prefix("/groups/").filter(|n| !n.contains('/'))?; Some(self.rows().get(name).map_or_else(|| not_found(name), |g| Answer::new(200, g.view(name)))) }
        pub(crate) fn route_write_checked(&self, keys: &Keys, method: &str, route: &str, body: &[u8], expected_gen: Option<u64>, known_sets: &[&str]) -> Option<(Answer, Option<u64>)> { if route == "/groups" && method == "POST" { return Some(self.create(body, expected_gen, known_sets)); } let name = route.strip_prefix("/groups/").filter(|n| !n.contains('/'))?; match method { "PUT" => Some(self.replace(name, body, expected_gen, known_sets)), "PATCH" => Some(self.patch(name, body, expected_gen, known_sets)), "DELETE" => Some(self.delete(keys, name, expected_gen)), _ => None } }
        fn list(&self, query: &str) -> Answer { const PREFIX: &str = "k1.groups.."; let (limit, cursor) = match crate::parse_page_query(query, PREFIX, 200, &[]) { Ok(v) => v, Err(e) => return e }; let rows = self.rows(); let page: Vec<(&String, &Group)> = rows.iter().filter(|(n, _)| cursor.as_deref().is_none_or(|a| n.as_str() > a)).take(limit.saturating_add(1)).collect(); crate::finish_keyset_page(page, limit, PREFIX, |(n, _)| (*n).clone(), |(n, g)| g.view(n)) }
    }

    #[cfg(test)]
    pub(crate) fn clear_overlay(&self, source: &str) -> bool {
        self.clear_overlay_durable(&Keys::default(), source, None)
            .is_ok_and(|(c, _)| c)
    }

    #[cfg(test)]
    pub(crate) fn exists(&self, group: &str) -> bool {
        self.rows().contains_key(group)
    }

    #[cfg(test)]
    pub(crate) fn route(
        &self,
        keys: &Keys,
        method: &str,
        route: &str,
        body: &[u8],
    ) -> Option<Answer> {
        self.route_write_checked(keys, method, route, body, None, &[])
            .map(|(answer, _)| answer)
            .or_else(|| self.route_read(method, route, ""))
    }

    busbar_engine::impl_one! {
        fn create(&self, body: &[u8], expected_gen: Option<u64>, known_sets: &[&str]) -> (Answer, Option<u64>) { let Some(doc) = object(body) else { return (malformed("group", "expected a JSON object"), None); }; if let Some(k) = doc.as_mapping().into_iter().flatten().filter_map(|(k, _)| k.as_str()).find(|&k| k != "name" && k != "config") { return (malformed("group", &format!("unknown field `{k}`, expected `name` or `config`")), None); } let Some(name) = doc.get("name").and_then(Value::as_str) else { return (malformed("group", "missing field `name`"), None); }; if name.is_empty() || name.contains('/') || name.len() > MAX_NAME { return (malformed("group", "invalid group `name`"), None); } let Some(config) = doc.get("config") else { return (malformed("group", "missing field `config`"), None); }; let group = match Group::read_with_sets(config, known_sets) { Ok(g) => g, Err(why) => return (malformed("group", &why), None) }; if self.base(name) { return (base_owned(name), None); } let mut rows = self.rows(); let out = self.mutate_cas_locked(&mut rows, expected_gen, |cand| { if let Some(why) = tree_error(cand, name, &group) { return Err(Answer::refuse(400, "invalid_tree", why)); } let status = if cand.contains_key(name) { 200 } else { 201 }; let view = group.view(name); cand.insert(name.to_owned(), group.clone()); Ok(MutOut::Apply(status, view)) }); if out.0.status < 300 { crate::lock_of(&self.pending_rollbacks).remove(name); } out }
        fn replace(&self, name: &str, body: &[u8], expected_gen: Option<u64>, known_sets: &[&str]) -> (Answer, Option<u64>) { if self.base(name) { return (base_owned(name), None); } let Some(doc) = object(body) else { return (malformed("group", "expected a JSON object"), None); }; let config = match doc.as_mapping().map(Vec::as_slice) { Some([(k, c)]) if k.as_str() == Some("config") => c, Some([]) => return (malformed("group", "missing field `config`"), None), _ => return (malformed("group", "expected exactly the field `config`"), None) }; let group = match Group::read_with_sets(config, known_sets) { Ok(g) => g, Err(why) => return (malformed("group", &why), None) }; let mut rows = self.rows(); let out = self.mutate_cas_locked(&mut rows, expected_gen, |cand| { if !cand.contains_key(name) { return Err(not_found(name)); } else if let Some(why) = tree_error(cand, name, &group) { return Err(Answer::refuse(400, "invalid_tree", why)); } let view = group.view(name); cand.insert(name.to_owned(), group.clone()); Ok(MutOut::Apply(200, view)) }); if out.0.status < 300 { crate::lock_of(&self.pending_rollbacks).remove(name); } out }
    }

    busbar_engine::impl_one! {
        fn patch(&self, name: &str, body: &[u8], expected_gen: Option<u64>, known_sets: &[&str]) -> (Answer, Option<u64>) { if self.base(name) { return (base_owned(name), None); } let refused = |why: &str| (malformed("group patch", why), None); let Some(doc) = object(body) else { return refused("expected a JSON object"); }; let (mut fields, mut clear) = (Vec::new(), Vec::new()); for (key, value) in doc.as_mapping().into_iter().flatten() { match key.as_str().unwrap_or_default() { "clear" if !value.is_null() => { let Some(words) = value.as_sequence() else { return refused("`clear` must be an array"); }; for word in words { match word.as_str() { Some(w @ ("parent" | "child_default")) => clear.push(w), _ => return refused("`clear` names `parent` or `child_default`") } } } "clear" | "parent" | "enabled" | "limits" | "child_default" if value.is_null() => {} _ => fields.push((key.clone(), value.clone())) } } for &word in &clear { if fields.iter().any(|(k, _)| k.as_str() == Some(word)) { return refused(&format!("field `{word}` cannot be both set to a non-null value and named in `clear`")); } } let patch = match Group::read_with_sets(&Value::Map(fields.clone()), known_sets) { Ok(patch) => patch, Err(why) => return refused(why.as_str()) }; let mut rows = self.rows(); let out = self.mutate_cas_locked(&mut rows, expected_gen, |cand| { let Some(mut merged) = cand.get(name).cloned() else { return Err(not_found(name)); }; merged.rev = None; for (key, _) in &fields { match key.as_str().unwrap_or_default() { "parent" => merged.parent.clone_from(&patch.parent), "enabled" => merged.enabled = patch.enabled, "limits" => merged.limits.clone_from(&patch.limits), _ => merged.child_default.clone_from(&patch.child_default) } } for word in &clear { if *word == "parent" { merged.parent = None; } else { merged.child_default = None; } } if let Some(why) = tree_error(cand, name, &merged) { return Err(Answer::refuse(400, "invalid_tree", why)); } let view = merged.view(name); cand.insert(name.to_owned(), merged); Ok(MutOut::Apply(200, view)) }); if out.0.status < 300 { crate::lock_of(&self.pending_rollbacks).remove(name); } out }
    }

    /// `DELETE /groups/{name}`: 204; refused while a live key is bound to it or another group names it as parent.
    fn delete(&self, keys: &Keys, name: &str, expected_gen: Option<u64>) -> (Answer, Option<u64>) {
        if self.base(name) {
            return (base_owned(name), None);
        }
        let mut rows = self.rows();
        let out = self.mutate_cas_guarded(&mut rows, expected_gen, Some(keys), None, |cand, auth| {
            if !cand.contains_key(name) {
                return Err(not_found(name));
            }
            let pins = crate::lock_of(&self.pins).get(name).map_or(0, |(n, _)| *n);
            let bound = pins
                + auth
                    .unwrap_or(&[])
                    .iter()
                    .filter(|k| {
                        !k.revoked && k.deleted_at.is_none() && k.group.as_deref() == Some(name)
                    })
                    .count();
            if bound > 0 {
                return Err(Answer::conflict("bound_keys", format!("cannot delete group `{name}`: {bound} key(s) are still bound to it; rebind those keys to another group (PATCH /api/v1/admin/keys/{{id}} with `group`) or delete them first")));
            }
            let errors: Vec<String> = cand
                .iter()
                .filter(|(_, g)| g.parent.as_deref() == Some(name))
                .map(|(c, _)| format!("group `{c}` names unknown parent `{name}`"))
                .collect();
            if !errors.is_empty() {
                return Err(Answer::conflict("still_parent", format!("cannot delete group `{name}`: {} (re-parent or remove the referencing group first)", errors.join("; "))));
            }
            cand.remove(name);
            Ok(MutOut::Apply(204, String::new()))
        });
        if out.0.status < 300 {
            crate::lock_of(&self.pending_rollbacks).remove(name);
        }
        out
    }

    busbar_engine::impl_one! {
        /// Serializes group projection capture and ledger installation under the group locks so concurrent writes never regress enforcement.
        pub(crate) fn publish_to(&self, ledger: &busbar_engine::audit::Ledger) { if !self.rows_dirty.load(Ordering::Acquire) && self.generation() == ledger.generation() { return; } let (rows, base) = (self.rows(), crate::lock_of(&self.base)); let generation = self.generation(); if !self.rows_dirty.load(Ordering::Acquire) && generation == ledger.generation() { return; } self.rows_dirty.store(false, Ordering::Release); let (groups, frozen) = metered_from(&rows, &base); ledger.govern(generation, groups, frozen); }
        #[cfg(test)]
        pub(crate) fn metered(&self) -> (Vec<busbar_config::Group>, Vec<String>) { let (rows, base) = (self.rows(), crate::lock_of(&self.base)); metered_from(&rows, &base) }
    }

    /// A mint's group: `Ok(true)` when `group` is to be auto-provisioned as a leaf under `parent`, `Ok(false)` when it
    /// exists (and `parent`, if named, is its parent); else rc1's refusal.
    #[cfg(test)]
    pub(crate) fn plan_mint(&self, group: &str, parent: Option<&str>) -> Result<bool, Answer> {
        plan_in(&self.rows(), group, parent)
    }

    busbar_engine::impl_one! {
        /// Drops one pin on `name`: the pins left, and the provisioned leaf this caller now answers for. A commit takes
        /// it at once; a rollback only as the last pin.
        fn unpin_locked(&self, name: &str, commit: bool) -> (usize, Option<Provisioned>) { let mut pins = crate::lock_of(&self.pins); let Some((count, made)) = pins.remove(name) else { return (0, None); }; let left = count.saturating_sub(1); if left == 0 { return (0, made); } let (kept, taken) = if commit { (None, made) } else { (made, None) }; pins.insert(name.to_owned(), (left, kept)); (left, taken) }
    }

    /// Caps the leaves mints may provision (`0`: unlimited).
    pub(crate) fn cap_auto_provisioned(&self, cap: u64) {
        self.max_auto.store(cap, Ordering::Release);
    }

    fn check_auto_cap(&self, rows: &BTreeMap<String, Group>) -> Result<(), Answer> {
        let cap = self.max_auto.load(Ordering::Acquire);
        let held = rows.values().filter(|g| g.rev.is_some()).count();
        if cap == 0 || u64::try_from(held).unwrap_or(u64::MAX) < cap {
            return Ok(());
        }
        Err(Answer::conflict("state_conflict", format!("{held} auto-provisioned group(s) already exist, the most limits.max_auto_provisioned_groups ({cap}) allows; bind the key to an existing group or delete one")))
    }

    /// Validates `group` (and auto-provisions it under `parent` if needed) and holds an in-flight pin under the group lock.
    pub(crate) fn acquire_for_mint(
        &self,
        group: &str,
        parent: Option<&str>,
    ) -> Result<GroupPin<'_>, Answer> {
        let mut rows = self.rows();
        let (mut created, mut provisioned_group, mut gen_raw) = (false, None, None);
        let (res, committed_gen) =
            self.mutate_cas_guarded(&mut rows, None, None, Some(&mut gen_raw), |cand, _| {
                let need = plan_in(cand, group, parent)?;
                if need {
                    self.check_auto_cap(cand)?;
                }
                created = need;
                if need {
                    let p = parent.unwrap_or_default();
                    let (mut template, mut at) = (None, Some(p));
                    for _ in 0..=cand.len() {
                        let Some(ancestor) = at.take().and_then(|name| cand.get(name)) else {
                            break;
                        };
                        if let Some(limits) = &ancestor.child_default {
                            template = Some(limits.clone());
                            break;
                        }
                        at = ancestor.parent.as_deref();
                    }
                    let created_group = Group {
                        parent: Some(p.to_owned()),
                        limits: template.unwrap_or_default(),
                        rev: Some(next_group_rev()),
                        ..Group::default()
                    };
                    provisioned_group = Some(created_group.clone());
                    cand.insert(group.to_owned(), created_group);
                    Ok(MutOut::Apply(201, String::new()))
                } else {
                    provisioned_group = None;
                    Ok(MutOut::Noop(200, String::new()))
                }
            });
        if res.status >= 300 {
            return Err(res);
        }
        let mut pins = crate::lock_of(&self.pins);
        let entry = pins.entry(group.to_owned()).or_insert((0, None));
        entry.0 += 1;
        if let Some(made) = provisioned_group.zip(committed_gen) {
            entry.1 = Some(made);
        }
        Ok(GroupPin {
            groups: self,
            name: group.to_owned(),
            provisioned: created,
            committed_gen: created.then_some(committed_gen).flatten(),
            gen_raw,
            released: false,
        })
    }

    busbar_engine::impl_one! {
        #[cfg(test)]
        pub(crate) fn provision(&self, group: &str, parent: &str) -> Result<bool, Answer> { let pin = self.acquire_for_mint(group, Some(parent))?; let ok = pin.provisioned; let _ = pin.commit(); Ok(ok) }
        pub(crate) fn drain_pending_rollbacks(&self, keys: &Keys) -> Vec<(String, u64)> { let mut out = Vec::new(); let todo: Vec<(String, Group)> = crate::lock_of(&self.pending_rollbacks).iter().map(|(k, v)| (k.clone(), v.clone())).collect(); if todo.is_empty() { return out; } let mut rows = self.rows(); for (name, expected) in todo { if crate::lock_of(&self.pins).get(&name).is_some_and(|(n, _)| *n > 0) { continue; } let (res, gen) = self.mutate_cas_guarded(&mut rows, None, Some(keys), None, |cand, auth| { let ks = auth.unwrap_or(&[]); if cand.get(&name) != Some(&expected) || cand.values().any(|g| g.parent.as_deref() == Some(name.as_str())) || ks.iter().any(|k| k.deleted_at.is_none() && k.group.as_deref() == Some(name.as_str())) { return Ok(MutOut::Noop(200, String::new())); } cand.remove(&name); if cand.iter().any(|(n, g)| tree_error(cand, n, g).is_some()) { return Ok(MutOut::Noop(200, String::new())); } Ok(MutOut::Apply(204, String::new())) }); if res.status < 300 { crate::lock_of(&self.pending_rollbacks).remove(&name); if let Some(g) = gen { out.push((name, g)); } } } out }
    }
}

busbar_engine::impl_one! {
    fn metered_from(rows: &BTreeMap<String, Group>, base: &BaseGroups) -> (Vec<busbar_config::Group>, Vec<String>) { let (mut groups, mut frozen) = (base.1.clone(), base.2.clone()); for (name, group) in rows { if base.0.iter().any(|b| b == name) { continue; } else if !group.enabled { frozen.push(name.clone()); } let limits = group.limits.iter().filter_map(|v| busbar_config::Limit::of_view(v)).collect(); groups.push(busbar_config::Group { name: name.clone(), parent: group.parent.clone(), limits }); } (groups, frozen) }
    fn plan_in(rows: &BTreeMap<String, Group>, group: &str, parent: Option<&str>) -> Result<bool, Answer> { if let Some(existing) = rows.get(group) { if let Some(want) = parent.filter(|want| existing.parent.as_deref() != Some(*want)) { let actual = existing.parent.as_deref().map_or_else(|| "(none: a root group)".to_owned(), |p| format!("`{p}`")); return Err(Answer::conflict("state_conflict", format!("group `{group}` already exists with parent {actual}; the mint named parent `{want}` — a mint cannot re-home an existing group (PATCH the group to re-parent it, or drop `parent` to bind as-is)"))); } return Ok(false); } let Some(parent) = parent else { return Err(Answer::bad("malformed_body", format!("group '{group}' does not exist in the top-level groups block; either configure it first, or pass `parent: <existing-group>` to auto-provision it as a leaf (e.g. `parent: team-payments` creates {group} under team-payments and binds the key)"))); }; if group.is_empty() || group.contains('/') || group.len() > MAX_NAME { return Err(Answer::bad("malformed_body", "invalid group `name`")); }; if parent.len() > MAX_NAME { let len = parent.len(); return Err(Answer::bad("malformed_body", format!("parent name is {len} chars; must be <= {MAX_NAME}"))); }; if !rows.contains_key(parent) { return Err(Answer::bad("invalid_tree", format!("cannot auto-provision `{group}`: its `parent: {parent}` does not exist in the top-level groups block; name an existing team/org group"))); } let leaf = Group { parent: Some(parent.to_owned()), ..Group::default() }; tree_error(rows, group, &leaf).map_or(Ok(true), |why| Err(Answer::bad("invalid_tree", why))) }
    /// Why installing `group` as `name` would break the tree: a parent no group answers, or a cycle.
    fn tree_error(rows: &BTreeMap<String, Group>, name: &str, group: &Group) -> Option<String> { let parent = group.parent.as_deref()?; if parent == name { return Some(format!("group `{name}` names itself as its parent")); }; if !rows.contains_key(parent) { return Some(format!("group `{name}` names unknown parent `{parent}`")); } let mut at = Some(parent); let mut depth = 1usize; for _ in 0..=rows.len() { let cur = at?; if cur == name { return Some(format!("group `{name}`: its parent chain loops back to itself")); } depth += 1; if depth > busbar_config::MAX_GROUP_DEPTH { return Some(format!("group `{name}`: parent chain exceeds maximum depth of {}", busbar_config::MAX_GROUP_DEPTH)); } at = rows.get(cur).and_then(|g| g.parent.as_deref()); } Some(format!("group `{name}`: its parent chain does not end")) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(answer: Answer) -> u16 {
        answer.status
    }

    #[test]
    fn a_group_is_created_replaced_patched_and_deleted() {
        let (groups, keys) = (
            Groups::default(),
            Keys::signed_by(busbar_engine::tokens::Signer::of_secret(&[7; 32]).ok()),
        );
        let at = |method: &str, route: &str, body: &[u8]| {
            groups
                .route(&keys, method, route, body)
                .expect("a group route")
        };
        let created = at("POST", "/groups", br#"{"name":"team-a","config":{}}"#);
        assert_eq!(created.status, 201);
        assert_eq!(
            &*created.body,
            r#"{"name":"team-a","enabled":true,"limits":[]}"#
        );
        assert_eq!(status(at("GET", "/groups/team-a", b"")), 200);
        assert_eq!(
            status(at(
                "PUT",
                "/groups/team-a",
                br#"{"config":{"limits":[{"budget":3000,"per":"month"}]}}"#
            )),
            200
        );
        let patched = at("PATCH", "/groups/team-a", br#"{"enabled":false}"#);
        assert_eq!(
            &*patched.body,
            r#"{"name":"team-a","enabled":false,"limits":[{"metric":"budget","amount":3000,"per":"month"}]}"#
        );
        assert_eq!(status(at("DELETE", "/groups/team-a", b"")), 204);
        assert_eq!(status(at("GET", "/groups/team-a", b"")), 404);
        assert_eq!(groups.generation(), 4);
    }

    #[test]
    fn refused_changes_are_coded_and_publish_nothing() {
        let (groups, keys) = (
            Groups::from_config("groups:\n  base: {}\n"),
            Keys::signed_by(busbar_engine::tokens::Signer::of_secret(&[7; 32]).ok()),
        );
        let at = |method: &str, route: &str, body: &[u8]| {
            groups
                .route(&keys, method, route, body)
                .expect("a group route")
        };
        let orphan = at(
            "POST",
            "/groups",
            br#"{"name":"orphan","config":{"parent":"none"}}"#,
        );
        assert_eq!(
            (orphan.status, orphan.refusal.map(|r| r.0)),
            (400, Some("invalid_tree"))
        );
        assert_eq!(status(at("DELETE", "/groups/base", b"")), 409);
        assert_eq!(
            status(at(
                "POST",
                "/groups",
                br#"{"name":"x","config":{"bogus":1}}"#
            )),
            400
        );
        assert_eq!(groups.generation(), 0);
        keys.mint(busbar_engine::authn::Mint {
            name: "k".into(),
            group: Some("base".into()),
            ..Default::default()
        })
        .expect("mints");
        assert_eq!(
            status(at(
                "POST",
                "/groups",
                br#"{"name":"leaf","config":{"parent":"base"}}"#
            )),
            201
        );
        assert_eq!(status(at("DELETE", "/groups/leaf", b"")), 204);
    }

    #[test]
    fn a_mint_provisions_a_leaf_only_under_an_existing_parent() {
        let groups = Groups::from_config(
            "groups:\n  team-a:\n    child_default: { limits: [ { requests: 5, per: day } ] }\n",
        );
        assert_eq!(groups.plan_mint("team-a", None).ok(), Some(false));
        assert_eq!(groups.plan_mint("leaf", Some("team-a")).ok(), Some(true));
        assert_eq!(
            groups.plan_mint("leaf", None).err().map(|a| a.status),
            Some(400)
        );
        assert_eq!(
            groups
                .plan_mint("leaf", Some("none"))
                .err()
                .and_then(|a| a.refusal.map(|r| r.0)),
            Some("invalid_tree")
        );
        assert_eq!(groups.provision("leaf", "team-a").ok(), Some(true));
        assert!(groups.exists("leaf"));
        assert!(groups.rows()["leaf"].limits[0].contains(r#""metric":"requests""#));
        assert_eq!(groups.provision("leaf", "team-a").ok(), Some(false));
        let conflict = groups
            .provision("leaf", "other")
            .expect_err("parent mismatch");
        assert_eq!(conflict.status, 409);
        assert_eq!(conflict.refusal.map(|r| r.0), Some("state_conflict"));
    }

    #[test]
    fn create_rejects_slash_names() {
        let (groups, keys) = (
            Groups::default(),
            Keys::signed_by(busbar_engine::tokens::Signer::of_secret(&[7; 32]).ok()),
        );
        let res = groups
            .route(
                &keys,
                "POST",
                "/groups",
                br#"{"name":"team/sub","config":{}}"#,
            )
            .expect("a group route");
        assert_eq!(status(res), 400);
    }

    #[test]
    fn fix1_group_limit_refuses_non_string_qualifiers() {
        let (groups, keys) = (Groups::default(), Keys::default());
        for (name, limit) in [
            ("bad-of", r#"{"budget":1000,"of":5,"per":"day"}"#),
            ("bad-exhaust", r#"{"requests":10,"on_exhaust":1}"#),
            ("no-window", r#"{"requests":10}"#),
            ("dead-window", r#"{"budget":10,"window":"month"}"#),
            ("in-flight-window", r#"{"concurrent":10,"per":"day"}"#),
            (
                "typo-finish",
                r#"{"budget":10,"per":"day","on_exhaustion":"finsh"}"#,
            ),
            (
                "dead-downgrade",
                r#"{"budget":10,"per":"day","on_exhaust":"downgrade"}"#,
            ),
        ] {
            let body = format!(r#"{{"name":"{name}","config":{{"limits":[{limit}]}}}}"#);
            let res = groups
                .route(&keys, "POST", "/groups", body.as_bytes())
                .expect("a group route");
            assert_eq!(res.status, 400, "{limit}: {}", res.body);
            assert!(!groups.exists(name), "{limit} must create nothing");
        }
    }

    #[test]
    fn fix1_group_names_longer_than_the_cap_are_refused() {
        let (groups, keys) = (
            Groups::from_config("groups:\n  root: {}\n"),
            Keys::default(),
        );
        let create = |name: &str| {
            let body = format!(r#"{{"name":"{name}","config":{{}}}}"#);
            status(
                groups
                    .route(&keys, "POST", "/groups", body.as_bytes())
                    .expect("a group route"),
            )
        };
        let (long, longest) = ("g".repeat(MAX_NAME + 1), "g".repeat(MAX_NAME));
        assert_eq!(create(&long), 400);
        assert_eq!(create(&longest), 201);
        let refused = groups.provision(&long, "root").err().map(|a| a.status);
        assert_eq!(refused, Some(400));
        assert!(!groups.exists(&long));
    }

    #[test]
    fn patch_rejects_non_array_clear() {
        let (groups, keys) = (
            Groups::default(),
            Keys::signed_by(busbar_engine::tokens::Signer::of_secret(&[7; 32]).ok()),
        );
        let at = |method: &str, route: &str, body: &[u8]| {
            groups
                .route(&keys, method, route, body)
                .expect("a group route")
        };
        assert_eq!(
            status(at("POST", "/groups", br#"{"name":"root","config":{}}"#)),
            201
        );
        assert_eq!(
            status(at(
                "POST",
                "/groups",
                br#"{"name":"child","config":{"parent":"root"}}"#
            )),
            201
        );
        assert_eq!(
            status(at("PATCH", "/groups/child", br#"{"clear":"parent"}"#)),
            400
        );
    }

    #[test]
    fn limit_rejects_multiple_metrics() {
        let (groups, keys) = (
            Groups::default(),
            Keys::signed_by(busbar_engine::tokens::Signer::of_secret(&[7; 32]).ok()),
        );
        let res = groups
            .route(
                &keys,
                "POST",
                "/groups",
                br#"{"name":"team-a","config":{"limits":[{"requests":10,"budget":5,"per":"minute"}]}}"#,
            )
            .expect("a group route");
        assert_eq!(status(res), 400);
    }

    #[test]
    fn limit_preserves_on_session_exhaust_qualifier() {
        let (groups, keys) = (
            Groups::default(),
            Keys::signed_by(busbar_engine::tokens::Signer::of_secret(&[7; 32]).ok()),
        );
        let res = groups
            .route(
                &keys,
                "POST",
                "/groups",
                br#"{"name":"team-a","config":{"limits":[{"budget":3000,"per":"month","on_session_exhaust":"close"}]}}"#,
            )
            .expect("a group route");
        assert_eq!(res.status, 201);
        assert!(
            res.body.contains(r#""on_session_exhaust":"close""#),
            "{}",
            res.body
        );
    }

    #[test]
    fn limit_preserves_on_exhaustion_qualifier() {
        let (groups, keys) = (
            Groups::default(),
            Keys::signed_by(busbar_engine::tokens::Signer::of_secret(&[7; 32]).ok()),
        );
        let res = groups
            .route(
                &keys,
                "POST",
                "/groups",
                br#"{"name":"finishing","config":{"limits":[{"budget":1,"per":"hour","on_exhaustion":"finish"}]}}"#,
            )
            .expect("a group route");
        assert_eq!(res.status, 201);
        assert!(
            res.body.contains(r#""on_exhaustion":"finish""#),
            "{}",
            res.body
        );
    }

    #[test]
    fn clear_overlay_removes_api_created_groups_and_keeps_base_groups() {
        let base_cfg = "groups:\n  base-team: {}\n";
        let groups = Groups::from_config(base_cfg);
        let keys = Keys::signed_by(busbar_engine::tokens::Signer::of_secret(&[7; 32]).ok());
        let created = groups
            .route(
                &keys,
                "POST",
                "/groups",
                br#"{"name":"api-team","config":{}}"#,
            )
            .expect("group route");
        assert_eq!(created.status, 201);
        assert!(groups.exists("api-team"));
        groups.clear_overlay(base_cfg);
        assert!(groups.exists("base-team"));
        assert!(
            !groups.exists("api-team"),
            "API-created group must be cleared"
        );
    }

    #[test]
    fn concurrent_mint_pin_prevents_rollback_from_deleting_provisioned_leaf() {
        let groups = Groups::from_config("groups:\n  team-a: {}\n");
        let keys = Keys::signed_by(busbar_engine::tokens::Signer::of_secret(&[7; 32]).ok());
        let pin_a = groups
            .acquire_for_mint("leaf", Some("team-a"))
            .expect("mint A provisions leaf");
        assert!(pin_a.provisioned);
        let pin_b = groups
            .acquire_for_mint("leaf", None)
            .expect("mint B validates and pins leaf");
        assert!(!pin_b.provisioned);
        // Mint A fails and rolls back while Mint B is still in flight -> leaf MUST remain.
        pin_a.rollback(&keys).expect("rollback a");
        assert!(
            groups.exists("leaf"),
            "leaf must not be deleted while Mint B holds an in-flight pin"
        );
        // Mint B ALSO fails and rolls back -> last pin drops on uncommitted auto-provisioned leaf -> removed!
        pin_b.rollback(&keys).expect("rollback b");
        assert!(
            !groups.exists("leaf"),
            "leaf must be cleaned up when both concurrent mints fail"
        );
        // If Mint B commits after Mint A rolls back, leaf MUST remain.
        let pin_a2 = groups
            .acquire_for_mint("leaf-ok", Some("team-a"))
            .expect("a2");
        let pin_b2 = groups.acquire_for_mint("leaf-ok", None).expect("b2");
        pin_a2.rollback(&keys).expect("rollback a2");
        pin_b2.commit();
        assert!(groups.exists("leaf-ok"), "committed leaf must stay");
        // Standalone rollback with no remaining pin/key/child removes the leaf.
        let pin_c = groups
            .acquire_for_mint("leaf-2", Some("team-a"))
            .expect("mint C provisions leaf-2");
        pin_c.rollback(&keys).expect("rollback c");
        assert!(
            !groups.exists("leaf-2"),
            "unreferenced provisioned leaf rolls back cleanly"
        );
    }

    #[test]
    fn groups_api_rejects_invalid_per_and_accepts_valid_windows() {
        let groups = Groups::default();
        let keys = Keys::signed_by(busbar_engine::tokens::Signer::of_secret(&[7; 32]).ok());
        for bad in [r#""week""#, r#""daily""#, r#""Day""#, "60"] {
            let body = format!(
                r#"{{"name":"bad-g","config":{{"limits":[{{"requests":10,"per":{bad}}}]}}}}"#
            );
            let res = groups
                .route(&keys, "POST", "/groups", body.as_bytes())
                .expect("group route");
            assert_eq!(
                res.status, 400,
                "POST /groups must reject per={bad}: {}",
                res.body
            );
            assert!(!groups.exists("bad-g"));
        }
        for good in ["minute", "hour", "day", "month", "total"] {
            let name = format!("ok-{good}");
            let body = format!(
                r#"{{"name":"{name}","config":{{"limits":[{{"requests":10,"per":"{good}"}}]}}}}"#
            );
            let res = groups
                .route(&keys, "POST", "/groups", body.as_bytes())
                .expect("group route");
            assert_eq!(
                res.status, 201,
                "POST /groups must accept per={good}: {}",
                res.body
            );
        }
        let patch_bad = groups
            .route(
                &keys,
                "PATCH",
                "/groups/ok-day",
                br#"{"limits":[{"requests":5,"per":"daily"}]}"#,
            )
            .expect("group route");
        assert_eq!(patch_bad.status, 400, "PATCH must reject invalid per");
    }

    #[test]
    fn metered_matches_limit_groups_for_every_limit_shape() {
        let cfg = "\
groups:
  team:
    limits:
      - { budget: 1000, of: points, per: day, on_exhaustion: finish }
      - { budget: 500, of: usd, per: month }
      - { of: cost, amount: 250, per: hour }
      - { of: requests, amount: 100, per: minute }
      - { of: points, amount: 750, per: day }
      - { requests: 50, per: day, hard: 60, soft: 40, burst: 10 }
      - { concurrent: 5 }
      - { widgets: 25, per: total }
  frozen:
    enabled: false
    limits:
      - { budget: 10, per: day }
";
        let groups = Groups::from_config(cfg);
        let expected_groups = busbar_config::parse_limit_groups(cfg);
        let expected_frozen = busbar_config::parse_frozen_groups(cfg);
        assert_eq!(
            groups.metered(),
            (expected_groups.clone(), expected_frozen.clone())
        );

        // An unrelated API group write preserves every base group identically and preserves
        // `of`, `on_exhaustion`, `{of, amount}`, and `hard`/`soft`/`burst` on API groups too.
        let keys = Keys::signed_by(busbar_engine::tokens::Signer::of_secret(&[7; 32]).ok());
        let api_body = br#"{"name":"api-g","config":{"limits":[
            {"budget":1000,"of":"points","per":"day","on_exhaustion":"finish"},
            {"of":"points","amount":750,"per":"day"},
            {"requests":50,"per":"day","hard":60,"soft":40,"burst":10}
        ]}}"#;
        let created = groups
            .route(&keys, "POST", "/groups", api_body)
            .expect("group route");
        assert_eq!(created.status, 201, "{}", created.body);
        let (metered, frozen) = groups.metered();
        assert_eq!(frozen, expected_frozen);
        assert_eq!(
            &metered[..expected_groups.len()],
            expected_groups.as_slice()
        );
        let api_g = metered.iter().find(|g| g.name == "api-g").expect("api-g");
        assert_eq!(api_g.limits[0], expected_groups[0].limits[0]);
        assert_eq!(api_g.limits[1], expected_groups[0].limits[4]);
        assert_eq!(api_g.limits[2], expected_groups[0].limits[5]);
        let bare_amount = groups
            .route(
                &keys,
                "POST",
                "/groups",
                br#"{"name":"bad-amt","config":{"limits":[{"amount":10}]}}"#,
            )
            .expect("group route");
        assert_eq!(bare_amount.status, 400);
    }

    #[test]
    fn groups_api_normalizes_pool_validates_known_sets_and_rejects_patch_clear_conflict() {
        let groups = Groups::default();
        let keys = Keys::signed_by(busbar_engine::tokens::Signer::of_secret(&[7; 32]).ok());
        // M2: pool normalizes to member_set; conflicting pool+member_set or unknown set is refused 400.
        let (ok, _) = groups
            .route_write_checked(
                &keys,
                "POST",
                "/groups",
                br#"{"name":"scoped","config":{"limits":[{"budget":50,"per":"day","pool":"fast"}]}}"#,
                None,
                &["fast", "slow"],
            )
            .expect("route");
        assert_eq!(ok.status, 201, "{}", ok.body);
        assert!(ok.body.contains(r#""member_set":"fast""#), "{}", ok.body);

        let (conflict, _) = groups
            .route_write_checked(
                &keys,
                "POST",
                "/groups",
                br#"{"name":"bad-conflict","config":{"limits":[{"budget":50,"pool":"fast","member_set":"slow"}]}}"#,
                None,
                &["fast", "slow"],
            )
            .expect("route");
        assert_eq!(conflict.status, 400, "{}", conflict.body);

        let (unknown, _) = groups
            .route_write_checked(
                &keys,
                "POST",
                "/groups",
                br#"{"name":"bad-set","config":{"limits":[{"budget":50,"member_set":"missing"}]}}"#,
                None,
                &["fast", "slow"],
            )
            .expect("route");
        assert_eq!(unknown.status, 400, "{}", unknown.body);

        let (empty_sets_reject, _) = groups
            .route_write_checked(
                &keys,
                "POST",
                "/groups",
                br#"{"name":"bad-empty","config":{"limits":[{"budget":50,"member_set":"fast"}]}}"#,
                None,
                &[],
            )
            .expect("route");
        assert_eq!(empty_sets_reject.status, 400, "{}", empty_sets_reject.body);

        // M3: PATCH setting a non-null field that is also listed in `clear` is rejected 400.
        let (bad_patch, _) = groups
            .route_write_checked(
                &keys,
                "PATCH",
                "/groups/scoped",
                br#"{"parent":"other","clear":["parent"]}"#,
                None,
                &[],
            )
            .expect("route");
        assert_eq!(bad_patch.status, 400, "{}", bad_patch.body);
    }

    #[test]
    fn transition_rollback_and_expired_recovery_fence_committed_notary_state_atomically() {
        let (store, _held) = crate::issuer::shared_tests::fixture::store("atomic-tx-rollback");
        let tx = begin_store_transition(&store, 7).expect("begin transition");

        // Simulate committed notary state inside one of the snapshotted namespaces (`busbar.boot/busbar.node.v1`),
        // then finalize the transition (`commit_store_transition`).
        busbar_engine::store::run_sync(&store, |s| async move {
            let boot_sc = Scope::host_private("busbar.boot").expect("boot scope");
            assert_eq!(
                s.commit(&[Op::Put {
                    scope: &boot_sc,
                    schema: "busbar.node.v1",
                    key: b"committed",
                    value: b"finalized-row",
                }])
                .await
                .expect("put notary"),
                Outcome::Applied
            );
            Ok::<_, String>(())
        })
        .expect("seed committed notary");
        commit_store_transition(&store, &tx, None, &[], None, None).expect("commit transition");

        // Both abort_store_transition and a racing recover_expired_transition (with expired timestamp)
        // must fail or no-op atomically on the cleared transition fence WITHOUT deleting `committed`.
        assert!(abort_store_transition(&store, &tx).is_err());
        let (_, _, prev, stg, pn) = decode_tx(&tx.payload).expect("decode tx");
        let expired_raw = encode_tx(
            "deadbeef",
            0,
            [
                prev[0].as_deref(),
                prev[1].as_deref(),
                prev[2].as_deref(),
                prev[3].as_deref(),
            ],
            [stg[0].as_deref(), stg[1].as_deref(), stg[2].as_deref()],
            &pn,
        );
        assert!(
            recover_expired_transition(&store, &expired_raw).expect("recovery ignores lost fence")
        );
        let kept = host_get_sync(&store, "busbar.boot", "busbar.node.v1", b"committed")
            .expect("read committed");
        assert_eq!(
            kept.as_deref(),
            Some(&b"finalized-row"[..]),
            "committed notary row must survive stale rollback"
        );
    }

    #[test]
    fn queued_rollback_does_not_delete_independently_recreated_group() {
        let groups = Groups::from_config("groups:\n  team-a: {}\n");
        let keys = Keys::signed_by(busbar_engine::tokens::Signer::of_secret(&[7; 32]).ok());
        let pin = groups
            .acquire_for_mint("leaf", Some("team-a"))
            .expect("provision leaf");
        // Drop pin without commit/rollback so cleanup is queued in pending_rollbacks.
        drop(pin);
        assert!(!crate::lock_of(&groups.pending_rollbacks).is_empty());
        // Delete and recreate `leaf` with identical parent/limits.
        let del = groups
            .route(&keys, "DELETE", "/groups/leaf", b"")
            .expect("delete route");
        assert_eq!(del.status, 204);
        let recreated = groups
            .route(
                &keys,
                "POST",
                "/groups",
                br#"{"name":"leaf","config":{"parent":"team-a"}}"#,
            )
            .expect("create route");
        assert_eq!(recreated.status, 201);
        // Even if a stale rollback entry is still queued (simulating peer delete+recreate),
        // the instance revision differs so drain_pending_rollbacks must NOT delete `leaf`.
        crate::lock_of(&groups.pending_rollbacks).insert(
            "leaf".to_owned(),
            Group {
                parent: Some("team-a".to_owned()),
                rev: Some(999_999),
                ..Group::default()
            },
        );
        let drained = groups.drain_pending_rollbacks(&keys);
        assert!(
            drained.is_empty(),
            "stale rollback must not delete recreated group"
        );
        assert!(
            groups.exists("leaf"),
            "recreated group must survive stale rollback"
        );
    }

    #[test]
    fn expired_staging_transition_recovery_clears_fence_without_touching_notary() {
        let (store, _held) = crate::issuer::shared_tests::fixture::store("staging-tx-recovery");
        // Seed a notary row first.
        busbar_engine::store::run_sync(&store, |s| async move {
            let boot_sc = Scope::host_private("busbar.boot").expect("boot scope");
            assert_eq!(
                s.commit(&[Op::Put {
                    scope: &boot_sc,
                    schema: "busbar.node.v1",
                    key: b"existing",
                    value: b"keep-me",
                }])
                .await
                .expect("put"),
                Outcome::Applied
            );
            Ok::<_, String>(())
        })
        .expect("seed notary");
        // Write an expired phase-1 staging fence with empty notary snapshot.
        let staging = encode_tx_phase(
            "stage1",
            0,
            [None, None, None, None],
            [None, None, None],
            &[],
            true,
        );
        assert!(host_cas_guarded_sync(
            &store,
            &[],
            &[(
                OVERLAY_INSTANCE,
                OVERLAY_SCHEMA,
                TRANSITION_PENDING_KEY,
                None,
                staging.as_slice()
            )]
        )
        .expect("write staging fence"));
        assert!(recover_expired_transition(&store, &staging).expect("recover staging"));
        assert_eq!(
            host_get_sync(
                &store,
                OVERLAY_INSTANCE,
                OVERLAY_SCHEMA,
                TRANSITION_PENDING_KEY
            )
            .expect("read fence"),
            None
        );
        assert_eq!(
            host_get_sync(&store, "busbar.boot", "busbar.node.v1", b"existing")
                .expect("read existing"),
            Some(b"keep-me".to_vec()),
            "staging fence recovery must never clobber existing notary state"
        );
    }

    /// A config whose groups `g1` to `g<depth>` form one parent chain.
    fn chain(depth: usize) -> String {
        let mut cfg = "groups:\n  g1: {}\n".to_owned();
        for at in 2..=depth {
            cfg.push_str(&format!("  g{at}: {{ parent: g{} }}\n", at - 1));
        }
        cfg
    }

    /// The durable generation and groups overlay, as stored.
    fn durable(store: &Arc<CoreStore>) -> [Option<Vec<u8>>; 2] {
        [
            (GEN_INSTANCE, GEN_SCHEMA, GEN_KEY),
            (OVERLAY_INSTANCE, OVERLAY_SCHEMA, GROUPS_KEY),
        ]
        .map(|(instance, schema, key)| {
            host_get_sync(store, instance, schema, key).expect("durable row")
        })
    }

    #[test]
    fn a_mint_never_provisions_a_leaf_past_the_maximum_depth() {
        let (store, _held) = crate::issuer::shared_tests::fixture::store("mint-leaf-depth");
        let cfg = chain(busbar_config::MAX_GROUP_DEPTH);
        let reload = || Groups::from_config_in(&cfg, Some(Arc::clone(&store)));
        let groups = reload();
        let keys = Keys::signed_by(busbar_engine::tokens::Signer::of_secret(&[7; 32]).ok());
        keys.attach_store(Arc::clone(&store)).expect("keys attach");
        let mint = |parent: usize| {
            let body = format!(r#"{{"name":"k","group":"leaf","parent":"g{parent}"}}"#);
            let full = crate::keys::Caller::plain("full", None);
            crate::keys::mint_issuing_audited(
                &keys,
                &groups,
                body.as_bytes(),
                &[],
                &full,
                None,
                &mut None,
            )
        };

        let before = durable(&store);
        let refused = mint(busbar_config::MAX_GROUP_DEPTH);
        assert_eq!(
            (refused.status, refused.refusal.map(|r| r.0)),
            (400, Some("invalid_tree"))
        );
        assert!(keys.list().is_empty());
        assert!(!groups.exists("leaf"));
        assert_eq!(durable(&store), before);
        assert!(!reload().exists("leaf"));

        let minted = mint(busbar_config::MAX_GROUP_DEPTH - 1);
        assert_eq!(minted.status, 201, "{}", minted.body);
        assert_eq!(keys.list().len(), 1);
        assert!(reload().exists("leaf"));
    }

    #[test]
    fn re_parenting_a_group_never_pushes_a_descendant_past_the_maximum_depth() {
        let parents = |groups: &Groups| ["a", "b"].map(|name| groups.rows()[name].parent.clone());
        for (method, route) in [
            ("PATCH", "/groups/a"),
            ("PUT", "/groups/a"),
            ("POST", "/groups"),
        ] {
            let id = format!("re-parent-depth-{method}");
            let (store, _held) = crate::issuer::shared_tests::fixture::store(&id);
            let cfg = chain(busbar_config::MAX_GROUP_DEPTH - 1);
            let reload = || Groups::from_config_in(&cfg, Some(Arc::clone(&store)));
            let groups = reload();
            let keys = Keys::signed_by(busbar_engine::tokens::Signer::of_secret(&[7; 32]).ok());
            let at = |method: &str, route: &str, body: &str| {
                groups
                    .route(&keys, method, route, body.as_bytes())
                    .expect("a group route")
            };
            let move_under = |parent: usize| {
                let config = format!(r#"{{"parent":"g{parent}"}}"#);
                let body = match method {
                    "PATCH" => config,
                    "PUT" => format!(r#"{{"config":{config}}}"#),
                    _ => format!(r#"{{"name":"a","config":{config}}}"#),
                };
                at(method, route, &body)
            };
            for body in [
                r#"{"name":"a","config":{}}"#,
                r#"{"name":"b","config":{"parent":"a"}}"#,
            ] {
                assert_eq!(at("POST", "/groups", body).status, 201);
            }

            // `a` itself would fit at the maximum depth; its child `b` would not.
            let before = durable(&store);
            let refused = move_under(busbar_config::MAX_GROUP_DEPTH - 1);
            assert_eq!(
                (refused.status, refused.refusal.map(|r| r.0)),
                (400, Some("invalid_tree")),
                "{method}"
            );
            assert_eq!(durable(&store), before, "{method}");
            let unmoved = [None, Some("a".to_owned())];
            assert_eq!(parents(&groups), unmoved, "{method}");
            assert_eq!(parents(&reload()), unmoved, "{method}");

            let fits = busbar_config::MAX_GROUP_DEPTH - 2;
            let moved = move_under(fits);
            assert_eq!(moved.status, 200, "{method}: {}", moved.body);
            let under = [Some(format!("g{fits}")), Some("a".to_owned())];
            assert_eq!(parents(&groups), under, "{method}");
            assert_eq!(parents(&reload()), under, "{method}");
        }
    }
}

#[cfg(test)]
#[path = "groups_tests.rs"]
mod groups_tests;
