// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plane adapter implementing `PlanePort` over a native plane plugin `Proxy`.
//!
//! Answers are validated in full before any `PlaneOut` item is delivered to the sink so no
//! partial effect escapes a faulting answer.

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

pub mod protected_reply;

use crate::call::kinds::plane::{self as session_calls, Proxy};
use crate::call::{Envelope, Mono};
use busbar_contract::plane::metric_labels;
use busbar_plugin_sdk::fail::fact::{FACT_BACKEND_STATUS, FACT_RETRY_AFTER_S};
use busbar_plugin_sdk::fail::refused::R_INVALID;
use busbar_plugin_sdk::fail::{failed, CallError, FaultReason};
use busbar_plugin_sdk::host_side::answer::{
    Answer, DeferredAnswer, MetricObsIn, Refusal, Unwalked,
};
use busbar_plugin_sdk::host_side::caller::{BoxFut, Caller};
use busbar_plugin_sdk::host_side::codec::plane::retired_attempt::{
    FB_ATTEMPT_USAGE, FB_PREPARED_ESTIMATES,
};
use busbar_plugin_sdk::host_side::codec::plane::walk::{self as wire_walk, class_text, CopyFault};
use busbar_plugin_sdk::host_side::driver::Driver;
use busbar_plugin_sdk::host_side::needs::Needs;
use busbar_plugin_sdk::host_side::out_bufs::{sync_out, BufQueues};
use busbar_plugin_sdk::host_side::scrub::Scrub;
use busbar_plugin_sdk::plane::{self as p, tag as t, PlaneReq, Target};
use busbar_plugin_sdk::records::{
    ledger, tag as g, Rec, RecErr, Records, Reply, U32Rec, U64Rec, Writer,
};
use busbar_plugin_sdk::types::{Bytes, Slice, Status, Str};
use busbar_plugin_sdk::vocab::route1;

use crate::instance::ErrorBook;
use busbar_ports::codec::fallback_usage::Declaration;
use busbar_ports::codec::plane::decode_provider_schema;
use busbar_ports::plane::{
    route_who, route_who_of, HeadSpan, PlaneIn, PlaneOut, PlanePort, PlaneSession, RouteInfo,
    RouteMedia, TargetIn, UsageClass,
};
use busbar_ports::PluginCode;
use busbar_ports::{CallCx, PortError};

use busbar_plugin_sdk::host_side::codec::plane::describe::{
    self, bad_run_lifetime, dotted_ok, is_content_type_name, mount_ok, name_ok, word_ok,
    CORE_SPANS, METHOD_GET as GET,
};

/// Decoded `D_ROUTE_ADMISSION` entry for a plane route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteAdmission {
    pub route: u32,
    pub scope: u32,
    pub money: u32,
    pub callers: u32,
    pub walk_kind: Box<str>,
}

/// Named sum over a plane's declared usage classes (`D_UNIT_SUM`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitSumInfo {
    pub name: Box<str>,
    pub classes: Arc<[Box<str>]>,
}

/// Plane-specific metadata decoded from a plugin's describe answer.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PlaneDescribe {
    /// Declared routes; `auth` holds core-derived admission bits from `D_ROUTE_CALLER`, never a plugin mask.
    pub routes: Vec<RouteInfo>,
    pub protocols: Vec<Box<str>>,
    pub provider_schema: Option<Box<str>>,
    pub usage_classes: Arc<[UsageClass]>,
    pub price_optional: Vec<Box<str>>,
    pub tick_s: Option<u64>,
    pub admin_openapi: Option<Box<str>>,
    pub route_admissions: Vec<RouteAdmission>,
    pub empty_walk_routes: Vec<u32>,
    pub session_ceiling_s: Option<u64>,
    pub retain_max: Option<u64>,
    pub required_sections: Vec<Box<str>>,
    pub checked_kinds: Vec<Box<str>>,
    pub root_term: Option<Box<str>>,
    pub adopts_roots: Vec<(Box<str>, Box<str>)>,
    pub route_callers: Vec<(u32, u32)>,
    pub route_media: Vec<(u32, RouteMedia)>,
    pub want_keys: Vec<Box<str>>,
    pub fact_keys: Vec<(u32, u32, Box<str>)>,
    pub refusal_envelope_routes: Vec<u32>,
    pub project_keys: Vec<Box<str>>,
    pub content_type: Option<Box<str>>,
    pub output_content_type: Option<Box<str>>,
    pub legacy_classes: Vec<(Box<str>, Box<str>)>,
    pub group_paths: Vec<Box<str>>,
    pub route_spans: Vec<(u32, Box<str>)>,
    pub head_spans: Vec<HeadSpan>,
    pub route_charges: Vec<(u32, Arc<[Box<str>]>)>,
    pub mount: Option<Box<str>>,
    pub ending: bool,
    /// Opt-in flag (`D_SINGLE_ASK`) enabling single-ask request (`RQ_INLINE_TARGET`) and coalesced response framing.
    pub single_ask: bool,
    /// Opt-in flag (`D_ANSWER_SLAB`) enabling core 2.3 flat `ANSWER_SLAB` (`0x0063`) answers.
    pub answer_slab: bool,
    /// Opt-in fact bit (`FB_VERIFY_MANIFEST`) declaring rev 6 verify-on-call manifest sighting support.
    pub verify_manifest: bool,
    pub metric_labels: Vec<(Box<str>, Box<str>)>,
    pub unit_sums: Vec<UnitSumInfo>,
    /// Client headers readable by the plane; empty fails closed (no headers lent).
    pub head_read: Vec<Box<str>>,
    /// Allowed hook `REWRITE` top-level keys; empty fails closed (no rewrites passed).
    pub rewrite_keys: Vec<Box<str>>,
    pub issue_routes: Vec<u32>,
    pub held_push: bool,
    /// Per-protocol caller credential carriers in preference order.
    pub caller_carriers: Vec<busbar_ports::plane::ProtocolCallerCarrier>,
}

fn head_span(body: &[u8]) -> Result<HeadSpan, DescribeInvalid> {
    let rule = describe::head_span(body).map_err(DescribeInvalid)?;
    Ok(HeadSpan {
        field: rule.field,
        prefix: rule.prefix,
        span: rule.span,
        routes: rule.routes,
    })
}

const SESSION_CEILING_MAX_S: u64 = u64::MAX / 1_000_000_000;

/// Describe validation error mapped by the registry into `RefusalCode::DescribeInvalid`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DescribeInvalid(pub &'static str);

pub(crate) fn retired_describe(refused: DescribeInvalid) -> bool {
    matches!(
        refused.0,
        "describe.retired" | "describe.attempt_usage" | "describe.prepared_estimates"
    )
}

/// Decode and validate plane-specific describe items.
pub fn decode_describe(
    describe: Records<'_>,
    methods: u64,
    facts: u64,
) -> Result<PlaneDescribe, DescribeInvalid> {
    if facts & FB_ATTEMPT_USAGE != 0 {
        return Err(DescribeInvalid("describe.attempt_usage"));
    }
    if facts & FB_PREPARED_ESTIMATES != 0 {
        return Err(DescribeInvalid("describe.prepared_estimates"));
    }
    let mut d = PlaneDescribe::default();
    let mut usage_classes: Vec<UsageClass> = Vec::new();
    let mut protocol_auth_words: Vec<&str> = Vec::new();
    let mut resource_routes: Vec<(u32, Vec<Box<str>>)> = Vec::new();
    let mut charges: Vec<&[u8]> = Vec::new();
    let mut sums: Vec<&[u8]> = Vec::new();
    let (mut public_url_path, mut caller_upstreams_path) = (false, false);
    let mut route_auth_path = false;
    let mut registration_default = None;
    for rec in describe {
        let rec = rec.map_err(|_| DescribeInvalid("describe"))?;
        match rec.tag {
            t::D_ROUTE => {
                let bad = DescribeInvalid("describe.route");
                let (r, tail) = rec.pod_tail::<p::RouteRec>().map_err(|_| bad)?;
                let pattern = core::str::from_utf8(tail).map_err(|_| bad)?;
                // Route auth mask is retired; admission derives solely from `D_ROUTE_CALLER`.
                if r.auth != 0 {
                    return Err(DescribeInvalid("describe.route.auth"));
                }
                route_rules(&r)?;
                if pattern.is_empty() || d.routes.iter().any(|x| x.route == r.route) {
                    return Err(bad);
                }
                let line = |x: u32| x & p::ROUTE_LINE != 0;
                if line(r.flags) && d.routes.iter().any(|x| line(x.flags)) {
                    return Err(DescribeInvalid("describe.route_line"));
                }
                d.routes.push(RouteInfo {
                    route: r.route,
                    methods: r.methods,
                    flags: r.flags,
                    auth: r.auth,
                    pattern: pattern.into(),
                    cred_header: None,
                    resource_kinds: Arc::default(),
                });
            }
            t::D_ROUTE_RESOURCES => {
                let bad = DescribeInvalid("describe.route_resources");
                let (h, tail) = rec.pod_tail::<p::RouteHeaderRec>().map_err(|_| bad)?;
                if h._r != 0 || resource_routes.iter().any(|(r, _)| *r == h.route) {
                    return Err(bad);
                }
                let mut kinds: Vec<Box<str>> = Vec::new();
                for kind in Records::new(tail) {
                    let kind = kind.map_err(|_| bad)?;
                    if kind.tag != g::TEXT || kinds.len() == 8 {
                        return Err(bad);
                    }
                    let k = kind.text().map_err(|_| bad)?;
                    if !busbar_plugin_sdk::resource_admission::valid_kind(k)
                        || kinds.iter().any(|s| s.as_ref() == k)
                    {
                        return Err(bad);
                    }
                    kinds.push(k.into());
                }
                if kinds.is_empty() {
                    return Err(bad);
                }
                resource_routes.push((h.route, kinds));
            }
            t::D_PROVIDER_PROTOCOL => {
                let bad = DescribeInvalid("describe.provider_protocol");
                let word = rec.text().map_err(|_| bad)?;
                if !word_ok(word, 128) || d.protocols.iter().any(|x| **x == *word) {
                    return Err(bad);
                }
                d.protocols.push(word.into());
            }
            t::D_PROTOCOL_AUTH => protocol_auth_words.push(protocol_auth(rec.body)?),
            t::D_REGISTRATION_DEFAULT_PROTOCOL => {
                let bad = DescribeInvalid("describe.registration_default_protocol");
                if registration_default
                    .replace(rec.text().map_err(|_| bad)?)
                    .is_some()
                {
                    return Err(bad);
                }
            }
            t::D_TICK_S => {
                let bad = DescribeInvalid("describe.tick_s");
                let v: U64Rec = rec.pod().map_err(|_| bad)?;
                if v.value == 0 || d.tick_s.replace(v.value).is_some() {
                    return Err(bad);
                }
            }
            g::D_LEDGER => {
                let bad = DescribeInvalid("describe.ledger");
                let thing = busbar_plugin_sdk::host_side::answer::decode_ledger_decl(rec.body)
                    .map_err(|_| bad)?;
                if usage_classes.len() >= ledger::THINGS_MAX
                    || usage_classes.iter().any(|x| *x.class == *thing)
                {
                    return Err(bad);
                }
                d.price_optional.push(thing.into());
                usage_classes.push(UsageClass {
                    class: thing.into(),
                    expected_units: None,
                });
            }
            t::D_ADMIN_OPENAPI => {
                let bad = DescribeInvalid("describe.admin_openapi");
                let text = rec.text().map_err(|_| bad)?;
                if text.is_empty() || d.admin_openapi.replace(text.into()).is_some() {
                    return Err(bad);
                }
            }
            t::D_ROUTE_ADMISSION => {
                let bad = DescribeInvalid("describe.route_admission");
                let (a, tail) = rec.pod_tail::<p::RouteAdmissionRec>().map_err(|_| bad)?;
                let walk_kind = core::str::from_utf8(tail).map_err(|_| bad)?;
                if d.route_admissions.iter().any(|x| x.route == a.route) {
                    return Err(bad);
                }
                d.route_admissions.push(RouteAdmission {
                    route: a.route,
                    scope: a.scope,
                    money: a.money,
                    callers: a.callers,
                    walk_kind: walk_kind.into(),
                });
            }
            t::D_SESSION_CEILING_S => {
                let bad = DescribeInvalid("describe.session_ceiling_s");
                let v: U64Rec = rec.pod().map_err(|_| bad)?;
                if !(1..=SESSION_CEILING_MAX_S).contains(&v.value)
                    || d.session_ceiling_s.replace(v.value).is_some()
                {
                    return Err(bad);
                }
            }
            t::D_RETAIN_MAX => {
                let bad = DescribeInvalid("describe.retain_max");
                let v: U64Rec = rec.pod().map_err(|_| bad)?;
                if v.value == 0 || d.retain_max.replace(v.value).is_some() {
                    return Err(bad);
                }
            }
            t::D_REQUIRES_SECTION => {
                let bad = DescribeInvalid("describe.requires_section");
                let section = rec.text().map_err(|_| bad)?;
                if !name_ok(section, 32, b"_")
                    || d.required_sections.iter().any(|s| s.as_ref() == section)
                {
                    return Err(bad);
                }
                d.required_sections.push(section.into());
            }
            t::D_CHECKED_KIND => {
                let bad = DescribeInvalid("describe.checked_kind");
                let kind = rec.text().map_err(|_| bad)?;
                if !busbar_plugin_sdk::resource_admission::valid_kind(kind)
                    || d.checked_kinds.iter().any(|k| k.as_ref() == kind)
                {
                    return Err(bad);
                }
                d.checked_kinds.push(kind.into());
            }
            t::D_PUBLIC_URL_PATH | t::D_CALLER_UPSTREAMS_PATH | t::D_ROUTE_AUTH_PATH => {
                let (bad, seen) = if rec.tag == t::D_PUBLIC_URL_PATH {
                    (
                        DescribeInvalid("describe.public_url_path"),
                        &mut public_url_path,
                    )
                } else if rec.tag == t::D_ROUTE_AUTH_PATH {
                    (
                        DescribeInvalid("describe.route_auth_path"),
                        &mut route_auth_path,
                    )
                } else {
                    (
                        DescribeInvalid("describe.caller_upstreams_path"),
                        &mut caller_upstreams_path,
                    )
                };
                let pointer = rec.text().map_err(|_| bad)?;
                let member =
                    crate::upstream_paths::tokens(pointer).is_some_and(|path| !path.is_empty());
                if !member || core::mem::replace(seen, true) {
                    return Err(bad);
                }
            }
            t::D_UPSTREAM_PATH | t::D_PROVIDER_SCHEMA => {}
            t::D_ROOT_TERM => {
                let bad = DescribeInvalid("describe.root_term");
                let term = rec.text().map_err(|_| bad)?;
                if !name_ok(term, 32, b"_") || d.root_term.replace(term.into()).is_some() {
                    return Err(bad);
                }
            }
            t::D_ADOPTS_ROOT => {
                let bad = DescribeInvalid("describe.adopts_root");
                let mut parts = Records::new(rec.body);
                let mut text = |tag: u16| -> Result<&str, DescribeInvalid> {
                    let r = parts.next().ok_or(bad)?.map_err(|_| bad)?;
                    if r.tag != tag {
                        return Err(bad);
                    }
                    r.text().map_err(|_| bad)
                };
                let (from, into) = (text(t::AR_FROM)?, text(t::AR_INTO)?);
                if parts.next().is_some()
                    || !dotted_ok(from)
                    || !dotted_ok(into)
                    || d.adopts_roots.len() == 32
                    || d.adopts_roots.iter().any(|(f, _)| f.as_ref() == from)
                {
                    return Err(bad);
                }
                d.adopts_roots.push((from.into(), into.into()));
            }
            t::D_ROUTE_EMPTY_WALK => {
                let bad = DescribeInvalid("describe.route_empty_walk");
                let fact = rec.pod::<U32Rec>().map_err(|_| bad)?;
                let route = fact.value;
                if fact._r != 0 || d.empty_walk_routes.contains(&route) {
                    return Err(bad);
                }
                d.empty_walk_routes.push(route);
            }
            t::D_ROUTE_CALLER => {
                let bad = DescribeInvalid("describe.route_caller");
                let c: p::RouteCallerRec = rec.pod().map_err(|_| bad)?;
                if !(p::CALLER_HOLDER..=p::CALLER_PUBLIC).contains(&c.class)
                    || d.route_callers.iter().any(|(r, _)| *r == c.route)
                {
                    return Err(bad);
                }
                d.route_callers.push((c.route, c.class));
            }
            t::D_ROUTE_MEDIA => {
                let bad = DescribeInvalid("describe.route_media");
                let m: p::RouteMediaRec = rec.pod().map_err(|_| bad)?;
                if m._r != 0 || d.route_media.iter().any(|(r, _)| *r == m.route) {
                    return Err(bad);
                }
                d.route_media
                    .push((m.route, route_media_policy(m.accepts, m.flags).ok_or(bad)?));
            }
            t::D_WANT_KEY | t::D_PROJECT_KEY => {
                let (bad, list, cap) = if rec.tag == t::D_WANT_KEY {
                    (DescribeInvalid("describe.want_key"), &mut d.want_keys, 32)
                } else {
                    (
                        DescribeInvalid("describe.project_key"),
                        &mut d.project_keys,
                        MAX_PROJECT_KEYS,
                    )
                };
                let name = rec.text().map_err(|_| bad)?;
                if !name_ok(name, 64, b"_.")
                    || list.len() == cap
                    || list.iter().any(|k| k.as_ref() == name)
                {
                    return Err(bad);
                }
                list.push(name.into());
            }
            t::D_FACT_KEY => {
                let bad = DescribeInvalid("describe.fact_key");
                let (k, tail) = rec.pod_tail::<p::KeyDeclRec>().map_err(|_| bad)?;
                let name = core::str::from_utf8(tail).map_err(|_| bad)?;
                let core_fill = k.flags & (p::FK_CORE_SERVED | p::FK_CORE_NAMED);
                let fill_bad = core_fill != 0
                    && (core_fill == p::FK_CORE_SERVED | p::FK_CORE_NAMED
                        || k.flags & p::FK_TEXT == 0
                        || k.flags & p::FK_LABEL != 0
                        || d.fact_keys.iter().any(|(_, f, _)| f & core_fill != 0));
                if !(p::FACT_KEY_FIRST..=p::FACT_KEY_LAST).contains(&k.key)
                    || k.flags & !(p::FK_TEXT | p::FK_LABEL | p::FK_CORE_SERVED | p::FK_CORE_NAMED)
                        != 0
                    || fill_bad
                    || !name_ok(name, 64, b"_.")
                    || d.fact_keys.len() == 64
                    || d.fact_keys
                        .iter()
                        .any(|(key, _, n)| *key == k.key || n.as_ref() == name)
                {
                    return Err(bad);
                }
                d.fact_keys.push((k.key, k.flags, name.into()));
            }
            t::D_REFUSAL_ENVELOPE => {
                let bad = DescribeInvalid("describe.refusal_envelope");
                let h: p::RouteHeaderRec = rec.pod().map_err(|_| bad)?;
                if h._r != 0 || d.refusal_envelope_routes.contains(&h.route) {
                    return Err(bad);
                }
                d.refusal_envelope_routes.push(h.route);
            }
            t::D_ROUTE_SPAN => {
                let bad = DescribeInvalid("describe.route_span");
                let (h, tail) = rec.pod_tail::<p::RouteHeaderRec>().map_err(|_| bad)?;
                let name = core::str::from_utf8(tail).map_err(|_| bad)?;
                if h._r != 0
                    || !name_ok(name, 32, b"_")
                    || CORE_SPANS.contains(&name)
                    || d.route_spans.iter().any(|(r, _)| *r == h.route)
                {
                    return Err(bad);
                }
                d.route_spans.push((h.route, name.into()));
            }
            t::D_ROUTE_CHARGES => charges.push(rec.body),
            g::D_LEDGER_SUM => sums.push(rec.body),
            t::D_ROUTE_ISSUES => {
                let bad = DescribeInvalid("describe.route_issues");
                let fact = rec.pod::<U32Rec>().map_err(|_| bad)?;
                if fact._r != 0 || d.issue_routes.contains(&fact.value) {
                    return Err(bad);
                }
                d.issue_routes.push(fact.value);
            }
            t::D_PROTOCOL_CALLER_CARRIER => {
                if d.caller_carriers.len() >= CALLER_CARRIERS_PER_DESCRIBE {
                    return Err(DescribeInvalid("describe.protocol_caller_carrier"));
                }
                let one = caller_carrier(rec)?;
                let mut same_word = d
                    .caller_carriers
                    .iter()
                    .filter(|earlier| earlier.protocol == one.protocol);
                if same_word.clone().count() >= p::CALLER_CARRIERS_PER_PROTOCOL
                    || same_word.any(|earlier| earlier.carrier.field == one.carrier.field)
                {
                    return Err(DescribeInvalid("describe.protocol_caller_carrier"));
                }
                d.caller_carriers.push(one);
            }
            t::D_HEAD_READ => {
                let bad = DescribeInvalid("describe.head_read");
                let name = rec.text().map_err(|_| bad)?;
                if !p::head_read_ok(name)
                    || d.head_read.len() == 64
                    || d.head_read.iter().any(|have| &**have == name)
                {
                    return Err(bad);
                }
                d.head_read.push(name.into());
            }
            t::D_REWRITE_KEY => {
                let bad = DescribeInvalid("describe.rewrite_key");
                let key = rec.text().map_err(|_| bad)?;
                if !p::rewrite_key_ok(key)
                    || d.rewrite_keys.len() == p::REWRITE_KEYS_MAX
                    || d.rewrite_keys.iter().any(|have| &**have == key)
                {
                    return Err(bad);
                }
                d.rewrite_keys.push(key.into());
            }
            t::D_MOUNT => {
                let bad = DescribeInvalid("describe.mount");
                let mount = rec.text().map_err(|_| bad)?;
                if !mount_ok(mount) || d.mount.replace(mount.into()).is_some() {
                    return Err(bad);
                }
            }
            t::D_ENDING => {
                if !rec.body.is_empty() || std::mem::replace(&mut d.ending, true) {
                    return Err(DescribeInvalid("describe.ending"));
                }
            }
            t::D_SINGLE_ASK => {
                if !rec.body.is_empty() || std::mem::replace(&mut d.single_ask, true) {
                    return Err(DescribeInvalid("describe.single_ask"));
                }
            }
            t::D_ANSWER_SLAB => {
                if !rec.body.is_empty() || std::mem::replace(&mut d.answer_slab, true) {
                    return Err(DescribeInvalid("describe.answer_slab"));
                }
            }
            t::D_HELD_PUSH => {
                if !rec.body.is_empty() || std::mem::replace(&mut d.held_push, true) {
                    return Err(DescribeInvalid("describe.held_push"));
                }
            }
            t::D_METRIC_LABEL => {
                let bad = DescribeInvalid("describe.metric_label");
                let mut parts = Records::new(rec.body);
                let mut text = |tag: u16| -> Result<&str, DescribeInvalid> {
                    let r = parts.next().ok_or(bad)?.map_err(|_| bad)?;
                    if r.tag != tag {
                        return Err(bad);
                    }
                    r.text().map_err(|_| bad)
                };
                let (slot, word) = (text(t::ML_SLOT)?, text(t::ML_WORD)?);
                if parts.next().is_some()
                    || !metric_labels::pair_ok(slot, word)
                    || d.metric_labels.iter().any(|(s, _)| s.as_ref() == slot)
                {
                    return Err(bad);
                }
                d.metric_labels.push((slot.into(), word.into()));
            }
            t::D_HEAD_SPAN => {
                let rule = head_span(rec.body)?;
                if d.head_spans.len() == 64 {
                    return Err(DescribeInvalid("describe.head_span"));
                }
                d.head_spans.push(rule);
            }
            t::D_LEGACY_CLASS => {
                let bad = DescribeInvalid("describe.legacy_class");
                let mut parts = Records::new(rec.body);
                let mut text = |tag: u16| -> Result<&str, DescribeInvalid> {
                    let r = parts.next().ok_or(bad)?.map_err(|_| bad)?;
                    if r.tag != tag {
                        return Err(bad);
                    }
                    r.text().map_err(|_| bad)
                };
                let (from, class) = (text(t::LG_FROM)?, text(t::LG_CLASS)?);
                if parts.next().is_some()
                    || !word_ok(from, 64)
                    || class_text(class.as_bytes()).is_err()
                    || d.legacy_classes.len() == 64
                    || d.legacy_classes.iter().any(|(f, _)| f.as_ref() == from)
                {
                    return Err(bad);
                }
                d.legacy_classes.push((from.into(), class.into()));
            }
            t::D_GROUP_PATH => {
                let bad = DescribeInvalid("describe.group_path");
                let pointer = rec.text().map_err(|_| bad)?;
                let path = crate::upstream_paths::tokens(pointer).ok_or(bad)?;
                let starred = path.last().map(String::as_str) == Some("*")
                    && !path[..path.len() - 1].iter().any(|t| t == "*");
                let overlaps = d.group_paths.iter().any(|prior| {
                    let prior = crate::upstream_paths::tokens(prior).unwrap_or_default();
                    let n = prior.len().min(path.len());
                    prior[..n]
                        .iter()
                        .zip(&path[..n])
                        .all(|(a, b)| a == b || a == "*" || b == "*")
                });
                if !starred || overlaps || d.group_paths.len() == 4 {
                    return Err(bad);
                }
                d.group_paths.push(pointer.into());
            }
            t::D_CONTENT_TYPE => {
                let bad = DescribeInvalid("describe.content_type");
                let name = rec.text().map_err(|_| bad)?;
                if !is_content_type_name(name) || d.content_type.replace(name.into()).is_some() {
                    return Err(bad);
                }
            }
            t::D_OUTPUT_CONTENT_TYPE => {
                let bad = DescribeInvalid("describe.output_content_type");
                let name = rec.text().map_err(|_| bad)?;
                if !is_content_type_name(name)
                    || d.output_content_type.replace(name.into()).is_some()
                {
                    return Err(bad);
                }
            }
            tag if p::RETIRED_TAGS.contains(&tag) => {
                return Err(DescribeInvalid("describe.retired"));
            }
            tag if tag < 0x0100 => {}
            _ => return Err(DescribeInvalid("describe")),
        }
    }
    for &(route, _) in &d.route_callers {
        if !d.routes.iter().any(|r| r.route == route) {
            return Err(DescribeInvalid("describe.route_caller"));
        }
    }
    for r in &mut d.routes {
        let class = d
            .route_callers
            .iter()
            .find(|(route, _)| *route == r.route)
            .map(|(_, class)| *class)
            .ok_or(DescribeInvalid("describe.route_caller"))?;
        caller_rules(r.flags, class)?;
        let admission = d
            .route_admissions
            .iter()
            .find(|a| a.route == r.route)
            .map(|a| (a.scope, a.money, a.callers));
        r.auth = route_who_of(class, r.flags, admission)
            .ok_or(DescribeInvalid("describe.route_caller"))?;
    }
    if !d
        .refusal_envelope_routes
        .iter()
        .all(|route| d.routes.iter().any(|r| r.route == *route))
    {
        return Err(DescribeInvalid("describe.refusal_envelope"));
    }
    if registration_default.is_some_and(|word| !d.protocols.iter().any(|d| d.as_ref() == word)) {
        return Err(DescribeInvalid("describe.registration_default_protocol"));
    }
    for (at, one) in d.caller_carriers.iter().enumerate() {
        let same_word = d.caller_carriers[..at]
            .iter()
            .filter(|earlier| earlier.protocol == one.protocol);
        if !d.protocols.contains(&one.protocol)
            || same_word.clone().count() >= p::CALLER_CARRIERS_PER_PROTOCOL
            || same_word
                .clone()
                .any(|earlier| earlier.carrier.field == one.carrier.field)
        {
            return Err(DescribeInvalid("describe.protocol_caller_carrier"));
        }
    }
    for (at, word) in protocol_auth_words.iter().enumerate() {
        if !d.protocols.iter().any(|d| d.as_ref() == *word)
            || protocol_auth_words[..at].contains(word)
        {
            return Err(DescribeInvalid("describe.protocol_auth"));
        }
    }
    if !d
        .route_spans
        .iter()
        .all(|(route, _)| d.routes.iter().any(|r| r.route == *route))
    {
        return Err(DescribeInvalid("describe.route_span"));
    }
    if !d
        .head_spans
        .iter()
        .flat_map(|rule| rule.routes.iter())
        .all(|(route, _)| d.routes.iter().any(|r| r.route == *route))
    {
        return Err(DescribeInvalid("describe.head_span"));
    }
    if !resource_routes.is_empty() && methods & p::M_SELECT_RESOURCES == 0 {
        return Err(DescribeInvalid("describe.route_resources"));
    }
    if facts & p::FB_CHANNEL_OPEN != 0
        && methods & (p::M_CHANNEL | p::M_DEMUX) != (p::M_CHANNEL | p::M_DEMUX)
    {
        return Err(DescribeInvalid("describe.channel"));
    }
    for (route, kinds) in resource_routes {
        let route = d
            .routes
            .iter_mut()
            .find(|r| r.route == route)
            .ok_or(DescribeInvalid("describe.route_resources"))?;
        if route.flags != 0 || route.auth != route_who::PRINCIPAL {
            return Err(DescribeInvalid("describe.route_resources"));
        }
        route.resource_kinds = kinds.into();
    }
    let declared = |route: u32| d.routes.iter().any(|r| r.route == route);
    if !d.route_admissions.iter().all(|a| declared(a.route)) {
        return Err(DescribeInvalid("describe.route_admission"));
    }
    if !d.route_media.iter().all(|(route, _)| declared(*route)) {
        return Err(DescribeInvalid("describe.route_media"));
    }
    let any = |bit: u32| d.routes.iter().any(|r| r.flags & bit != 0);
    if any(p::ROUTE_ADMIN) != d.admin_openapi.is_some() {
        return Err(DescribeInvalid("describe.admin_openapi"));
    }
    if any(p::ROUTE_CATALOG) && methods & p::M_RENDER == 0 {
        return Err(DescribeInvalid("describe.route_catalog"));
    }
    if facts & p::FB_PROBES != 0 && methods & p::M_PROBE == 0 {
        return Err(DescribeInvalid("describe.probes"));
    }
    if facts & p::FB_VERIFY_MANIFEST != 0 && methods & p::M_PROBE == 0 {
        return Err(DescribeInvalid("describe.verify_manifest"));
    }
    d.verify_manifest = facts & p::FB_VERIFY_MANIFEST != 0;
    d.usage_classes = usage_classes.into();
    if !d
        .legacy_classes
        .iter()
        .all(|(_, class)| d.usage_classes.iter().any(|u| u.class == *class))
    {
        return Err(DescribeInvalid("describe.legacy_class"));
    }
    route_charges(&mut d, &charges)?;
    unit_sums(&mut d, &sums)?;
    d.provider_schema = decode_provider_schema(describe)
        .map_err(|_| DescribeInvalid("describe.provider_schema"))?
        .map(Box::from);
    route_admission_rules(&d, methods)?;
    if !d.empty_walk_routes.iter().all(|route| {
        d.route_admissions
            .iter()
            .any(|a| a.route == *route && a.scope & route1::SCOPE_WALK != 0)
    }) {
        return Err(DescribeInvalid("describe.route_empty_walk"));
    }
    if !d.issue_routes.iter().all(|route| {
        d.routes
            .iter()
            .any(|r| r.route == *route && r.flags & route1::ROUTE_ALL == 0)
            && d.route_callers
                .iter()
                .any(|&(r, class)| r == *route && class == p::CALLER_HOLDER)
    }) {
        return Err(DescribeInvalid("describe.route_issues"));
    }
    Ok(d)
}

fn route_media_policy(accepts: u32, flags: u32) -> Option<RouteMedia> {
    describe::route_media_ok(accepts, flags).then_some(RouteMedia { accepts, flags })
}

fn unit_sums(d: &mut PlaneDescribe, bodies: &[&[u8]]) -> Result<(), DescribeInvalid> {
    use busbar_plugin_sdk::unit_sum;
    let bad = DescribeInvalid("describe.unit_sum");
    if bodies.len() > unit_sum::MAX_SUMS {
        return Err(bad);
    }
    for body in bodies {
        let declared = |class: &str| d.usage_classes.iter().any(|u| &*u.class == class);
        let sum = unit_sum::read(body, &declared).map_err(|fault| {
            tracing::error!(
                ?fault,
                "a plane's declared unit sum breaks a load rule: the image is refused"
            );
            bad
        })?;
        if d.unit_sums.iter().any(|have| &*have.name == sum.name) {
            return Err(bad);
        }
        let classes = sum
            .classes
            .map(|class| class.map(Box::<str>::from))
            .collect::<Result<Arc<[Box<str>]>, _>>()
            .map_err(|_| bad)?;
        d.unit_sums.push(UnitSumInfo {
            name: sum.name.into(),
            classes,
        });
    }
    Ok(())
}

fn route_charges(d: &mut PlaneDescribe, bodies: &[&[u8]]) -> Result<(), DescribeInvalid> {
    let bad = DescribeInvalid("describe.route_charges");
    for body in bodies {
        let route = body
            .get(..4)
            .map(|id| u32::from_le_bytes([id[0], id[1], id[2], id[3]]))
            .ok_or(bad)?;
        let money = d
            .route_admissions
            .iter()
            .find(|a| a.route == route)
            .map(|a| a.money);
        let declared = |class: &str| d.usage_classes.iter().any(|u| &*u.class == class);
        let (route, names) = route1::charges(body, money, &declared).map_err(|fault| {
            tracing::error!(
                route,
                ?fault,
                "a plane route's money units break a load rule: the image is refused"
            );
            bad
        })?;
        if !d.routes.iter().any(|r| r.route == route)
            || d.route_charges.iter().any(|(r, _)| *r == route)
        {
            return Err(bad);
        }
        let names = names
            .map(|name| name.map(Box::<str>::from))
            .collect::<Result<Arc<[Box<str>]>, _>>()
            .map_err(|_| bad)?;
        d.route_charges.push((route, names));
    }
    Ok(())
}

fn route_admission_rules(d: &PlaneDescribe, methods: u64) -> Result<(), DescribeInvalid> {
    for r in &d.routes {
        let stated = d.route_admissions.iter().find(|a| a.route == r.route);
        let route = p::RouteRec {
            route: r.route,
            methods: r.methods,
            flags: r.flags,
            auth: 0,
        };
        let class = d
            .route_callers
            .iter()
            .find(|(route, _)| *route == r.route)
            .map_or(0, |(_, class)| *class);
        let admission = stated.map(|a| p::RouteAdmissionRec {
            route: a.route,
            scope: a.scope,
            money: a.money,
            callers: a.callers,
        });
        let has = route1::Has {
            render: methods & p::M_RENDER != 0,
            select_resources: methods & p::M_SELECT_RESOURCES != 0,
            upstream: methods & p::M_UPSTREAM != 0,
            selected_kinds: r.resource_kinds.len(),
            walk_kind: stated.is_some_and(|a| !a.walk_kind.is_empty()),
            method_get: GET,
        };
        if let Err(fault) = route1::check_caller(&route, admission.as_ref(), class, has) {
            tracing::error!(
                route = r.route,
                pattern = %r.pattern,
                ?fault,
                "a plane route's admission breaks a load rule: the image is refused"
            );
            return Err(DescribeInvalid("describe.route_admission"));
        }
        let selects = stated.is_some_and(|a| a.scope & p::SCOPE_SELECTED != 0);
        if selects == r.resource_kinds.is_empty() {
            tracing::error!(
                route = r.route,
                pattern = %r.pattern,
                "a plane route names resource kinds without SCOPE_SELECTED: the image is refused"
            );
            return Err(DescribeInvalid("describe.route_resources"));
        }
    }
    Ok(())
}

fn route_rules(r: &p::RouteRec) -> Result<(), DescribeInvalid> {
    describe::route_rules(r).map_err(DescribeInvalid)
}

fn caller_rules(flags: u32, class: u32) -> Result<(), DescribeInvalid> {
    describe::caller_rules(flags, class).map_err(DescribeInvalid)
}

fn protocol_auth<'a>(body: &'a [u8]) -> Result<&'a str, DescribeInvalid> {
    let bad = DescribeInvalid("describe.protocol_auth");
    let mut parts = Records::new(body);
    let mut text = || -> Result<&'a str, DescribeInvalid> {
        let r = parts.next().ok_or(bad)?.map_err(|_| bad)?;
        if r.tag != g::TEXT {
            return Err(bad);
        }
        r.text().map_err(|_| bad)
    };
    let (word, style, settings) = (text()?, text()?, text()?);
    let style_ok = (1..=64).contains(&style.len())
        && style
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        && !style.starts_with('-');
    let object = settings.len() <= 4096
        && busbar_contract::json::parse_value(settings.as_bytes())
            .is_ok_and(|v| busbar_contract::json::JsonValueTrait::is_object(&v));
    if parts.next().is_some() || !word_ok(word, 128) || !style_ok || !object {
        return Err(bad);
    }
    Ok(word)
}

/// Maximum `D_PROTOCOL_CALLER_CARRIER` entries permitted per describe frame.
pub const CALLER_CARRIERS_PER_DESCRIBE: usize = 64;

fn caller_carrier(
    rec: Rec<'_>,
) -> Result<busbar_ports::plane::ProtocolCallerCarrier, DescribeInvalid> {
    let bad = DescribeInvalid("describe.protocol_caller_carrier");
    let (head, tail) = rec
        .pod_tail::<busbar_plugin_sdk::auth::CarrierRec>()
        .map_err(|_| bad)?;
    let mut parts = Records::new(tail);
    let word = match parts.next() {
        Some(Ok(r)) if r.tag == g::TEXT => r.text().map_err(|_| bad)?,
        _ => return Err(bad),
    };
    let carrier = super::auth::decode_carrier(&head, &mut parts).map_err(|_| bad)?;
    if !word_ok(word, 128) || !busbar_ports::plane::caller_carrier_readable(&carrier) {
        return Err(bad);
    }
    Ok(busbar_ports::plane::ProtocolCallerCarrier {
        protocol: word.into(),
        carrier,
    })
}

use busbar_plugin_sdk::host_side::codec::plane::answer::{self as sdk_answer, Notes};
pub use busbar_plugin_sdk::host_side::codec::plane::answer::{
    fact, fact_key, fault, item, misplaced, need, place, plane_carrier, project_field,
    retired_word, rewrite_fits, walk, Call, Held, RetiredWord, Seen, HELD, MAX_CONTENT,
    MAX_PROJECT_KEYS, MAX_PROJECT_VALUE, MSG_BITS,
};

pub(crate) struct CoreNotes;

impl Notes for CoreNotes {
    fn walked(&mut self) {
        tally_walk();
    }

    #[cold]
    #[inline(never)]
    fn over_cap(
        &mut self,
        declaration: Declaration<'_>,
        part: &'static str,
        rec: &Rec<'_>,
        _over: bool,
    ) {
        metrics::counter!(
            busbar_contract::plane::HOOK_PROJECT_OVER_CAP_TOTAL,
            "part" => part
        )
        .increment(1);
        if let Some((instance, refusals)) = declaration.who() {
            let count = refusals.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1;
            if over_cap_warns(count) {
                tracing::warn!(
                    instance = ?instance,
                    part,
                    tag = rec.tag,
                    size = rec.body.len(),
                    refusals = count,
                    "a plane's request answer passed a host projection cap; refusing it"
                );
            }
        }
    }
}

/// Validate and decode a plane OK answer into `sink` (all-or-nothing).
pub fn decode_answer(
    call: Call,
    demux: bool,
    declaration: Declaration<'_>,
    recs: Records<'_>,
    sink: &mut dyn FnMut(PlaneOut<'_>),
) -> Result<(), FaultReason> {
    sdk_answer::decode_answer(call, demux, declaration, recs, sink, &mut CoreNotes)
}

fn decode_recording(
    call: Call,
    demux: bool,
    declaration: Declaration<'_>,
    recs: Records<'_>,
    sink: &mut dyn FnMut(PlaneOut<'_>),
    record: &mut dyn FnMut(MetricObsIn<'_>),
) -> Result<(), FaultReason> {
    sdk_answer::decode_recording(call, demux, declaration, recs, sink, record, &mut CoreNotes)
}

/// Rate-limit projection-cap warnings to power-of-two counts (1, 2, 4, 8, ...).
const fn over_cap_warns(count: u64) -> bool {
    count.is_power_of_two()
}

static RETIRED_WORD_REFUSALS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Process-wide count of plane answers refused for retired words or invalid run lifetimes (`BUSBAR-7115`/`7116`).
pub fn retired_word_refusals() -> u64 {
    RETIRED_WORD_REFUSALS.load(core::sync::atomic::Ordering::Relaxed)
}

/// Per-instance rate-limiter for coded retired-word/lifetime refusal logs (`BUSBAR-7115`/`7116`).
#[derive(Debug, Default)]
pub struct RetiredRefusals(core::sync::atomic::AtomicU64);

impl RetiredRefusals {
    pub const fn new() -> Self {
        Self(core::sync::atomic::AtomicU64::new(0))
    }

    pub fn count(&self) -> bool {
        let count = self.0.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1;
        count.is_power_of_two()
    }

    pub fn total(&self) -> u64 {
        self.0.load(core::sync::atomic::Ordering::Relaxed)
    }
}

/// Increment process/instance refusal counts and emit a rate-limited `BUSBAR-7115`/`7116` warning.
#[cold]
fn note_retired_word(who: &str, refusals: &RetiredRefusals, recs: Records<'_>) {
    let word = retired_word(recs);
    if word.is_none() && !bad_run_lifetime(recs) {
        return;
    }
    RETIRED_WORD_REFUSALS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    metrics::counter!(busbar_contract::plane::PLANE_RETIRED_WORD_REFUSALS_TOTAL)
        .absolute(retired_word_refusals());
    if !refusals.count() {
        return;
    }
    let count = refusals.total();
    match word {
        Some(word) => {
            let diag = busbar_contract::diagnostic::PLANE_RETIRED_WORD;
            busbar_contract::diag_warn!(
                diag,
                instance = who,
                word = ?word,
                refusals = count,
                "a plane stated a word the plugin interface retired: its answer is refused"
            );
        }
        None => {
            let diag = busbar_contract::diagnostic::PLANE_RUN_LIFETIME_INVALID;
            busbar_contract::diag_warn!(
                diag,
                instance = who,
                refusals = count,
                "a plane opened work without a run lifetime of 1 second to 30 days: its answer is refused"
            );
        }
    }
}

/// One pass over a plane answer's records (one per plane answer).
#[inline]
fn tally_walk() {
    busbar_contract::work_count::tally(busbar_contract::work_count::Work::PlaneAnswerWalk);
}

/// One plane answer reached the adapter, and the envelope walk that built it, if one did (`walked`: an
/// `Answer::parse`d answer; an unwalked one's envelope is judged by the decode's own walk).
#[inline]
fn tally_answer(walked: bool) {
    busbar_contract::work_count::tally(busbar_contract::work_count::Work::PlaneAnswer);
    if walked {
        tally_walk();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Judged {
    Envelope(FaultReason),
    Decode(FaultReason),
}

impl From<Refusal> for Judged {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Envelope(reason) => Judged::Envelope(reason),
            Refusal::Decode(reason) => Judged::Decode(reason),
        }
    }
}

/// Single-pass decode of an unwalked OK answer; envelope errors outrank decode errors on failure.
fn one_walk(
    who: &str,
    refusals: &RetiredRefusals,
    call: Call,
    answer: Unwalked<'_>,
    demux: bool,
    declaration: Declaration<'_>,
    sink: &mut dyn FnMut(PlaneOut<'_>),
    record: &mut dyn FnMut(MetricObsIn<'_>),
    opened: Option<bool>,
) -> Result<(), Judged> {
    let mut disagrees = None;
    answer
        .walk(|recs| {
            // Judged before the decode, which delivers and records as soon as the records are valid.
            disagrees = opened.and_then(|opened| token_disagrees(opened, recs));
            let decoded = match disagrees {
                None => decode_recording(call, demux, declaration, recs, sink, record),
                // Nothing is delivered. The decoder's own refusal of the answer, if any, comes first.
                Some(reason) => {
                    decode_recording(call, demux, declaration, recs, &mut |_| {}, &mut |_| {})
                        .and(Err(reason))
                }
            };
            decoded.inspect_err(|_| note_retired_word(who, refusals, recs))
        })
        .map_err(|refusal| match Judged::from(refusal) {
            // Charged like an envelope fault: the token is the envelope's.
            Judged::Decode(reason)
                if reason == CLOSED_WITH_TOKEN && disagrees == Some(CLOSED_WITH_TOKEN) =>
            {
                Judged::Envelope(reason)
            }
            judged => judged,
        })
}

/// An opener minted a session and closed it in the same answer.
const CLOSED_WITH_TOKEN: FaultReason = FaultReason::BadRecords(RecErr::Reserved);

/// Whether an opener's OK answer disagrees with its token (`opened`): it must either mint one session
/// or state `FINISH_CLOSED`, never both and never neither.
fn token_disagrees(opened: bool, recs: Records<'_>) -> Option<FaultReason> {
    let flags_at = core::mem::offset_of!(busbar_plugin_sdk::slab::AnswerSlab, flags);
    let closed = recs.filter_map(Result::ok).any(|rec| match rec.tag {
        t::FINISH_CLOSED => true,
        g::ANSWER_SLAB => rec
            .body
            .get(flags_at..)
            .and_then(|flags| flags.first_chunk::<4>())
            .is_some_and(|flags| {
                u32::from_ne_bytes(*flags) & busbar_plugin_sdk::slab::flags::FINISH_CLOSED != 0
            }),
        _ => false,
    });
    match (opened, closed) {
        (true, true) => Some(CLOSED_WITH_TOKEN),
        (false, false) => Some(FaultReason::MissingToken),
        _ => None,
    }
}

/// Translate a `REFUSED` or `FAILED` answer into a scrubbed [`PortError`].
pub fn port_error(
    scrub: &Scrub,
    failed_answer: bool,
    code: u32,
    text: &str,
    facts: (Option<u64>, Option<u64>),
    error: Option<PluginCode>,
) -> PortError {
    super::hook::port_error(scrub, failed_answer, code, text, facts.0, facts.1, error)
}

const NOW: Mono = Mono::NONE;

/// [`PlanePort`] implementation over a native plane plugin proxy.
pub struct PlaneAdapter<N: Needs> {
    proxy: Proxy,
    metrics: Option<Arc<busbar_ports::metric::InstanceMetrics>>,
    needs: Arc<N>,
    describe: PlaneDescribe,
    errors: &'static ErrorBook,
    latch: AtomicBool,
    over_cap_refusals: core::sync::atomic::AtomicU64,
    retired_refusals: RetiredRefusals,
    additions: busbar_plugin_sdk::versions::Additions,
}

impl<N: Needs> PlaneAdapter<N> {
    pub fn new(
        proxy: Proxy,
        needs: Arc<N>,
        describe: PlaneDescribe,
        errors: &'static ErrorBook,
    ) -> Self {
        Self {
            proxy,
            metrics: None,
            needs,
            describe,
            errors,
            latch: AtomicBool::new(false),
            over_cap_refusals: core::sync::atomic::AtomicU64::new(0),
            retired_refusals: RetiredRefusals::new(),
            additions: busbar_plugin_sdk::versions::additions_of(
                busbar_plugin_sdk::types::KindCode::Plane,
                busbar_plugin_sdk::versions::revision_of(busbar_plugin_sdk::types::KindCode::Plane),
            ),
        }
    }

    #[must_use]
    pub fn with_additions(mut self, additions: busbar_plugin_sdk::versions::Additions) -> Self {
        self.additions = additions;
        self
    }

    pub(crate) fn recording(
        mut self,
        metrics: Option<Arc<busbar_ports::metric::InstanceMetrics>>,
    ) -> Self {
        self.metrics = metrics;
        self
    }

    pub fn route_admission(&self, route: u32) -> Option<&RouteAdmission> {
        self.describe
            .route_admissions
            .iter()
            .find(|admission| admission.route == route)
    }

    pub fn proxy(&self) -> &Proxy {
        &self.proxy
    }

    fn live(&self) -> Result<usize, PortError> {
        let inst = self.proxy.instance();
        if inst.may_enter() {
            Ok(inst.max_out)
        } else {
            Err(PortError::Call(CallError::Quarantined))
        }
    }

    fn caller<'a>(&'a self, cx: &CallCx) -> Caller<'a> {
        let inst = self.proxy.instance();
        Caller {
            plugin: &inst.identity,
            kind: inst.kind,
            name: &inst.name,
            instance: inst.id,
            slot: inst.slot,
            chain: 0,
            deadline: cx.deadline,
            stack: cx.stack,
            out_of_process: false,
            mono_ns: cx.mono_ns,
            limits: inst.limits,
        }
    }

    fn failure(&self, answer: &Answer<'_>) -> Result<(), PortError> {
        let status = answer.status;
        if status == Status::OK {
            return Ok(());
        }
        let refused = status == Status::REFUSED;
        if !refused && status != Status::FAILED {
            return Err(PortError::Call(CallError::Fault(FaultReason::BadStatus(
                status.0,
            ))));
        }
        let Some((code, text)) = answer.fail() else {
            return Err(PortError::Call(CallError::Fault(FaultReason::MissingFail)));
        };
        let error = self.errors.resolve(answer.fail_error(), &self.latch);
        let facts = if refused {
            (None, None)
        } else {
            (
                answer.fail_fact(FACT_RETRY_AFTER_S),
                answer.fail_fact(FACT_BACKEND_STATUS),
            )
        };
        Err(port_error(
            &self.proxy.instance().scrub,
            !refused,
            code,
            text,
            facts,
            error,
        ))
    }

    fn declaration(&self) -> Result<Declaration<'_>, PortError> {
        Declaration::new(self.proxy.instance().facts, &self.describe.usage_classes)
            .map(|declaration| {
                declaration
                    .with_projection(
                        &self.describe.project_keys,
                        self.describe.content_type.as_deref(),
                    )
                    .with_output(self.describe.output_content_type.as_deref())
                    .with_wants(&self.describe.want_keys)
                    .with_who(&self.proxy.instance().name, &self.over_cap_refusals)
                    .with_additions(self.additions)
                    .with_single_ask(self.describe.single_ask)
                    .with_answer_slab(self.describe.answer_slab)
            })
            .map_err(|r| PortError::Call(CallError::Fault(fault(r))))
    }

    fn finish(
        &self,
        call: Call,
        answer: &Answer<'_>,
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        self.finish_with_flags(call, 0, answer, sink, true)
    }

    /// `keep`: whether the answer's metrics are recorded, or only checked for a later pass to record.
    fn finish_with_flags(
        &self,
        call: Call,
        piece_flags: u32,
        answer: &Answer<'_>,
        sink: &mut dyn FnMut(PlaneOut<'_>),
        keep: bool,
    ) -> Result<(), PortError> {
        tally_answer(true);
        self.failure(answer)?;
        let demux = self.proxy.instance().methods & p::M_DEMUX != 0;
        decode_recording(
            call,
            demux,
            self.declaration()?.with_piece_flags(piece_flags),
            answer.records(),
            sink,
            &mut |observation| self.record_metric(observation, keep),
        )
        .map_err(|r| {
            note_retired_word(
                &self.proxy.instance().name,
                &self.retired_refusals,
                answer.records(),
            );
            PortError::Call(CallError::Fault(r))
        })
    }

    fn finish_deferred(
        &self,
        call: Call,
        answer: DeferredAnswer<'_>,
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        self.finish_deferred_with_flags(call, 0, None, answer, sink)
    }

    /// `opened`: for an opener, whether its answer minted a session. The two must agree before any
    /// item is delivered or metric kept.
    fn finish_deferred_with_flags(
        &self,
        call: Call,
        piece_flags: u32,
        opened: Option<bool>,
        answer: DeferredAnswer<'_>,
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        let answer = match answer {
            DeferredAnswer::Walked(answer) => {
                return self.finish_with_flags(call, piece_flags, &answer, sink, true)
            }
            DeferredAnswer::Unwalked(answer) => answer,
        };
        tally_answer(false);
        let demux = self.proxy.instance().methods & p::M_DEMUX != 0;
        let declaration = match self.declaration() {
            Ok(declaration) => declaration.with_piece_flags(piece_flags),
            // The envelope judged the answer first in the call layer's order: its refusal outranks.
            Err(error) => {
                return Err(match answer.envelope_fault() {
                    Some(envelope) => self.charged(envelope),
                    None => error,
                })
            }
        };
        one_walk(
            &self.proxy.instance().name,
            &self.retired_refusals,
            call,
            answer,
            demux,
            declaration,
            sink,
            &mut |observation| self.record_metric(observation, true),
            opened,
        )
        .map_err(|judged| match judged {
            Judged::Envelope(envelope) => self.charged(envelope),
            Judged::Decode(reason) => PortError::Call(CallError::Fault(reason)),
        })
    }

    fn record_metric(&self, observation: MetricObsIn<'_>, keep: bool) {
        if let Some(metrics) = self.metrics.as_ref().filter(|_| keep) {
            metrics.record_wire(observation);
        }
    }

    #[cold]
    fn charged(&self, envelope: FaultReason) -> PortError {
        PortError::Call(self.proxy.instance().charge(envelope))
    }

    /// Defer envelope validation to the single answer walk only when `s` belongs to this instance.
    fn envelope_for(&self, s: &PlaneSession) -> Envelope {
        if Arc::ptr_eq(self.proxy.instance(), s.instance()) {
            Envelope::Deferred
        } else {
            Envelope::Whole
        }
    }
}

/// Map core `route_who` admission bits to the plugin ABI `CALLER_*` class.
fn caller_class(admitted: u32) -> u32 {
    match admitted {
        0 => 0,
        a if a & route_who::SIGNED_INGRESS != 0 => p::CALLER_SIGNED,
        a if a & route_who::PUBLIC != 0 => p::CALLER_PUBLIC,
        a if a & route_who::OPTIONAL != 0 => p::CALLER_ANYONE,
        _ => p::CALLER_HOLDER,
    }
}

fn plane_req<'a>(r: &'a PlaneIn<'a>) -> PlaneReq<'a> {
    PlaneReq {
        route: r.route,
        flags: r.flags,
        auth: caller_class(r.auth),
        _r: 0,
        method: Str::new(r.method),
        path: Str::new(r.path),
        query: Str::new(r.query),
        headers: Slice::new(r.headers),
        identity: Bytes::new(r.identity),
        request_id: r.request_id,
        carrier: r.carrier,
        work: Str::new(r.work),
        ticket_record: Bytes::new(r.ticket_record),
    }
}

fn target<'a>(x: &'a TargetIn<'a>) -> Target<'a> {
    Target {
        attempt: x.attempt,
        flags: x.flags,
        protocol: Str::new(x.protocol),
        member: Str::new(x.member),
        base_path: Str::new(x.base_path),
        upstream: Str::new(x.upstream),
        provider: Str::new(x.provider),
        params: Slice::new(x.params),
        admission: Bytes::new(x.admission),
    }
}

fn no_token() -> PortError {
    PortError::Call(CallError::Fault(FaultReason::MissingToken))
}

fn copy_records(w: &mut impl Writer, arg: &[u8]) -> Result<(), PortError> {
    wire_walk::copy_records(w, arg).map_err(|fault| match fault {
        CopyFault::NotRecords => PortError::Refused {
            code: R_INVALID,
            text: "core's plane admin argument is not records".into(),
            error: None,
        },
        CopyFault::NoRoom => PortError::Failed {
            code: failed::F_LIMIT,
            text: "the plane admin argument does not fit the request buffer".into(),
            retry_after_s: None,
            backend_status: None,
            error: None,
        },
    })
}

impl<N: Needs> PlanePort for PlaneAdapter<N> {
    fn routes(&self) -> &[RouteInfo] {
        &self.describe.routes
    }

    fn route_admission(&self, route: u32) -> Option<(u32, u32, u32, &str)> {
        PlaneAdapter::route_admission(self, route)
            .map(|a| (a.scope, a.money, a.callers, &*a.walk_kind))
    }

    fn route_span(&self, route: u32) -> Option<&str> {
        self.describe
            .route_spans
            .iter()
            .find(|(declared, _)| *declared == route)
            .map(|(_, name)| &**name)
    }

    fn head_spans(&self) -> &[HeadSpan] {
        &self.describe.head_spans
    }

    fn fact_keys(&self) -> &[(u32, u32, Box<str>)] {
        &self.describe.fact_keys
    }

    fn route_caller(&self, route: u32) -> Option<u32> {
        self.describe
            .route_callers
            .iter()
            .find(|(declared, _)| *declared == route)
            .map(|(_, class)| *class)
    }

    fn route_serves_empty_walk(&self, route: u32) -> bool {
        self.describe.empty_walk_routes.contains(&route)
    }

    fn route_issues(&self, route: u32) -> bool {
        self.describe.issue_routes.contains(&route)
    }

    fn route_media(&self, route: u32) -> Option<RouteMedia> {
        self.describe
            .route_media
            .iter()
            .find(|(declared, _)| *declared == route)
            .map(|(_, policy)| *policy)
    }

    fn route_charges(&self, route: u32) -> Option<&[Box<str>]> {
        self.describe
            .route_charges
            .iter()
            .find(|(declared, _)| *declared == route)
            .map(|(_, names)| &names[..])
    }

    fn protocols(&self) -> &[Box<str>] {
        &self.describe.protocols
    }

    fn provider_schema(&self) -> Option<&str> {
        self.describe.provider_schema.as_deref()
    }

    fn usage_classes(&self) -> &[UsageClass] {
        &self.describe.usage_classes
    }

    fn usage_shared(&self) -> Arc<[UsageClass]> {
        Arc::clone(&self.describe.usage_classes)
    }

    fn facts(&self) -> u64 {
        self.proxy.instance().facts
    }

    fn tick_s(&self) -> Option<u64> {
        self.describe.tick_s
    }

    fn session_ceiling_s(&self) -> Option<u64> {
        self.describe.session_ceiling_s
    }

    fn retain_max(&self) -> Option<u64> {
        self.describe.retain_max
    }

    fn checked_kinds(&self) -> &[Box<str>] {
        &self.describe.checked_kinds
    }

    fn mount(&self) -> Option<&str> {
        self.describe.mount.as_deref()
    }

    fn head_read(&self) -> &[Box<str>] {
        &self.describe.head_read
    }

    fn rewrite_keys(&self) -> &[Box<str>] {
        &self.describe.rewrite_keys
    }

    fn caller_carriers(&self) -> &[busbar_ports::plane::ProtocolCallerCarrier] {
        &self.describe.caller_carriers
    }

    fn ending(&self) -> bool {
        self.describe.ending
    }

    fn held_push(&self) -> bool {
        self.describe.held_push
    }
    fn verify_manifest(&self) -> bool {
        self.describe.verify_manifest
    }

    fn refusal_envelope(&self, route: u32) -> bool {
        self.describe.refusal_envelope_routes.contains(&route)
    }

    fn output_content_type(&self) -> Option<&str> {
        self.describe.output_content_type.as_deref()
    }

    fn admin_openapi(&self) -> Option<&str> {
        self.describe.admin_openapi.as_deref()
    }

    fn charge(&self, reason: FaultReason) {
        let _ = self.proxy.instance().charge(reason);
    }

    fn resource_facts(
        &self,
        mode: u32,
        req: &PlaneIn<'_>,
        body: &[u8],
        byte_limit: usize,
    ) -> Result<Vec<u8>, PortError> {
        use busbar_plugin_sdk::resource_admission as resources;
        let kinds = self.resource_kinds(req.route);
        if self.proxy.instance().methods & p::M_SELECT_RESOURCES == 0
            || kinds.is_empty()
            || req.auth != 0
            || !req.identity.is_empty()
            || !req.ticket_record.is_empty()
            || req.carrier != 0
            || !req.work.is_empty()
            || !matches!(mode, p::RESOURCE_INVENTORY | p::RESOURCE_SELECT)
        {
            return Err(PortError::Refused {
                code: R_INVALID,
                text: "resource selection is unavailable".into(),
                error: None,
            });
        }
        let max_out = self.live()?.min(byte_limit);
        let max_out = if mode == p::RESOURCE_SELECT {
            max_out.min(resources::MAX_SELECTION_BYTES)
        } else {
            max_out
        };
        // Floor buffer at 4 KiB so a FAIL record always fits; byte_limit is checked on the decoded answer.
        let max_out = max_out.max(busbar_plugin_sdk::ffi::host::CLASSES[0]);
        let req = plane_req(req);
        sync_out(max_out, |out| {
            let answer = self
                .proxy
                .select_resources(out, NOW, mode, &req, body)
                .map_err(PortError::Call)?;
            self.failure(&answer)?;
            let bytes = answer.records().rest();
            if bytes.len() > byte_limit {
                return Err(PortError::Failed {
                    code: failed::F_LIMIT,
                    text: "the resource answer passed its byte limit".into(),
                    retry_after_s: None,
                    backend_status: None,
                    error: None,
                });
            }
            let valid = if mode == p::RESOURCE_SELECT {
                resources::decode_selection(bytes).map(|scopes| {
                    scopes
                        .iter()
                        .all(|s| kinds.iter().any(|k| k.as_ref() == s.kind))
                })
            } else {
                resources::decode_inventory(bytes, byte_limit).map(|entries| {
                    entries
                        .iter()
                        .all(|r| kinds.iter().any(|k| k.as_ref() == r.scope.kind))
                })
            };
            if valid != Ok(true) {
                return Err(PortError::Call(CallError::Fault(FaultReason::BadRecords(
                    RecErr::Size,
                ))));
            }
            Ok(bytes.to_vec())
        })
    }

    fn request(
        &self,
        req: &PlaneIn<'_>,
        body: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<PlaneSession, PortError> {
        let max_out = self.live()?;
        let mut req = plane_req(req);
        // Clear `RQ_BODY_HELD`; only core sets it when lending a body via `lend::Offer`.
        req.flags &= !p::RQ_BODY_HELD;
        if busbar_plugin_sdk::host_side::lend::offered(body) {
            req.flags |= p::RQ_BODY_HELD;
        }
        sync_out(max_out, |out| {
            let (session, answer) = self
                .proxy
                .request_as(out, NOW, &req, body, Envelope::Deferred)
                .map_err(PortError::Call)?;
            let opened = Some(session.is_some());
            self.finish_deferred_with_flags(Call::Request, 0, opened, answer, sink)?;
            // An accepted answer without a token stated `FINISH_CLOSED`: its session is already over.
            Ok(session.unwrap_or_else(|| self.proxy.retired_session()))
        })
    }

    fn upstream(
        &self,
        s: &mut PlaneSession,
        tgt: &TargetIn<'_>,
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        let max_out = self.live()?;
        if s.is_retired() {
            return Err(PortError::Call(CallError::Fault(FaultReason::BadInstance)));
        }
        let view = target(tgt);
        sync_out(max_out, |out| {
            let envelope = self.envelope_for(s);
            let answer = session_calls::upstream_as(s, out, NOW, &view, envelope)
                .map_err(PortError::Call)?;
            self.finish_deferred(Call::Upstream, answer, sink)
        })
    }

    fn channel(
        &self,
        s: &mut PlaneSession,
        tgt: &TargetIn<'_>,
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        let max_out = self.live()?;
        if self.facts() & p::FB_CHANNEL_OPEN == 0
            || self.proxy.instance().methods & (p::M_CHANNEL | p::M_DEMUX)
                != (p::M_CHANNEL | p::M_DEMUX)
        {
            return Err(PortError::Refused {
                code: busbar_plugin_sdk::fail::refused::R_UNSUPPORTED,
                text: "selected channel preparation is unavailable".into(),
                error: None,
            });
        }
        if !Arc::ptr_eq(self.proxy.instance(), s.instance()) || s.is_retired() {
            return Err(PortError::Call(CallError::Fault(FaultReason::BadInstance)));
        }
        let view = target(tgt);
        sync_out(max_out, |out| {
            let answer = session_calls::channel(s, out, NOW, &view).map_err(PortError::Call)?;
            self.finish(Call::Channel, &answer, sink)
        })
    }

    fn piece(
        &self,
        s: &mut PlaneSession,
        from: u32,
        exchange: u32,
        flags: u32,
        bytes: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        let max_out = self.live()?;
        if s.is_retired() {
            return Err(PortError::Call(CallError::Fault(FaultReason::BadInstance)));
        }
        sync_out(max_out, |out| {
            let envelope = self.envelope_for(s);
            let answer =
                session_calls::piece_as(s, out, NOW, from, exchange, flags, bytes, envelope)
                    .map_err(PortError::Call)?;
            self.finish_deferred_with_flags(Call::Piece(from), flags, None, answer, sink)
        })
    }

    fn piece_fixed(
        &self,
        s: &mut PlaneSession,
        from: u32,
        exchange: u32,
        flags: u32,
        bytes: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PortError> {
        self.live()?;
        if !Arc::ptr_eq(self.proxy.instance(), s.instance()) || s.is_retired() {
            return Err(PortError::Call(CallError::Fault(FaultReason::BadInstance)));
        }
        let (answer, len) = session_calls::piece_fixed(s, out, NOW, from, exchange, flags, bytes)
            .map_err(PortError::Call)?;
        // Same whole-answer validation and failure translation as pooled piece. No effect escapes
        // until the caller classifies the validated fixed backing and admits its complete answer:
        // `decode_fixed_piece` delivers the items and records the metrics.
        self.finish_with_flags(Call::Piece(from), flags, &answer, &mut |_| {}, false)?;
        Ok(len)
    }

    fn decode_fixed_piece(
        &self,
        from: u32,
        _exchange: u32,
        bytes: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        let max_out = self.live()?;
        if bytes.len() > max_out || Records::new(bytes).any(|r| r.is_ok_and(|r| r.tag == g::TOKEN))
        {
            return Err(PortError::Call(CallError::Fault(FaultReason::BadRecords(
                RecErr::Reserved,
            ))));
        }
        let answer = Answer::parse(Status::OK, bytes)
            .map_err(|reason| PortError::Call(CallError::Fault(reason)))?;
        // `piece_fixed` already validated `flags` on these bytes; allow `CL_BODY_UNCHANGED` on replay.
        self.finish_with_flags(Call::Piece(from), p::P_BODY, &answer, sink, true)
    }

    fn rewrite(
        &self,
        s: &mut PlaneSession,
        conversation: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        let max_out = self.live()?;
        if s.is_retired() {
            return Err(PortError::Call(CallError::Fault(FaultReason::BadInstance)));
        }
        if !rewrite_fits(
            self.describe.content_type.is_some(),
            max_out,
            conversation.len(),
        ) {
            return Err(PortError::Refused {
                code: R_INVALID,
                text: "the rewrite is over the request document's cap".into(),
                error: None,
            });
        }
        sync_out(max_out, |out| {
            let envelope = self.envelope_for(s);
            let answer = session_calls::rewrite_as(s, out, NOW, conversation, envelope)
                .map_err(PortError::Call)?;
            self.finish_deferred(Call::Rewrite, answer, sink)
        })
    }

    fn end(&self, s: PlaneSession, sink: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
        let max_out = self.live()?;
        if s.is_retired() {
            if !Arc::ptr_eq(self.proxy.instance(), s.instance()) {
                return Err(PortError::Call(CallError::Fault(FaultReason::BadInstance)));
            }
            return Ok(());
        }
        sync_out(max_out, |out| {
            let envelope = self.envelope_for(&s);
            let answer = session_calls::end_as(s, out, NOW, envelope).map_err(PortError::Call)?;
            self.finish_deferred(Call::End, answer, sink)
        })
    }

    fn render(
        &self,
        req: &PlaneIn<'_>,
        what: u32,
        arg: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        let max_out = self.live()?;
        let req = plane_req(req);
        sync_out(max_out, |out| {
            let answer = self
                .proxy
                .render_as(out, NOW, &req, what, arg, Envelope::Deferred)
                .map_err(PortError::Call)?;
            self.finish_deferred(Call::Render, answer, sink)
        })
    }

    fn probe(
        &self,
        tgt: &TargetIn<'_>,
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<PlaneSession, PortError> {
        let max_out = self.live()?;
        let view = target(tgt);
        sync_out(max_out, |out| {
            let (session, answer) = self
                .proxy
                .probe_as(out, NOW, &view, Envelope::Deferred)
                .map_err(PortError::Call)?;
            let opened = Some(session.is_some());
            self.finish_deferred_with_flags(Call::Probe, 0, opened, answer, sink)?;
            session.ok_or_else(no_token)
        })
    }

    fn demux(
        &self,
        key: &str,
        message: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        let max_out = self.live()?;
        sync_out(max_out, |out| {
            let answer = self
                .proxy
                .demux_as(out, NOW, key, message, Envelope::Deferred)
                .map_err(PortError::Call)?;
            self.finish_deferred(Call::Demux, answer, sink)
        })
    }

    fn admin<'a>(
        &'a self,
        cx: CallCx,
        op: u32,
        arg: &'a [u8],
    ) -> BoxFut<'a, Result<Vec<u8>, PortError>> {
        Box::pin(async move {
            let max_out = self.live()?;
            let mut req = BufQueues::global().acquire(max_out);
            copy_records(&mut req, arg)?;
            let mut drv = Driver::new(&*self.needs, self.caller(&cx));
            let owned = self
                .proxy
                .admin(&mut drv, crate::call::at(&cx), req, op)
                .await
                .map_err(PortError::Call)?;
            let answer = owned.answer();
            self.failure(&answer)?;
            let recs = answer.records();
            admin_answer(op, self.declaration()?, recs)
                .map_err(|r| PortError::Call(CallError::Fault(r)))?;
            let mut copy = Reply::new();
            let mut has_metrics = false;
            for rec in recs {
                let rec = rec.map_err(|e| PortError::Call(CallError::Fault(fault(e))))?;
                if rec.tag == g::METRIC {
                    has_metrics = true;
                    continue;
                }
                copy.put(rec.tag, rec.body).map_err(|_| no_room())?;
            }
            if has_metrics {
                busbar_plugin_sdk::host_side::answer::decode_metrics(&answer, &mut |m| {
                    if let Some(sink) = &self.metrics {
                        sink.record_wire(m);
                    }
                })
                .map_err(|e| PortError::Call(CallError::Fault(e)))?;
            }
            Ok::<Vec<u8>, PortError>(copy.as_bytes().to_vec())
        })
    }
}

fn no_room() -> PortError {
    PortError::Failed {
        code: failed::F_LIMIT,
        text: "the plane admin answer passed the reply cap".into(),
        retry_after_s: None,
        backend_status: None,
        error: None,
    }
}

fn admin_answer(
    op: u32,
    declaration: Declaration<'_>,
    recs: Records<'_>,
) -> Result<(), FaultReason> {
    sdk_answer::admin_answer(op, declaration, recs, &mut CoreNotes)
}
