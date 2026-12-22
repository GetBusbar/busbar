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
#[cfg(test)]
use busbar_plugin_sdk::host_side::codec::plane::retired_attempt as rt;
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
#[cfg(test)]
use busbar_plugin_sdk::records::{FactRec, FactTextRec};
use busbar_plugin_sdk::types::{Bytes, Slice, Status, Str};
use busbar_plugin_sdk::vocab::route1;

use crate::instance::ErrorBook;
use busbar_ports::codec::fallback_usage::Declaration;
use busbar_ports::codec::plane::decode_provider_schema;
#[cfg(test)]
use busbar_ports::plane::core_carrier;
#[cfg(test)]
use busbar_ports::plane::wants::is_want;
use busbar_ports::plane::{
    route_who, route_who_of, HeadSpan, PlaneIn, PlaneOut, PlanePort, PlaneSession, RouteInfo,
    RouteMedia, TargetIn, UsageClass,
};
#[cfg(test)]
use busbar_ports::FactRef;
use busbar_ports::PluginCode;
use busbar_ports::{CallCx, PortError};

#[cfg(test)]
use busbar_plugin_sdk::host_side::codec::plane::describe::METHOD_POST as POST;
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

/// Test seam: the coded refusal of one answer, as the decode paths note it.
#[cfg(test)]
pub(crate) fn note_retired_word_for_tests(
    who: &str,
    refusals: &RetiredRefusals,
    recs: Records<'_>,
) {
    note_retired_word(who, refusals, recs);
}

/// One pass over a plane answer's records (`perf/work-budget.toml`: one per plane answer).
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
) -> Result<(), Judged> {
    answer
        .walk(|recs| {
            decode_recording(call, demux, declaration, recs, sink, record)
                .inspect_err(|_| note_retired_word(who, refusals, recs))
        })
        .map_err(Judged::from)
}

#[cfg(test)]
pub(crate) fn judge(
    status: Status,
    bytes: &[u8],
    opener: bool,
    call: Call,
    declaration: Declaration<'_>,
    sink: &mut dyn FnMut(PlaneOut<'_>),
) -> Result<(), Judged> {
    judge_recorded(status, bytes, opener, call, declaration, sink, &mut |_| {})
}

#[cfg(test)]
pub(crate) fn judge_recorded(
    status: Status,
    bytes: &[u8],
    opener: bool,
    call: Call,
    declaration: Declaration<'_>,
    sink: &mut dyn FnMut(PlaneOut<'_>),
    record: &mut dyn FnMut(MetricObsIn<'_>),
) -> Result<(), Judged> {
    let answer = if opener {
        Answer::deferred_opener(status, bytes)
    } else {
        Answer::deferred(status, bytes)
    }
    .map_err(Judged::Envelope)?;
    match answer {
        // Not OK: judged whole by the envelope; the adapter's `failure` answers it.
        DeferredAnswer::Walked(answer) => {
            tally_answer(true);
            if !answer.is_ok() {
                return Ok(());
            }
            decode_recording(call, false, declaration, answer.records(), sink, record)
                .map_err(Judged::Decode)
        }
        DeferredAnswer::Unwalked(answer) => {
            tally_answer(false);
            one_walk(
                "",
                &RetiredRefusals::new(),
                call,
                answer,
                false,
                declaration,
                sink,
                record,
            )
        }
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
        self.finish_deferred_with_flags(call, 0, answer, sink)
    }

    fn finish_deferred_with_flags(
        &self,
        call: Call,
        piece_flags: u32,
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
            let mut closed = false;
            self.finish_deferred(Call::Request, answer, &mut |item| {
                closed |= matches!(item, PlaneOut::FinishClosed);
                sink(item);
            })?;
            match session {
                Some(_) if closed => Err(self.charged(FaultReason::BadRecords(RecErr::Reserved))),
                Some(s) => Ok(s),
                None if closed => Ok(self.proxy.retired_session()),
                None => Err(no_token()),
            }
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
            self.finish_deferred_with_flags(Call::Piece(from), flags, answer, sink)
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
            self.finish_deferred(Call::Probe, answer, sink)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use busbar_plugin_sdk::records::{Reply, Writer};

    /// Every event written while `run` runs, one line of fields each.
    fn retired_logged(run: impl FnOnce()) -> Vec<String> {
        use std::sync::{Arc, Mutex};
        struct Capture(Arc<Mutex<Vec<String>>>);
        struct Fields<'a>(&'a mut Vec<String>);
        impl tracing::field::Visit for Fields<'_> {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                self.0.push(format!("{}={value:?}", field.name()));
            }
        }
        impl tracing::Subscriber for Capture {
            fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                tracing::span::Id::from_u64(1)
            }
            fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
            fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
            fn event(&self, event: &tracing::Event<'_>) {
                let mut fields = Vec::new();
                event.record(&mut Fields(&mut fields));
                self.0.lock().unwrap().push(fields.join(" "));
            }
            fn enter(&self, _: &tracing::span::Id) {}
            fn exit(&self, _: &tracing::span::Id) {}
        }
        let seen = Arc::new(Mutex::new(Vec::new()));
        tracing::subscriber::with_default(Capture(Arc::clone(&seen)), run);
        let lines = seen.lock().unwrap().clone();
        lines
    }

    /// An answer that opens work stating `lifetime` seconds as its run lifetime.
    fn work_open_stating(lifetime: u32) -> Reply {
        let mut inner = Reply::new();
        inner.put_text(t::WK_TARGET, "/poll/run-1").unwrap();
        let mut body = Vec::new();
        body.extend_from_slice(&lifetime.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        inner.put(t::WK_LIFETIME, &body).unwrap();
        let mut r = Reply::new();
        r.put_pod_tail(
            t::WORK,
            &p::WorkRec {
                check: 1,
                op: p::WORK_OPEN,
            },
            inner.as_bytes(),
        )
        .unwrap();
        r
    }

    #[test]
    fn a_plane_answer_stating_a_retired_word_logs_busbar_7115_with_its_instance() {
        // 0x0160 is SELECTED_RESOURCE, a retired answer record.
        let mut r = Reply::new();
        r.put(0x0160, &[0u8; 24]).unwrap();
        let refusals = RetiredRefusals::new();
        let before = retired_word_refusals();
        let lines = retired_logged(|| {
            note_retired_word("inst", &refusals, Records::new(r.as_bytes()));
        });
        let coded: Vec<&String> = lines.iter().filter(|l| l.contains("BUSBAR-7115")).collect();
        assert_eq!(coded.len(), 1, "one BUSBAR-7115 line: {lines:?}");
        assert!(coded[0].contains("instance=\"inst\""), "{coded:?}");
        assert!(
            !lines.iter().any(|l| l.contains("BUSBAR-7116")),
            "{lines:?}"
        );
        assert_eq!(refusals.total(), 1);
        assert!(
            retired_word_refusals() > before,
            "the process count moved on the refusal"
        );
    }

    #[test]
    fn a_work_open_with_an_invalid_run_lifetime_logs_busbar_7116() {
        let zero = work_open_stating(0);
        let past = work_open_stating(2_592_000 + 1);
        let valid = work_open_stating(2_592_000);
        let (first, second, fine) = (
            RetiredRefusals::new(),
            RetiredRefusals::new(),
            RetiredRefusals::new(),
        );
        let before = retired_word_refusals();
        let lines = retired_logged(|| {
            note_retired_word("first", &first, Records::new(zero.as_bytes()));
            note_retired_word("second", &second, Records::new(past.as_bytes()));
            note_retired_word("fine", &fine, Records::new(valid.as_bytes()));
        });
        let coded: Vec<&String> = lines.iter().filter(|l| l.contains("BUSBAR-7116")).collect();
        assert_eq!(coded.len(), 2, "one line per refusing instance: {lines:?}");
        assert!(coded[0].contains("instance=\"first\""), "{coded:?}");
        assert!(coded[1].contains("instance=\"second\""), "{coded:?}");
        assert!(
            !lines.iter().any(|l| l.contains("BUSBAR-7115")),
            "{lines:?}"
        );
        assert_eq!((first.total(), second.total(), fine.total()), (1, 1, 0));
        assert!(
            retired_word_refusals() >= before + 2,
            "each refusal moves the process count"
        );
    }

    #[test]
    fn a_push_tail_takes_one_ca_handle_and_one_reference_after_its_url() {
        let push = |trust: usize, reference: usize, reference_last: bool| {
            let mut tail = Reply::new();
            tail.put_text(g::H_METHOD, "POST").unwrap();
            tail.put_text(t::PUSH_URL, "https://callback.example/")
                .unwrap();
            for _ in 0..trust {
                tail.put_pod(t::PUSH_TRUST, &U32Rec { value: 1, _r: 0 })
                    .unwrap();
            }
            let refs = |tail: &mut Reply| {
                for _ in 0..reference {
                    tail.put_text(t::PUSH_REF, "task-1").unwrap();
                }
            };
            if !reference_last {
                refs(&mut tail);
            }
            tail.put_pair(g::PAIR, "content-type", b"application/json")
                .unwrap();
            if reference_last {
                refs(&mut tail);
            }
            tail.put(t::BODY, b"{}").unwrap();
            let mut out = Reply::new();
            out.put_pod_tail(t::PUSH, &p::PushRec { ttl_s: 0 }, tail.as_bytes())
                .unwrap();
            let rec = Records::new(out.as_bytes()).next().unwrap().unwrap();
            item(&rec).map(|_| ())
        };
        assert!(push(0, 0, false).is_ok(), "neither: as before");
        assert!(push(1, 1, false).is_ok(), "both, in order");
        assert!(push(0, 1, false).is_ok() && push(1, 0, false).is_ok());
        assert!(push(2, 0, false).is_err(), "a second CA");
        assert!(push(0, 2, false).is_err(), "a second reference");
        assert!(push(0, 1, true).is_err(), "a reference after the headers");
    }

    #[test]
    fn a_held_push_names_a_reference_and_a_task_only_and_a_target_its_address() {
        let held_tail = |extra: Option<u16>| {
            let mut tail = Reply::new();
            tail.put_text(t::PUSH_REF, "0123456789abcdef0123456789abcdef.task-1")
                .unwrap();
            match extra {
                Some(t::PUSH_URL) => tail
                    .put_text(t::PUSH_URL, "https://callback.example/")
                    .unwrap(),
                Some(g::H_METHOD) => tail.put_text(g::H_METHOD, "POST").unwrap(),
                Some(g::PAIR) => tail
                    .put_pair(g::PAIR, "authorization", b"Bearer x")
                    .unwrap(),
                _ => {}
            }
            tail.put(t::BODY, b"{}").unwrap();
            let mut out = Reply::new();
            out.put_pod_tail(t::PUSH, &p::PushRec { ttl_s: 0 }, tail.as_bytes())
                .unwrap();
            out
        };
        let held = |extra: Option<u16>| {
            let out = held_tail(extra);
            let rec = Records::new(out.as_bytes()).next().unwrap().unwrap();
            item(&rec).map(|out| matches!(out, PlaneOut::PushHeld { .. }))
        };
        assert_eq!(
            held(None),
            Ok(true),
            "reference and task, body: the held push"
        );
        for extra in [t::PUSH_URL, g::H_METHOD, g::PAIR] {
            assert!(
                held(Some(extra)).is_err(),
                "{extra:#x} is not expressible in a held push"
            );
        }
        let target = |flags: u32, set: bool| {
            let mut tail = Reply::new();
            if set {
                tail.put_text(g::H_METHOD, "POST").unwrap();
                tail.put_text(t::PUSH_URL, "https://callback.example/")
                    .unwrap();
            }
            tail.put_text(t::PUSH_REF, "task-1").unwrap();
            if set {
                tail.put_pair(g::PAIR, "authorization", b"Bearer x")
                    .unwrap();
            }
            let mut out = Reply::new();
            out.put_pod_tail(
                t::PUSH_TARGET,
                &p::PushTargetRec {
                    check: 1,
                    flags,
                    ttl_s: 3600,
                },
                tail.as_bytes(),
            )
            .unwrap();
            let rec = Records::new(out.as_bytes()).next().unwrap().unwrap();
            item(&rec).map(|_| ())
        };
        assert!(target(0, true).is_ok(), "a set");
        assert!(target(p::PT_DELETE, false).is_ok(), "a delete");
        assert!(target(0, false).is_err(), "a set without an address");
        assert!(
            target(p::PT_DELETE, true).is_err(),
            "a delete with an address"
        );
        assert!(target(4, true).is_err(), "an unknown flag");
        let one = held_tail(None);
        let mut two = Reply::new();
        for rec in Records::new(one.as_bytes()).chain(Records::new(one.as_bytes())) {
            let rec = rec.unwrap();
            two.put(rec.tag, rec.body).unwrap();
        }
        assert_eq!(
            run(Call::Request, &two),
            Err(bad(t::PUSH)),
            "at most one held push"
        );
        assert_eq!(run(Call::Tick, &one), Err(bad(t::PUSH)), "never on a tick");
    }

    #[test]
    fn the_open_body_tag_is_one_empty_record_of_the_upstream_answer_only() {
        let describe = PlaneDescribe::default();
        let declaration = Declaration::new(0, &describe.usage_classes).unwrap();
        let answer = |opens: &[&[u8]]| {
            let mut out = Reply::new();
            out.put(g::H_METHOD, b"POST").unwrap();
            out.put(g::H_PATH, b"/stream").unwrap();
            for open in opens {
                out.put(0x0178, open).unwrap();
            }
            out.put(t::UP_BODY, b"{\"opening\":1}").unwrap();
            out
        };
        let decode = |call: Call, out: &Reply| {
            let mut seen = 0usize;
            decode_answer(
                call,
                false,
                declaration,
                Records::new(out.as_bytes()),
                &mut |_| seen += 1,
            )
            .map(|_| seen)
        };
        let once = answer(&[b""]);
        assert_eq!(
            decode(Call::Upstream, &once).ok(),
            Some(4),
            "the upstream answer opens its body: every record delivered"
        );
        assert!(
            decode(Call::Request, &once).is_err(),
            "not in a request answer"
        );
        assert!(
            decode(Call::Piece(p::FROM_UPSTREAM), &once).is_err(),
            "not mid-stream"
        );
        assert!(
            decode(Call::Upstream, &answer(&[b"", b""])).is_err(),
            "twice"
        );
        assert!(
            decode(Call::Upstream, &answer(&[b"x"])).is_err(),
            "not empty"
        );
    }

    #[test]
    fn resource_echo_is_unique_upstream_only_and_checked_before_delivery() {
        use busbar_plugin_sdk::resource_admission::{write_echo, DescriptorEcho};
        let describe = PlaneDescribe::default();
        let declaration = Declaration::new(0, &describe.usage_classes).unwrap();
        let mut out = Reply::new();
        let echo = DescriptorEcho {
            invocation: 1,
            generation: 7,
            route: 3,
            descriptor: 9,
            instance: "plane/test",
        };
        write_echo(&mut out, echo).unwrap();
        out.put(g::H_METHOD, b"POST").unwrap();
        out.put(g::H_PATH, b"/generate").unwrap();
        out.put(t::UP_BODY, b"{}").unwrap();
        let mut delivered = false;
        decode_answer(
            Call::Upstream,
            false,
            declaration,
            Records::new(out.as_bytes()),
            &mut |item| {
                if let PlaneOut::ResourceEcho(got) = item {
                    assert_eq!(got, echo);
                    delivered = true;
                }
            },
        )
        .unwrap();
        assert!(delivered);
        assert!(decode_answer(
            Call::Request,
            false,
            declaration,
            Records::new(out.as_bytes()),
            &mut |_| panic!("partial delivery")
        )
        .is_err());
        write_echo(&mut out, echo).unwrap();
        assert!(decode_answer(
            Call::Upstream,
            false,
            declaration,
            Records::new(out.as_bytes()),
            &mut |_| panic!("partial delivery")
        )
        .is_err());
    }

    #[test]
    fn a_request_answer_hands_on_declared_project_fields_and_the_declared_content() {
        let keys: Vec<Box<str>> = vec!["model".into(), "message_count".into()];
        let bare = Declaration::new(0, &[]).unwrap();
        let declaration = bare.with_projection(&keys, Some("chat1"));
        fn decode(
            declaration: Declaration<'_>,
            call: Call,
            out: &Reply,
        ) -> Result<Vec<String>, FaultReason> {
            let mut got = Vec::new();
            let decoded = decode_answer(
                call,
                false,
                declaration,
                Records::new(out.as_bytes()),
                &mut |item| {
                    got.push(match item {
                        PlaneOut::ProjectField(key, value) => format!("field {key}={value}"),
                        PlaneOut::Content {
                            content_type,
                            bytes,
                        } => format!("content {content_type} {}", bytes.len()),
                        _ => "other".to_owned(),
                    });
                },
            );
            decoded.map(|()| got)
        }

        let mut out = Reply::new();
        out.put_pair(t::PROJECT_FIELD, "model", b"m-1").unwrap();
        out.put_pair(t::PROJECT_FIELD, "message_count", b"7")
            .unwrap();
        out.put(t::CONTENT, b"{\"messages\":[]}").unwrap();
        assert_eq!(
            decode(declaration, Call::Request, &out).unwrap(),
            [
                "field model=m-1",
                "field message_count=7",
                "content chat1 15"
            ]
        );
        // Only in a `request` answer.
        assert!(decode(declaration, Call::Upstream, &out).is_err());
        // A plane that declared no projection states none of it.
        assert!(decode(bare, Call::Request, &out).is_err());

        let mut undeclared = Reply::new();
        undeclared
            .put_pair(t::PROJECT_FIELD, "end_user", b"someone")
            .unwrap();
        assert!(decode(declaration, Call::Request, &undeclared).is_err());

        let mut long = Reply::new();
        long.put_pair(t::PROJECT_FIELD, "model", &[b'm'; MAX_PROJECT_VALUE + 1])
            .unwrap();
        assert!(decode(declaration, Call::Request, &long).is_err());

        let mut untyped = Reply::new();
        untyped.put(t::CONTENT, b"{}").unwrap();
        assert!(decode(
            declaration.with_projection(&keys, None),
            Call::Request,
            &untyped
        )
        .is_err());
    }

    /// The parts `busbar_hook_project_over_cap_total` counted while `f` ran, one entry per increment.
    fn over_cap_parts<T>(f: impl FnOnce() -> T) -> (T, Vec<String>) {
        use std::sync::Mutex;
        type Parts = Arc<Mutex<Vec<String>>>;
        struct Part(Parts, Option<String>);
        impl metrics::CounterFn for Part {
            fn increment(&self, value: u64) {
                if let Some(part) = &self.1 {
                    let mut parts = self.0.lock().unwrap();
                    for _ in 0..value {
                        parts.push(part.clone());
                    }
                }
            }
            fn absolute(&self, _: u64) {}
        }
        struct Tally(Parts);
        impl metrics::Recorder for Tally {
            fn describe_counter(
                &self,
                _: metrics::KeyName,
                _: Option<metrics::Unit>,
                _: metrics::SharedString,
            ) {
            }
            fn describe_gauge(
                &self,
                _: metrics::KeyName,
                _: Option<metrics::Unit>,
                _: metrics::SharedString,
            ) {
            }
            fn describe_histogram(
                &self,
                _: metrics::KeyName,
                _: Option<metrics::Unit>,
                _: metrics::SharedString,
            ) {
            }
            fn register_counter(
                &self,
                key: &metrics::Key,
                _: &metrics::Metadata<'_>,
            ) -> metrics::Counter {
                let part = (key.name() == busbar_contract::plane::HOOK_PROJECT_OVER_CAP_TOTAL)
                    .then(|| {
                        key.labels()
                            .find(|label| label.key() == "part")
                            .map_or_else(String::new, |label| label.value().to_owned())
                    });
                metrics::Counter::from_arc(Arc::new(Part(Arc::clone(&self.0), part)))
            }
            fn register_gauge(
                &self,
                _: &metrics::Key,
                _: &metrics::Metadata<'_>,
            ) -> metrics::Gauge {
                metrics::Gauge::noop()
            }
            fn register_histogram(
                &self,
                _: &metrics::Key,
                _: &metrics::Metadata<'_>,
            ) -> metrics::Histogram {
                metrics::Histogram::noop()
            }
        }
        let parts = Parts::default();
        let recorder = Tally(Arc::clone(&parts));
        let out = metrics::with_local_recorder(&recorder, f);
        let parts = parts.lock().unwrap().clone();
        (out, parts)
    }

    #[test]
    fn a_request_answer_over_the_projection_caps_is_refused_and_counted_once() {
        use busbar_plugin_sdk::fail::fact::{
            PJ_MEMBER, PJ_STREAM, PJ_TEXT_COMPLETE, PJ_TOTAL_CHARS,
        };
        let keys: Vec<Box<str>> = vec!["model".into(), "message_count".into()];
        let declaration = Declaration::new(0, &[])
            .unwrap()
            .with_projection(&keys, Some("chat1"));
        let decode = |out: &Reply| {
            let mut delivered = 0usize;
            let (decoded, parts) = over_cap_parts(|| {
                decode_answer(
                    Call::Request,
                    false,
                    declaration,
                    Records::new(out.as_bytes()),
                    &mut |_| delivered += 1,
                )
            });
            (decoded.is_ok(), delivered, parts)
        };
        let fact = |out: &mut Reply, key: u32| {
            out.put_pod(
                g::FACT,
                &FactRec {
                    key,
                    _r: 0,
                    value: 1,
                },
            )
            .unwrap();
        };
        let text_fact = |out: &mut Reply, key: u32| {
            out.put_pod_tail(g::FACT_TEXT, &FactTextRec { key, _r: 0 }, b"m-1")
                .unwrap();
        };

        // Control: every part at its cap.
        let at_cap = vec![b'c'; MAX_CONTENT];
        let mut ok = Reply::new();
        ok.put(t::CONTENT, &at_cap).unwrap();
        ok.put_pair(t::PROJECT_FIELD, "model", b"m-1").unwrap();
        ok.put_pair(t::PROJECT_FIELD, "message_count", b"7")
            .unwrap();
        text_fact(&mut ok, PJ_MEMBER);
        fact(&mut ok, PJ_TOTAL_CHARS);
        fact(&mut ok, PJ_STREAM);
        fact(&mut ok, PJ_TEXT_COMPLETE);
        assert_eq!(decode(&ok), (true, 7, Vec::<String>::new()));

        // Control: a CONVERSATION past 4 MiB is held only by the whole-answer limit (the request body limit).
        let over = vec![b'c'; MAX_CONTENT + 1];
        let mut history = Reply::new();
        history.put(g::CONVERSATION, &over).unwrap();
        assert_eq!(decode(&history), (true, 1, Vec::<String>::new()));

        let mut cases: Vec<(&str, &str, Reply)> = Vec::new();
        let mut twice = Reply::new();
        twice.put(g::CONVERSATION, b"[]").unwrap();
        twice.put(g::CONVERSATION, b"[]").unwrap();
        cases.push(("a second CONVERSATION", "conversation", twice));
        let mut twice = Reply::new();
        twice.put(t::CONTENT, b"{}").unwrap();
        twice.put(t::CONTENT, b"{}").unwrap();
        cases.push(("a second CONTENT", "content", twice));
        let mut long = Reply::new();
        long.put(t::CONTENT, &over).unwrap();
        cases.push(("a CONTENT over 4 MiB", "content", long));
        let mut twice = Reply::new();
        twice.put_pair(t::PROJECT_FIELD, "model", b"m-1").unwrap();
        twice
            .put_pair(t::PROJECT_FIELD, "message_count", b"7")
            .unwrap();
        twice.put_pair(t::PROJECT_FIELD, "model", b"m-2").unwrap();
        cases.push(("a PROJECT_FIELD key stated twice", "fields", twice));
        let mut twice = Reply::new();
        fact(&mut twice, PJ_TOTAL_CHARS);
        fact(&mut twice, PJ_TOTAL_CHARS);
        cases.push(("a projection fact stated twice", "facts", twice));
        let mut twice = Reply::new();
        text_fact(&mut twice, PJ_MEMBER);
        fact(&mut twice, PJ_MEMBER);
        cases.push((
            "a projection fact id stated as text, then as a number",
            "facts",
            twice,
        ));

        for (case, part, out) in &cases {
            assert_eq!(decode(out), (false, 0, vec![part.to_string()]), "{case}");
        }
    }

    fn projecting(keys: &[Box<str>]) -> Declaration<'_> {
        Declaration::new(0, &[])
            .unwrap()
            .with_projection(keys, Some("chat1"))
    }

    fn decode_counted(declaration: Declaration<'_>, out: &Reply) -> (bool, usize, Vec<String>) {
        let mut delivered = 0usize;
        let (decoded, parts) = over_cap_parts(|| {
            decode_answer(
                Call::Request,
                false,
                declaration,
                Records::new(out.as_bytes()),
                &mut |_| delivered += 1,
            )
        });
        (decoded.is_ok(), delivered, parts)
    }

    #[test]
    fn a_second_document_in_one_answer_is_a_plane_fault() {
        let keys: Vec<Box<str>> = vec!["model".into()];
        let declaration = projecting(&keys);
        let mut cases: Vec<(&str, &str, Reply)> = Vec::new();
        let mut both = Reply::new();
        both.put(g::CONVERSATION, b"[]").unwrap();
        both.put(t::CONTENT, b"{}").unwrap();
        cases.push(("a CONVERSATION, then a CONTENT", "content", both));
        let mut both = Reply::new();
        both.put(t::CONTENT, b"{}").unwrap();
        both.put(g::CONVERSATION, b"[]").unwrap();
        cases.push(("a CONTENT, then a CONVERSATION", "conversation", both));
        let mut twice = Reply::new();
        twice.put(g::CONVERSATION, b"[]").unwrap();
        twice.put(g::CONVERSATION, b"[]").unwrap();
        cases.push(("CONVERSATION twice", "conversation", twice));
        let mut twice = Reply::new();
        twice.put(t::CONTENT, b"{}").unwrap();
        twice.put(t::CONTENT, b"{}").unwrap();
        cases.push(("CONTENT twice", "content", twice));
        for (case, part, out) in &cases {
            assert_eq!(
                decode_counted(declaration, out),
                (false, 0, vec![part.to_string()]),
                "{case}"
            );
        }
        for tag in [g::CONVERSATION, t::CONTENT] {
            let mut one = Reply::new();
            one.put(tag, b"{}").unwrap();
            assert_eq!(decode_counted(declaration, &one), (true, 1, Vec::new()));
        }
    }

    #[test]
    fn a_hook_rewrite_over_the_cap_is_refused() {
        let answer_limit = 3 * MAX_CONTENT;
        assert!(rewrite_fits(true, answer_limit, MAX_CONTENT));
        assert!(!rewrite_fits(true, answer_limit, MAX_CONTENT + 1));
        assert!(rewrite_fits(false, answer_limit, MAX_CONTENT + 1));
        assert!(rewrite_fits(false, answer_limit, answer_limit));
        assert!(!rewrite_fits(false, answer_limit, answer_limit + 1));
    }

    /// The WARN lines (their fields, rendered) emitted while `f` ran.
    fn warned(f: impl FnOnce()) -> Vec<String> {
        use std::sync::Mutex;
        struct Capture(Arc<Mutex<Vec<String>>>);
        struct Fields<'a>(&'a mut Vec<String>);
        impl tracing::field::Visit for Fields<'_> {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                self.0.push(format!("{}={value:?}", field.name()));
            }
            fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                self.0.push(format!("{}={value}", field.name()));
            }
        }
        impl tracing::Subscriber for Capture {
            fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                tracing::span::Id::from_u64(1)
            }
            fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
            fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
            fn event(&self, event: &tracing::Event<'_>) {
                if *event.metadata().level() == tracing::Level::WARN {
                    let mut fields = Vec::new();
                    event.record(&mut Fields(&mut fields));
                    self.0.lock().unwrap().push(fields.join(" "));
                }
            }
            fn enter(&self, _: &tracing::span::Id) {}
            fn exit(&self, _: &tracing::span::Id) {}
        }
        let seen = Arc::new(Mutex::new(Vec::new()));
        tracing::subscriber::with_default(Capture(Arc::clone(&seen)), f);
        let lines = seen.lock().unwrap().clone();
        lines
    }

    /// Verifies that projection-cap warnings include the plane instance, record tag, and size
    /// without leaking any document bytes, and rate-limit output to power-of-two counts
    /// (1st, 2nd, 4th, 8th, ...) while still incrementing the refusal counter on every hit.
    /// Keeps noisy faulting planes from flooding logs.
    #[test]
    fn no_document_byte_appears_in_the_diagnostic_and_it_is_rate_limited() {
        use core::sync::atomic::{AtomicU64, Ordering};
        let keys: Vec<Box<str>> = vec!["model".into()];
        let refusals = AtomicU64::new(0);
        let declaration = projecting(&keys).with_who("plane-a", &refusals);
        let mut twice = Reply::new();
        twice.put(t::CONTENT, b"SECRET-DOCUMENT-BYTES").unwrap();
        twice.put(t::CONTENT, b"SECRET-DOCUMENT-BYTES").unwrap();
        let mut counted = Vec::new();
        let lines = warned(|| {
            for _ in 0..5 {
                let (ok, delivered, parts) = decode_counted(declaration, &twice);
                assert!(!ok && delivered == 0);
                counted.extend(parts);
            }
        });
        assert_eq!(
            counted,
            vec!["content"; 5],
            "the metric moves once per refusal"
        );
        assert_eq!(refusals.load(Ordering::Relaxed), 5);
        assert_eq!(
            lines.len(),
            3,
            "refusals 1, 2 and 4 write a line: {lines:?}"
        );
        for (line, count) in lines.iter().zip([1, 2, 4]) {
            assert!(!line.contains("SECRET-DOCUMENT-BYTES"), "{line}");
            assert!(line.contains("instance=\"plane-a\""), "{line}");
            assert!(line.contains("part=content"), "{line}");
            assert!(line.contains(&format!("tag={}", t::CONTENT)), "{line}");
            assert!(line.contains("size=21"), "{line}");
            assert!(line.contains(&format!("refusals={count}")), "{line}");
        }
    }

    #[test]
    fn a_piece_answer_hands_on_the_declared_output_document_with_the_end() {
        let bare = Declaration::new(0, &[]).unwrap();
        let declaration = bare.with_output(Some("chat1.out"));
        fn decode(
            declaration: Declaration<'_>,
            call: Call,
            out: &Reply,
        ) -> Result<Vec<String>, FaultReason> {
            let mut got = Vec::new();
            let decoded = decode_answer(
                call,
                false,
                declaration,
                Records::new(out.as_bytes()),
                &mut |item| {
                    got.push(match item {
                        PlaneOut::Output {
                            content_type,
                            bytes,
                        } => format!("output {content_type} {}", bytes.len()),
                        PlaneOut::End => "end".to_owned(),
                        _ => "other".to_owned(),
                    });
                },
            );
            decoded.map(|()| got)
        }
        let answer = |outputs: usize, end: bool| {
            let mut r = Reply::new();
            respond(&mut r, 200);
            r.put(t::BODY, b"hi").unwrap();
            for _ in 0..outputs {
                r.put(t::OUTPUT, b"{\"text\":\"hi\"}").unwrap();
            }
            if end {
                r.put(t::END, b"").unwrap();
            }
            r
        };
        let up = Call::Piece(p::FROM_UPSTREAM);
        assert_eq!(
            decode(declaration, up, &answer(1, true)).unwrap(),
            ["other", "other", "output chat1.out 13", "end"]
        );
        // Without OUTPUT the answer is today's.
        assert_eq!(
            decode(declaration, up, &answer(0, true)).unwrap(),
            ["other", "other", "end"]
        );
        // A plane that declared no output type states none.
        assert!(decode(bare, up, &answer(1, true)).is_err());
        // Once per answer, and only with what it hands the client (a streamed answer's delta: see
        // a_streamed_piece_answer_hands_on_its_output_delta_with_its_client_records).
        assert!(decode(declaration, up, &answer(2, true)).is_err());
        let mut unhanded = Reply::new();
        unhanded.put(t::OUTPUT, b"{\"text\":\"hi\"}").unwrap();
        assert!(decode(declaration, up, &unhanded).is_err());
        for call in [
            Call::Request,
            Call::Piece(p::FROM_CORE),
            Call::Piece(p::FROM_CLIENT),
        ] {
            assert_eq!(
                decode(declaration, call, &answer(1, true)).unwrap(),
                ["other", "other", "output chat1.out 13", "end"]
            );
            assert!(decode(declaration, call, &answer(2, true)).is_err());
            assert!(decode(declaration, call, &unhanded).is_err());
            assert!(decode(bare, call, &answer(1, true)).is_err());
        }
        assert!(decode(declaration, Call::Upstream, &answer(1, true)).is_err());
        assert!(decode(declaration, Call::End, &answer(1, true)).is_err());

        let mut long = Reply::new();
        respond(&mut long, 200);
        long.put(t::OUTPUT, &vec![b'o'; MAX_CONTENT + 1]).unwrap();
        long.put(t::END, b"").unwrap();
        assert!(decode(declaration, up, &long).is_err());
    }

    /// The unread marker has the same delivery placement as OUTPUT, including non-upstream answers.
    #[test]
    fn output_unread_covers_every_client_delivery_path() {
        let bare = Declaration::new(0, &[]).unwrap();
        let declared = bare.with_output(Some("chat1.out"));
        let decode = |declaration, call, out: &Reply| {
            let mut unread = 0;
            decode_answer(
                call,
                false,
                declaration,
                Records::new(out.as_bytes()),
                &mut |item| {
                    if matches!(item, PlaneOut::OutputUnread) {
                        unread += 1;
                    }
                },
            )
            .map(|()| unread)
        };
        for call in [
            Call::Request,
            Call::Piece(p::FROM_CORE),
            Call::Piece(p::FROM_CLIENT),
            Call::Piece(p::FROM_UPSTREAM),
        ] {
            let mut answer = Reply::new();
            answer.put(t::BODY, b"pixels").unwrap();
            answer.put(t::OUTPUT_UNREAD, b"").unwrap();
            assert_eq!(decode(declared, call, &answer).unwrap(), 1);
            assert!(decode(bare, call, &answer).is_err());
            answer.put(t::OUTPUT_UNREAD, b"").unwrap();
            assert!(decode(declared, call, &answer).is_err());
            let mut unhanded = Reply::new();
            unhanded.put(t::OUTPUT_UNREAD, b"").unwrap();
            assert!(decode(declared, call, &unhanded).is_err());
            let mut nonempty = Reply::new();
            nonempty.put(t::BODY, b"pixels").unwrap();
            nonempty.put(t::OUTPUT_UNREAD, b"not empty").unwrap();
            assert!(decode(declared, call, &nonempty).is_err());
        }
        for call in [
            Call::Upstream,
            Call::Channel,
            Call::End,
            Call::Rewrite,
            Call::Render,
            Call::Probe,
            Call::Demux,
            Call::Tick,
        ] {
            let mut answer = Reply::new();
            answer.put(t::OUTPUT_UNREAD, b"").unwrap();
            answer.put(t::END, b"").unwrap();
            assert!(decode(declared, call, &answer).is_err());
        }
    }

    #[test]
    fn a_streamed_piece_answer_hands_on_its_output_delta_with_its_client_records() {
        let bare_declaration = Declaration::new(0, &[]).unwrap();
        let declaration = bare_declaration.with_output(Some("chat1.out"));
        let decode = |out: &Reply| -> Result<Vec<String>, FaultReason> {
            let mut got = Vec::new();
            decode_answer(
                Call::Piece(p::FROM_UPSTREAM),
                false,
                declaration,
                Records::new(out.as_bytes()),
                &mut |item| {
                    got.push(match item {
                        PlaneOut::Output {
                            content_type,
                            bytes,
                        } => format!("output {content_type} {}", bytes.len()),
                        PlaneOut::End => "end".to_owned(),
                        _ => "other".to_owned(),
                    });
                },
            )
            .map(|()| got)
        };
        // The first piece: the head and the first event, with the facts that event carries.
        let mut first = Reply::new();
        respond(&mut first, 200);
        first.put(t::BODY, b"data: hi\n\n").unwrap();
        first.put(t::OUTPUT, b"{\"text\":\"hi\"}\n").unwrap();
        assert_eq!(
            decode(&first).expect("a streamed piece states its delta"),
            ["other", "other", "output chat1.out 14"]
        );
        // A later piece: one more event and its delta, no END.
        let mut later = Reply::new();
        later.put(t::BODY, b"data: there\n\n").unwrap();
        later.put(t::OUTPUT, b"{\"text\":\" there\"}\n").unwrap();
        assert_eq!(
            decode(&later).expect("every piece with client records states its delta"),
            ["other", "output chat1.out 18"]
        );
        // Facts of nothing the client is handed: a fault.
        let mut bare = Reply::new();
        bare.put(t::OUTPUT, b"{\"text\":\"\"}\n").unwrap();
        assert!(decode(&bare).is_err());
        // Still once per answer.
        later.put(t::OUTPUT, b"{\"text\":\"\"}\n").unwrap();
        assert!(decode(&later).is_err());
    }

    /// One route as 1.6.0 states it: D_ROUTE (mask 0), its admission and, unless `class` is 0, its caller
    /// class (D_ROUTE_CALLER).
    fn route(r: &mut Reply, route: u32, methods: u32, flags: u32, class: u32, pattern: &str) {
        let rec = p::RouteRec {
            route,
            methods,
            flags,
            auth: 0,
        };
        if class != 0 {
            r.put_pod(t::D_ROUTE_CALLER, &p::RouteCallerRec { route, class })
                .unwrap();
        }
        r.put_pod_tail(t::D_ROUTE, &rec, pattern.as_bytes())
            .unwrap();
        let (scope, walk) = if flags == p::ROUTE_CATALOG {
            (p::SCOPE_WALK, "pool")
        } else {
            (p::SCOPE_NONE, "")
        };
        let admission = p::RouteAdmissionRec {
            route,
            scope,
            money: p::MONEY_NONE,
            callers: p::CALLERS_SHARED,
        };
        r.put_pod_tail(t::D_ROUTE_ADMISSION, &admission, walk.as_bytes())
            .unwrap();
    }

    /// The retired route credential header item, by its number (1.6.0: refused, never read).
    fn cred(r: &mut Reply, route: u32, name: &str) {
        const RETIRED_ROUTE_CRED_HEADER: u16 = 0x018E;
        let rec = p::RouteHeaderRec { route, _r: 0 };
        r.put_pod_tail(RETIRED_ROUTE_CRED_HEADER, &rec, name.as_bytes())
            .unwrap();
    }

    fn describe(r: &Reply, methods: u64, facts: u64) -> Result<PlaneDescribe, DescribeInvalid> {
        decode_describe(Records::new(r.as_bytes()), methods, facts)
    }

    fn label(o: &PlaneOut<'_>) -> String {
        match o {
            PlaneOut::Respond { status } => format!("respond {status}"),
            PlaneOut::Header(n, v) => format!("header {n}={}", String::from_utf8_lossy(v)),
            PlaneOut::Body(b) => format!("body {}", String::from_utf8_lossy(b)),
            PlaneOut::Trailers => "trailers".into(),
            PlaneOut::End => "end".into(),
            PlaneOut::Forward { stream } => format!("forward {stream}"),
            PlaneOut::Want(k, _) => format!("want {k:#x}"),
            PlaneOut::Fact(k, _) => format!("fact {k:#x}"),
            PlaneOut::Ledger {
                thing,
                total_micros,
            } => format!("ledger {thing} {total_micros}"),
            PlaneOut::Work {
                op,
                target,
                reference,
                ..
            } => format!("work {op} {target:?} {reference:?}"),
            PlaneOut::Lookup { flags, key, .. } => format!("lookup {flags} {}", key.len()),
            PlaneOut::Demux { slot, flags, tail } => format!("demux {slot} {flags} {}", tail.len()),
            PlaneOut::Emit { carrier, bytes } => {
                format!("emit {carrier} {}", String::from_utf8_lossy(bytes))
            }
            PlaneOut::Channel { key, carrier, .. } => format!("channel {carrier} {key}"),
            PlaneOut::Attempt { verdict, .. } => format!("attempt {verdict}"),
            PlaneOut::UpMethod(m) => format!("method {m}"),
            _ => "other".into(),
        }
    }

    /// Every item the sink saw, as labels.
    fn run(call: Call, r: &Reply) -> Result<Vec<String>, FaultReason> {
        let mut seen = Vec::new();
        decode_answer(
            call,
            true,
            Declaration::legacy(),
            Records::new(r.as_bytes()),
            &mut |o: PlaneOut<'_>| seen.push(label(&o)),
        )?;
        Ok(seen)
    }

    fn respond(r: &mut Reply, status: u32) {
        r.put_pod(t::RESPOND, &p::Respond { status, flags: 0 })
            .unwrap();
    }

    fn forward(r: &mut Reply) {
        r.put_pod(t::FORWARD, &p::Forward { flags: 0, _r: 0 })
            .unwrap();
    }

    fn work(r: &mut Reply, op: u32, inner_tag: u16, text: &str) {
        let mut inner = Reply::new();
        inner.put_text(inner_tag, text).unwrap();
        if op == p::WORK_OPEN {
            inner
                .put_pod(
                    t::WK_LIFETIME,
                    &U32Rec {
                        value: 3_600,
                        _r: 0,
                    },
                )
                .unwrap();
        }
        r.put_pod_tail(t::WORK, &p::WorkRec { check: 1, op }, inner.as_bytes())
            .unwrap();
    }

    fn demux(r: &mut Reply, slot: u64, flags: u32, tail: &[u8]) {
        let rec = p::DemuxRec { slot, flags, _r: 0 };
        r.put_pod_tail(t::DEMUX, &rec, tail).unwrap();
    }

    fn emit(r: &mut Reply) {
        r.put_pod_tail(t::EMIT, &p::EmitRec { carrier: 7 }, b"line")
            .unwrap();
    }

    fn attempt(r: &mut Reply, verdict: u32) {
        let rec = p::AttemptRec {
            verdict,
            class: p::FC_SERVER,
            retry_after_s: 0,
        };
        r.put_pod_tail(t::ATTEMPT, &rec, b"").unwrap();
    }

    fn bad(tag: u16) -> FaultReason {
        FaultReason::BadRecords(RecErr::Unknown(tag))
    }

    #[test]
    fn the_registration_default_names_one_declared_dialect_in_any_order() {
        let decode = |words: &[&str]| {
            let mut r = Reply::new();
            route(&mut r, 1, POST, 0, p::CALLER_HOLDER, "/run");
            for word in words {
                r.put_text(t::D_REGISTRATION_DEFAULT_PROTOCOL, word)
                    .unwrap();
            }
            r.put_text(t::D_PROVIDER_PROTOCOL, "beta").unwrap();
            r.put_text(t::D_PROVIDER_PROTOCOL, "alpha").unwrap();
            describe(&r, p::ALL, 0)
        };
        assert!(decode(&["alpha"]).is_ok());
        for invalid in [&["missing"][..], &["alpha", "beta"], &["alpha", "alpha"]] {
            assert_eq!(
                decode(invalid).unwrap_err(),
                DescribeInvalid("describe.registration_default_protocol")
            );
        }
    }

    #[test]
    fn a_protocol_auth_names_a_declared_word_once_with_a_style_and_an_object() {
        let decode = |items: &[(&str, &str, &str)]| {
            let mut r = Reply::new();
            route(&mut r, 1, POST, 0, p::CALLER_HOLDER, "/run");
            r.put_text(t::D_PROVIDER_PROTOCOL, "word-a").unwrap();
            for (word, style, settings) in items {
                let mut body = Reply::new();
                body.put_text(g::TEXT, word).unwrap();
                body.put_text(g::TEXT, style).unwrap();
                body.put_text(g::TEXT, settings).unwrap();
                r.put(t::D_PROTOCOL_AUTH, body.as_bytes()).unwrap();
            }
            describe(&r, p::ALL, 0)
        };
        assert!(decode(&[("word-a", "style-x", "{\"k\":\"v\"}")]).is_ok());
        let bad = DescribeInvalid("describe.protocol_auth");
        let too_big = format!("{{\"k\":\"{}\"}}", "v".repeat(4096));
        for items in [
            &[("word-b", "style-x", "{}")][..],
            &[("word-a", "Style", "{}")],
            &[("word-a", "-style", "{}")],
            &[("word-a", "style-x", "[]")],
            &[("word-a", "style-x", "not json")],
            &[("word-a", "style-x", too_big.as_str())],
            &[("word-a", "style-x", "{}"), ("word-a", "style-y", "{}")],
        ] {
            assert_eq!(decode(items).unwrap_err(), bad, "{items:?}");
        }
    }

    #[test]
    fn a_describe_decodes_routes_dialects_classes_and_the_tick() {
        let mut r = Reply::new();
        route(&mut r, 1, POST, 0, p::CALLER_HOLDER, "/v1/chat");
        route(
            &mut r,
            2,
            GET,
            p::ROUTE_RECOVERY,
            p::CALLER_HOLDER,
            "/poll/{*rest}",
        );
        r.put_text(t::D_PROVIDER_PROTOCOL, "word-a").unwrap();
        r.put(g::D_LEDGER, b"tokens.in").unwrap();
        // A token-unit thing is added by a declared sum (the pin guard refuses an image without one).
        r.put(
            g::D_LEDGER_SUM,
            &busbar_plugin_sdk::unit_sum::body("tokens", &["tokens.in"]).unwrap(),
        )
        .unwrap();
        r.put_pod(t::D_TICK_S, &U64Rec { value: 30 }).unwrap();
        r.put_metric(1, 1, 1.0, &[]).unwrap();
        let d = describe(&r, p::ALL, 0).unwrap();
        assert_eq!(d.routes.len(), 2);
        // Each route's core admission bits come from its class, never from plugin bytes.
        assert_eq!(d.routes[0].auth, route_who::PRINCIPAL);
        assert_eq!(d.routes[0].cred_header, None);
        assert_eq!(d.routes[1].flags, p::ROUTE_RECOVERY);
        assert_eq!(d.routes[1].auth, route_who::PRINCIPAL);
        assert_eq!(&*d.protocols[0], "word-a");
        assert_eq!(d.usage_classes[0].expected_units, None);
        assert_eq!(d.tick_s, Some(30));
        assert_eq!(d.admin_openapi, None);
    }

    #[test]
    fn a_usage_class_is_a_retired_word_and_a_ledger_thing_loads() {
        let state = |tag: u16, thing: &[u8]| {
            let mut r = Reply::new();
            route(&mut r, 1, POST, 0, p::CALLER_HOLDER, "/v1/chat");
            r.put(tag, thing).unwrap();
            describe(&r, p::ALL, 0)
        };
        assert_eq!(
            state(0x0183, b"tokens.in").unwrap_err(),
            DescribeInvalid("describe.retired")
        );
        assert!(state(g::D_LEDGER, b"tokens.in").is_ok());
        assert_eq!(
            state(g::D_LEDGER, b"tokens in").unwrap_err(),
            DescribeInvalid("describe.ledger")
        );
        assert_eq!(
            state(g::D_LEDGER, b"Tokens In").unwrap_err(),
            DescribeInvalid("describe.ledger")
        );
    }

    #[test]
    fn a_plane_stating_its_path_items_loads_and_a_bad_or_second_position_refuses() {
        let stated = |items: &[(u16, &str)]| {
            let mut r = Reply::new();
            route(&mut r, 1, POST, 0, p::CALLER_HOLDER, "/v1/realtime");
            for (tag, text) in items {
                r.put_text(*tag, text).unwrap();
            }
            describe(&r, p::ALL, 0)
        };
        assert!(stated(&[
            (t::D_PUBLIC_URL_PATH, "/public_url"),
            (t::D_CALLER_UPSTREAMS_PATH, "/caller_upstreams"),
            (t::D_UPSTREAM_PATH, "/upstreams/*"),
        ])
        .is_ok());
        let url = DescribeInvalid("describe.public_url_path");
        let callers = DescribeInvalid("describe.caller_upstreams_path");
        for bad in ["", "public_url", "/a~2b"] {
            assert_eq!(stated(&[(t::D_PUBLIC_URL_PATH, bad)]).err(), Some(url));
            assert_eq!(
                stated(&[(t::D_CALLER_UPSTREAMS_PATH, bad)]).err(),
                Some(callers)
            );
        }
        assert_eq!(
            stated(&[(t::D_PUBLIC_URL_PATH, "/a"), (t::D_PUBLIC_URL_PATH, "/b")]).err(),
            Some(url)
        );
        assert_eq!(
            stated(&[
                (t::D_CALLER_UPSTREAMS_PATH, "/a"),
                (t::D_CALLER_UPSTREAMS_PATH, "/b")
            ])
            .err(),
            Some(callers)
        );
    }

    #[test]
    fn a_plane_stating_its_route_auth_path_loads_and_a_bad_or_second_position_refuses() {
        let stated = |items: &[(u16, &str)]| {
            let mut r = Reply::new();
            route(&mut r, 1, POST, 0, p::CALLER_HOLDER, "/v1/message");
            for (tag, text) in items {
                r.put_text(*tag, text).unwrap();
            }
            describe(&r, p::ALL, 0)
        };
        assert!(stated(&[(t::D_ROUTE_AUTH_PATH, "/route_auth")]).is_ok());
        let bad_path = DescribeInvalid("describe.route_auth_path");
        for bad in ["", "route_auth", "/a~2b"] {
            assert_eq!(stated(&[(t::D_ROUTE_AUTH_PATH, bad)]).err(), Some(bad_path));
        }
        assert_eq!(
            stated(&[(t::D_ROUTE_AUTH_PATH, "/a"), (t::D_ROUTE_AUTH_PATH, "/b")]).err(),
            Some(bad_path)
        );
    }

    #[test]
    fn admin_routes_need_the_openapi_fragment_and_operator_auth() {
        let mut r = Reply::new();
        route(&mut r, 1, GET, p::ROUTE_ADMIN, p::CALLER_HOLDER, "/health");
        assert_eq!(
            describe(&r, p::ALL, 0),
            Err(DescribeInvalid("describe.admin_openapi"))
        );
        r.put_text(t::D_ADMIN_OPENAPI, "{\"/health\":{}}").unwrap();
        let d = describe(&r, p::ALL, 0).unwrap();
        assert_eq!(d.admin_openapi.as_deref(), Some("{\"/health\":{}}"));
        // A holder on an admin route is an operator: core's bits, derived from the class.
        assert_eq!(d.routes[0].auth, route_who::OPERATOR);
        for class in [p::CALLER_ANYONE, p::CALLER_SIGNED, p::CALLER_PUBLIC] {
            let mut r = Reply::new();
            route(&mut r, 1, GET, p::ROUTE_ADMIN, class, "/health");
            r.put_text(t::D_ADMIN_OPENAPI, "{\"/health\":{}}").unwrap();
            assert_eq!(
                describe(&r, p::ALL, 0),
                Err(DescribeInvalid("describe.route_admin")),
                "class {class}"
            );
        }
        let mut r = Reply::new();
        route(&mut r, 1, GET, 0, p::CALLER_PUBLIC, "/x");
        r.put_text(t::D_ADMIN_OPENAPI, "{}").unwrap();
        assert_eq!(
            describe(&r, p::ALL, 0),
            Err(DescribeInvalid("describe.admin_openapi"))
        );
    }

    #[test]
    fn catalog_needs_render_probes_need_probe_and_every_route_states_its_class() {
        let mut r = Reply::new();
        route(
            &mut r,
            1,
            GET,
            p::ROUTE_CATALOG,
            // A catalog is listed for a verified key (plane 1.0: a public caller has no scope to walk).
            p::CALLER_HOLDER,
            "/v1/models",
        );
        let no_render = p::ALL & !p::M_RENDER;
        assert_eq!(
            describe(&r, no_render, 0),
            Err(DescribeInvalid("describe.route_catalog"))
        );
        assert!(describe(&r, p::ALL, 0).is_ok());
        let no_probe = p::ALL & !p::M_PROBE;
        assert_eq!(
            describe(&r, no_probe, p::FB_PROBES),
            Err(DescribeInvalid("describe.probes"))
        );
        // 1.6.0: a route without its caller class is refused.
        let mut r = Reply::new();
        route(&mut r, 1, GET, 0, 0, "/x");
        assert_eq!(
            describe(&r, p::ALL, 0),
            Err(DescribeInvalid("describe.route_caller"))
        );
        // A class naming no declared route is refused.
        let mut r = Reply::new();
        route(&mut r, 1, GET, 0, p::CALLER_HOLDER, "/x");
        r.put_pod(
            t::D_ROUTE_CALLER,
            &p::RouteCallerRec {
                route: 9,
                class: p::CALLER_HOLDER,
            },
        )
        .unwrap();
        assert_eq!(
            describe(&r, p::ALL, 0),
            Err(DescribeInvalid("describe.route_caller"))
        );
        // The retired mask is refused whatever it holds, even beside a class.
        for mask in [1u32, 2, 4, 8, 16, 32] {
            let mut r = Reply::new();
            let rec = p::RouteRec {
                route: 1,
                methods: GET,
                flags: 0,
                auth: mask,
            };
            r.put_pod_tail(t::D_ROUTE, &rec, b"/x").unwrap();
            r.put_pod(
                t::D_ROUTE_CALLER,
                &p::RouteCallerRec {
                    route: 1,
                    class: p::CALLER_HOLDER,
                },
            )
            .unwrap();
            assert_eq!(
                describe(&r, p::ALL, 0),
                Err(DescribeInvalid("describe.route.auth")),
                "mask {mask}"
            );
        }
    }

    #[test]
    fn a_route_credential_header_is_refused_as_retired() {
        let refused = Err(DescribeInvalid("describe.retired"));
        for (class, name) in [
            (p::CALLER_PUBLIC, "x-sig"),
            (p::CALLER_ANYONE, "X-Sig"),
            (p::CALLER_HOLDER, "x-sig"),
            (p::CALLER_SIGNED, "x-sig"),
        ] {
            let mut r = Reply::new();
            route(&mut r, 1, POST, 0, class, "/hook");
            cred(&mut r, 1, name);
            assert_eq!(describe(&r, p::ALL, 0), refused, "class {class}");
        }
        let mut r = Reply::new();
        cred(&mut r, 9, "x-sig");
        assert_eq!(describe(&r, p::ALL, 0), refused);
    }

    #[test]
    fn accepted_request_records_its_plane_counter_once() {
        use busbar_plugin_sdk::records::metric::{MX_ADD, MX_COUNTER};
        use busbar_ports::metric::{MetricDecl, Recorder, Scope, Value};

        let recorder = Recorder::new(|_, _, _| panic!("unexpected refusal"));
        let sink = recorder
            .open_sink(
                busbar_plugin_sdk::types::KindCode::Plane,
                "agents",
                &[MetricDecl {
                    id: 1,
                    kind: MX_COUNTER,
                    name: "submitted_messages_total",
                    label_keys: &[],
                }],
            )
            .unwrap();
        let mut reply = Reply::new();
        respond(&mut reply, 200);
        reply.put_metric(1, MX_ADD, 2.0, &[]).unwrap();
        reply.put(t::END, b"").unwrap();
        decode_recording(
            Call::Request,
            true,
            Declaration::legacy(),
            Records::new(reply.as_bytes()),
            &mut |_| {},
            &mut |m| sink.record_wire(m),
        )
        .unwrap();
        assert_eq!(
            recorder.snapshot(Scope::Metrics)[0].samples[0].value,
            Value::Counter(2.0)
        );
        reply.put(g::METRIC, b"short").unwrap();
        assert!(decode_recording(
            Call::Request,
            true,
            Declaration::legacy(),
            Records::new(reply.as_bytes()),
            &mut |_| panic!("partial delivery"),
            &mut |m| sink.record_wire(m)
        )
        .is_err());
        assert_eq!(
            recorder.snapshot(Scope::Metrics)[0].samples[0].value,
            Value::Counter(2.0)
        );
    }

    #[test]
    fn a_local_answer_reaches_the_sink_in_order() {
        let mut r = Reply::new();
        respond(&mut r, 200);
        r.put_pair(g::PAIR, "content-type", b"application/grpc")
            .unwrap();
        r.put(t::BODY, b"hi").unwrap();
        r.put_metric(1, 1, 1.0, &[]).unwrap();
        r.put(t::TRAILERS, b"").unwrap();
        r.put_pair(g::PAIR, "grpc-status", b"0").unwrap();
        r.put(t::END, b"").unwrap();
        let seen = run(Call::Request, &r).unwrap();
        assert_eq!(
            seen,
            [
                "respond 200",
                "header content-type=application/grpc",
                "body hi",
                "trailers",
                "header grpc-status=0",
                "end"
            ]
        );
    }

    #[test]
    fn single_ask_finish_closed_up_body_unchanged_and_cl_body_unchanged_rules() {
        use busbar_plugin_sdk::host_side::codec::plane::answer::{
            decode_answer as sdk_decode, Silent,
        };

        let check_call = |call: Call, flags: u32, r: &Reply| {
            sdk_decode(
                call,
                true,
                Declaration::legacy().with_piece_flags(flags),
                Records::new(r.as_bytes()),
                &mut |_| {},
                &mut Silent,
            )
        };

        // 1. FINISH_CLOSED allows terminal client response + best-effort STORE/DELETE/SIGNAL.
        let mut ok_term = Reply::new();
        respond(&mut ok_term, 200);
        ok_term.put(t::BODY, b"ok").unwrap();
        ok_term.put(t::END, b"").unwrap();
        ok_term
            .put_pod_tail(
                t::STORE,
                &p::StoreRec {
                    flags: p::LK_CALLER,
                    key_len: 1,
                    ttl_s: 60,
                },
                b"kv",
            )
            .unwrap();
        ok_term
            .put_pod_tail(t::SIGNAL, &p::SignalRec { flags: 0, _r: 0 }, b"sig")
            .unwrap();
        ok_term.put(t::FINISH_CLOSED, b"").unwrap();
        assert_eq!(check_call(Call::Request, 0, &ok_term), Ok(()));
        assert_eq!(
            check_call(Call::Piece(p::FROM_UPSTREAM), p::P_END, &ok_term),
            Ok(())
        );

        // 2. FINISH_CLOSED MUST reject session-requiring records (COMMIT, UP_NEW, CH_READY,
        // EX_MSG, WAKE_AT, SIGHT, unheld PUSH, held PUSH, ISSUE, CREDENTIAL, MEMBER_SET_HEALTH).
        let with_fc = |fill: &dyn Fn(&mut Reply)| {
            let mut r = Reply::new();
            respond(&mut r, 200);
            r.put(t::END, b"").unwrap();
            fill(&mut r);
            r.put(t::FINISH_CLOSED, b"").unwrap();
            r
        };
        let bad_cases: [(&str, Reply); 11] = [
            (
                "COMMIT",
                with_fc(&|r| {
                    let mut ops = Reply::new();
                    ops.put_pod_tail(
                        g::REC_DEL,
                        &busbar_plugin_sdk::records::RecDelRec { flags: 0, _r: 0 },
                        b"k",
                    )
                    .unwrap();
                    r.put_pod_tail(t::COMMIT, &p::CommitRec { check: 1, _r: 0 }, ops.as_bytes())
                        .unwrap();
                }),
            ),
            (
                "UP_NEW",
                with_fc(&|r| {
                    r.put_pod(
                        t::UP_NEW,
                        &p::UpNew {
                            exchange: 1,
                            carrier: p::CARRIER_DEFAULT,
                            outbound: p::OUTBOUND_DEFAULT,
                            _r: 0,
                        },
                    )
                    .unwrap();
                }),
            ),
            (
                "CH_READY",
                with_fc(&|r| {
                    r.put_pod(t::CH_READY, &U32Rec { value: 1, _r: 0 }).unwrap();
                }),
            ),
            (
                "EX_MSG",
                with_fc(&|r| {
                    r.put_pod_tail(
                        t::EX_MSG,
                        &p::ExMsg {
                            exchange: 1,
                            flags: p::MSG_TEXT,
                            stream: 0,
                        },
                        b"hi",
                    )
                    .unwrap();
                }),
            ),
            (
                "WAKE_AT",
                with_fc(&|r| {
                    r.put_pod(t::WAKE_AT, &p::WakeAt { mono_ns: 100 }).unwrap();
                }),
            ),
            (
                "SIGHT",
                with_fc(&|r| {
                    let mut body = Reply::new();
                    body.put_text(t::TR_PARTY, "upstream-a").unwrap();
                    body.put(t::TR_CATALOG, &[7u8; 32]).unwrap();
                    r.put_pod_tail(t::SIGHT, &p::SightRec { flags: 0, _r: 0 }, body.as_bytes())
                        .unwrap();
                }),
            ),
            (
                "PUSH_ADDRESSED",
                with_fc(&|r| {
                    let mut body = Reply::new();
                    body.put_text(g::H_METHOD, "POST").unwrap();
                    body.put_text(t::PUSH_URL, "https://example.com/hook")
                        .unwrap();
                    body.put(t::BODY, b"{}").unwrap();
                    r.put_pod_tail(t::PUSH, &p::PushRec { ttl_s: 30 }, body.as_bytes())
                        .unwrap();
                }),
            ),
            (
                "PUSH_HELD",
                with_fc(&|r| {
                    let mut body = Reply::new();
                    body.put_text(t::PUSH_REF, "ref-1").unwrap();
                    body.put(t::BODY, b"{}").unwrap();
                    r.put_pod_tail(t::PUSH, &p::PushRec { ttl_s: 30 }, body.as_bytes())
                        .unwrap();
                }),
            ),
            (
                "ISSUE",
                with_fc(&|r| {
                    let mut body = Reply::new();
                    body.put_text(t::IR_RESOURCE, "kind:res-a").unwrap();
                    r.put_pod_tail(
                        t::I_ISSUE_FOR_RESOURCE,
                        &p::IssueRec {
                            check: 1,
                            flags: 0,
                            ttl_s: 60,
                        },
                        body.as_bytes(),
                    )
                    .unwrap();
                }),
            ),
            (
                "CREDENTIAL",
                with_fc(&|r| {
                    r.put_pod_tail(
                        t::CREDENTIAL,
                        &p::CredentialRec {
                            check: 1,
                            flags: busbar_plugin_sdk::need::credential::MINT,
                        },
                        b"arg",
                    )
                    .unwrap();
                }),
            ),
            (
                "MEMBER_SET_HEALTH",
                with_fc(&|r| {
                    r.put_pod_tail(
                        t::MEMBER_SET_HEALTH,
                        &p::MemberSetRec { check: 1, _r: 0 },
                        b"pool-a",
                    )
                    .unwrap();
                }),
            ),
        ];
        for (label, reply) in bad_cases {
            assert_eq!(
                check_call(Call::Piece(p::FROM_UPSTREAM), p::P_END, &reply),
                Err(bad(t::FINISH_CLOSED)),
                "FINISH_CLOSED must reject {label}"
            );
        }

        // 3. UP_BODY_UNCHANGED resets across UP_NEW and requires exchange 0.
        let mut fanout_ok = Reply::new();
        fanout_ok.put_text(g::H_METHOD, "POST").unwrap();
        fanout_ok.put_text(g::H_PATH, "/v1/a").unwrap();
        fanout_ok.put(t::UP_BODY_UNCHANGED, b"").unwrap();
        fanout_ok
            .put_pod(
                t::UP_NEW,
                &p::UpNew {
                    exchange: 1,
                    carrier: p::CARRIER_DEFAULT,
                    outbound: p::OUTBOUND_DEFAULT,
                    _r: 0,
                },
            )
            .unwrap();
        fanout_ok.put_text(g::H_METHOD, "POST").unwrap();
        fanout_ok.put_text(g::H_PATH, "/v1/b").unwrap();
        fanout_ok.put(t::UP_BODY, b"fanout-body").unwrap();
        assert_eq!(
            check_call(Call::Upstream, 0, &fanout_ok),
            Ok(()),
            "UP_NEW exchange 1 must be allowed to emit UP_BODY after exchange 0 UP_BODY_UNCHANGED"
        );

        let mut fanout_bad = Reply::new();
        fanout_bad.put_text(g::H_METHOD, "GET").unwrap();
        fanout_bad.put_text(g::H_PATH, "/v1/a").unwrap();
        fanout_bad
            .put_pod(
                t::UP_NEW,
                &p::UpNew {
                    exchange: 1,
                    carrier: p::CARRIER_DEFAULT,
                    outbound: p::OUTBOUND_DEFAULT,
                    _r: 0,
                },
            )
            .unwrap();
        fanout_bad.put_text(g::H_METHOD, "POST").unwrap();
        fanout_bad.put_text(g::H_PATH, "/v1/b").unwrap();
        fanout_bad.put(t::UP_BODY_UNCHANGED, b"").unwrap();
        assert_eq!(
            check_call(Call::Upstream, 0, &fanout_bad),
            Err(bad(t::UP_BODY_UNCHANGED)),
            "UP_BODY_UNCHANGED must be rejected on UP_NEW exchange != 0"
        );

        let mut up_msg_then_unchanged = Reply::new();
        up_msg_then_unchanged
            .put_pod_tail(
                t::UP_MSG,
                &p::MsgRec {
                    flags: p::MSG_TEXT,
                    _r: 0,
                },
                b"m",
            )
            .unwrap();
        up_msg_then_unchanged
            .put(t::UP_BODY_UNCHANGED, b"")
            .unwrap();
        assert_eq!(
            check_call(Call::Upstream, 0, &up_msg_then_unchanged),
            Err(bad(t::UP_BODY_UNCHANGED))
        );

        // 4. CL_BODY_UNCHANGED must be gated on P_BODY flag.
        let mut cl_unchanged = Reply::new();
        respond(&mut cl_unchanged, 200);
        cl_unchanged.put(t::CL_BODY_UNCHANGED, b"").unwrap();
        cl_unchanged.put(t::END, b"").unwrap();
        for ok_flags in [
            p::P_BODY,
            p::P_BODY | p::P_END,
            p::P_HEAD | p::P_BODY,
            p::P_HEAD | p::P_BODY | p::P_END,
        ] {
            assert_eq!(
                check_call(Call::Piece(p::FROM_UPSTREAM), ok_flags, &cl_unchanged),
                Ok(()),
                "CL_BODY_UNCHANGED must pass when P_BODY is set ({ok_flags:#x})"
            );
        }
        for bad_flags in [
            0,
            p::P_HEAD,
            p::P_HEAD | p::P_END,
            p::P_END,
            p::P_TEXT | p::P_FIN,
            p::P_TRAILERS,
        ] {
            assert_eq!(
                check_call(Call::Piece(p::FROM_UPSTREAM), bad_flags, &cl_unchanged),
                Err(bad(t::CL_BODY_UNCHANGED)),
                "CL_BODY_UNCHANGED must fault when P_BODY is absent ({bad_flags:#x})"
            );
        }
    }

    #[test]
    fn render_takes_trailers_before_end_and_nothing_else() {
        let mut r = Reply::new();
        respond(&mut r, 200);
        r.put(t::TRAILERS, b"").unwrap();
        r.put_pair(g::PAIR, "grpc-status", b"7").unwrap();
        r.put(t::END, b"").unwrap();
        assert_eq!(run(Call::Render, &r).unwrap().len(), 4);
        let mut r = Reply::new();
        respond(&mut r, 403);
        r.put(t::BODY, b"a").unwrap();
        r.put(t::BODY, b"b").unwrap();
        r.put(t::END, b"").unwrap();
        assert_eq!(run(Call::Render, &r), Err(bad(t::BODY)));
        let mut r = Reply::new();
        respond(&mut r, 403);
        assert_eq!(run(Call::Render, &r), Err(bad(t::END)));
    }

    #[test]
    fn trailers_are_once_and_only_before_end() {
        let mut r = Reply::new();
        respond(&mut r, 200);
        r.put(t::TRAILERS, b"").unwrap();
        r.put(t::BODY, b"late").unwrap();
        r.put(t::END, b"").unwrap();
        assert_eq!(run(Call::Request, &r), Err(bad(t::BODY)));
        let mut r = Reply::new();
        respond(&mut r, 200);
        r.put(t::TRAILERS, b"").unwrap();
        assert_eq!(run(Call::Request, &r), Err(bad(t::TRAILERS)));
    }

    #[test]
    fn a_fault_late_in_an_answer_reaches_no_sink() {
        let mut r = Reply::new();
        respond(&mut r, 200);
        r.put(t::BODY, b"hi").unwrap();
        r.put(0x01FF, b"").unwrap();
        let mut calls = 0;
        let got = decode_answer(
            Call::Request,
            true,
            Declaration::legacy(),
            Records::new(r.as_bytes()),
            &mut |_: PlaneOut<'_>| calls += 1,
        );
        assert_eq!(got, Err(FaultReason::UnknownTag(0x01FF)));
        assert_eq!(calls, 0);
    }

    #[test]
    fn forward_comes_with_wants_and_never_beside_an_intent_or_from_the_client() {
        let mut r = Reply::new();
        forward(&mut r);
        r.put_fact(p::W_MEMBER, 1).unwrap();
        r.put_ledger("tokens", 10).unwrap();
        assert_eq!(
            run(Call::Request, &r).unwrap(),
            ["forward false", "want 0x106", "ledger tokens 10"]
        );
        assert!(run(Call::Piece(p::FROM_CORE), &r).is_ok());
        assert_eq!(run(Call::Piece(p::FROM_CLIENT), &r), Err(bad(t::FORWARD)));
        let mut r2 = Reply::new();
        forward(&mut r2);
        r2.put_pod_tail(t::LOOKUP, &p::LookupRec { flags: 0, limit: 1 }, b"k")
            .unwrap();
        assert_eq!(run(Call::Request, &r2), Err(bad(t::FORWARD)));
        let mut r3 = Reply::new();
        r3.put_fact(p::W_MEMBER, 1).unwrap();
        assert_eq!(run(Call::Request, &r3), Err(bad(g::FACT)));
    }

    #[test]
    fn the_sessions_forward_may_carry_one_work_open_and_no_other_intent() {
        fn walk(r: &mut Reply) {
            forward(r);
            r.put_fact_text(p::W_MEMBER, "model-a").unwrap();
        }
        fn open(r: &mut Reply) {
            work(r, p::WORK_OPEN, t::WK_TARGET, "/poll?id=1");
        }
        fn lookup(r: &mut Reply) {
            r.put_pod_tail(t::LOOKUP, &p::LookupRec { flags: 0, limit: 1 }, b"k")
                .unwrap();
        }
        let opened = "work 1 Some(\"/poll?id=1\") None";
        let mut first = Reply::new();
        open(&mut first);
        walk(&mut first);
        let mut after = Reply::new();
        walk(&mut after);
        open(&mut after);
        for call in [Call::Request, Call::Piece(p::FROM_CORE)] {
            assert_eq!(
                run(call, &first).unwrap(),
                [opened, "forward false", "want 0x106"],
                "{call:?}: the work, then its walk"
            );
            assert_eq!(
                run(call, &after).unwrap(),
                ["forward false", "want 0x106", opened],
                "{call:?}: the walk, then its work"
            );
            // A second WORK_OPEN.
            let mut twice = Reply::new();
            open(&mut twice);
            open(&mut twice);
            walk(&mut twice);
            assert_eq!(run(call, &twice), Err(bad(t::FORWARD)), "{call:?}");
            // The WORK_OPEN beside another intent, either order.
            let mut read_first = Reply::new();
            lookup(&mut read_first);
            open(&mut read_first);
            walk(&mut read_first);
            assert_eq!(run(call, &read_first), Err(bad(t::FORWARD)), "{call:?}");
            let mut read_after = Reply::new();
            open(&mut read_after);
            walk(&mut read_after);
            lookup(&mut read_after);
            assert_eq!(run(call, &read_after), Err(bad(t::FORWARD)), "{call:?}");
            // Another WORK op is another intent.
            let mut find = Reply::new();
            work(&mut find, p::WORK_FIND, t::WK_REF, "run-1");
            walk(&mut find);
            assert_eq!(run(call, &find), Err(bad(t::FORWARD)), "{call:?}");
            // Another intent alone beside the FORWARD.
            let mut other = Reply::new();
            walk(&mut other);
            lookup(&mut other);
            assert_eq!(run(call, &other), Err(bad(t::FORWARD)), "{call:?}");
        }
        // A FORWARD stands in no other answer, the work's included.
        assert_eq!(
            run(Call::Piece(p::FROM_CLIENT), &first),
            Err(bad(t::FORWARD))
        );
    }

    #[test]
    fn an_accept_carries_the_wants_of_the_walk_it_will_forward() {
        fn rendezvous(r: &mut Reply, flags: u32) {
            r.put_pod_tail(
                t::RENDEZVOUS,
                &p::RendezvousRec { exchange: 1, flags },
                b"offer",
            )
            .unwrap();
        }
        let mut accepted = Reply::new();
        rendezvous(&mut accepted, p::RV_ACCEPT);
        accepted.put_fact_text(p::W_MEMBER, "voice-a").unwrap();
        assert_eq!(
            run(Call::Request, &accepted).unwrap(),
            ["other", "want 0x106"],
            "the accept's walk names its member"
        );
        assert!(run(Call::Piece(p::FROM_CORE), &accepted).is_ok());
        assert_eq!(
            run(Call::Piece(p::FROM_CLIENT), &accepted),
            Err(bad(g::FACT_TEXT))
        );
        // A want before the accept follows nothing.
        let mut early = Reply::new();
        early.put_fact_text(p::W_MEMBER, "voice-a").unwrap();
        rendezvous(&mut early, p::RV_ACCEPT);
        assert_eq!(run(Call::Request, &early), Err(bad(g::FACT_TEXT)));
        // The far end's answer (RV_REMOTE) opens no walk.
        let mut remote = Reply::new();
        rendezvous(&mut remote, p::RV_REMOTE);
        remote.put_fact_text(p::W_MEMBER, "voice-a").unwrap();
        assert_eq!(
            run(Call::Piece(p::FROM_CORE), &remote),
            Err(bad(g::FACT_TEXT))
        );
        // A FORWARD beside the accept is still a FORWARD beside an intent.
        let mut both = Reply::new();
        rendezvous(&mut both, p::RV_ACCEPT);
        forward(&mut both);
        both.put_fact_text(p::W_MEMBER, "voice-a").unwrap();
        assert_eq!(run(Call::Request, &both), Err(bad(t::FORWARD)));
    }

    #[test]
    fn an_accepts_walk_is_stated_once_and_only_in_words_core_reads() {
        fn accept(r: &mut Reply) {
            r.put_pod_tail(
                t::RENDEZVOUS,
                &p::RendezvousRec {
                    exchange: 1,
                    flags: p::RV_ACCEPT,
                },
                b"offer",
            )
            .unwrap();
        }
        for second in ["voice-b", "voice-a"] {
            let mut r = Reply::new();
            accept(&mut r);
            r.put_fact_text(p::W_MEMBER, "voice-a").unwrap();
            r.put_fact_text(p::W_MEMBER, second).unwrap();
            assert_eq!(run(Call::Request, &r), Err(bad(g::FACT_TEXT)), "{second}");
        }
        let mut two = Reply::new();
        accept(&mut two);
        accept(&mut two);
        two.put_fact_text(p::W_MEMBER, "voice-a").unwrap();
        assert_eq!(run(Call::Request, &two), Err(bad(g::FACT_TEXT)));
        let mut late = Reply::new();
        accept(&mut late);
        late.put_fact_text(p::W_MEMBER, "voice-a").unwrap();
        accept(&mut late);
        assert_eq!(
            run(Call::Piece(p::FROM_CORE), &late),
            Err(bad(t::RENDEZVOUS))
        );
        let mut unknown = Reply::new();
        accept(&mut unknown);
        unknown.put_fact_text(p::W_MEMBER, "voice-a").unwrap();
        unknown.put_fact_text(0x01F0, "x").unwrap();
        assert_eq!(run(Call::Request, &unknown), Err(bad(g::FACT_TEXT)));
        let mut text_stream = Reply::new();
        accept(&mut text_stream);
        text_stream.put_fact_text(p::W_STREAM, "1").unwrap();
        assert_eq!(run(Call::Request, &text_stream), Err(bad(g::FACT_TEXT)));
        let mut number_member = Reply::new();
        accept(&mut number_member);
        number_member.put_fact(p::W_MEMBER, 1).unwrap();
        assert_eq!(run(Call::Request, &number_member), Err(bad(g::FACT)));
        let keys: [Box<str>; 1] = [Box::from("window")];
        let needs = |count: usize| {
            let mut r = Reply::new();
            accept(&mut r);
            r.put_fact_text(p::W_MEMBER, "voice-a").unwrap();
            r.put_fact(p::W_STREAM, 1).unwrap();
            for _ in 0..count {
                r.put_fact_text(p::W_NEEDS, "window=900").unwrap();
            }
            run_wanting(Call::Request, &keys, &r)
        };
        assert_eq!(
            needs(16).map(|seen| seen.len()),
            Ok(19),
            "the bound is a walk"
        );
        assert_eq!(needs(17), Err(bad(g::FACT_TEXT)));
    }

    #[test]
    fn an_accepts_sticky_key_is_one_key_within_its_bound() {
        fn accepting(wants: &[(u32, &str)]) -> Result<Vec<String>, FaultReason> {
            let mut r = Reply::new();
            r.put_pod_tail(
                t::RENDEZVOUS,
                &p::RendezvousRec {
                    exchange: 1,
                    flags: p::RV_ACCEPT,
                },
                b"offer",
            )
            .unwrap();
            for (key, value) in wants {
                r.put_fact_text(*key, value).unwrap();
            }
            run(Call::Request, &r)
        }
        let both = [(p::W_STICKY, "s"), (p::W_STICKY, "a")];
        assert_eq!(accepting(&both), Err(bad(g::FACT_TEXT)), "{both:?}");
        let long = "s".repeat(257);
        assert_eq!(
            accepting(&[(p::W_MEMBER, "m"), (p::W_STICKY, &long)]),
            Err(bad(g::FACT_TEXT))
        );
        let bounded = "s".repeat(256);
        assert!(accepting(&[(p::W_MEMBER, "m"), (p::W_STICKY, &bounded)]).is_ok());
    }

    #[test]
    fn a_retired_fact_is_read_as_nothing() {
        for name in [
            "F_MEMBER",
            "F_TASK_ID",
            "F_UPSTREAM_REQUEST_ID",
            "F_UPSTREAM_STATUS",
        ] {
            let key = p::RETIRED_VALUES
                .iter()
                .find(|(retired, _)| *retired == name)
                .map(|(_, number)| *number)
                .unwrap_or_else(|| panic!("{name} is on the plane retired list"));
            assert!(!is_want(key), "{name}");
            assert!(
                matches!(fact(key, FactRef::Text("x")), PlaneOut::Fact(k, _) if k == key),
                "{name}"
            );
        }
    }

    #[test]
    fn a_retired_want_beside_an_accept_is_a_fault() {
        for name in ["W_CAPABILITY", "W_AFFINITY"] {
            let key = p::RETIRED_VALUES
                .iter()
                .find(|(retired, _)| *retired == name)
                .map(|(_, number)| *number)
                .unwrap_or_else(|| panic!("{name} is on the plane retired list"));
            let accept = |r: &mut Reply| {
                r.put_pod_tail(
                    t::RENDEZVOUS,
                    &p::RendezvousRec {
                        exchange: 1,
                        flags: p::RV_ACCEPT,
                    },
                    b"offer",
                )
                .unwrap();
                r.put_fact_text(p::W_MEMBER, "m").unwrap();
            };
            let mut text = Reply::new();
            accept(&mut text);
            text.put_fact_text(key, "k").unwrap();
            assert_eq!(run(Call::Request, &text), Err(bad(g::FACT_TEXT)), "{name}");
            let mut number = Reply::new();
            accept(&mut number);
            number.put_fact(key, 1).unwrap();
            assert_eq!(run(Call::Request, &number), Err(bad(g::FACT)), "{name}");
        }
    }

    #[test]
    fn an_accepts_walk_never_stands_beside_an_attempt() {
        for call in [Call::Request, Call::Piece(p::FROM_CORE)] {
            for verdict in [p::ATT_OK, p::ATT_RETRY, p::ATT_HARD] {
                let mut r = Reply::new();
                r.put_pod_tail(
                    t::RENDEZVOUS,
                    &p::RendezvousRec {
                        exchange: 1,
                        flags: p::RV_ACCEPT,
                    },
                    b"offer",
                )
                .unwrap();
                r.put_fact_text(p::W_MEMBER, "m").unwrap();
                attempt(&mut r, verdict);
                assert_eq!(run(call, &r), Err(bad(t::ATTEMPT)), "{call:?} {verdict}");
            }
        }
        let mut upstream = Reply::new();
        upstream
            .put_pod_tail(
                t::RENDEZVOUS,
                &p::RendezvousRec {
                    exchange: 1,
                    flags: p::RV_ACCEPT,
                },
                b"offer",
            )
            .unwrap();
        upstream.put_fact_text(p::W_MEMBER, "m").unwrap();
        attempt(&mut upstream, p::ATT_RETRY);
        assert_eq!(
            run(Call::Piece(p::FROM_UPSTREAM), &upstream),
            Err(bad(g::FACT_TEXT))
        );
    }

    #[test]
    fn work_and_judge_answer_in_request_and_piece_only() {
        let mut r = Reply::new();
        work(&mut r, p::WORK_OPEN, t::WK_TARGET, "/poll?id=1");
        assert_eq!(
            run(Call::Request, &r).unwrap(),
            ["work 1 Some(\"/poll?id=1\") None"]
        );
        assert_eq!(run(Call::End, &r), Err(bad(t::WORK)));
        let mut r = Reply::new();
        work(&mut r, p::WORK_FIND, t::WK_TARGET, "/poll");
        assert_eq!(
            run(Call::Request, &r),
            Err(FaultReason::BadRecords(RecErr::Size))
        );
        let mut r = Reply::new();
        let judge = p::JudgeRec {
            check: 1,
            class: 0,
            flags: 0,
            _r: 0,
        };
        r.put_pod_tail(t::JUDGE, &judge, b"https://x").unwrap();
        assert!(run(Call::Piece(p::FROM_CORE), &r).is_ok());
        assert_eq!(run(Call::End, &r), Err(bad(t::JUDGE)));
    }

    #[test]
    fn credential_is_a_session_intent_with_two_operations() {
        use busbar_plugin_sdk::need::credential;
        for flags in [credential::MINT, credential::REVOKE] {
            let mut r = Reply::new();
            r.put_pod_tail(
                t::CREDENTIAL,
                &p::CredentialRec { check: 7, flags },
                b"argument",
            )
            .unwrap();
            assert!(run(Call::Request, &r).is_ok());
            assert!(run(Call::Piece(p::FROM_CORE), &r).is_ok());
            assert_eq!(run(Call::End, &r), Err(bad(t::CREDENTIAL)));
        }
        let mut r = Reply::new();
        r.put_pod_tail(
            t::CREDENTIAL,
            &p::CredentialRec { check: 7, flags: 0 },
            b"argument",
        )
        .unwrap();
        assert!(run(Call::Request, &r).is_err());
    }

    /// The member sets MEMBER_SET_HEALTH named, decoded from `call`'s answer `r`.
    fn set_health(call: Call, r: &Reply) -> Result<Vec<(u32, String)>, FaultReason> {
        let mut pools = Vec::new();
        decode_answer(
            call,
            true,
            Declaration::legacy(),
            Records::new(r.as_bytes()),
            &mut |o: PlaneOut<'_>| {
                if let PlaneOut::MemberSetHealth { check, set } = o {
                    pools.push((check, set.to_owned()));
                }
            },
        )?;
        Ok(pools)
    }

    #[test]
    fn pool_health_decodes_in_request_and_piece_answers_only() {
        let mut r = Reply::new();
        r.put_pod_tail(
            t::MEMBER_SET_HEALTH,
            &p::MemberSetRec { check: 4, _r: 0 },
            b"fast",
        )
        .unwrap();
        r.put_pod_tail(
            t::MEMBER_SET_HEALTH,
            &p::MemberSetRec { check: 5, _r: 0 },
            b"slow",
        )
        .unwrap();
        let want = vec![(4, "fast".to_owned()), (5, "slow".to_owned())];
        assert_eq!(set_health(Call::Request, &r), Ok(want.clone()));
        assert_eq!(set_health(Call::Piece(p::FROM_CORE), &r), Ok(want));
        assert_eq!(set_health(Call::End, &r), Err(bad(t::MEMBER_SET_HEALTH)));
        assert_eq!(
            set_health(Call::Upstream, &r),
            Err(bad(t::MEMBER_SET_HEALTH))
        );
        for name in [&b""[..], &[b'p'; 129][..], &[0xFF][..]] {
            let mut r = Reply::new();
            r.put_pod_tail(
                t::MEMBER_SET_HEALTH,
                &p::MemberSetRec { check: 6, _r: 0 },
                name,
            )
            .unwrap();
            assert!(
                set_health(Call::Request, &r).is_err(),
                "a pool name of {} bytes or not UTF-8 is the plane's fault",
                name.len()
            );
        }
        let mut r = Reply::new();
        r.put_pod_tail(
            t::MEMBER_SET_HEALTH,
            &p::MemberSetRec { check: 7, _r: 1 },
            b"fast",
        )
        .unwrap();
        assert!(
            set_health(Call::Request, &r).is_err(),
            "a reserved word that is not 0 is the plane's fault"
        );
    }

    #[test]
    fn emit_is_for_session_answers_and_the_tick() {
        let describe = PlaneDescribe::default();
        let declaration = Declaration::new(0, &describe.usage_classes).unwrap();
        let mut r = Reply::new();
        emit(&mut r);
        assert_eq!(run(Call::Request, &r).unwrap(), ["emit 7 line"]);
        assert!(run(Call::End, &r).is_ok());
        assert!(admin_answer(p::ADMIN_TICK, declaration, Records::new(r.as_bytes())).is_ok());
        assert_eq!(run(Call::Rewrite, &r), Err(bad(t::EMIT)));
        assert_eq!(run(Call::Render, &r), Err(bad(t::EMIT)));
        assert_eq!(
            admin_answer(p::ADMIN_CATALOG, declaration, Records::new(r.as_bytes())),
            Err(bad(t::EMIT))
        );
        let mut r = Reply::new();
        r.put_fact(p::F_PROBE_OK, 1).unwrap();
        assert_eq!(
            admin_answer(p::ADMIN_TICK, declaration, Records::new(r.as_bytes())),
            Err(bad(g::FACT))
        );
    }

    #[test]
    fn demux_refuses_every_combination_round_18_forbids() {
        let one = |slot: u64, flags: u32, tail: &[u8]| {
            let mut r = Reply::new();
            demux(&mut r, slot, flags, tail);
            run(Call::Demux, &r)
        };
        let size = Err(FaultReason::BadRecords(RecErr::Size));
        assert_eq!(one(3, p::DX_FINAL, b"").unwrap(), ["demux 3 8 0"]);
        assert!(one(0, p::DX_BROADCAST, b"k").is_ok());
        assert!(one(0, p::DX_OUTSTANDING, b"").is_ok());
        assert_eq!(one(3, p::DX_OUTSTANDING, b""), size);
        assert_eq!(one(3, p::DX_BROADCAST, b"k"), size);
        assert_eq!(one(0, p::DX_FINAL, b""), size);
        assert_eq!(one(3, 0, b"tail"), size);
        assert_eq!(one(0, p::DX_BROADCAST, b""), size);
        assert_eq!(one(0, p::DX_BROADCAST, &[b'k'; 129]), size);
        assert_eq!(one(0, p::DX_OUTSTANDING, &[b'x'; 4097]), size);
        assert_eq!(one(0, p::DX_OUTSTANDING | p::DX_BROADCAST, b"k"), size);
        let mut r = Reply::new();
        demux(&mut r, 1, 0, b"");
        demux(&mut r, 2, 0, b"");
        assert_eq!(run(Call::Demux, &r), Err(bad(t::DEMUX)));
    }

    #[test]
    fn a_channel_needs_demux_and_an_http_head() {
        let mut key = Reply::new();
        key.put_text(g::TEXT, "tools").unwrap();
        let chan = |carrier: u32| p::ChanRec {
            exchange: 1,
            carrier,
            flags: 0,
            framing: p::CH_FRAME_NDJSON,
        };
        let mut r = Reply::new();
        r.put_pod_tail(t::CHANNEL, &chan(p::CARRIER_STDIO), key.as_bytes())
            .unwrap();
        let recs = Records::new(r.as_bytes());
        assert_eq!(
            decode_answer(
                Call::Request,
                false,
                Declaration::legacy(),
                recs,
                &mut |_: PlaneOut<'_>| {}
            ),
            Err(FaultReason::UnknownTag(t::CHANNEL))
        );
        assert_eq!(run(Call::Request, &r).unwrap(), ["channel 5 tools"]);
        let mut r = Reply::new();
        r.put_pod_tail(t::CHANNEL, &chan(p::CARRIER_DEFAULT), key.as_bytes())
            .unwrap();
        assert_eq!(
            run(Call::Request, &r),
            Err(FaultReason::BadRecords(RecErr::Size))
        );
        key.put_text(g::H_METHOD, "GET").unwrap();
        key.put_text(g::H_PATH, "/sse").unwrap();
        let mut r = Reply::new();
        r.put_pod_tail(t::CHANNEL, &chan(p::CARRIER_DEFAULT), key.as_bytes())
            .unwrap();
        assert!(run(Call::Request, &r).is_ok());
    }

    #[test]
    fn a_default_carrier_channel_is_the_held_request_channel() {
        let chan = |carrier: u32| p::ChanRec {
            exchange: 1,
            carrier,
            flags: 0,
            framing: p::CH_FRAME_SSE,
        };
        let mut bare = Reply::new();
        bare.put_text(g::TEXT, "tools").unwrap();
        let mut r = Reply::new();
        r.put_pod_tail(t::CHANNEL, &chan(p::CARRIER_DEFAULT), bare.as_bytes())
            .unwrap();
        assert_eq!(
            run(Call::Request, &r),
            Err(FaultReason::BadRecords(RecErr::Size))
        );
        let mut headed = Reply::new();
        headed.put_text(g::TEXT, "tools").unwrap();
        headed.put_text(g::H_METHOD, "GET").unwrap();
        headed.put_text(g::H_PATH, "/sse").unwrap();
        let decoded = |carrier: u32| {
            let mut r = Reply::new();
            r.put_pod_tail(t::CHANNEL, &chan(carrier), headed.as_bytes())
                .unwrap();
            run(Call::Request, &r)
        };
        // Core's held-request channel, under core's own carrier number.
        assert_eq!(
            decoded(p::CARRIER_DEFAULT).unwrap(),
            [format!("channel {} tools", core_carrier::HTTP)]
        );
        // 1.6.0: the retired carrier numbers are refused from a plane, the old held-request one included.
        for retired in [
            core_carrier::HTTP,
            core_carrier::FRAMED_MESSAGES,
            core_carrier::FRAMED_DUPLEX,
        ] {
            assert!(decoded(retired).is_err(), "carrier {retired}");
        }
        let mut seen = Vec::new();
        let mut r = Reply::new();
        r.put_pod_tail(t::CHANNEL, &chan(p::CARRIER_DEFAULT), headed.as_bytes())
            .unwrap();
        let _ = decode_answer(
            Call::Request,
            true,
            Declaration::legacy(),
            Records::new(r.as_bytes()),
            &mut |out: PlaneOut<'_>| {
                if let PlaneOut::Channel { carrier, head, .. } = out {
                    seen.push((carrier, head.count()));
                }
            },
        );
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].0, core_carrier::HTTP);
        assert_eq!(seen[0].1, 2, "the head rides with the channel");
    }

    #[test]
    fn lk_chain_carries_after_and_never_lk_prefix() {
        let one = |flags: u32, key: &[u8]| {
            let mut r = Reply::new();
            r.put_pod_tail(t::LOOKUP, &p::LookupRec { flags, limit: 5 }, key)
                .unwrap();
            run(Call::Request, &r)
        };
        let size = Err(FaultReason::BadRecords(RecErr::Size));
        assert_eq!(
            one(p::LK_CHAIN, b"log\0\0\0\0\0\0\0\0").unwrap(),
            ["lookup 4 11"]
        );
        assert_eq!(one(p::LK_CHAIN, &[0; 8]), size);
        assert_eq!(
            one(p::LK_CHAIN | p::LK_PREFIX, b"log\0\0\0\0\0\0\0\0"),
            size
        );
    }

    #[test]
    fn lk_retain_marks_a_plain_store_and_never_a_chain_entry() {
        let one = |flags: u32| {
            let mut r = Reply::new();
            let rec = p::StoreRec {
                flags,
                key_len: 6,
                ttl_s: 0,
            };
            r.put_pod_tail(t::STORE, &rec, b"task/1done").unwrap();
            run(Call::Request, &r)
        };
        assert_eq!(one(p::LK_RETAIN).unwrap(), ["other"]);
        assert_eq!(one(p::LK_RETAIN | p::LK_CALLER).unwrap(), ["other"]);
        assert_eq!(
            one(p::LK_RETAIN | p::LK_CHAIN),
            Err(FaultReason::BadRecords(RecErr::Size))
        );
        assert_eq!(
            one(16),
            Err(FaultReason::BadRecords(RecErr::Size)),
            "no other bit"
        );
    }

    #[test]
    fn attempt_verdicts_stand_where_section_8_6_puts_them() {
        let mut r = Reply::new();
        attempt(&mut r, p::ATT_DECLINE);
        assert_eq!(run(Call::Upstream, &r).unwrap(), ["attempt 5"]);
        assert_eq!(run(Call::Piece(p::FROM_UPSTREAM), &r), Err(bad(t::ATTEMPT)));
        r.put_text(g::H_METHOD, "POST").unwrap();
        assert_eq!(run(Call::Upstream, &r), Err(bad(t::FORWARD)));
        let mut r = Reply::new();
        attempt(&mut r, p::ATT_RETRY);
        respond(&mut r, 500);
        assert_eq!(run(Call::Piece(p::FROM_UPSTREAM), &r), Err(bad(t::FORWARD)));
        let mut r = Reply::new();
        attempt(&mut r, p::ATT_RELAY);
        respond(&mut r, 401);
        assert!(run(Call::Piece(p::FROM_UPSTREAM), &r).is_ok());
        assert_eq!(run(Call::Upstream, &r), Err(bad(t::ATTEMPT)));
    }

    fn attempt_of(r: &mut Reply, verdict: u32, class: u32) {
        let rec = p::AttemptRec {
            verdict,
            class,
            retry_after_s: 0,
        };
        r.put_pod_tail(t::ATTEMPT, &rec, b"").unwrap();
    }

    /// Every item the sink saw under a declaration that names `want_keys` (D_WANT_KEY*), as labels.
    fn run_wanting(
        call: Call,
        want_keys: &[Box<str>],
        r: &Reply,
    ) -> Result<Vec<String>, FaultReason> {
        let mut seen = Vec::new();
        decode_answer(
            call,
            true,
            Declaration::legacy().with_wants(want_keys),
            Records::new(r.as_bytes()),
            &mut |o: PlaneOut<'_>| seen.push(label(&o)),
        )?;
        Ok(seen)
    }

    #[test]
    fn the_retry_elsewhere_and_member_down_classes_load_and_a_class_past_them_refuses() {
        for class in [p::FC_RETRY_ELSEWHERE, p::FC_MEMBER_DOWN] {
            let mut r = Reply::new();
            attempt_of(&mut r, p::ATT_RETRY, class);
            assert_eq!(
                run(Call::Piece(p::FROM_UPSTREAM), &r).unwrap(),
                ["attempt 2"],
                "class {class}"
            );
        }
        let mut r = Reply::new();
        attempt_of(&mut r, p::ATT_RETRY, p::FC_MEMBER_DOWN + 1);
        assert_eq!(
            run(Call::Piece(p::FROM_UPSTREAM), &r),
            Err(FaultReason::BadRecords(RecErr::Size))
        );
    }

    #[test]
    fn a_need_names_a_declared_capacity_and_rides_a_forward_or_a_walk_continuing_failure() {
        let keys: [Box<str>; 1] = [Box::from("window")];
        let forwarded = |need: &str| {
            let mut r = Reply::new();
            forward(&mut r);
            r.put_fact_text(p::W_NEEDS, need).unwrap();
            run_wanting(Call::Request, &keys, &r)
        };
        assert_eq!(
            forwarded("window=900").unwrap(),
            ["forward false", "want 0x107"]
        );
        let size = Err(FaultReason::BadRecords(RecErr::Size));
        for bad in [
            "other=900",
            "window=",
            "=900",
            "window=9x",
            "window=+9",
            "window=-9",
            "window=18446744073709551616",
            "window",
        ] {
            assert_eq!(forwarded(bad), size, "{bad}");
        }
        let mut r = Reply::new();
        forward(&mut r);
        r.put_fact(p::W_NEEDS, 900).unwrap();
        assert_eq!(
            run_wanting(Call::Request, &keys, &r),
            size,
            "a need is text"
        );

        let raised = |verdict: u32, class: u32| {
            let mut r = Reply::new();
            attempt_of(&mut r, verdict, class);
            r.put_fact_text(p::W_NEEDS, "window=4000").unwrap();
            run_wanting(Call::Piece(p::FROM_UPSTREAM), &keys, &r)
        };
        // An attempt answer that continues the walk may raise needs, whatever its class.
        for (verdict, class) in [
            (p::ATT_RETRY, p::FC_RETRY_ELSEWHERE),
            (p::ATT_RETRY, p::FC_CONTEXT_LENGTH),
            (p::ATT_RETRY, p::FC_SERVER),
            (p::ATT_HARD, p::FC_SERVER),
            (p::ATT_HARD, p::FC_MEMBER_DOWN),
        ] {
            assert_eq!(
                raised(verdict, class).unwrap(),
                [format!("attempt {verdict}"), "want 0x107".to_string()],
                "verdict {verdict} class {class}"
            );
        }
        // One that ends the walk raises nothing: a need beside it is misplaced.
        for (verdict, class) in [(p::ATT_OK, p::FC_NONE), (p::ATT_RELAY, p::FC_CLIENT)] {
            assert_eq!(
                raised(verdict, class),
                Err(bad(g::FACT_TEXT)),
                "verdict {verdict} class {class}"
            );
        }
        let mut r = Reply::new();
        r.put_fact_text(p::W_NEEDS, "window=4000").unwrap();
        assert_eq!(
            run_wanting(Call::Piece(p::FROM_UPSTREAM), &keys, &r),
            Err(bad(g::FACT_TEXT)),
            "a need with no failing ATTEMPT is misplaced"
        );
        let mut r = Reply::new();
        r.put_fact_text(p::W_NEEDS, "window=4000").unwrap();
        attempt_of(&mut r, p::ATT_RETRY, p::FC_RETRY_ELSEWHERE);
        assert!(
            run_wanting(Call::Piece(p::FROM_UPSTREAM), &keys, &r).is_ok(),
            "the need may come before its ATTEMPT"
        );
        let mut r = Reply::new();
        r.put_fact_text(p::W_NEEDS, "window=4000").unwrap();
        assert_eq!(
            run_wanting(Call::Piece(p::FROM_CORE), &keys, &r),
            Err(bad(g::FACT_TEXT))
        );
    }

    #[test]
    fn a_failure_text_is_scrubbed_and_only_failed_keeps_its_facts() {
        let scrub = Scrub::from_needles([b"s3cr3t-value".as_slice()]);
        let e = port_error(
            &scrub,
            true,
            7,
            "upstream said s3cr3t-value",
            (Some(30), Some(503)),
            None,
        );
        let PortError::Failed {
            text,
            retry_after_s,
            backend_status,
            ..
        } = e
        else {
            panic!("a FAILED answer is PortError::Failed");
        };
        assert!(!text.contains("s3cr3t-value"));
        assert_eq!((retry_after_s, backend_status), (Some(30), Some(503)));
        let e = port_error(&scrub, false, 4, "no", (None, None), None);
        assert!(matches!(e, PortError::Refused { code: 4, .. }));
    }

    #[test]
    fn selected_channel_requires_one_complete_channel_and_only_facts() {
        let channel = |out: &mut Reply| {
            let mut key = Reply::new();
            key.put_text(g::TEXT, "member").unwrap();
            out.put_pod_tail(
                t::CHANNEL,
                &p::ChanRec {
                    exchange: 7,
                    flags: 0,
                    carrier: p::CARRIER_STDIO,
                    framing: p::CH_FRAME_NDJSON,
                },
                key.as_bytes(),
            )
            .unwrap();
        };
        let mut valid = Reply::new();
        channel(&mut valid);
        assert!(run(Call::Channel, &valid).is_ok());
        assert!(run(Call::Upstream, &valid).is_err());
        assert!(run(Call::Channel, &Reply::new()).is_err());
        for extra in [
            t::CHANNEL,
            t::EX_MSG,
            g::METRIC,
            t::UP_BODY,
            t::ATTEMPT,
            t::STORE,
        ] {
            let mut answer = Reply::new();
            channel(&mut answer);
            if extra == t::CHANNEL {
                channel(&mut answer);
            } else {
                answer.put(extra, b"").unwrap();
            }
            let mut delivered = 0;
            assert!(decode_answer(
                Call::Channel,
                true,
                Declaration::legacy(),
                Records::new(answer.as_bytes()),
                &mut |_| delivered += 1
            )
            .is_err());
            assert_eq!(delivered, 0, "whole-answer validation precedes publication");
        }
        let mut malformed = Reply::new();
        malformed
            .put_pod_tail(
                t::CHANNEL,
                &p::ChanRec {
                    exchange: 7,
                    flags: 0,
                    carrier: p::CARRIER_STDIO,
                    framing: p::CH_FRAME_NDJSON,
                },
                b"member",
            )
            .unwrap();
        assert!(run(Call::Channel, &malformed).is_err());
    }

    #[test]
    fn the_admin_argument_is_copied_record_for_record() {
        let mut arg = Reply::new();
        arg.put_pod(g::TEXT, &U64Rec { value: 9 }).unwrap();
        arg.put_text(g::TEXT, "abc").unwrap();
        let mut req = Reply::new();
        copy_records(&mut req, arg.as_bytes()).unwrap();
        assert_eq!(req.as_bytes(), arg.as_bytes());
        let refused = copy_records(&mut Reply::new(), &[1, 0, 0]);
        assert!(matches!(
            refused,
            Err(PortError::Refused {
                code: R_INVALID,
                ..
            })
        ));
    }

    #[test]
    fn ex_msg_takes_a_flush_alone_and_a_paced_text_or_binary_frame_only() {
        let ex_msg = |flags: u32, tail: &[u8]| {
            let mut out = Reply::new();
            let m = p::ExMsg {
                exchange: 3,
                flags,
                stream: 1 << 32,
            };
            out.put_pod_tail(t::EX_MSG, &m, tail).unwrap();
            let rec = Records::new(out.as_bytes()).next().unwrap().unwrap();
            match item(&rec) {
                Ok(PlaneOut::ExMsg {
                    flags: read,
                    stream,
                    bytes,
                    ..
                }) => Ok((read, stream, bytes.len())),
                Ok(_) => panic!("an EX_MSG decodes as one"),
                Err(e) => Err(e),
            }
        };
        assert_eq!(ex_msg(p::MSG_FLUSH, b""), Ok((p::MSG_FLUSH, 1 << 32, 0)));
        assert!(
            ex_msg(p::MSG_FLUSH, b"x").is_err(),
            "a flush has no payload"
        );
        for with in [
            p::MSG_TEXT,
            p::MSG_BINARY,
            p::MSG_FIN,
            p::MSG_ASK,
            p::MSG_PACED,
        ] {
            assert!(
                ex_msg(p::MSG_FLUSH | with, b"").is_err(),
                "a flush is alone ({with:#x})"
            );
        }
        assert_eq!(
            ex_msg(p::MSG_BINARY | p::MSG_PACED, b"opus"),
            Ok((p::MSG_BINARY | p::MSG_PACED, 1 << 32, 4))
        );
        assert!(ex_msg(p::MSG_TEXT | p::MSG_PACED | p::MSG_FIN, b"{}").is_ok());
        assert!(
            ex_msg(p::MSG_PACED, b"x").is_err(),
            "a paced frame is text or binary"
        );
        assert!(
            ex_msg(p::MSG_TEXT | p::MSG_PACED | p::MSG_ASK, b"x").is_err(),
            "a paced frame is never an ask"
        );
        assert!(ex_msg(64, b"x").is_err(), "no other bit");
        // The older words decode as they did; an empty frame without MSG_FLUSH stays the empty frame it is (the
        // transport refuses it: EMPTY_REFUSED keeps its meaning).
        assert!(ex_msg(p::MSG_TEXT | p::MSG_ASK, b"call").is_ok());
        assert!(ex_msg(p::MSG_BINARY | p::MSG_FIN, b"x").is_ok());
        assert_eq!(ex_msg(p::MSG_BINARY, b""), Ok((p::MSG_BINARY, 1 << 32, 0)));
    }
}
#[cfg(test)]
#[path = "plane_fallback_tests.rs"]
mod fallback_tests;

#[cfg(test)]
#[path = "plane_answer_walk_tests.rs"]
mod answer_walk_tests;

#[cfg(test)]
#[path = "plane_select_bound_tests.rs"]
mod select_bound_tests;

/// The per-route describe items: the admission is required and judged by the contract's load rules and kept as
/// written; the retired route challenge is refused.
#[cfg(test)]
mod route_item_tests {
    use super::*;

    /// The retired route challenge item, by its number (1.6.0: refused, never read).
    const RETIRED_ROUTE_CHALLENGE: u16 = 0x019B;

    /// The route of these tests, as 1.6.0 states it: mask 0 and its caller class.
    fn chat_route(r: &mut Reply) {
        let rec = p::RouteRec {
            route: 1,
            methods: POST,
            flags: 0,
            auth: 0,
        };
        r.put_pod_tail(t::D_ROUTE, &rec, b"/v1/chat").unwrap();
        r.put_pod(
            t::D_ROUTE_CALLER,
            &p::RouteCallerRec {
                route: 1,
                class: p::CALLER_HOLDER,
            },
        )
        .unwrap();
    }

    fn admission(route: u32, scope: u32, money: u32, callers: u32, walk: &str) -> Vec<u8> {
        let mut body = Vec::new();
        for word in [route, scope, money, callers] {
            body.extend_from_slice(&word.to_le_bytes());
        }
        body.extend_from_slice(walk.as_bytes());
        body
    }

    fn challenge(route: u32, zero: u32, text: &str) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&route.to_le_bytes());
        body.extend_from_slice(&zero.to_le_bytes());
        body.extend_from_slice(text.as_bytes());
        body
    }

    fn describe(r: &Reply) -> Result<PlaneDescribe, DescribeInvalid> {
        decode_describe(Records::new(r.as_bytes()), p::ALL, 0)
    }

    #[test]
    fn a_routes_admission_is_kept_as_the_image_wrote_it() {
        let mut r = Reply::new();
        // The items may come before the route they name.
        r.put(t::D_ROUTE_ADMISSION, &admission(1, 2, 2, 1, "pool"))
            .unwrap();
        chat_route(&mut r);
        let d = describe(&r).unwrap();
        assert_eq!(
            d.route_admissions,
            [RouteAdmission {
                route: 1,
                scope: 2,
                money: 2,
                callers: 1,
                walk_kind: "pool".into(),
            }]
        );
        assert_eq!(d.routes[0].auth, route_who::PRINCIPAL);
    }

    /// The contract's rule: a route without its admission item is not declared, so it cannot be mounted.
    #[test]
    fn a_route_without_its_admission_refuses_the_image() {
        let bad = Err(DescribeInvalid("describe.route_admission"));
        let mut r = Reply::new();
        chat_route(&mut r);
        assert_eq!(describe(&r), bad);
        r.put(t::D_ROUTE_ADMISSION, &admission(1, 2, 2, 1, "pool"))
            .unwrap();
        let d = describe(&r).unwrap();
        assert_eq!(d.route_admissions.len(), 1);
    }

    /// The load rules are the contract's (`vocab::route1::check`), against this image's methods.
    #[test]
    fn an_admission_that_breaks_a_load_rule_refuses_the_image() {
        let bad = Err(DescribeInvalid("describe.route_admission"));
        for body in [
            // A field not stated (zero), and a word outside the vocabulary.
            admission(1, 0, 2, 1, ""),
            admission(1, 2, 3, 1, "pool"),
            admission(1, 2, 2, 9, "pool"),
            // "None" said together with a walk; a walk without its kind; a kind without the walk.
            admission(1, 1 | 2, 2, 1, "pool"),
            admission(1, 2, 2, 1, ""),
            admission(1, 1, 2, 1, "pool"),
            // Selected kinds the route does not name.
            admission(1, 4, 2, 1, ""),
        ] {
            let mut r = Reply::new();
            chat_route(&mut r);
            r.put(t::D_ROUTE_ADMISSION, &body).unwrap();
            assert_eq!(describe(&r), bad, "{body:?}");
        }
        // A walk needs the image's `upstream`.
        let mut r = Reply::new();
        chat_route(&mut r);
        r.put(t::D_ROUTE_ADMISSION, &admission(1, 2, 2, 1, "pool"))
            .unwrap();
        assert_eq!(
            decode_describe(Records::new(r.as_bytes()), p::ALL & !p::M_UPSTREAM, 0),
            bad
        );
        // Money on a route a public or anonymous caller may reach is refused: there is nobody to charge.
        for class in [p::CALLER_PUBLIC, p::CALLER_ANYONE] {
            let mut open = Reply::new();
            let rec = p::RouteRec {
                route: 1,
                methods: POST,
                flags: 0,
                auth: 0,
            };
            open.put_pod_tail(t::D_ROUTE, &rec, b"/open").unwrap();
            open.put_pod(t::D_ROUTE_CALLER, &p::RouteCallerRec { route: 1, class })
                .unwrap();
            open.put(t::D_ROUTE_ADMISSION, &admission(1, 1, 2, 1, ""))
                .unwrap();
            assert_eq!(describe(&open), bad, "class {class}");
        }
    }

    #[test]
    fn a_short_repeated_or_unrouted_admission_is_refused() {
        let bad = Err(DescribeInvalid("describe.route_admission"));
        let mut short = Reply::new();
        chat_route(&mut short);
        short.put(t::D_ROUTE_ADMISSION, &[0u8; 15]).unwrap();
        assert_eq!(describe(&short), bad);

        let mut twice = Reply::new();
        chat_route(&mut twice);
        twice
            .put(t::D_ROUTE_ADMISSION, &admission(1, 1, 1, 1, ""))
            .unwrap();
        twice
            .put(t::D_ROUTE_ADMISSION, &admission(1, 1, 1, 1, ""))
            .unwrap();
        assert_eq!(describe(&twice), bad);

        let mut unrouted = Reply::new();
        chat_route(&mut unrouted);
        unrouted
            .put(t::D_ROUTE_ADMISSION, &admission(9, 1, 1, 1, ""))
            .unwrap();
        assert_eq!(describe(&unrouted), bad);

        let mut not_text = Reply::new();
        chat_route(&mut not_text);
        let mut body = admission(1, 2, 1, 1, "");
        body.extend_from_slice(&[0xFF, 0xFE]);
        not_text.put(t::D_ROUTE_ADMISSION, &body).unwrap();
        assert_eq!(describe(&not_text), bad);
    }

    #[test]
    fn a_route_challenge_is_refused_as_retired() {
        let bad = Err(DescribeInvalid("describe.retired"));
        for body in [
            challenge(1, 0, "Bearer realm=\"{public_url}\""),
            challenge(1, 1, "Bearer"),
            challenge(1, 0, ""),
            challenge(9, 0, "Bearer"),
            vec![1, 0, 0, 0],
        ] {
            let mut r = Reply::new();
            chat_route(&mut r);
            r.put(t::D_ROUTE_ADMISSION, &admission(1, 2, 2, 1, "pool"))
                .unwrap();
            r.put(RETIRED_ROUTE_CHALLENGE, &body).unwrap();
            assert_eq!(describe(&r), bad, "{body:?}");
        }
    }

    #[test]
    fn role_binding_plane_scope_checked_kinds_are_kept_once_each_in_the_kind_grammar() {
        let routed = || {
            let mut r = Reply::new();
            chat_route(&mut r);
            r.put(t::D_ROUTE_ADMISSION, &admission(1, 2, 2, 1, "pool"))
                .unwrap();
            r
        };
        assert!(describe(&routed()).unwrap().checked_kinds.is_empty());
        let mut r = routed();
        r.put(t::D_CHECKED_KIND, b"example_tool").unwrap();
        assert_eq!(
            describe(&r).unwrap().checked_kinds,
            [Box::from("example_tool")]
        );

        let bad = Err(DescribeInvalid("describe.checked_kind"));
        r.put(t::D_CHECKED_KIND, b"example_tool").unwrap();
        assert_eq!(describe(&r), bad);
        for kind in [&b""[..], b"Tool", b"9tool", b"example-tool", &[0xFF, 0xFE]] {
            let mut r = routed();
            r.put(t::D_CHECKED_KIND, kind).unwrap();
            assert_eq!(describe(&r), bad, "{kind:?}");
        }
    }
}

#[cfg(test)]
mod caller_class_tests {
    use super::{caller_class, p};

    /// The plane is told the caller class of the request, never core's admission bits.
    #[test]
    fn plane_req_auth_is_the_caller_class() {
        assert_eq!(caller_class(0), 0);
        for holder in [1, 8, 1 | 8, 32] {
            assert_eq!(caller_class(holder), p::CALLER_HOLDER, "{holder}");
        }
        assert_eq!(caller_class(2), p::CALLER_ANYONE);
        // A public route reads no credential: its plane is told PUBLIC, not ANYONE.
        assert_eq!(caller_class(4), p::CALLER_PUBLIC);
        assert_eq!(caller_class(16), p::CALLER_SIGNED);
    }
}
