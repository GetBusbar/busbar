// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plane adapter: `PlanePort` over the plane kind's `Proxy` (IF §11.3, §8.6).
//!
//! Registry admission validates the plane describe under §8.6. Opening the instance decodes its describe
//! again to construct the adapter. Every answer is decoded straight into `PlaneOut` items for the sink. The adapter checks the whole answer
//! first and only then hands it over, so a sink never sees part of an answer that ends in a FAULT. It checks
//! framing, the pod and tail rules and where a record may stand (§8.6 placement: TRAILERS, EMIT, WORK, JUDGE, the
//! FORWARD rule, the DEMUX combinations). Session state (the once rule of a deferred FORWARD, the current target) is
//! K8's. A REFUSED or FAILED answer is a `PortError` whose text went through `scrub::fail_text` (I14, C-SCRUB-CUT).

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

pub mod protected_reply;

use crate::call::kinds::plane::{self as session_calls, Proxy};
use crate::call::{Envelope, Mono};
use busbar_contract::plane::metric_labels;
use busbar_plugin_abi::fail::fact::{FACT_BACKEND_STATUS, FACT_RETRY_AFTER_S};
use busbar_plugin_abi::fail::refused::R_INVALID;
use busbar_plugin_abi::fail::{failed, CallError, FaultReason};
use busbar_plugin_abi::host_side::answer::{
    top_level, Answer, DeferredAnswer, MetricObsIn, Refusal, Unwalked,
};
use busbar_plugin_abi::host_side::caller::{BoxFut, Caller};
use busbar_plugin_abi::host_side::driver::Driver;
use busbar_plugin_abi::host_side::needs::Needs;
use busbar_plugin_abi::host_side::out_bufs::{sync_out, BufQueues};
use busbar_plugin_abi::host_side::scrub::{fail_text, Scrub};
use busbar_plugin_abi::plane::{self as p, tag as t, PlaneReq, Target};
use busbar_plugin_abi::records::{
    commit, tag as g, FactRec, FactTextRec, Rec, RecDelRec, RecErr, RecPredRec, RecPutRec, Records,
    Reply, U32Rec, U64Rec, Writer,
};
use busbar_plugin_abi::types::{Bytes, Slice, Status, Str};
use busbar_plugin_abi::vocab::route1;
use busbar_ports::codec::fallback_wire::words::{
    tag as rt, FB_ATTEMPT_USAGE, FB_PREPARED_ESTIMATES,
};
use busbar_ports::codec::fallback_wire::{self as attempt_wire, SelectedResource};

use crate::instance::ErrorBook;
use busbar_ports::codec::fallback_usage::Declaration;
use busbar_ports::codec::plane::{decode_provider_schema, decode_run_usage};
use busbar_ports::plane::wants::{is_want, ACCEPT_NEEDS_MAX, STICKY_KEY_MAX};
use busbar_ports::plane::{
    core_carrier, route_who, route_who_of, HeadSpan, PlaneIn, PlaneOut, PlanePort, PlaneSession,
    RouteInfo, RouteMedia, TargetIn, UsageClass,
};
use busbar_ports::PluginCode;
use busbar_ports::{CallCx, FactRef, PortError};

/// `RouteRec.methods` bits. IF gap: the MIN-3 abi names no method bits; these are the kept encoding of
/// busbar-contract abi/transport/route.rs (`METHOD_GET` = 1, `METHOD_POST` = 1 << 2), which K8C's path claims
/// also read (§12.26).
const GET: u32 = 1;
const POST: u32 = 1 << 2;
const ROUTE_BITS: u32 =
    p::ROUTE_CATALOG | p::ROUTE_ADMIN | p::ROUTE_LINE | p::ROUTE_RECOVERY | p::ROUTE_UPGRADE;
const MSG_BITS: u32 = p::MSG_TEXT | p::MSG_BINARY | p::MSG_FIN;
const DX_BITS: u32 = p::DX_RESIGHT | p::DX_OUTSTANDING | p::DX_BROADCAST | p::DX_FINAL;

/// One route's stated admission (the contract's `D_ROUTE_ADMISSION`: a `RouteAdmissionRec` and the walk
/// kind as its text tail, empty when the scope has no walk), as the image wrote it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteAdmission {
    pub route: u32,
    pub scope: u32,
    pub money: u32,
    pub callers: u32,
    pub walk_kind: Box<str>,
}

/// One D_UNIT_SUM: a name the plane gives to the count of some of its own usage classes together.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitSumInfo {
    /// The declared name.
    pub name: Box<str>,
    /// The declared usage classes it adds, none twice.
    pub classes: Arc<[Box<str>]>,
}

/// The plane-only items of one image's describe answer (§8.6), validated at admission and decoded at open.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PlaneDescribe {
    /// The declared routes; each route's `auth` holds the core admission bits (`route_who`) derived from
    /// its D_ROUTE_CALLER class (`route_who_of`), never a plugin's mask.
    pub routes: Vec<RouteInfo>,
    /// D_PROVIDER_PROTOCOL*: the provider-entry protocol words this plane serves, opaque to core.
    pub protocols: Vec<Box<str>>,
    /// D_PROVIDER_SCHEMA as declared by the image that opened this port.
    pub provider_schema: Option<Box<str>>,
    /// The declared usage classes and attempt classes: shared lists, made once when the describe
    /// is decoded, so a session that freezes its declaration shares them and copies none.
    pub usage_classes: Arc<[UsageClass]>,
    pub attempt_classes: Arc<[Box<str>]>,
    /// INTERFACE-MOVE row 10: the declared usage classes that state UC_PRICE_OPTIONAL (they may stay unpriced
    /// and then cost nothing); every other declared class is price-required, judged once at config apply.
    pub price_optional: Vec<Box<str>>,
    pub tick_s: Option<u64>,
    /// D_ADMIN_OPENAPI: the OpenAPI fragment of the ROUTE_ADMIN routes, for K8's admin document merge (round 8).
    pub admin_openapi: Option<Box<str>>,
    /// D_ROUTE_ADMISSION, exactly one per route (plane 1.0: a route without it is not declared and
    /// the describe is refused). Each passed the contract's load rules (`vocab::route1::check`) against
    /// this image's methods; the kernel builds the route's record from it (`RouteRecord::from_wire`).
    pub route_admissions: Vec<RouteAdmission>,
    /// D_ROUTE_EMPTY_WALK*: Walk routes that serve with no configured member (D168).
    pub empty_walk_routes: Vec<u32>,
    /// D_SESSION_CEILING_S, at most once: the plane's stated session ceiling in whole seconds, from its
    /// protocol's specification or its own documented default. `None`: the plane states none (a
    /// describe written before the item), and the engine puts no ceiling of its own in its place.
    pub session_ceiling_s: Option<u64>,
    /// D_RETAIN_MAX, at most once: how many LK_RETAIN records core keeps for one instance of this plane,
    /// across every caller scope, the oldest-written out first. `None`: the plane states none (a describe
    /// written before the item), and an LK_RETAIN STORE fails.
    pub retain_max: Option<u64>,
    /// D_REQUIRES_SECTION*: the top-level config sections this plane requires a document to carry, in
    /// declared order, none twice. Empty: the plane requires none (a describe written
    /// before the item). Core refuses a document omitting one with the grammar's missing-field text.
    pub required_sections: Vec<Box<str>>,
    /// D_CHECKED_KIND, one per kind: the scope kinds the plane checks a caller's grant under that no
    /// route's admission states. Core declares them beside the route-stated kinds. Empty: the plane
    /// states none (a describe written before the item).
    pub checked_kinds: Vec<Box<str>>,
    /// 1.6 growth (E01): D_ROOT_TERM, the one root config key this plane owns. `None`: a describe
    /// written before the item.
    pub root_term: Option<Box<str>>,
    /// D_ADOPTS_ROOT*: (legacy dotted path, dotted path inside the plane's block), for migrate.
    pub adopts_roots: Vec<(Box<str>, Box<str>)>,
    /// D_ROUTE_CALLER*: (route, CALLER_*), exactly one per declared route.
    pub route_callers: Vec<(u32, u32)>,
    /// D_ROUTE_MEDIA*: (route, its media-session policy), at most one per declared route, in describe
    /// order. A route not here states no RENDEZVOUS on any unit (default closed).
    pub route_media: Vec<(u32, RouteMedia)>,
    /// D_WANT_KEY*: the capacity names W_NEEDS may state.
    pub want_keys: Vec<Box<str>>,
    /// D_FACT_KEY*: (key, FK_* flags, name).
    pub fact_keys: Vec<(u32, u32, Box<str>)>,
    /// D_REFUSAL_ENVELOPE*: the routes whose every refusal the plane renders.
    pub refusal_envelope_routes: Vec<u32>,
    /// D_PROJECT_KEY*: the projection keys PROJECT_FIELD may state.
    pub project_keys: Vec<Box<str>>,
    /// D_CONTENT_TYPE: the plane's content document name.
    pub content_type: Option<Box<str>>,
    /// D_OUTPUT_CONTENT_TYPE: the plane's output document name (OUTPUT-GATE); `None` = it cannot state
    /// its output, and no output gate may be attached where it serves.
    pub output_content_type: Option<Box<str>>,
    /// D_LEGACY_CLASS*: (legacy name, declared usage class), for migrate.
    pub legacy_classes: Vec<(Box<str>, Box<str>)>,
    /// D_GROUP_PATH*: RFC 6901 pointers to this plane's member groups (`*`-final), at most four.
    pub group_paths: Vec<Box<str>>,
    /// D_ROUTE_SPAN*: (route, entry-span name), at most one per declared route. Core builds one callsite
    /// per name at bind and reads no word of it. Empty: the plane states none (a describe written before
    /// the item), and its routes open core's `forward` span alone.
    pub route_spans: Vec<(u32, Box<str>)>,
    /// D_HEAD_SPAN*: the head-field rules of the entry-span choice, in describe order, at most 64.
    /// Empty: the plane states none, and its routes open their D_ROUTE_SPAN alone.
    pub head_spans: Vec<HeadSpan>,
    /// D_ROUTE_CHARGES*: (route, the money units it may charge), at most one per route, each on a
    /// declared route whose admission moves money and naming only declared usage classes
    /// (`vocab::route1::charges`). A route without one charges every declared class; one with no
    /// name is a counted unit (DESIGN-REFINE MONEY-DECLARED-UNITS).
    pub route_charges: Vec<(u32, Arc<[Box<str>]>)>,
    /// D_MOUNT, at most once: the path below core's `public_url` at which the instance is one protected
    /// resource ([`mount_ok`]). `None`: the plane states none (a describe written before the item).
    pub mount: Option<Box<str>>,
    /// D_ENDING, at most once: the plane answers core's end-with-reason (P_ENDING) and low-balance notice
    /// (P_LOW_BALANCE) on its live sessions. `false`: the plane states it not (a describe written before the item).
    pub ending: bool,
    /// D_METRIC_LABEL*: (slot, word), in describe order, each slot at most once
    /// (`busbar_contract::plane::metric_labels`): the words the plane owns on core's series. Empty: the
    /// plane states none (a describe written before the item).
    pub metric_labels: Vec<(Box<str>, Box<str>)>,
    /// D_UNIT_SUM*: the sums the plane declares over its own usage classes, in describe order, each name
    /// at most once (`unit_sum::read`). Empty: the plane declares none (a describe written before the
    /// item).
    pub unit_sums: Vec<UnitSumInfo>,
    /// D_HEAD_READ*: the client head field names the plane reads, in describe order (lowercase exact names, or
    /// a name ending in one `*` as a prefix; at most 64, none twice). Empty: the plane states none, and core
    /// lends it no client head field (fail closed).
    pub head_read: Vec<Box<str>>,
    /// D_REWRITE_KEY*: the top-level keys a hook's REWRITE may carry for this plane, in describe order (at most
    /// `plane::REWRITE_KEYS_MAX`, none twice, each `plane::rewrite_key_ok`). Empty: the plane states none, and core
    /// hands it no REWRITE (fail closed).
    pub rewrite_keys: Vec<Box<str>>,
    /// D_ROUTE_ISSUES*: the declared data routes (caller class CALLER_HOLDER) whose units issue a credential,
    /// each once. Empty: no route of the plane issues, and core refuses an issue on any of them.
    pub issue_routes: Vec<u32>,
    /// D_UPSTREAM_CARRIER*: the head fields the plane's upstream protocol carries a credential in, in describe
    /// order (lowercase exact names, at most 16, none twice). Core unions them into its declared carrier set.
    pub upstream_carriers: Vec<Box<str>>,
    /// D_HELD_PUSH, at most once: the plane's sessions state PUSH_TARGET and the held PUSH; core assembles held
    /// push for the instance only then. `false`: the plane states it not (a describe written before the item).
    pub held_push: bool,
    /// D_PROTOCOL_CALLER_CARRIER*: per protocol word (one of [`Self::protocols`]), the head fields a caller may present
    /// its own upstream credential on, in describe (preference) order: at most
    /// `plane::CALLER_CARRIERS_PER_PROTOCOL` per word and [`CALLER_CARRIERS_PER_DESCRIBE`] in all, no field twice for one
    /// word, header place only, no proof flag.
    /// Empty: no protocol of the plane can be a Caller source.
    pub caller_carriers: Vec<busbar_ports::plane::ProtocolCallerCarrier>,
}

/// D_MOUNT's grammar: `/` then one or more `/`-separated segments of RFC 3986 unreserved characters
/// (`[A-Za-z0-9._~-]`), none empty, `.` or `..` (so the resource `<public_url><mount>` is a path no
/// normalisation moves), no trailing `/`, at most 128 bytes.
fn mount_ok(mount: &str) -> bool {
    mount.len() <= 128
        && mount.strip_prefix('/').is_some_and(|path| {
            path.split('/').all(|segment| {
                !segment.is_empty()
                    && segment != "."
                    && segment != ".."
                    && segment
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b))
            })
        })
}

/// The spans core opens itself: a plane may not state either as a route's entry span.
const CORE_SPANS: [&str; 2] = ["forward", "forward_once"];

/// A 1.6 name: `[a-z]` then up to `max - 1` of `[a-z0-9]` and `extra`.
fn name_ok(w: &str, max: usize, extra: &[u8]) -> bool {
    let b = w.as_bytes();
    (1..=max).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || extra.contains(c))
}

/// One D_HEAD_SPAN rule, its nested records in order: HS_FIELD, HS_PREFIX?, HS_SPAN?, HS_ROUTE+. A
/// field name off `[a-z0-9-]{1,128}`, a prefix outside 1..=128 bytes, a span name off D_ROUTE_SPAN's
/// grammar or one of core's own spans, an `own` other than 0 or 1, a route named twice, no route
/// or a record out of that order is refused. Whether each route is declared is judged once the
/// describe is whole.
fn head_span(body: &[u8]) -> Result<HeadSpan, DescribeInvalid> {
    let bad = DescribeInvalid("describe.head_span");
    let parts = Records::new(body)
        .collect::<Result<Vec<Rec<'_>>, RecErr>>()
        .map_err(|_| bad)?;
    let mut at = 0;
    let mut next_if = |tag: u16| {
        let r = parts.get(at).filter(|r| r.tag == tag)?;
        at += 1;
        Some(r)
    };
    let field = next_if(t::HS_FIELD).ok_or(bad)?.text().map_err(|_| bad)?;
    let lower = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-';
    if !(1..=128).contains(&field.len()) || !field.bytes().all(lower) {
        return Err(bad);
    }
    let prefix = match next_if(t::HS_PREFIX) {
        Some(r) => {
            let prefix = r.text().map_err(|_| bad)?;
            if !(1..=128).contains(&prefix.len()) {
                return Err(bad);
            }
            Some(prefix.into())
        }
        None => None,
    };
    let span = match next_if(t::HS_SPAN) {
        Some(r) => {
            let name = r.text().map_err(|_| bad)?;
            if !name_ok(name, 32, b"_") || CORE_SPANS.contains(&name) {
                return Err(bad);
            }
            Some(name.into())
        }
        None => None,
    };
    let mut routes: Vec<(u32, bool)> = Vec::new();
    while let Some(r) = next_if(t::HS_ROUTE) {
        let on: p::HeadRouteRec = r.pod().map_err(|_| bad)?;
        if on.own > 1 || routes.iter().any(|(route, _)| *route == on.route) {
            return Err(bad);
        }
        routes.push((on.route, on.own == 1));
    }
    if routes.is_empty() || at != parts.len() {
        return Err(bad);
    }
    Ok(HeadSpan {
        field: field.into(),
        prefix,
        span,
        routes: routes.into(),
    })
}

/// A dotted config path (D_ADOPTS_ROOT): 1..=128 bytes of dot-separated `[a-z0-9_-]` segments.
fn dotted_ok(w: &str) -> bool {
    (1..=128).contains(&w.len())
        && w.split('.').all(|s| {
            !s.is_empty()
                && s.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"_-".contains(&c))
        })
}

/// The longest session ceiling the engine can enforce: whole seconds its nanosecond clock holds.
const SESSION_CEILING_MAX_S: u64 = u64::MAX / 1_000_000_000;

/// A describe the §8.6 rules refuse. The registry turns it into `Refusal { code: DescribeInvalid, field }`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DescribeInvalid(pub &'static str);

/// Whether a describe refusal names a word the plugin interface retired: a retired describe item
/// (`describe.retired`, on the plane's `RETIRED_TAGS`) or a retired fact bit (CN1, INTERFACE-MOVE row 1-I). The
/// registry's admission codes it as the retired-word refusal (BUSBAR-7115) besides refusing the image.
pub(crate) fn retired_describe(refused: DescribeInvalid) -> bool {
    matches!(
        refused.0,
        "describe.retired" | "describe.attempt_usage" | "describe.prepared_estimates"
    )
}

/// Decodes the plane describe items under the §8.6 describe rules. `methods`/`facts` are the image's D_METHODS
/// and D_FACTS. Generic items (tags below 0x0100) are the registry's and are skipped here. D_PROTOCOL_AUTH is
/// judged here (shape, declared word, one per word) and read by core from the describe's items.
pub fn decode_describe(
    describe: Records<'_>,
    methods: u64,
    facts: u64,
) -> Result<PlaneDescribe, DescribeInvalid> {
    // CN1 (designer ruling DELETE): attempt usage and prepared estimates are not served. A plane
    // that declares either fact is refused at load, and the refusal names the fact. INTERFACE-MOVE row 1-I:
    // both bits are retired values of the plane interface (`p::RETIRED_VALUES`), refused here for ever.
    if facts & FB_ATTEMPT_USAGE != 0 {
        return Err(DescribeInvalid("describe.attempt_usage"));
    }
    if facts & FB_PREPARED_ESTIMATES != 0 {
        return Err(DescribeInvalid("describe.prepared_estimates"));
    }
    let mut d = PlaneDescribe::default();
    // The two class lists grow here as the describe is read and become the describe's shared
    // lists once it is whole.
    let mut usage_classes: Vec<UsageClass> = Vec::new();
    // INTERFACE-MOVE row 1-I: D_ATTEMPT_CLASS is retired (a describe stating it is refused below), so no image
    // declares an attempt class.
    let attempt_classes: Vec<Box<str>> = Vec::new();
    let mut protocol_auth_words: Vec<&str> = Vec::new();
    let mut resource_routes: Vec<(u32, Vec<Box<str>>)> = Vec::new();
    // D_ROUTE_CHARGES bodies, judged once the routes, their admissions and the classes are known.
    let mut charges: Vec<&[u8]> = Vec::new();
    // D_UNIT_SUM bodies, judged once the classes are known.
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
                // 1.6.0: the route mask is retired. A route states its callers only as its class
                // (D_ROUTE_CALLER, required); core derives its own admission bits from that class after the
                // walk. A nonzero mask is refused, never read.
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
                    if !busbar_plugin_abi::resource_admission::valid_kind(k)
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
            t::D_USAGE_CLASS => {
                let bad = DescribeInvalid("describe.usage_class");
                if facts & (FB_ATTEMPT_USAGE | FB_PREPARED_ESTIMATES) != 0
                    && usage_classes.len() >= attempt_wire::MAX_CLASSES
                {
                    return Err(bad);
                }
                let (u, tail) = rec.pod_tail::<p::UsageClassRec>().map_err(|_| bad)?;
                let class = class_text(tail).map_err(|_| bad)?;
                let e = u.expected_units;
                if u.flags & !p::UC_PRICE_OPTIONAL != 0
                    || !(p::UNIT_COUNT..=p::UNIT_CHARACTERS).contains(&u.unit)
                    || p::RETIRED_VALUES.contains(&("UNIT_TOKENS", u.unit))
                    || !(e.is_nan() || (e.is_finite() && e >= 0.0))
                    || usage_classes.iter().any(|x| *x.class == *class)
                {
                    return Err(bad);
                }
                if u.flags & p::UC_PRICE_OPTIONAL != 0 {
                    d.price_optional.push(class.into());
                }
                usage_classes.push(UsageClass {
                    class: class.into(),
                    unit: u.unit,
                    expected_units: (!e.is_nan()).then_some(e),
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
                if !busbar_plugin_abi::resource_admission::valid_kind(kind)
                    || d.checked_kinds.iter().any(|k| k.as_ref() == kind)
                {
                    return Err(bad);
                }
                d.checked_kinds.push(kind.into());
            }
            // Plane 2.0: the positions core writes `public_url`, the caller's upstreams and (1.6 growth) its
            // route auth facts at (`chains::prepare_with_id`): an RFC 6901 pointer to a member, each at most once.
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
            // D_UPSTREAM_PATH is judged with every kind's describe (`upstream_paths::validate`, from
            // `chains::decode_described`, before this decoder runs): `*`-final, at most four, disjoint.
            t::D_UPSTREAM_PATH | t::D_PROVIDER_SCHEMA => {}
            // 1.6 growth (E01): the items below are decoded and held; their consumers read them from here.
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
                // A record attribute (FK_CORE_SERVED or FK_CORE_NAMED) is text core fills, never a
                // label the plane states: exactly one of the two, with FK_TEXT and without FK_LABEL,
                // and each source named by at most one key.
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
            t::D_UNIT_SUM => sums.push(rec.body),
            t::D_ROUTE_ISSUES => {
                let bad = DescribeInvalid("describe.route_issues");
                let fact = rec.pod::<U32Rec>().map_err(|_| bad)?;
                if fact._r != 0 || d.issue_routes.contains(&fact.value) {
                    return Err(bad);
                }
                d.issue_routes.push(fact.value);
            }
            t::D_PROTOCOL_CALLER_CARRIER => {
                // Bound at push: at most CALLER_CARRIERS_PER_DESCRIBE in all and CALLER_CARRIERS_PER_PROTOCOL per
                // word, no field twice for one word.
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
            t::D_UPSTREAM_CARRIER => {
                let bad = DescribeInvalid("describe.upstream_carrier");
                let name = rec.text().map_err(|_| bad)?;
                if !p::upstream_carrier_ok(name)
                    || d.upstream_carriers.len() == 16
                    || d.upstream_carriers.iter().any(|have| &**have == name)
                {
                    return Err(bad);
                }
                d.upstream_carriers.push(name.into());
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
            // D9: a retired number is a fault for ever, never read as what it once meant.
            tag if p::RETIRED_TAGS.contains(&tag) => {
                return Err(DescribeInvalid("describe.retired"));
            }
            tag if tag < 0x0100 => {}
            _ => return Err(DescribeInvalid("describe")),
        }
    }
    // 1.6.0: every caller class names a declared route and every route states exactly one class. The
    // route's core admission bits are derived from that class here (`route_who_of`), the one place, and
    // the class rules of an admin or recovery route are judged under it.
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
    // D_PROTOCOL_CALLER_CARRIER: each names one of this image's D_PROVIDER_PROTOCOL words, at most
    // CALLER_CARRIERS_PER_PROTOCOL per word, no field twice for one word.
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
    // D_PROTOCOL_AUTH: each names one of this image's D_PROVIDER_PROTOCOL words, at most once.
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
    // Plane 2.0 retired the fact bit that restated "some route selects": a route that names resource
    // kinds needs the image's `select_resources`, and its admission must say SCOPE_SELECTED (below).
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
    // D_LEGACY_CLASS maps a legacy name onto a class this plane declares, never onto one it does not.
    if !d
        .legacy_classes
        .iter()
        .all(|(_, class)| d.usage_classes.iter().any(|u| u.class == *class))
    {
        return Err(DescribeInvalid("describe.legacy_class"));
    }
    route_charges(&mut d, &charges)?;
    unit_sums(&mut d, &sums)?;
    d.attempt_classes = attempt_classes.into();
    Declaration::new(facts, &d.usage_classes, &d.attempt_classes)
        .map_err(|_| DescribeInvalid("describe.attempt_class"))?;
    if facts & (FB_ATTEMPT_USAGE | FB_PREPARED_ESTIMATES) != 0 && methods & p::M_UPSTREAM == 0 {
        return Err(DescribeInvalid("describe.attempt_upstream"));
    }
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
    // An issuing route is a declared data route whose callers are credential holders: only a holder can issue
    // as itself. Judged after the walk, so the items may stand in any order.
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

/// One D_ROUTE_MEDIA's policy, or `None` when the load rules refuse it: `accepts` 1..=1 (a wider range is
/// a later decision), no flag outside MS_REMOTE | MS_MIRROR_ONLY, and MS_REMOTE only with MS_MIRROR_ONLY
/// (the remote leg is the one that mirrors the accepted caller leg).
fn route_media_policy(accepts: u32, flags: u32) -> Option<RouteMedia> {
    let known = p::MS_REMOTE | p::MS_MIRROR_ONLY;
    let remote_mirrors = flags & p::MS_REMOTE == 0 || flags & p::MS_MIRROR_ONLY != 0;
    (accepts == 1 && flags & !known == 0 && remote_mirrors).then_some(RouteMedia { accepts, flags })
}

/// GENERIC-UNITS: each D_UNIT_SUM item names itself once and adds only classes this describe declares
/// (the contract's one function, `unit_sum::read`). Judged after the walk, so the items may stand in any
/// order.
fn unit_sums(d: &mut PlaneDescribe, bodies: &[&[u8]]) -> Result<(), DescribeInvalid> {
    use busbar_plugin_abi::unit_sum;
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

/// DESIGN-REFINE MONEY-DECLARED-UNITS: each D_ROUTE_CHARGES item names a declared route whose
/// admission moves money, at most once, and only classes this describe declares (the contract's one
/// function, `vocab::route1::charges`). Judged after the walk, so the items may stand in any order.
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

/// Plane 2.0: a route is one D_ROUTE and exactly one D_ROUTE_ADMISSION, every field stated, no default.
/// The load rules are the contract's one function (`vocab::route1::check`), judged here against the
/// image's own methods, so a route without its admission cannot be mounted because it was never
/// declared. The refusal's field is `describe.route_admission`; the route and the rule it broke are
/// logged once, here.
fn route_admission_rules(d: &PlaneDescribe, methods: u64) -> Result<(), DescribeInvalid> {
    for r in &d.routes {
        let stated = d.route_admissions.iter().find(|a| a.route == r.route);
        // The route as the plugin stated it: mask 0, its callers its class (every route has one by now).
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
        // The kinds of SCOPE_SELECTED are the route's D_ROUTE_RESOURCES: each states the other.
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

/// The RouteRec.flags rules of §8.6 (rounds 8, 10 and 13). The callers are judged by [`caller_rules`].
fn route_rules(r: &p::RouteRec) -> Result<(), DescribeInvalid> {
    if r.flags & !ROUTE_BITS != 0 || r.methods == 0 {
        return Err(DescribeInvalid("describe.route"));
    }
    let alone = |bit: u32| r.flags & bit == 0 || r.flags == bit;
    if !alone(p::ROUTE_LINE) || !alone(p::ROUTE_RECOVERY) || !alone(p::ROUTE_UPGRADE) {
        return Err(DescribeInvalid("describe.route.flags"));
    }
    if r.flags & p::ROUTE_LINE != 0 && r.methods != POST {
        return Err(DescribeInvalid("describe.route_line"));
    }
    if r.flags & p::ROUTE_RECOVERY != 0 && r.methods != GET {
        return Err(DescribeInvalid("describe.route_recovery"));
    }
    if r.flags & p::ROUTE_UPGRADE != 0 && r.methods != GET {
        return Err(DescribeInvalid("describe.route_upgrade"));
    }
    if r.flags & p::ROUTE_ADMIN != 0 && r.flags & p::ROUTE_CATALOG != 0 {
        return Err(DescribeInvalid("describe.route_admin"));
    }
    Ok(())
}

/// The caller-class rules of a route (1.6.0, in place of the retired mask rules): a ROUTE_RECOVERY route
/// and a ROUTE_ADMIN route are CALLER_HOLDER only (a verified principal; an operator on an admin route).
fn caller_rules(flags: u32, class: u32) -> Result<(), DescribeInvalid> {
    if flags & p::ROUTE_RECOVERY != 0 && class != p::CALLER_HOLDER {
        return Err(DescribeInvalid("describe.route_recovery"));
    }
    if flags & p::ROUTE_ADMIN != 0 && class != p::CALLER_HOLDER {
        return Err(DescribeInvalid("describe.route_admin"));
    }
    Ok(())
}

/// One D_PROTOCOL_AUTH body: nested TEXT protocol word (`[A-Za-z0-9._-]{1,128}`), TEXT style word
/// (`[a-z0-9][a-z0-9-]{0,63}`), TEXT settings (one JSON object, at most 4096 bytes), nothing else. Core binds
/// `{style, settings}` opaque and reads neither; whether the word is declared is judged once the describe is
/// whole. Returns the word.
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

/// The most D_PROTOCOL_CALLER_CARRIER items one describe may state, all words together (designer 2A-sec-B TC7):
/// sixteen protocol words of `plane::CALLER_CARRIERS_PER_PROTOCOL` each. Judged at each item's push.
pub const CALLER_CARRIERS_PER_DESCRIBE: usize = 64;

/// One D_PROTOCOL_CALLER_CARRIER: Pod `auth::CarrierRec`, then nested TEXT protocol word (`[A-Za-z0-9._-]{1,128}`) and
/// the auth kind's carrier grammar ([`super::auth::decode_carrier`], the one function), a head field with no proof
/// flag, on `authorization` the `Bearer` scheme stated and on any other field none
/// ([`busbar_ports::plane::caller_carrier_readable`], the rule assembly reads). The per-word bound is judged at the item's push; whether the
/// word is declared, once the describe is whole (a D_PROVIDER_PROTOCOL may follow).
fn caller_carrier(
    rec: Rec<'_>,
) -> Result<busbar_ports::plane::ProtocolCallerCarrier, DescribeInvalid> {
    let bad = DescribeInvalid("describe.protocol_caller_carrier");
    let (head, tail) = rec
        .pod_tail::<busbar_plugin_abi::auth::CarrierRec>()
        .map_err(|_| bad)?;
    let mut parts = Records::new(tail);
    let word = match parts.next() {
        Some(Ok(r)) if r.tag == g::TEXT => r.text().map_err(|_| bad)?,
        _ => return Err(bad),
    };
    let carrier = super::auth::decode_carrier(&head, &mut parts).map_err(|_| bad)?;
    // The one carrier rule (designer 2A-sec-B TC3), the one assembly reads: a head field, no proof flag; on
    // `authorization` the `Bearer` scheme stated, on any other field none.
    if !word_ok(word, 128) || !busbar_ports::plane::caller_carrier_readable(&carrier) {
        return Err(bad);
    }
    Ok(busbar_ports::plane::ProtocolCallerCarrier {
        protocol: word.into(),
        carrier,
    })
}

/// Which call answered. It decides what the answer may hold (§8.6). `Piece` carries `from`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Call {
    Request,
    Upstream,
    Channel,
    Piece(u32),
    End,
    Rewrite,
    Render,
    Probe,
    Demux,
    /// admin(ADMIN_TICK): PUSH* and EMIT* only.
    Tick,
}

/// What one answer held so far, for the rules that look across records.
#[derive(Default)]
struct Seen {
    forward: bool,
    /// A RENDEZVOUS RV_ACCEPT stood in a `request` or `piece(FROM_CORE)` answer: the W_* wants of the walk the
    /// session will forward after its answer may follow it (MEDIA-ANSWER-FIRST, INTERFACE-MOVE row 25).
    accepted: bool,
    /// More than one RV_ACCEPT stood in this answer: wants beside them state no one walk.
    accepted_twice: bool,
    /// A want followed the accept: the walk is stated, and no accept may follow it.
    accept_stated: bool,
    /// The W_* keys stated beside the accept, one bit each (`key & 0x1F`; W_NEEDS repeats): each once.
    accept_keys: u32,
    /// The W_NEEDS stated beside the accept: at most [`ACCEPT_NEEDS_MAX`].
    accept_needs: usize,
    expect: bool,
    intent: bool,
    client: bool,
    /// ATTEMPT with RETRY, HARD or DECLINE: no to-client record and (DECLINE) no upstream record.
    no_client: bool,
    decline: bool,
    up: bool,
    /// The upstream head records may follow (UP_NEW in this answer, or `upstream`/`probe`).
    head: bool,
    trailers: bool,
    /// Render grammar: 0 = before RESPOND, 1 = head, 2 = after BODY, 3 = trailers, 4 = after END.
    render: u8,
    demux: bool,
    resource_echo: bool,
    /// UP_OPEN was stated (at most once, in the `upstream` answer).
    open_body: bool,
    attempt_end: bool,
    /// OUTPUT stated (once per answer, with its client records or the to-client END).
    output: bool,
    /// OUTPUT_UNREAD stated (once per answer, with its client records).
    unread: bool,
    /// USAGE_UNREAD stated (once per answer, INTERFACE-MOVE row 11).
    usage_unread: bool,
    /// RUN_USAGE stated (once per answer, INTERFACE-MOVE row 2).
    run_usage: bool,
    selected: bool,
    prepared: bool,
    channel: bool,
    /// The record before this one opened an upstream exchange (UP_CARRIER, UP_NEW) on CARRIER_DEFAULT: the one
    /// place its T_PROTOCOL may stand.
    protocol_slot: bool,
    /// The record before this one was an H_PATH of the origin-relative form (`plane::origin_path_ok`): the one
    /// place its UP_ORIGIN_PATH may stand (plane revision 2, the UP_ORIGIN_PATH ruling).
    origin_slot: bool,
    /// W_PROVIDER was stated after the FORWARD (at most once, plane revision 3).
    provider: bool,
    /// The answering image was built below W_PROVIDER's revision (its declaration's `Additions::revision`):
    /// it cannot state the want (row 24 C), so one stated is a plane fault.
    provider_unknown: bool,
    /// A W_NEEDS with no FORWARD before it: the raised need of a `piece(FROM_UPSTREAM)` answer.
    raised: bool,
    /// An ATTEMPT whose verdict continues the walk (ATT_RETRY or ATT_HARD, any class): the failure a raised
    /// need may ride.
    continues_walk: bool,
    /// A document stated: a CONVERSATION or a CONTENT, ONE per answer in total.
    document: bool,
    /// The PROJECT_FIELD keys stated, one bit per declared key (its index in D_PROJECT_KEY*), each once.
    fields: u64,
    /// The projection fact ids stated (PJ_MEMBER..=PJ_TEXT_COMPLETE), one bit each, each once.
    projected: u32,
    /// DATA-PUSH-HELD-TARGET: a held PUSH was stated (at most one per answer).
    held_push: bool,
    /// The WORK_OPENs stated: the session's FORWARD may carry ONE (ruling XD-REC259 (a), c1).
    work_opens: u8,
}

/// The most D_PROJECT_KEY items a plane declares (judged at describe, so at check): the PROJECT_FIELD
/// keys of one answer are one bit each in [`Seen::fields`], and their values total at most this many
/// times [`MAX_PROJECT_VALUE`].
const MAX_PROJECT_KEYS: usize = 64;
const _: () = assert!(MAX_PROJECT_KEYS <= u64::BITS as usize);

/// The projection fact ids a `request` answer states at most once each.
const PROJECTION_FACTS: core::ops::RangeInclusive<u32> =
    busbar_plugin_abi::fail::fact::PJ_MEMBER..=busbar_plugin_abi::fail::fact::PJ_TEXT_COMPLETE;
const _: () = assert!(
    busbar_plugin_abi::fail::fact::PJ_TEXT_COMPLETE - busbar_plugin_abi::fail::fact::PJ_MEMBER < 32
);

/// The host's caps on what one answer projects: ONE document in total (a CONVERSATION or a CONTENT, never
/// both, each at most once; a CONVERSATION's size is held only by the whole-answer limit, the request body
/// limit: a whole conversation may pass 4 MiB), a CONTENT of at most 4 MiB, each projection fact id at most
/// once (the PROJECT_FIELD keys are held once each by [`project_field`]). Past one it is a plane fault
/// ([`over_cap`]). The projection facts are `request` answer vocabulary (RQ_PROJECT); the documents only
/// stand there (placement).
fn projection_caps(
    call: Call,
    declaration: Declaration<'_>,
    s: &mut Seen,
    rec: &Rec<'_>,
) -> Result<(), FaultReason> {
    let (part, over, again) = match rec.tag {
        g::CONVERSATION => (
            "conversation",
            false,
            core::mem::replace(&mut s.document, true),
        ),
        t::CONTENT => (
            "content",
            rec.body.len() > MAX_CONTENT,
            core::mem::replace(&mut s.document, true),
        ),
        g::FACT | g::FACT_TEXT => {
            let key = fact_key(rec).map_err(fault)?;
            if call != Call::Request || !PROJECTION_FACTS.contains(&key) {
                return Ok(());
            }
            let bit = 1u32 << (key - PROJECTION_FACTS.start());
            let again = s.projected & bit != 0;
            s.projected |= bit;
            ("facts", false, again)
        }
        _ => return Ok(()),
    };
    if !over && !again {
        return Ok(());
    }
    Err(over_cap(declaration, part, rec, over))
}

/// A record past a projection cap: counted once on `busbar_hook_project_over_cap_total{part}` (the first walk
/// of an answer meets it and ends there), and a WARN naming the plane instance, the record tag and its size,
/// never a byte of it, rate-limited per instance with a counted repeat ([`over_cap_warns`]). The answer is a
/// plane fault, handed to nobody; its bytes stay in the plugin's answer buffer, wiped at its release.
#[cold]
#[inline(never)]
fn over_cap(
    declaration: Declaration<'_>,
    part: &'static str,
    rec: &Rec<'_>,
    over: bool,
) -> FaultReason {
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
    if over {
        FaultReason::BadRecords(RecErr::Size)
    } else {
        misplaced(rec.tag)
    }
}

/// Whether the `count`th projection-cap refusal of an instance writes its WARN: the 1st, 2nd, 4th, 8th...,
/// each stating the count, so a plane that faults on every request writes a line per doubling, not per request.
const fn over_cap_warns(count: u64) -> bool {
    count.is_power_of_two()
}

/// A misplaced record: FAULT BadRecords naming the tag.
fn misplaced(tag: u16) -> FaultReason {
    FaultReason::BadRecords(RecErr::Unknown(tag))
}

/// A malformed record: an unknown tag is FAULT UnknownTag, anything else FAULT BadRecords.
fn fault(e: RecErr) -> FaultReason {
    match e {
        RecErr::Unknown(tag) => FaultReason::UnknownTag(tag),
        e => FaultReason::BadRecords(e),
    }
}

/// Decodes one OK answer of `call` into the sink. `demux` = the image declared `demux` (a CHANNEL is otherwise
/// FAULT UnknownTag). The answer is checked whole before the first item reaches the sink.
pub fn decode_answer(
    call: Call,
    demux: bool,
    declaration: Declaration<'_>,
    selected: Option<SelectedResource<'_>>,
    exchange: Option<u32>,
    recs: Records<'_>,
    sink: &mut dyn FnMut(PlaneOut<'_>),
) -> Result<(), FaultReason> {
    decode_recording(
        call,
        demux,
        declaration,
        selected,
        exchange,
        recs,
        sink,
        &mut |_| {},
    )
}

/// One item of an answer's walk, in answer order: one for the sink, or a METRIC observation for the recorder.
enum Held<'o> {
    Out(PlaneOut<'o>),
    Metric(MetricObsIn<'o>),
}

/// The items an answer may hold back on the stack while its one walk judges it (PERF-ANSWER-ONE-WALK). A longer
/// answer is judged by the same walk, then decoded again into the sink (two walks, never three).
const HELD: usize = 32;

/// The answer judged whole in ONE walk of its records, its items held back on the stack, borrowing the answer;
/// only a whole answer's items reach the sink and its METRICs the recorder, in answer order (whole or nothing).
/// An answer of more than [`HELD`] items is decoded again once it passed.
#[allow(clippy::too_many_arguments)]
fn decode_recording(
    call: Call,
    demux: bool,
    declaration: Declaration<'_>,
    selected: Option<SelectedResource<'_>>,
    exchange: Option<u32>,
    recs: Records<'_>,
    sink: &mut dyn FnMut(PlaneOut<'_>),
    record: &mut dyn FnMut(MetricObsIn<'_>),
) -> Result<(), FaultReason> {
    let mut held: [Option<Held<'_>>; HELD] = [const { None }; HELD];
    let mut items = 0usize;
    tally_walk();
    walk(call, demux, declaration, exchange, recs, &mut |item| {
        if let Some(slot) = held.get_mut(items) {
            *slot = Some(item);
        }
        items += 1;
    })?;
    if call == Call::Upstream
        && declaration.facts() & (FB_ATTEMPT_USAGE | FB_PREPARED_ESTIMATES) != 0
    {
        tally_walk();
        declaration
            .validate_preparation(selected, recs)
            .map_err(fault)?;
    }
    let mut hand = |item: Held<'_>| match item {
        Held::Out(out) => sink(out),
        Held::Metric(observation) => record(observation),
    };
    if items <= HELD {
        held.iter_mut().filter_map(Option::take).for_each(&mut hand);
        return Ok(());
    }
    tally_walk();
    walk(call, demux, declaration, exchange, recs, &mut hand)
}

/// The plane answers refused because they stated a word the plugin interface retired (BUSBAR-7115
/// `plane-retired-word`, INTERFACE-MOVE "Coded refusals") or opened work without a valid run lifetime (BUSBAR-7116),
/// process-wide. Counted on the refusal path only; exported as `busbar_plane_retired_word_refusals_total`.
static RETIRED_WORD_REFUSALS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// How many plane answers this process refused for a retired interface word or an invalid run lifetime
/// (BUSBAR-7115 / 7116): the value [`note_retired_word`] exports on `busbar_plane_retired_word_refusals_total`.
pub fn retired_word_refusals() -> u64 {
    RETIRED_WORD_REFUSALS.load(core::sync::atomic::Ordering::Relaxed)
}

/// One plane instance's count of coded refusals (BUSBAR-7115 / 7116): the rate limit of that instance's lines, so
/// one noisy plane never hides another instance's first refusal. Diagnostics only, never a decision.
#[derive(Debug, Default)]
pub struct RetiredRefusals(core::sync::atomic::AtomicU64);

impl RetiredRefusals {
    pub const fn new() -> Self {
        Self(core::sync::atomic::AtomicU64::new(0))
    }

    /// Counts one refusal of this instance; `true` = its line is written: the instance's first refusal, then
    /// each power of two of its count.
    pub fn count(&self) -> bool {
        let count = self.0.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1;
        count.is_power_of_two()
    }

    /// The refusals this instance counted.
    pub fn total(&self) -> u64 {
        self.0.load(core::sync::atomic::Ordering::Relaxed)
    }
}

/// A retired interface word one refused answer stated: a retired record number, or a retired usage source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetiredWord {
    Tag(u16),
    UsageSource(u32),
}

/// The first retired word `recs` states at its top level, if any: a record number on the plane kind's retired
/// list, or a USAGE / EXPECT stating a usage source the move retired (2 estimated, 3 floor).
pub fn retired_word(recs: Records<'_>) -> Option<RetiredWord> {
    recs.filter_map(Result::ok).find_map(|rec| {
        if p::RETIRED_TAGS.contains(&rec.tag) {
            return Some(RetiredWord::Tag(rec.tag));
        }
        if rec.tag != t::USAGE && rec.tag != t::EXPECT {
            return None;
        }
        let source = rec.pod_tail::<p::UsageRec>().ok()?.0.source;
        p::RETIRED_VALUES
            .iter()
            .any(|&(name, value)| name.starts_with("SRC_") && value == source)
            .then_some(RetiredWord::UsageSource(source))
    })
}

/// The coded refusal of a plane answer that stated a retired word: the plane sees only the generic plane fault
/// its answer already is; the operator log gets BUSBAR-7115 (instance and word, never the answer's bytes),
/// rate-limited per instance (`refusals`, [`RetiredRefusals::count`]): each instance's first refusal, then each
/// power of two of its count, with the count. The same coded refusal for a WORK_OPEN whose run lifetime is missing,
/// 0 or past 30 days (BUSBAR-7116 `plane-run-lifetime-invalid`), counted with the retired words. Every refusal
/// moves the process count, exported as `busbar_plane_retired_word_refusals_total`. The codes are the catalogue's
/// (`busbar_contract::diagnostic`), never spelled here.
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

/// What judging a plane answer refused: `Envelope` is the generic answer check (`Answer::parse`), which is charged
/// to the instance (quarantine, `plugin_fault`) as the call layer charges it; `Decode` is the plane decode's own
/// refusal, handed back as the call's FAULT.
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

/// The one walk of an unwalked OK plane answer into the sink: `Unwalked::walk` hands the records to the decode
/// and, on any refusal, the envelope's own judgement of the whole answer outranks the decode's, so the answer is
/// refused exactly as the envelope-then-decode order refused it.
#[allow(clippy::too_many_arguments)]
fn one_walk(
    who: &str,
    refusals: &RetiredRefusals,
    call: Call,
    answer: Unwalked<'_>,
    demux: bool,
    declaration: Declaration<'_>,
    selected: Option<SelectedResource<'_>>,
    exchange: Option<u32>,
    sink: &mut dyn FnMut(PlaneOut<'_>),
    record: &mut dyn FnMut(MetricObsIn<'_>),
) -> Result<(), Judged> {
    answer
        .walk(|recs| {
            decode_recording(
                call,
                demux,
                declaration,
                selected,
                exchange,
                recs,
                sink,
                record,
            )
            .inspect_err(|_| note_retired_word(who, refusals, recs))
        })
        .map_err(Judged::from)
}

/// The host's whole judgement of one plane answer, as the plane shim (`Envelope::Deferred`) and
/// `PlaneAdapter::finish_deferred` make it: the status (and a REFUSED/FAILED answer whole), then, for an OK answer,
/// the one walk into `sink`. A REFUSED or FAILED answer that passed the envelope is `Ok` here (its `PortError` is
/// the adapter's).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn judge(
    status: Status,
    bytes: &[u8],
    opener: bool,
    call: Call,
    declaration: Declaration<'_>,
    exchange: Option<u32>,
    sink: &mut dyn FnMut(PlaneOut<'_>),
) -> Result<(), Judged> {
    judge_recorded(
        status,
        bytes,
        opener,
        call,
        declaration,
        exchange,
        sink,
        &mut |_| {},
    )
}

/// `judge`, with the metric recorder's hook: what `PlaneAdapter::finish_deferred` hands `InstanceMetrics`.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn judge_recorded(
    status: Status,
    bytes: &[u8],
    opener: bool,
    call: Call,
    declaration: Declaration<'_>,
    exchange: Option<u32>,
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
            decode_recording(
                call,
                false,
                declaration,
                None,
                exchange,
                answer.records(),
                sink,
                record,
            )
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
                None,
                exchange,
                sink,
                record,
            )
        }
    }
}

/// One walk of `recs`: every record is judged (the envelope's per-record rule, `top_level`, first) as it is read
/// and handed to `sink` only once judged; the rules across records are judged after the last. A refusal ends it.
fn walk<'o>(
    call: Call,
    demux: bool,
    declaration: Declaration<'o>,
    exchange: Option<u32>,
    recs: Records<'o>,
    sink: &mut dyn FnMut(Held<'o>),
) -> Result<(), FaultReason> {
    let mut s = Seen {
        head: matches!(call, Call::Upstream | Call::Probe),
        // Read once per answer from the image's Additions: placement judges W_PROVIDER by it.
        provider_unknown: declaration.additions().revision() < p::W_PROVIDER_SINCE,
        ..Seen::default()
    };
    for rec in recs {
        let rec = rec.map_err(fault)?;
        top_level(rec.tag)?;
        // An ADDED plane tag the answering image's revision does not know (its `Admitted::additions`, on the
        // declaration) is one it cannot state: FAULT UnknownTag, as a tag the kind never declared (row 24 C).
        if p::tag::ADDED_LIST.contains(&rec.tag) && !declaration.additions().knows(rec.tag) {
            return Err(FaultReason::UnknownTag(rec.tag));
        }
        if rec.tag == g::METRIC && call != Call::Channel {
            let observation = busbar_plugin_abi::host_side::answer::decode_metric(rec.body)
                .map_err(FaultReason::BadRecords)?;
            sink(Held::Metric(observation));
            continue;
        }
        if rec.tag == t::CHANNEL && !demux {
            return Err(FaultReason::UnknownTag(t::CHANNEL));
        }
        let feature = match rec.tag {
            rt::SELECTED_RESOURCE => FB_ATTEMPT_USAGE | FB_PREPARED_ESTIMATES,
            rt::PREPARED_ESTIMATES => FB_PREPARED_ESTIMATES,
            rt::ATTEMPT_USAGE | rt::ATTEMPT_USAGE_END => FB_ATTEMPT_USAGE,
            _ => 0,
        };
        if feature != 0 && declaration.facts() & feature == 0 {
            return Err(misplaced(rec.tag));
        }
        if matches!(rec.tag, rt::ATTEMPT_USAGE | rt::ATTEMPT_USAGE_END)
            && matches!(call, Call::Piece(_))
            && exchange != Some(0)
        {
            return Err(misplaced(rec.tag));
        }
        place(call, &mut s, &rec)?;
        projection_caps(call, declaration, &mut s, &rec)?;
        let out = match rec.tag {
            t::PROJECT_FIELD => project_field(&rec, declaration, &mut s)?,
            t::CONTENT => content(&rec, declaration).map_err(fault)?,
            t::OUTPUT => output(&rec, declaration).map_err(fault)?,
            t::OUTPUT_UNREAD => output_unread(&rec, declaration).map_err(fault)?,
            g::FACT | g::FACT_TEXT if fact_key(&rec).map_err(fault)? == p::W_NEEDS => {
                need(&rec, declaration).map_err(fault)?
            }
            _ => item(&rec).map_err(fault)?,
        };
        if call == Call::Channel
            && matches!(&out, PlaneOut::Channel { carrier, .. } if *carrier != p::CARRIER_STDIO)
        {
            return Err(misplaced(rec.tag));
        }
        if let PlaneOut::AttemptUsage(usage) = &out {
            if !declaration.is_attempt_class(usage.class) {
                return Err(misplaced(rec.tag));
            }
        }
        sink(Held::Out(out));
    }
    // A raised need rides only an attempt answer that continues the walk: another member may serve the request.
    if s.raised && !s.continues_walk {
        return Err(misplaced(g::FACT_TEXT));
    }
    // The session's one FORWARD (a `request` or `piece(FROM_CORE)` answer) may carry ONE WORK_OPEN, held with the
    // writes and made at the one admission on that walk (ruling XD-REC259 (a), c1); a second is an intent beside
    // it. One after the response is the kernel's to refuse (it alone knows the response began).
    let opens_beside = s.work_opens > 1;
    let late = s.forward && (s.intent || s.client || opens_beside);
    if late
        || (s.expect && !s.forward)
        || (s.no_client && s.client)
        || (s.decline && (s.up || s.selected || s.prepared))
    {
        return Err(misplaced(t::FORWARD));
    }
    if s.trailers && s.render != 4 {
        return Err(misplaced(t::TRAILERS));
    }
    // The output document states the facts of the client records it rides with (a streamed answer's
    // delta, or a whole answer with its END): an OUTPUT with neither is a fault.
    if s.output && !s.client {
        return Err(misplaced(t::OUTPUT));
    }
    if s.unread && !s.client {
        return Err(misplaced(t::OUTPUT_UNREAD));
    }
    if call == Call::Render && s.render != 4 {
        return Err(misplaced(t::END));
    }
    if call == Call::Channel && !s.channel {
        return Err(misplaced(t::CHANNEL));
    }
    Ok(())
}

/// The §8.6 placement rules for one record of a `call` answer.
fn place(call: Call, s: &mut Seen, rec: &Rec<'_>) -> Result<(), FaultReason> {
    let tag = rec.tag;
    let bad = Err(misplaced(tag));
    // T_PROTOCOL stands right after the UP_CARRIER or UP_NEW that opened its exchange on CARRIER_DEFAULT, once
    // (E01-NAMES: the carrier is then CARRIER_DEFAULT; the word, not a number, names the transport).
    let protocol_slot = core::mem::take(&mut s.protocol_slot);
    // UP_ORIGIN_PATH stands right after an H_PATH of the origin-relative form, once (plane revision 2).
    let origin_slot = core::mem::take(&mut s.origin_slot);
    if call == Call::Channel {
        match tag {
            t::CHANNEL if !core::mem::replace(&mut s.channel, true) => {}
            g::FACT | g::FACT_TEXT => {}
            _ => return bad,
        }
    }
    // After TRAILERS only the trailer PAIRs and END may come (§8.6, round 8).
    if s.trailers && s.render == 3 && tag != g::PAIR && tag != t::END {
        return bad;
    }
    if call == Call::Render {
        s.render = match (s.render, tag) {
            (0, t::RESPOND) | (1, g::PAIR) => 1,
            (1, t::BODY) => 2,
            (1 | 2, t::TRAILERS) | (3, g::PAIR) => 3,
            (1..=3, t::END) => 4,
            _ => return bad,
        };
        s.trailers |= tag == t::TRAILERS;
        return Ok(());
    }
    let session = !matches!(call, Call::Rewrite | Call::Demux | Call::Tick);
    let flow = matches!(call, Call::Request | Call::Piece(_));
    let upstream = matches!(call, Call::Upstream | Call::Probe);
    let ok = match tag {
        g::METRIC => true,
        g::FACT | g::FACT_TEXT => call != Call::Demux && call != Call::Tick,
        t::USAGE | t::AUDIT => session,
        t::USAGE_UNREAD => session && !core::mem::replace(&mut s.usage_unread, true),
        t::RUN_USAGE => session && !core::mem::replace(&mut s.run_usage, true),
        rt::SELECTED_RESOURCE | rt::PREPARED_ESTIMATES => call == Call::Upstream,
        rt::ATTEMPT_USAGE | rt::ATTEMPT_USAGE_END => {
            call == Call::Piece(p::FROM_UPSTREAM) || call == Call::End
        }
        t::STORE | t::DELETE => flow || call == Call::End,
        // A held PUSH (its tail opens with PUSH_REF): a request, piece or end answer's, once; never a tick's.
        t::PUSH if held_push(rec) => {
            (flow || call == Call::End) && !core::mem::replace(&mut s.held_push, true)
        }
        t::PUSH => flow || call == Call::End || call == Call::Tick,
        t::PUSH_TARGET => flow,
        t::EMIT => session || call == Call::Tick,
        t::SIGHT => flow || call == Call::End,
        t::COMMIT | t::WAKE_AT | t::DETACH | t::SIGNAL | t::FINISH | t::HANDLE => flow,
        t::RESPOND | t::BODY | t::MSG | t::END | t::TRAILERS => flow,
        t::FORWARD | t::EXPECT => call == Call::Request || call == Call::Piece(p::FROM_CORE),
        t::UP_CARRIER => upstream,
        t::T_PROTOCOL => protocol_slot,
        t::UP_ORIGIN_PATH => origin_slot,
        t::RESOURCE_ECHO => {
            call == Call::Upstream && !core::mem::replace(&mut s.resource_echo, true)
        }
        g::H_METHOD | g::H_PATH | t::UP_SCOPE => s.head && (upstream || flow),
        g::PAIR => upstream || flow,
        t::UP_BODY | t::UP_MSG | t::UP_END | t::UP_NEW | t::EX_MSG | t::UP_CUT => upstream || flow,
        // The open body is stated once, in the `upstream` answer (the kernel checks its exchange and session).
        t::UP_OPEN => call == Call::Upstream && !core::mem::replace(&mut s.open_body, true),
        g::CONVERSATION | t::PROJECT_FIELD | t::CONTENT => call == Call::Request,
        // OUTPUT-GATE: every client-delivery path can state what its gates must screen:
        // local request answers, command replies, carrier deliveries and duplex pieces.
        // The final cross-record checks still require client records or END.
        t::OUTPUT => flow && !core::mem::replace(&mut s.output, true),
        // OUTPUT-GATE: as OUTPUT, once per answer: the answer hands out content its OUTPUT does not state.
        t::OUTPUT_UNREAD => flow && !core::mem::replace(&mut s.unread, true),
        t::ATTEMPT => call == Call::Upstream || call == Call::Piece(p::FROM_UPSTREAM),
        t::CHANNEL => flow || call == Call::Probe || call == Call::Channel,
        t::LOOKUP | t::ENTITLE | t::JUDGE | t::TRUST => flow,
        t::WORK | t::RENDEZVOUS | t::CH_READY | t::I_ISSUE_FOR_RESOURCE => flow,
        t::MEMBER_SET_HEALTH | t::CREDENTIAL => flow,
        t::DEMUX => call == Call::Demux && !core::mem::replace(&mut s.demux, true),
        _ => return Err(FaultReason::UnknownTag(tag)),
    };
    if !ok {
        return bad;
    }
    match tag {
        t::RESPOND | t::BODY | t::MSG => s.client = true,
        t::TRAILERS => {
            if core::mem::replace(&mut s.trailers, true) {
                return bad;
            }
            s.client = true;
            s.render = 3;
        }
        t::END => {
            s.client = true;
            s.render = 4;
        }
        t::FORWARD => {
            if core::mem::replace(&mut s.forward, true) {
                return bad;
            }
        }
        t::EXPECT => s.expect = true,
        rt::SELECTED_RESOURCE => {
            if core::mem::replace(&mut s.selected, true) {
                return bad;
            }
        }
        rt::PREPARED_ESTIMATES => {
            if core::mem::replace(&mut s.prepared, true) {
                return bad;
            }
        }
        rt::ATTEMPT_USAGE => {
            if s.attempt_end {
                return bad;
            }
        }
        rt::ATTEMPT_USAGE_END => {
            if core::mem::replace(&mut s.attempt_end, true) {
                return bad;
            }
        }
        t::UP_NEW => {
            s.head = true;
            s.up = true;
            s.protocol_slot = rec.pod::<p::UpNew>().map_err(fault)?.carrier == p::CARRIER_DEFAULT;
        }
        t::UP_CARRIER => {
            s.up = true;
            s.protocol_slot =
                rec.pod::<p::UpCarrier>().map_err(fault)?.carrier == p::CARRIER_DEFAULT;
        }
        g::H_PATH => {
            s.up = true;
            s.origin_slot = p::origin_path_ok(rec.body);
        }
        t::RESOURCE_ECHO | t::T_PROTOCOL | g::H_METHOD | t::UP_SCOPE => s.up = true,
        t::UP_BODY | t::UP_MSG | t::UP_END | t::UP_CUT | t::EX_MSG | t::UP_OPEN => s.up = true,
        t::UP_ORIGIN_PATH => s.up = true,
        t::LOOKUP | t::ENTITLE | t::JUDGE | t::TRUST => s.intent = true,
        t::RENDEZVOUS => {
            s.intent = true;
            if matches!(call, Call::Request | Call::Piece(p::FROM_CORE))
                && rec.pod_tail::<p::RendezvousRec>().map_err(fault)?.0.flags == p::RV_ACCEPT
            {
                // The wants after an accept are its walk alone (row 25): an accept after them states no one walk.
                if s.accept_stated {
                    return bad;
                }
                s.accepted_twice |= core::mem::replace(&mut s.accepted, true);
            }
        }
        t::WORK if rec.pod_tail::<p::WorkRec>().map_err(fault)?.0.op == p::WORK_OPEN => {
            s.work_opens = s.work_opens.saturating_add(1);
        }
        t::WORK | t::CHANNEL => s.intent = true,
        t::I_ISSUE_FOR_RESOURCE | t::MEMBER_SET_HEALTH | t::CREDENTIAL => s.intent = true,
        // DATA-PUSH-HELD-TARGET: both are answered by core (P_PUSH) before anything else.
        t::PUSH_TARGET => s.intent = true,
        t::PUSH if held_push(rec) => s.intent = true,
        t::ATTEMPT => {
            let a: p::AttemptRec = rec.pod_tail::<p::AttemptRec>().map_err(fault)?.0;
            let decline = a.verdict == p::ATT_DECLINE;
            if decline != (call == Call::Upstream) {
                return bad;
            }
            s.decline |= decline;
            s.continues_walk |= matches!(a.verdict, p::ATT_RETRY | p::ATT_HARD);
            s.no_client |= matches!(a.verdict, p::ATT_RETRY | p::ATT_HARD | p::ATT_DECLINE);
        }
        g::FACT | g::FACT_TEXT => {
            let (fact, text) = rec.pod_tail::<FactTextRec>().map_err(fault)?;
            let key = fact.key;
            // The ADDED want W_PROVIDER (plane revision 3) from an image built below it: one it cannot state.
            if key == p::W_PROVIDER && s.provider_unknown {
                return bad;
            }
            if is_want(key) {
                // A want follows FORWARD (§8.6 "FORWARD, then wants as FACT/FACT_TEXT"), or an RV_ACCEPT of a
                // `request` or `piece(FROM_CORE)` answer: the walk the session will forward after its answer
                // (row 25). The one want a `piece(FROM_UPSTREAM)` answer may state without either is W_NEEDS,
                // the raised need of a failure that continues the walk (checked once the whole answer is read).
                if !s.forward && !s.accepted {
                    if key != p::W_NEEDS || call != Call::Piece(p::FROM_UPSTREAM) {
                        return bad;
                    }
                    s.raised = true;
                } else if !s.forward {
                    // Beside the accept the walk is stated once (row 25, M1): beside one accept, each want once
                    // (W_NEEDS may repeat), never resolved to the first or the last.
                    if s.accepted_twice {
                        return bad;
                    }
                    s.accept_stated = true;
                    // Only the wants core reads, each in its shape (M2), and at most ACCEPT_NEEDS_MAX needs
                    // (each need's own shape is judged by `need`).
                    let read = match key {
                        p::W_MEMBER | p::W_UPSTREAM | p::W_STICKY => tag == g::FACT_TEXT,
                        p::W_STREAM | p::W_SIGHT => tag == g::FACT,
                        p::W_NEEDS => {
                            s.accept_needs += 1;
                            s.accept_needs <= ACCEPT_NEEDS_MAX
                        }
                        _ => false,
                    };
                    if !read {
                        return bad;
                    }
                    // One sticky key, within the bound (MC1, MC4).
                    if key == p::W_STICKY && text.len() > STICKY_KEY_MAX {
                        return bad;
                    }
                    if key != p::W_NEEDS {
                        let bit = 1_u32 << (key & 0x1F);
                        if s.accept_keys & bit != 0 {
                            return bad;
                        }
                        s.accept_keys |= bit;
                    }
                }
                // W_PROVIDER (plane revision 3, W_PROVIDER ruling): the walk's one provider
                // constraint, stated after its FORWARD (beside an accept it is no want core reads, above), once,
                // as text: never resolved to the first or the last word.
                if key == p::W_PROVIDER
                    && (tag != g::FACT_TEXT || core::mem::replace(&mut s.provider, true))
                {
                    return bad;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// One record as its `PlaneOut` item, with its pod and tail rules (§8.6).
fn item<'o>(rec: &Rec<'o>) -> Result<PlaneOut<'o>, RecErr> {
    let body = rec.body;
    let empty = |o: PlaneOut<'o>| {
        if body.is_empty() {
            Ok(o)
        } else {
            Err(RecErr::Size)
        }
    };
    Ok(match rec.tag {
        t::RESOURCE_ECHO => PlaneOut::ResourceEcho(
            busbar_plugin_abi::resource_admission::echo_record(*rec).map_err(|_| RecErr::Size)?,
        ),
        t::RESPOND => {
            let r: p::Respond = rec.pod()?;
            let status = u16::try_from(r.status).map_err(|_| RecErr::Size)?;
            check((100..=599).contains(&status))?;
            PlaneOut::Respond { status }
        }
        g::PAIR => {
            let (name, value) = rec.pair()?;
            PlaneOut::Header(name, value)
        }
        t::BODY => PlaneOut::Body(body),
        t::MSG | t::UP_MSG => {
            let (m, bytes) = rec.pod_tail::<p::MsgRec>()?;
            check(m.flags & !MSG_BITS == 0 && m._r == 0)?;
            if rec.tag == t::MSG {
                PlaneOut::Msg {
                    flags: m.flags,
                    bytes,
                }
            } else {
                PlaneOut::UpMsg {
                    flags: m.flags,
                    bytes,
                }
            }
        }
        t::END => empty(PlaneOut::End)?,
        t::TRAILERS => empty(PlaneOut::Trailers)?,
        t::FORWARD => {
            let f: p::Forward = rec.pod()?;
            check(f.flags & !p::FWD_STREAM == 0 && f._r == 0)?;
            PlaneOut::Forward {
                stream: f.flags & p::FWD_STREAM != 0,
            }
        }
        g::FACT => {
            let f: FactRec = rec.pod()?;
            check(f._r == 0)?;
            fact(f.key, FactRef::U(f.value))
        }
        g::FACT_TEXT => {
            let (f, text) = rec.pod_tail::<FactTextRec>()?;
            check(f._r == 0)?;
            fact(f.key, FactRef::Text(utf8(text)?))
        }
        t::UP_CARRIER => {
            let c: p::UpCarrier = rec.pod()?;
            check(plane_carrier(c.carrier) && c.outbound <= p::OUTBOUND_NONE)?;
            PlaneOut::UpCarrier {
                carrier: c.carrier,
                outbound: c.outbound,
            }
        }
        t::T_PROTOCOL => {
            // `[a-z][a-z0-9.+-]{0,31}` (E01-NAMES).
            let word = rec.text()?;
            let b = word.as_bytes();
            check(
                (1..=32).contains(&b.len())
                    && b[0].is_ascii_lowercase()
                    && b.iter().all(|c| {
                        c.is_ascii_lowercase() || c.is_ascii_digit() || b".+-".contains(c)
                    }),
            )?;
            PlaneOut::UpProtocol(word)
        }
        g::H_METHOD => PlaneOut::UpMethod(rec.text()?),
        g::H_PATH => PlaneOut::UpPath(rec.text()?),
        t::UP_SCOPE => PlaneOut::UpScope(rec.text()?),
        t::UP_BODY => PlaneOut::UpBody(body),
        t::UP_END => empty(PlaneOut::UpEnd)?,
        t::UP_CUT => empty(PlaneOut::UpCut)?,
        t::UP_OPEN => empty(PlaneOut::UpOpen)?,
        t::UP_ORIGIN_PATH => empty(PlaneOut::UpOriginPath)?,
        t::UP_NEW => {
            let n: p::UpNew = rec.pod()?;
            check(n.exchange >= 1 && plane_carrier(n.carrier))?;
            check(n.outbound <= p::OUTBOUND_NONE && n._r == 0)?;
            PlaneOut::UpNew {
                exchange: n.exchange,
                carrier: n.carrier,
                outbound: n.outbound,
            }
        }
        t::EX_MSG => {
            let (m, bytes) = rec.pod_tail::<p::ExMsg>()?;
            check(m.flags & !(MSG_BITS | p::MSG_ASK | p::MSG_FLUSH | p::MSG_PACED) == 0)?;
            // D-MEDIA-GENERIC-PATH: a flush is its flags word alone with no payload; a paced frame is a text or
            // binary frame, never an ask. Whether the stream is a media stream of a rendezvous exchange is core's
            // to judge (the kernel's write of EX_MSG: FAULT anywhere else).
            check(m.flags & p::MSG_FLUSH == 0 || (m.flags == p::MSG_FLUSH && bytes.is_empty()))?;
            check(
                m.flags & p::MSG_PACED == 0
                    || (m.flags & p::MSG_ASK == 0 && m.flags & (p::MSG_TEXT | p::MSG_BINARY) != 0),
            )?;
            PlaneOut::ExMsg {
                exchange: m.exchange,
                flags: m.flags,
                stream: m.stream,
                bytes,
            }
        }
        g::CONVERSATION => PlaneOut::Conversation(body),
        rt::SELECTED_RESOURCE => PlaneOut::SelectedResource(attempt_wire::decode_selected(*rec)?),
        rt::PREPARED_ESTIMATES => PlaneOut::PreparedEstimates(attempt_wire::decode_prepared(*rec)?),
        rt::ATTEMPT_USAGE => PlaneOut::AttemptUsage(attempt_wire::decode_attempt_usage(*rec)?),
        rt::ATTEMPT_USAGE_END => PlaneOut::AttemptUsageEnd(attempt_wire::decode_attempt_end(*rec)?),
        // INTERFACE-MOVE row 11: one reason byte of the wire set (UR_UNREADABLE, UR_TRUNCATED).
        t::USAGE_UNREAD => {
            let [reason] = *body else {
                return Err(RecErr::Size);
            };
            check(matches!(reason, p::UR_UNREADABLE | p::UR_TRUNCATED))?;
            PlaneOut::UsageUnread { reason }
        }
        t::USAGE | t::EXPECT => {
            let (u, tail) = rec.pod_tail::<p::UsageRec>()?;
            let class = class_text(tail)?;
            check(u.scale <= 9)?;
            // INTERFACE-MOVE row 20: usage is reported (SRC_REPORTED) or marked unread (USAGE_UNREAD); the
            // retired sources 2 and 3 are refused (BUSBAR-7115). EXPECT's source is reserved: 0.
            if rec.tag == t::USAGE {
                check(u.source == p::SRC_REPORTED)?;
                PlaneOut::Usage {
                    class,
                    amount: u.amount,
                    scale: u.scale,
                    source: u.source,
                }
            } else {
                check(u.source == 0)?;
                PlaneOut::Expect {
                    class,
                    amount: u.amount,
                    scale: u.scale,
                }
            }
        }
        t::ATTEMPT => {
            let (a, reason) = rec.pod_tail::<p::AttemptRec>()?;
            check((p::ATT_OK..=p::ATT_DECLINE).contains(&a.verdict))?;
            check(a.class <= p::FC_MEMBER_DOWN)?;
            PlaneOut::Attempt {
                verdict: a.verdict,
                class: a.class,
                retry_after_s: a.retry_after_s,
                reason: utf8(reason)?,
            }
        }
        t::AUDIT => {
            let (a, tail) = rec.pod_tail::<p::AuditRec>()?;
            let n = usize::try_from(a.action_len).map_err(|_| RecErr::Size)?;
            let (action, resource) = tail.split_at_checked(n).ok_or(RecErr::Size)?;
            check((p::AUDIT_APPLIED..=p::AUDIT_DEGRADED).contains(&a.verdict))?;
            check(resource.len() <= 256)?;
            PlaneOut::Audit {
                verdict: a.verdict,
                action: class_text(action)?,
                resource: utf8(resource)?,
            }
        }
        t::RUN_USAGE => PlaneOut::RunUsage(decode_run_usage(body)?),
        t::LOOKUP => {
            let (l, key) = rec.pod_tail::<p::LookupRec>()?;
            let chain = l.flags & p::LK_CHAIN != 0;
            check(l.flags & !(p::LK_PREFIX | p::LK_CALLER | p::LK_CHAIN) == 0)?;
            // Round 12, LK_CHAIN: the chain key then 8 bytes of `after`; never with LK_PREFIX.
            check(
                !(chain && l.flags & p::LK_PREFIX != 0) && key.len() > if chain { 8 } else { 0 },
            )?;
            PlaneOut::Lookup {
                flags: l.flags,
                limit: l.limit,
                key,
            }
        }
        t::STORE => {
            let (st, tail) = rec.pod_tail::<p::StoreRec>()?;
            check(st.flags & !(p::LK_CALLER | p::LK_CHAIN | p::LK_RETAIN) == 0)?;
            // LK_RETAIN bounds a plain record, never a chain entry.
            check(st.flags & p::LK_CHAIN == 0 || st.flags & p::LK_RETAIN == 0)?;
            let (key, value) = split(tail, st.key_len)?;
            check(!key.is_empty())?;
            PlaneOut::Store {
                flags: st.flags,
                ttl_s: st.ttl_s,
                key,
                value,
            }
        }
        t::DELETE => {
            // IF gap: §8.6 gives DELETE no pod; it is read as U32Rec(flags) + key, the shape of SignalRec.
            let (d, key) = rec.pod_tail::<U32Rec>()?;
            check(d.value & !p::LK_CALLER == 0 && d._r == 0 && !key.is_empty())?;
            PlaneOut::Delete {
                flags: d.value,
                key,
            }
        }
        t::PUSH if held_push(rec) => {
            // DATA-PUSH-HELD-TARGET: the held push names a target's reference and task (PUSH_REF) and a body,
            // and nothing else: no address, method or header is expressible.
            let (push, tail) = rec.pod_tail::<p::PushRec>()?;
            let recs = Records::new(tail);
            order(recs, &[(t::PUSH_REF, 1, 1), (t::BODY, 1, 1)])?;
            PlaneOut::PushHeld {
                ttl_s: push.ttl_s,
                recs,
            }
        }
        t::PUSH_TARGET => {
            let (target, tail) = rec.pod_tail::<p::PushTargetRec>()?;
            let recs = Records::new(tail);
            match target.flags {
                0 => order(
                    recs,
                    &[
                        (g::H_METHOD, 1, 1),
                        (t::PUSH_URL, 1, 1),
                        (t::PUSH_TRUST, 0, 1),
                        (t::PUSH_REF, 1, 1),
                        (g::PAIR, 0, usize::MAX),
                    ],
                )?,
                p::PT_DELETE => order(recs, &[(t::PUSH_REF, 1, 1)])?,
                _ => return Err(RecErr::Size),
            }
            PlaneOut::PushTarget {
                check: target.check,
                flags: target.flags,
                ttl_s: target.ttl_s,
                recs,
            }
        }
        t::PUSH => {
            let (push, tail) = rec.pod_tail::<p::PushRec>()?;
            let recs = Records::new(tail);
            order(
                recs,
                &[
                    (g::H_METHOD, 1, 1),
                    (t::PUSH_URL, 1, 1),
                    // PUSH-CORE: the operator CA handle and the plane's own reference, each optional, once.
                    (t::PUSH_TRUST, 0, 1),
                    (t::PUSH_REF, 0, 1),
                    (g::PAIR, 0, usize::MAX),
                    (t::BODY, 1, 1),
                ],
            )?;
            PlaneOut::Push {
                ttl_s: push.ttl_s,
                recs,
            }
        }
        t::WAKE_AT => PlaneOut::WakeAt(rec.pod::<p::WakeAt>()?.mono_ns),
        t::DETACH => {
            let (d, key) = rec.pod_tail::<p::DetachRec>()?;
            check(d._r == 0)?;
            PlaneOut::Detach {
                ttl_s: d.ttl_s,
                flags: d.flags,
                key,
            }
        }
        t::SIGNAL => {
            let (sg, key) = rec.pod_tail::<p::SignalRec>()?;
            check(sg.flags & !p::LK_CALLER == 0 && sg._r == 0)?;
            PlaneOut::Signal {
                flags: sg.flags,
                key,
            }
        }
        t::FINISH => empty(PlaneOut::Finish)?,
        t::HANDLE => {
            // TEXT, 1..=128 bytes: the bound of the IF's other key texts (CHANNEL, SIGNAL keys).
            let handle = rec.text()?;
            check((1..=128).contains(&handle.len()))?;
            PlaneOut::Handle(handle)
        }
        t::COMMIT => {
            let (c, tail) = rec.pod_tail::<p::CommitRec>()?;
            let ops = Records::new(tail);
            commit_ops(ops)?;
            PlaneOut::Commit {
                check: c.check,
                ops,
            }
        }
        t::SIGHT => {
            let (_, tail) = rec.pod_tail::<p::SightRec>()?;
            let mut n = Nested::new(tail);
            let party = n.text(t::TR_PARTY, 1)?.ok_or(RecErr::Size)?;
            let catalog = n.one(t::TR_CATALOG)?.map(digest).transpose()?;
            let items = n.rest();
            for item in items {
                let item = item?;
                check(item.tag == t::TR_ITEM)?;
                digest(item.pair()?.1)?;
            }
            PlaneOut::Sight {
                party,
                catalog,
                items,
            }
        }
        t::TRUST => trust(rec)?,
        t::ENTITLE => {
            let (e, grant) = rec.pod_tail::<p::EntitleRec>()?;
            let grant = utf8(grant)?;
            check(!grant.is_empty())?;
            PlaneOut::Entitle {
                check: e.check,
                grant,
            }
        }
        t::JUDGE => {
            // The adapter only decodes; K8's session task checks class and flags (§8.6 round 16).
            let (j, dest) = rec.pod_tail::<p::JudgeRec>()?;
            PlaneOut::Judge {
                check: j.check,
                class: j.class,
                flags: j.flags,
                dest: utf8(dest)?,
            }
        }
        t::RENDEZVOUS => {
            let (r, text) = rec.pod_tail::<p::RendezvousRec>()?;
            check(r.flags == p::RV_ACCEPT || r.flags == p::RV_REMOTE)?;
            PlaneOut::Rendezvous {
                exchange: r.exchange,
                flags: r.flags,
                description: utf8(text)?,
            }
        }
        t::CREDENTIAL => {
            use busbar_plugin_abi::need::credential::{MINT, REVOKE};
            let (head, argument) = rec.pod_tail::<p::CredentialRec>()?;
            check(matches!(head.flags, MINT | REVOKE) && !argument.is_empty())?;
            PlaneOut::Credential {
                check: head.check,
                flags: head.flags,
                argument,
            }
        }
        t::MEMBER_SET_HEALTH => {
            // The member-set name: 1..=128 bytes of UTF-8 (the bound of the IF's other key texts). Core checks the
            // member set is one of this instance's when it answers.
            let (pr, set) = rec.pod_tail::<p::MemberSetRec>()?;
            check(pr._r == 0 && (1..=128).contains(&set.len()))?;
            PlaneOut::MemberSetHealth {
                check: pr.check,
                set: utf8(set)?,
            }
        }

        t::I_ISSUE_FOR_RESOURCE => issue(rec)?,
        t::CHANNEL => channel(rec)?,
        t::CH_READY => {
            let (u, tail) = rec.pod_tail::<U32Rec>()?;
            check(u._r == 0)?;
            PlaneOut::ChReady {
                exchange: u.value,
                tail,
            }
        }
        t::DEMUX => {
            let (dx, tail) = rec.pod_tail::<p::DemuxRec>()?;
            demux_rules(&dx, tail)?;
            PlaneOut::Demux {
                slot: dx.slot,
                flags: dx.flags,
                tail,
            }
        }
        t::EMIT => {
            let (e, bytes) = rec.pod_tail::<p::EmitRec>()?;
            check(e.carrier != 0)?;
            PlaneOut::Emit {
                carrier: e.carrier,
                bytes,
            }
        }
        t::WORK => {
            let (w, tail) = rec.pod_tail::<p::WorkRec>()?;
            let mut n = Nested::new(tail);
            let (target, reference, lifetime_s) = match w.op {
                p::WORK_OPEN => {
                    let target = n.bounded(t::WK_TARGET, 512)?;
                    // INTERFACE-MOVE row 2: the run states its lifetime, 1..=30 days (BUSBAR-7116).
                    let lifetime = n.one(t::WK_LIFETIME)?.ok_or(RecErr::Size)?;
                    let life = Rec {
                        tag: t::WK_LIFETIME,
                        body: lifetime,
                    }
                    .pod::<U32Rec>()?;
                    check(life._r == 0 && run_lifetime_ok(life.value))?;
                    (Some(target), None, Some(life.value))
                }
                p::WORK_FIND | p::WORK_SETTLE => {
                    (None, Some(n.bounded(t::WK_REF, p::WK_REF_MAX)?), None)
                }
                _ => return Err(RecErr::Size),
            };
            n.done()?;
            PlaneOut::Work {
                check: w.check,
                op: w.op,
                target,
                reference,
                lifetime_s,
            }
        }
        tag => return Err(RecErr::Unknown(tag)),
    })
}

/// The most bytes one PROJECT_FIELD value holds (busbar-plugin-abi plane `PROJECT_FIELD`: ≤ 1,024).
const MAX_PROJECT_VALUE: usize = 1024;

/// The most bytes one CONTENT document holds (busbar-plugin-abi plane `CONTENT`: ≤ 4 MiB).
const MAX_CONTENT: usize = 4 * 1024 * 1024;

/// Whether a hook's REWRITE of `len` bytes fits the request document it replaces (MET-05): a CONTENT holds at
/// most [`MAX_CONTENT`]; a CONVERSATION at most what one answer of the plane holds (`answer_limit`, its
/// max_out, the whole-answer limit that holds a CONVERSATION in an answer). Which one is the plane's describe
/// (D_CONTENT_TYPE), fixed at open.
const fn rewrite_fits(content: bool, answer_limit: usize, len: usize) -> bool {
    len <= if content { MAX_CONTENT } else { answer_limit }
}

/// PROJECT_FIELD (1.6 growth): a name the plane declared (D_PROJECT_KEY) and its text value, each declared name
/// at most once per answer. A name it did not declare is a fault, never handed on; a name stated twice is over
/// the projection caps ([`over_cap`]). The names are held as bits against the declaration's key index: no copy.
fn project_field<'o>(
    rec: &Rec<'o>,
    declaration: Declaration<'_>,
    s: &mut Seen,
) -> Result<PlaneOut<'o>, FaultReason> {
    let (key, value) = rec.pair().map_err(fault)?;
    let bit = declaration
        .project_key_index(key)
        .filter(|_| value.len() <= MAX_PROJECT_VALUE)
        .and_then(|index| u32::try_from(index).ok())
        .and_then(|index| 1u64.checked_shl(index))
        .ok_or_else(|| fault(RecErr::Size))?;
    if s.fields & bit != 0 {
        return Err(over_cap(declaration, "fields", rec, false));
    }
    s.fields |= bit;
    Ok(PlaneOut::ProjectField(key, utf8(value).map_err(fault)?))
}

/// The key of a FACT or FACT_TEXT record (both start with it).
fn fact_key(rec: &Rec<'_>) -> Result<u32, RecErr> {
    Ok(rec.pod_tail::<FactTextRec>()?.0.key)
}

/// W_NEEDS (1.6 growth): FACT_TEXT `<want-key>=<decimal u64>`, the want key one the plane declared
/// (D_WANT_KEY). Any other need, or a need stated as a number, is a fault, never handed on.
fn need<'o>(rec: &Rec<'o>, declaration: Declaration<'_>) -> Result<PlaneOut<'o>, RecErr> {
    check(rec.tag == g::FACT_TEXT)?;
    let (f, text) = rec.pod_tail::<FactTextRec>()?;
    check(f._r == 0)?;
    let text = utf8(text)?;
    let (name, least) = text.split_once('=').ok_or(RecErr::Size)?;
    check(
        declaration.is_want_key(name)
            && !least.is_empty()
            && least.bytes().all(|b| b.is_ascii_digit())
            && least.parse::<u64>().is_ok(),
    )?;
    Ok(PlaneOut::Want(f.key, FactRef::Text(text)))
}

/// A content document name (D_CONTENT_TYPE, D_OUTPUT_CONTENT_TYPE): `[a-z0-9][a-z0-9.+-]{0,63}`.
fn is_content_type_name(name: &str) -> bool {
    let b = name.as_bytes();
    (1..=64).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b".+-".contains(c))
}

/// CONTENT (1.6 growth): the plane's content document, of the type it declared (D_CONTENT_TYPE). A plane that
/// declared no content type states no CONTENT.
fn content<'o>(rec: &Rec<'o>, declaration: Declaration<'o>) -> Result<PlaneOut<'o>, RecErr> {
    let content_type = declaration
        .content_type()
        .ok_or(RecErr::Unknown(t::CONTENT))?;
    check(rec.body.len() <= MAX_CONTENT)?;
    Ok(PlaneOut::Content {
        content_type,
        bytes: rec.body,
    })
}

/// OUTPUT (OUTPUT-GATE): the plane's output document, of the type it declared (D_OUTPUT_CONTENT_TYPE). A plane
/// that declared no output type states no OUTPUT.
fn output<'o>(rec: &Rec<'o>, declaration: Declaration<'o>) -> Result<PlaneOut<'o>, RecErr> {
    let content_type = declaration
        .output_content_type()
        .ok_or(RecErr::Unknown(t::OUTPUT))?;
    check(rec.body.len() <= MAX_CONTENT)?;
    Ok(PlaneOut::Output {
        content_type,
        bytes: rec.body,
    })
}

/// OUTPUT_UNREAD (OUTPUT-GATE): the answer hands the client content its OUTPUT does not state. Empty; only from a
/// plane that declared an output type (one that did not states no OUTPUT and none of this).
fn output_unread<'o>(rec: &Rec<'o>, declaration: Declaration<'o>) -> Result<PlaneOut<'o>, RecErr> {
    declaration
        .output_content_type()
        .ok_or(RecErr::Unknown(t::OUTPUT_UNREAD))?;
    check(rec.body.is_empty())?;
    Ok(PlaneOut::OutputUnread)
}

/// DATA-PUSH-HELD-TARGET: whether a PUSH record is the held push (its nested tail opens with PUSH_REF). An
/// addressed push opens with H_METHOD. A record too short to tell is not held; its own decode refuses it.
fn held_push(rec: &Rec<'_>) -> bool {
    rec.tag == t::PUSH
        && rec
            .pod_tail::<p::PushRec>()
            .ok()
            .and_then(|(_, tail)| Records::new(tail).next())
            .and_then(Result::ok)
            .is_some_and(|first| first.tag == t::PUSH_REF)
}

fn check(ok: bool) -> Result<(), RecErr> {
    if ok {
        Ok(())
    } else {
        Err(RecErr::Size)
    }
}

fn utf8(b: &[u8]) -> Result<&str, RecErr> {
    core::str::from_utf8(b).map_err(|_| RecErr::Utf8)
}

/// A usage class or audit action: `[a-z0-9_.:]{1,64}`.
fn class_text(b: &[u8]) -> Result<&str, RecErr> {
    let ok = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit() || b"_.:".contains(c);
    check((1..=64).contains(&b.len()) && b.iter().all(ok))?;
    utf8(b)
}

/// A carrier a plane may state in UP_CARRIER or UP_NEW (1.6.0): CARRIER_DEFAULT (its far-end protocol is the
/// T_PROTOCOL word) or the core datagram carrier. The retired numbers 1..=3 (core's own `core_carrier::*`) and
/// anything else are refused.
fn plane_carrier(carrier: u32) -> bool {
    carrier == p::CARRIER_DEFAULT || carrier == p::CARRIER_DATAGRAM
}

/// A protocol word: `[A-Za-z0-9._-]{1,max}`.
fn word_ok(w: &str, max: usize) -> bool {
    (1..=max).contains(&w.len())
        && w.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

fn fact(key: u32, v: FactRef<'_>) -> PlaneOut<'_> {
    if is_want(key) {
        PlaneOut::Want(key, v)
    } else {
        PlaneOut::Fact(key, v)
    }
}

/// A run lifetime a WORK_OPEN may state (INTERFACE-MOVE row 2): 1..=RUN_LIFETIME_MAX_S seconds.
fn run_lifetime_ok(seconds: u32) -> bool {
    (1..=p::RUN_LIFETIME_MAX_S).contains(&seconds)
}

/// Whether `recs` holds a WORK_OPEN whose run lifetime is missing or outside [`run_lifetime_ok`].
fn bad_run_lifetime(recs: Records<'_>) -> bool {
    recs.filter_map(Result::ok)
        .filter(|rec| rec.tag == t::WORK)
        .filter_map(|rec| rec.pod_tail::<p::WorkRec>().ok())
        .filter(|(w, _)| w.op == p::WORK_OPEN)
        .any(|(_, tail)| {
            let lifetime = Records::new(tail)
                .filter_map(Result::ok)
                .find(|r| r.tag == t::WK_LIFETIME)
                .and_then(|r| r.pod::<U32Rec>().ok());
            !lifetime.is_some_and(|l| l._r == 0 && run_lifetime_ok(l.value))
        })
}

fn digest(b: &[u8]) -> Result<[u8; 32], RecErr> {
    b.try_into().map_err(|_| RecErr::Size)
}

/// `key_len` bytes of key, then the value.
fn split(tail: &[u8], key_len: u32) -> Result<(&[u8], &[u8]), RecErr> {
    let n = usize::try_from(key_len).map_err(|_| RecErr::Size)?;
    tail.split_at_checked(n).ok_or(RecErr::Size)
}

/// The bytes one record takes: head, body, zero padding to 8 (§3).
fn size(len: usize) -> usize {
    (8 + len).next_multiple_of(8)
}

/// Records in a fixed order, each tag between `min` and `max` times.
fn order(recs: Records<'_>, grammar: &[(u16, usize, usize)]) -> Result<(), RecErr> {
    let mut at = 0;
    let mut n = 0;
    for rec in recs {
        let rec = rec?;
        while at < grammar.len() && (grammar[at].0 != rec.tag || n == grammar[at].2) {
            check(n >= grammar[at].1)?;
            at += 1;
            n = 0;
        }
        check(at < grammar.len())?;
        n += 1;
    }
    for (i, rule) in grammar.iter().enumerate().skip(at) {
        check(rule.1 <= if i == at { n } else { 0 })?;
    }
    Ok(())
}

/// A cursor over a record's nested tail, for the optional-then-repeated shapes of §8.6.
struct Nested<'o> {
    bytes: &'o [u8],
}

impl<'o> Nested<'o> {
    fn new(bytes: &'o [u8]) -> Self {
        Self { bytes }
    }

    /// The next record if it has `tag` (consumed), else None.
    fn one(&mut self, tag: u16) -> Result<Option<&'o [u8]>, RecErr> {
        match Records::new(self.bytes).next() {
            Some(rec) => {
                let rec = rec?;
                if rec.tag != tag {
                    return Ok(None);
                }
                self.bytes = &self.bytes[size(rec.body.len())..];
                Ok(Some(rec.body))
            }
            None => Ok(None),
        }
    }

    /// An optional text record of at least `min` bytes.
    fn text(&mut self, tag: u16, min: usize) -> Result<Option<&'o str>, RecErr> {
        self.one(tag)?
            .map(|b| {
                check(b.len() >= min)?;
                utf8(b)
            })
            .transpose()
    }

    /// A required text record of 1..=max bytes.
    fn bounded(&mut self, tag: u16, max: usize) -> Result<&'o str, RecErr> {
        let text = self.text(tag, 1)?.ok_or(RecErr::Size)?;
        check(text.len() <= max)?;
        Ok(text)
    }

    /// The records left.
    fn rest(&self) -> Records<'o> {
        Records::new(self.bytes)
    }

    fn done(&self) -> Result<(), RecErr> {
        check(self.bytes.is_empty())
    }
}

/// TRUST: SERVES (TR_PARTY, TR_ITEM?), STATE (TR_PARTY), VERIFY (TR_PARTY, TR_PAYLOAD, TR_SIGNATURES).
fn trust<'o>(rec: &Rec<'o>) -> Result<PlaneOut<'o>, RecErr> {
    let (tr, tail) = rec.pod_tail::<p::TrustRec>()?;
    let mut n = Nested::new(tail);
    let party = n.text(t::TR_PARTY, 1)?.ok_or(RecErr::Size)?;
    let out = match tr.op {
        p::TRUST_VERIFY => PlaneOut::TrustVerify {
            check: tr.check,
            party,
            payload: n.one(t::TR_PAYLOAD)?.ok_or(RecErr::Size)?,
            signatures: n.one(t::TR_SIGNATURES)?.ok_or(RecErr::Size)?,
        },
        p::TRUST_SERVES | p::TRUST_STATE => {
            let item = match n.rest().next() {
                Some(r) if tr.op == p::TRUST_SERVES => {
                    let r = r?;
                    check(r.tag == t::TR_ITEM)?;
                    let (name, d) = r.pair()?;
                    n.bytes = &n.bytes[size(r.body.len())..];
                    Some((name, (!d.is_empty()).then(|| digest(d)).transpose()?))
                }
                _ => None,
            };
            PlaneOut::Trust {
                check: tr.check,
                op: tr.op,
                party,
                item,
            }
        }
        _ => return Err(RecErr::Size),
    };
    n.done()?;
    Ok(out)
}

/// I_ISSUE_FOR_RESOURCE: IssueRec, then nested IR_RESOURCE (TEXT `<kind>:<value>`, ≤ 256 bytes, both halves
/// non-empty) and IR_RECORD? (≤ MAX_ISSUED_RECORD), nothing else; `flags` ⊆ ISSUE_ONCE. Whether the caller may
/// hold a credential for the resource is core's judgement when it resolves the intent, not the adapter's.
fn issue<'o>(rec: &Rec<'o>) -> Result<PlaneOut<'o>, RecErr> {
    let (i, tail) = rec.pod_tail::<p::IssueRec>()?;
    check(i.flags & !p::ISSUE_ONCE == 0)?;
    let mut n = Nested::new(tail);
    let resource = n.bounded(t::IR_RESOURCE, 256)?;
    check(
        resource
            .split_once(':')
            .is_some_and(|(kind, value)| !kind.is_empty() && !value.is_empty()),
    )?;
    let record = n.one(t::IR_RECORD)?;
    check(record.is_none_or(|r| r.len() as u64 <= p::MAX_ISSUED_RECORD))?;
    n.done()?;
    Ok(PlaneOut::IssueForResource {
        check: i.check,
        flags: i.flags,
        ttl_s: i.ttl_s,
        resource,
        record,
    })
}

/// CHANNEL: ChanRec, then nested TEXT key (1..=128 bytes) and, for a held request (CARRIER_DEFAULT), the head
/// H_METHOD, H_PATH, PAIR*.
///
/// IF reading: §8.6 says "ChanRec + key, then head records"; the key is the first nested record so the head can
/// follow it in the same body.
///
/// E01 phase 2: a held request names no protocol carrier number. CARRIER_DEFAULT with a head is the member's own
/// request/reply carrier: core's held-request channel (`core_carrier::HTTP`). 1.6.0: a plane stating a retired
/// carrier number (1..=3) is refused, like any number other than CARRIER_DEFAULT and CARRIER_STDIO.
fn channel<'o>(rec: &Rec<'o>) -> Result<PlaneOut<'o>, RecErr> {
    let (c, tail) = rec.pod_tail::<p::ChanRec>()?;
    let held = c.carrier == p::CARRIER_DEFAULT;
    check(c.carrier == p::CARRIER_STDIO || held)?;
    check(c.flags & !(p::CH_PER_CALLER | p::CH_SERIAL) == 0 && c.framing <= p::CH_FRAME_SSE)?;
    let mut n = Nested::new(tail);
    let key = n.bounded(g::TEXT, 128)?;
    let head = n.rest();
    if held {
        order(
            head,
            &[
                (g::H_METHOD, 1, 1),
                (g::H_PATH, 1, 1),
                (g::PAIR, 0, usize::MAX),
            ],
        )?;
    } else {
        n.done()?;
    }
    Ok(PlaneOut::Channel {
        exchange: c.exchange,
        // Core's held-request channel is core's own carrier number, never a plugin's.
        carrier: if held { core_carrier::HTTP } else { c.carrier },
        flags: c.flags,
        framing: c.framing,
        key,
        head,
    })
}

/// The combinations §8.6 DemuxRec forbids (round 18).
fn demux_rules(dx: &p::DemuxRec, tail: &[u8]) -> Result<(), RecErr> {
    let has = |bit: u32| dx.flags & bit != 0;
    check(dx.flags & !DX_BITS == 0 && dx._r == 0)?;
    check(!(has(p::DX_OUTSTANDING) && has(p::DX_BROADCAST)))?;
    if dx.slot != 0 {
        return check(!has(p::DX_OUTSTANDING) && !has(p::DX_BROADCAST) && tail.is_empty());
    }
    check(!has(p::DX_FINAL))?;
    if has(p::DX_BROADCAST) {
        check((1..=128).contains(&tail.len()))
    } else if has(p::DX_OUTSTANDING) {
        check(tail.len() <= 4096)
    } else {
        check(tail.is_empty())
    }
}

/// COMMIT: REC_PRED* then REC_PUT*/REC_DEL*, each well formed (§12.5). The op count is core's (R_INVALID).
fn commit_ops(ops: Records<'_>) -> Result<(), RecErr> {
    let mut mutating = false;
    for op in ops {
        let op = op?;
        match op.tag {
            g::REC_PRED => {
                check(!mutating)?;
                let (pr, tail) = op.pod_tail::<RecPredRec>()?;
                let kind = pr.flags & commit::PRED_MASK;
                check(pr.flags & !(commit::PRED_MASK | commit::REC_CALLER) == 0)?;
                check((commit::PRED_ABSENT..=commit::PRED_EQUALS).contains(&kind))?;
                let (key, value) = split(tail, pr.key_len)?;
                check(!key.is_empty() && (kind == commit::PRED_EQUALS || value.is_empty()))?;
            }
            g::REC_PUT => {
                let (put, tail) = op.pod_tail::<RecPutRec>()?;
                check(
                    put.flags & !commit::REC_CALLER == 0 && !split(tail, put.key_len)?.0.is_empty(),
                )?;
                mutating = true;
            }
            g::REC_DEL => {
                let (del, key) = op.pod_tail::<RecDelRec>()?;
                check(del.flags & !commit::REC_CALLER == 0 && del._r == 0 && !key.is_empty())?;
                mutating = true;
            }
            tag => return Err(RecErr::Unknown(tag)),
        }
    }
    Ok(())
}

/// A REFUSED or FAILED answer as a `PortError`: the text scrubbed whole, then cut (I14); the facts are the
/// FAILED answer's own (a REFUSED answer carries none).
pub fn port_error(
    scrub: &Scrub,
    failed_answer: bool,
    code: u32,
    text: &str,
    facts: (Option<u64>, Option<u64>),
    error: Option<PluginCode>,
) -> PortError {
    let text: Box<str> = fail_text(scrub, text).as_ref().into();
    if failed_answer {
        PortError::Failed {
            code,
            text,
            retry_after_s: facts.0,
            backend_status: facts.1,
            error,
        }
    } else {
        PortError::Refused { code, text, error }
    }
}

/// The clock reading of a session call. The plane port's session methods carry none today, so none is
/// handed in and a plane that needs the time asks the host once; when the port gains the reading (one per
/// operation, made by the kernel), it replaces this constant at each call below and nothing else changes.
const NOW: Mono = Mono::NONE;

/// The plane port over one instance's proxy.
pub struct PlaneAdapter<N: Needs> {
    proxy: Proxy,
    metrics: Option<Arc<busbar_ports::metric::InstanceMetrics>>,
    needs: Arc<N>,
    describe: PlaneDescribe,
    /// The image's `ErrorBook` (§11.2), for the ERROR number of a REFUSED or FAILED answer.
    errors: &'static ErrorBook,
    /// The undeclared-number WARN latch (once per instance, Relaxed, no RMW).
    latch: AtomicBool,
    /// This instance's projection-cap refusals (MET-05): the count their WARN is rate-limited by.
    over_cap_refusals: core::sync::atomic::AtomicU64,
    /// This instance's coded refusals (BUSBAR-7115 / 7116): the count their WARN is rate-limited by (J3).
    retired_refusals: RetiredRefusals,
    /// The ADDED plane items its image may state (`Admitted::additions`, row 24 C): every answer is judged
    /// under them. Default: this engine's own plane revision ([`Self::with_additions`] sets the image's).
    additions: busbar_plugin_abi::versions::Additions,
}

impl<N: Needs> PlaneAdapter<N> {
    /// Built by `Registry::open_plane` after INSTANCE: `describe` is the image's `decode_describe`, `errors` its book.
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
            additions: busbar_plugin_abi::versions::additions_of(
                busbar_plugin_abi::types::KindCode::Plane,
                busbar_plugin_abi::versions::revision_of(busbar_plugin_abi::types::KindCode::Plane),
            ),
        }
    }

    /// The same adapter for an image whose ADDED plane items are `additions` (`Admitted::additions`, assembled
    /// once at admission from its stamp's revision): an ADDED tag outside them is FAULT UnknownTag.
    #[must_use]
    pub fn with_additions(mut self, additions: busbar_plugin_abi::versions::Additions) -> Self {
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

    /// The admission `route` states (D_ROUTE_ADMISSION), if it states one.
    pub fn route_admission(&self, route: u32) -> Option<&RouteAdmission> {
        self.describe
            .route_admissions
            .iter()
            .find(|admission| admission.route == route)
    }

    pub fn proxy(&self) -> &Proxy {
        &self.proxy
    }

    /// The early check before a call is prepared: LIVE, or PROBE (the call gate lets the one probe in).
    fn live(&self) -> Result<usize, PortError> {
        let inst = self.proxy.instance();
        if inst.may_enter() {
            Ok(inst.max_out)
        } else {
            Err(PortError::Call(CallError::Quarantined))
        }
    }

    /// The call's `Caller`, borrowed from the instance (no refcount RMW). `chain` is 0: `Driver::new` mints it.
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

    /// REFUSED and FAILED are `PortError`s; any status but OK is a contract break.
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
        Declaration::new(
            self.proxy.instance().facts,
            &self.describe.usage_classes,
            &self.describe.attempt_classes,
        )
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
        })
        .map_err(|r| PortError::Call(CallError::Fault(fault(r))))
    }

    /// An answer of `call` the envelope judged whole into the sink, whole or not at all.
    fn finish(
        &self,
        call: Call,
        answer: &Answer<'_>,
        sink: &mut dyn FnMut(PlaneOut<'_>),
        selected: Option<SelectedResource<'_>>,
        exchange: Option<u32>,
    ) -> Result<(), PortError> {
        tally_answer(true);
        self.failure(answer)?;
        let demux = self.proxy.instance().methods & p::M_DEMUX != 0;
        decode_recording(
            call,
            demux,
            self.declaration()?,
            selected,
            exchange,
            answer.records(),
            sink,
            &mut |observation| self.record_metric(observation),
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

    /// An answer of `call` as the plane shim returned it (`Envelope`): judged whole already, or an unwalked OK
    /// answer judged here in its one walk, the envelope's refusal first and charged, whole or not at all.
    fn finish_deferred(
        &self,
        call: Call,
        answer: DeferredAnswer<'_>,
        sink: &mut dyn FnMut(PlaneOut<'_>),
        selected: Option<SelectedResource<'_>>,
        exchange: Option<u32>,
    ) -> Result<(), PortError> {
        let answer = match answer {
            DeferredAnswer::Walked(answer) => {
                return self.finish(call, &answer, sink, selected, exchange)
            }
            DeferredAnswer::Unwalked(answer) => answer,
        };
        tally_answer(false);
        let demux = self.proxy.instance().methods & p::M_DEMUX != 0;
        let declaration = match self.declaration() {
            Ok(declaration) => declaration,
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
            selected,
            exchange,
            sink,
            &mut |observation| self.record_metric(observation),
        )
        .map_err(|judged| match judged {
            Judged::Envelope(envelope) => self.charged(envelope),
            Judged::Decode(reason) => PortError::Call(CallError::Fault(reason)),
        })
    }

    /// One METRIC of a whole answer, into the instance's recorder (if it records). The only way a plane
    /// answer's METRIC reaches the recorder: `decode_recording` calls it once the whole answer passed.
    fn record_metric(&self, observation: MetricObsIn<'_>) {
        if let Some(metrics) = &self.metrics {
            metrics.record_wire(observation);
        }
    }

    /// An envelope refusal of a deferred answer, charged to the instance exactly as the call layer charges the
    /// refusals it finds (quarantine, `plugin_fault`).
    #[cold]
    fn charged(&self, envelope: FaultReason) -> PortError {
        PortError::Call(self.proxy.instance().charge(envelope))
    }

    /// How the call layer judges the envelope of a call on session `s`: deferred to the one walk only when `s`
    /// runs on this adapter's own instance, the one [`Self::charged`] charges (else whole, as before).
    fn envelope_for(&self, s: &PlaneSession) -> Envelope {
        if Arc::ptr_eq(self.proxy.instance(), s.instance()) {
            Envelope::Deferred
        } else {
            Envelope::Whole
        }
    }
}

/// `PlaneReq.auth`: the caller class (`CALLER_*`) of the admitted request, from the admission class core ran it
/// under (`PlaneIn.auth`, core's own set: principal 1, optional 2, public 4, ticket 8, signed sender 16,
/// operator 32: `busbar_ports::plane::route_who`). A signed sender is `CALLER_SIGNED`; a public caller (the route
/// reads no credential) `CALLER_PUBLIC`; an optional caller `CALLER_ANYONE`; a principal, a core-issued credential
/// (the plane reads its record in `ticket_record`) and an operator `CALLER_HOLDER`. 0 (a call that admits nobody,
/// e.g. `select_resources`) stays 0.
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

/// An opener answered OK without a session token.
fn no_token() -> PortError {
    PortError::Call(CallError::Fault(FaultReason::MissingToken))
}

/// Copies core's admin argument (already §8.8 records) into the request buffer, record by record.
fn copy_records(w: &mut impl Writer, arg: &[u8]) -> Result<(), PortError> {
    for rec in Records::new(arg) {
        let rec = rec.map_err(|_| PortError::Refused {
            code: R_INVALID,
            text: "core's plane admin argument is not records".into(),
            error: None,
        })?;
        w.put(rec.tag, rec.body).map_err(|_| PortError::Failed {
            code: failed::F_LIMIT,
            text: "the plane admin argument does not fit the request buffer".into(),
            retry_after_s: None,
            backend_status: None,
            error: None,
        })?;
    }
    Ok(())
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

    fn attempt_classes(&self) -> &[Box<str>] {
        &self.describe.attempt_classes
    }

    fn usage_shared(&self) -> (Arc<[UsageClass]>, Arc<[Box<str>]>) {
        (
            Arc::clone(&self.describe.usage_classes),
            Arc::clone(&self.describe.attempt_classes),
        )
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

    fn upstream_carriers(&self) -> &[Box<str>] {
        &self.describe.upstream_carriers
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
        use busbar_plugin_abi::resource_admission as resources;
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
        // The buffer bound is floored at the first class (4 KiB), so a FAIL record always fits (§3.2);
        // byte_limit is judged on the answer below, not by the buffer.
        let max_out = max_out.max(busbar_ffi::host::CLASSES[0]);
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
        let req = plane_req(req);
        sync_out(max_out, |out| {
            let (session, answer) = self
                .proxy
                .request_as(out, NOW, &req, body, Envelope::Deferred)
                .map_err(PortError::Call)?;
            self.finish_deferred(Call::Request, answer, sink, None, None)?;
            session.ok_or_else(no_token)
        })
    }

    fn upstream(
        &self,
        s: &mut PlaneSession,
        tgt: &TargetIn<'_>,
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        let max_out = self.live()?;
        let view = target(tgt);
        let enabled = self.proxy.instance().facts & (FB_ATTEMPT_USAGE | FB_PREPARED_ESTIMATES) != 0;
        let selected = if enabled {
            attempt_wire::selected_from_admission(tgt.admission)
                .map_err(|r| PortError::Call(CallError::Fault(fault(r))))?
        } else {
            None
        };
        if (enabled && selected.is_none())
            || selected.is_some_and(|selected| selected.attempt != tgt.attempt)
        {
            return Err(PortError::Call(CallError::Fault(misplaced(
                rt::SELECTED_RESOURCE,
            ))));
        }
        sync_out(max_out, |out| {
            let envelope = self.envelope_for(s);
            let answer = session_calls::upstream_as(s, out, NOW, &view, envelope)
                .map_err(PortError::Call)?;
            self.finish_deferred(Call::Upstream, answer, sink, selected, None)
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
                code: busbar_plugin_abi::fail::refused::R_UNSUPPORTED,
                text: "selected channel preparation is unavailable".into(),
                error: None,
            });
        }
        if !Arc::ptr_eq(self.proxy.instance(), s.instance()) {
            return Err(PortError::Call(CallError::Fault(FaultReason::BadInstance)));
        }
        let view = target(tgt);
        sync_out(max_out, |out| {
            let answer = session_calls::channel(s, out, NOW, &view).map_err(PortError::Call)?;
            self.finish(Call::Channel, &answer, sink, None, None)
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
        sync_out(max_out, |out| {
            let envelope = self.envelope_for(s);
            let answer =
                session_calls::piece_as(s, out, NOW, from, exchange, flags, bytes, envelope)
                    .map_err(PortError::Call)?;
            self.finish_deferred(Call::Piece(from), answer, sink, None, Some(exchange))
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
        if !Arc::ptr_eq(self.proxy.instance(), s.instance()) {
            return Err(PortError::Call(CallError::Fault(FaultReason::BadInstance)));
        }
        let (answer, len) = session_calls::piece_fixed(s, out, NOW, from, exchange, flags, bytes)
            .map_err(PortError::Call)?;
        // Same whole-answer validation and failure translation as pooled piece. No effect escapes
        // until the caller classifies the validated fixed backing and admits its complete answer.
        self.finish(
            Call::Piece(from),
            &answer,
            &mut |_| {},
            None,
            Some(exchange),
        )?;
        Ok(len)
    }

    fn decode_fixed_piece(
        &self,
        from: u32,
        exchange: u32,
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
        self.finish(Call::Piece(from), &answer, sink, None, Some(exchange))
    }

    fn rewrite(
        &self,
        s: &mut PlaneSession,
        conversation: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        let max_out = self.live()?;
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
            self.finish_deferred(Call::Rewrite, answer, sink, None, None)
        })
    }

    fn end(&self, s: PlaneSession, sink: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
        let max_out = self.live()?;
        sync_out(max_out, |out| {
            let envelope = self.envelope_for(&s);
            let answer = session_calls::end_as(s, out, NOW, envelope).map_err(PortError::Call)?;
            self.finish_deferred(Call::End, answer, sink, None, None)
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
            self.finish_deferred(Call::Render, answer, sink, None, None)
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
            self.finish_deferred(Call::Probe, answer, sink, None, None)?;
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
            self.finish_deferred(Call::Demux, answer, sink, None, None)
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
                busbar_plugin_abi::host_side::answer::decode_metrics(&answer, &mut |m| {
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

/// ADMIN_TICK answers PUSH* and EMIT* only; ADMIN_CARRIER_END answers nothing; EMIT and PUSH are BadRecords in any
/// other admin answer (§8.6). CATALOG and HYDRATE answers go to core as they are.
fn admin_answer(
    op: u32,
    declaration: Declaration<'_>,
    recs: Records<'_>,
) -> Result<(), FaultReason> {
    if op == p::ADMIN_TICK {
        return walk(Call::Tick, false, declaration, None, recs, &mut |_| {});
    }
    for rec in recs {
        let rec = rec.map_err(fault)?;
        let any = op == p::ADMIN_CARRIER_END && rec.tag != g::METRIC;
        if any || rec.tag == t::EMIT || rec.tag == t::PUSH {
            return Err(misplaced(rec.tag));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use busbar_plugin_abi::records::{Reply, Writer};

    /// PUSH-CORE: a PUSH tail may name its operator CA (PUSH_TRUST) and the plane's reference (PUSH_REF), each at
    /// most once, between PUSH_URL and the headers; anywhere else, or twice, the answer is malformed.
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

    /// DATA-PUSH-HELD-TARGET: a held PUSH (its tail opens with PUSH_REF) names a held target's reference and its
    /// task in that PUSH_REF, then a body, and nothing else: an address, a method or a header is not expressible
    /// in it (malformed). It decodes as the held push, never as an addressed one. A PUSH_TARGET set states the
    /// address, the task and the headers to present; a delete states the task alone; any other flag is
    /// malformed. At most one held PUSH per answer, and none on a tick.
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

    /// A1 open request body (design 4.3): the open-body tag (0x0178) is an empty record of the `upstream`
    /// answer only, at most once; in any other call, twice, or with a payload it is FAULT.
    #[test]
    fn the_open_body_tag_is_one_empty_record_of_the_upstream_answer_only() {
        let describe = PlaneDescribe::default();
        let declaration =
            Declaration::new(0, &describe.usage_classes, &describe.attempt_classes).unwrap();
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
                None,
                None,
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
        use busbar_plugin_abi::resource_admission::{write_echo, DescriptorEcho};
        let describe = PlaneDescribe::default();
        let declaration =
            Declaration::new(0, &describe.usage_classes, &describe.attempt_classes).unwrap();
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
            None,
            None,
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
            None,
            None,
            Records::new(out.as_bytes()),
            &mut |_| panic!("partial delivery")
        )
        .is_err());
        write_echo(&mut out, echo).unwrap();
        assert!(decode_answer(
            Call::Upstream,
            false,
            declaration,
            None,
            None,
            Records::new(out.as_bytes()),
            &mut |_| panic!("partial delivery")
        )
        .is_err());
    }

    /// E01 phase 2 item 5 (ARCH-E13 consumer): a `request` answer's PROJECT_FIELD and CONTENT reach core by
    /// the names and the content type the plane declared; anything it did not declare is a fault, delivered
    /// to nobody.
    #[test]
    fn a_request_answer_hands_on_declared_project_fields_and_the_declared_content() {
        let keys: Vec<Box<str>> = vec!["model".into(), "message_count".into()];
        let bare = Declaration::new(0, &[], &[]).unwrap();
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
                None,
                None,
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

    /// MET-05: a `request` answer's projection is held to the host's caps. A CONVERSATION stated twice, a
    /// CONTENT over 4 MiB or stated twice, a PROJECT_FIELD key stated twice, or a projection fact id (PJ_MEMBER..=
    /// PJ_TEXT_COMPLETE) stated twice is a plane fault, delivered to nobody and counted once on
    /// `busbar_hook_project_over_cap_total{part}`; an answer at every cap is accepted and counts nothing.
    #[test]
    fn a_request_answer_over_the_projection_caps_is_refused_and_counted_once() {
        use busbar_plugin_abi::fail::fact::{
            PJ_MEMBER, PJ_STREAM, PJ_TEXT_COMPLETE, PJ_TOTAL_CHARS,
        };
        let keys: Vec<Box<str>> = vec!["model".into(), "message_count".into()];
        let declaration = Declaration::new(0, &[], &[])
            .unwrap()
            .with_projection(&keys, Some("chat1"));
        let decode = |out: &Reply| {
            let mut delivered = 0usize;
            let (decoded, parts) = over_cap_parts(|| {
                decode_answer(
                    Call::Request,
                    false,
                    declaration,
                    None,
                    None,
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

    /// The declaration the MET-05 tests decode under: its projection keys and a CONTENT type.
    fn projecting(keys: &[Box<str>]) -> Declaration<'_> {
        Declaration::new(0, &[], &[])
            .unwrap()
            .with_projection(keys, Some("chat1"))
    }

    /// Decode one request answer under `declaration`: (accepted, items delivered, parts counted).
    fn decode_counted(declaration: Declaration<'_>, out: &Reply) -> (bool, usize, Vec<String>) {
        let mut delivered = 0usize;
        let (decoded, parts) = over_cap_parts(|| {
            decode_answer(
                Call::Request,
                false,
                declaration,
                None,
                None,
                Records::new(out.as_bytes()),
                &mut |_| delivered += 1,
            )
        });
        (decoded.is_ok(), delivered, parts)
    }

    /// MET-05 (designer 2 point 2): ONE document per answer in total. A CONVERSATION and a CONTENT in one answer
    /// is a second document, refused in either order and counted under the part of the one refused; so is either
    /// stated twice. No in-tree plane states both (busbar-plane-a2a, -decisions, -llm and -mcp state one
    /// CONVERSATION; none states CONTENT).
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

    /// MET-05 (designer 2 point 3): a hook's REWRITE replaces the request's document and is held to that
    /// document's cap: 4 MiB where the plane's document is CONTENT, the plane's whole-answer limit (its max_out,
    /// what holds a CONVERSATION) where it is a CONVERSATION. Over it the rewrite does not fit (IF 8.6).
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

    /// MET-05 (designer 2 point 4): the refusal's WARN names the plane instance, the record tag and its size,
    /// never a byte of the document; it is rate-limited per instance with a counted repeat (the 1st, 2nd, 4th,
    /// 8th... refusal writes one line stating the count), so a plane that faults on every request does not
    /// write one WARN per request. The counter still moves once per refusal.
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

    /// OUTPUT-GATE (pm/OUTPUT-GATE-DESIGN.md section 2.4): the output document reaches core typed by the plane's
    /// D_OUTPUT_CONTENT_TYPE, once per answer, in request and piece answers, with the client records or
    /// the END it states the facts of. A plane that declared no output type, a second OUTPUT, one with neither or
    /// one in any other answer is a fault, delivered to nobody.
    #[test]
    fn a_piece_answer_hands_on_the_declared_output_document_with_the_end() {
        let bare = Declaration::new(0, &[], &[]).unwrap();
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
                None,
                None,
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
        // Owner decision, spec/OUTPUT-GATE-COVERAGE-S2.md: all client-delivery paths can state output.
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
        let bare = Declaration::new(0, &[], &[]).unwrap();
        let declared = bare.with_output(Some("chat1.out"));
        let decode = |declaration, call, out: &Reply| {
            let mut unread = 0;
            decode_answer(
                call,
                false,
                declaration,
                None,
                None,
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

    /// OUTPUT-GATE (pm/OUTPUT-GATE-DESIGN.md section 3, streamed text): a streamed answer states the output
    /// facts of the client records each piece answer carries (its delta), so core can screen a hold-back
    /// window before the END. An OUTPUT riding no client record and no END is a fault; still once per answer.
    #[test]
    fn a_streamed_piece_answer_hands_on_its_output_delta_with_its_client_records() {
        let bare_declaration = Declaration::new(0, &[], &[]).unwrap();
        let declaration = bare_declaration.with_output(Some("chat1.out"));
        let decode = |out: &Reply| -> Result<Vec<String>, FaultReason> {
            let mut got = Vec::new();
            decode_answer(
                Call::Piece(p::FROM_UPSTREAM),
                false,
                declaration,
                None,
                None,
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
        // Plane 2.0: every route states its admission. A catalog route walks core's pools and moves
        // no money; every other route of these tests states scope none, money none, shared callers.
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
            PlaneOut::Expect { class, amount, .. } => format!("expect {class} {amount}"),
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
            None,
            None,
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
        // INTERFACE-MOVE row 2: a WORK_OPEN states its run lifetime.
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

    /// 1.6.0: D_PROTOCOL_AUTH names a declared protocol word, at most once, with a style word and a JSON
    /// object of settings; anything else is refused.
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
        let class = p::UsageClassRec {
            unit: p::UNIT_COUNT,
            flags: 0,
            expected_units: f64::NAN,
        };
        r.put_pod_tail(t::D_USAGE_CLASS, &class, b"tokens.in")
            .unwrap();
        // A token-unit class is added by a declared sum (the pin guard refuses an image without one).
        r.put(
            t::D_UNIT_SUM,
            &busbar_plugin_abi::unit_sum::body("tokens", &["tokens.in"]).unwrap(),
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

    /// GENERIC-UNITS: unit 2 was `UNIT_TOKENS`, retired and never reused. A class stating it (or a unit past
    /// the last) refuses the describe; the same class stated as `UNIT_COUNT` loads.
    #[test]
    fn a_usage_class_stating_the_retired_token_unit_refuses_the_describe() {
        let state = |unit: u32| {
            let mut r = Reply::new();
            route(&mut r, 1, POST, 0, p::CALLER_HOLDER, "/v1/chat");
            let class = p::UsageClassRec {
                unit,
                flags: 0,
                expected_units: f64::NAN,
            };
            r.put_pod_tail(t::D_USAGE_CLASS, &class, b"tokens.in")
                .unwrap();
            describe(&r, p::ALL, 0)
        };
        let retired = p::RETIRED_VALUES
            .iter()
            .find(|(name, _)| *name == "UNIT_TOKENS")
            .map(|(_, number)| *number)
            .expect("UNIT_TOKENS is on the plane retired list");
        assert_eq!(
            state(retired).unwrap_err(),
            DescribeInvalid("describe.usage_class")
        );
        assert!(state(p::UNIT_COUNT).is_ok());
    }

    /// Plane 2.0: the plane-only path items (0x4000-0x4002) load; the two core-written positions are
    /// RFC 6901 pointers to a member, each at most once (D_UPSTREAM_PATH is judged by
    /// `upstream_paths::validate` before this decoder runs).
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

    /// PLUG-NEEDS-2 r24: D_ROUTE_AUTH_PATH, the position core writes its route auth facts at, is an
    /// RFC 6901 pointer to a member, at most once.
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

    /// 1.6.0: the route credential header item is retired: stated anywhere, on any route, it is refused as
    /// retired, never read (the route's carriers come from its bound auth instances).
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
        use busbar_plugin_abi::records::metric::{MX_ADD, MX_COUNTER};
        use busbar_ports::metric::{MetricDecl, Recorder, Scope, Value};

        let recorder = Recorder::new(|_, _, _| panic!("unexpected refusal"));
        let sink = recorder
            .open_sink(
                busbar_plugin_abi::types::KindCode::Plane,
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
            None,
            None,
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
            None,
            None,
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
            None,
            None,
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
        r.put_pod_tail(
            t::EXPECT,
            &p::UsageRec {
                amount: 10,
                scale: 0,
                source: 0,
            },
            b"tokens",
        )
        .unwrap();
        assert_eq!(
            run(Call::Request, &r).unwrap(),
            ["forward false", "want 0x106", "expect tokens 10"]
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

    /// The 2A-move + 2A-sec ruling (a), extended by c1 (XD-REC259): the answer that states the session's ONE
    /// FORWARD, a `request` answer or a `piece(FROM_CORE)` answer before the response (a continuation's walk is known
    /// only after its LOOKUP), may carry ONE WORK_OPEN beside it, in either order: core holds it with the writes,
    /// makes it at the one admission on that walk and answers P_WORK before any upstream. Any other intent beside
    /// the FORWARD (with the WORK_OPEN or without it) and a second WORK_OPEN stay FAULT, in either answer; a FORWARD
    /// after the response (answer first) is the kernel's to refuse (`port_session` ForwardBesideIntent).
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

    /// INTERFACE-MOVE row 25 (MEDIA-ANSWER-FIRST, SDP-NO-TICKET-WALK): an answer that accepts an offer (RENDEZVOUS
    /// RV_ACCEPT) and states no FORWARD may carry, after the accept, the W_* wants of the walk it will forward, where
    /// a FORWARD could stand (`request`, `piece(FROM_CORE)`): the walk's member is admitted with the request, once.
    /// Anywhere else a want with no FORWARD stays a fault: before the accept, after an RV_REMOTE, in a
    /// `piece(FROM_CLIENT)` answer.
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

    /// INTERFACE-MOVE row 25, M1/M2: the walk an accept states is stated once, beside one accept, and only in words
    /// core reads. Each W_* key at most once (a second W_MEMBER, naming another member or the same, is a fault);
    /// wants beside two accepts, or an accept after the wants, state no one walk; an unknown W_* key, a text W_STREAM
    /// or a number W_MEMBER is a fault; at most 16 needs.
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

    /// INTERFACE-MOVE row 25, MC1/MC4 (designer 2A-move 16:06): the adapter proves the accept's walk whole, once,
    /// and the kernel takes it as proved. Two W_STICKY beside one accept state two sticky keys: a fault, never
    /// resolved to either. A sticky key past 256 bytes beside the accept is a fault here (the kernel no longer
    /// judges it a second time), never a walk resolved without it. One, within the bound, is read.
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

    /// PT2b F12: a retired plane fact (F_MEMBER 0x200, F_TASK_ID 0x206, F_UPSTREAM_REQUEST_ID 0x208,
    /// F_UPSTREAM_STATUS 0x209) is no want: an answer stating one stays an opaque fact no reader of core takes
    /// (it is no declared key, so no label, no attribute), never a walk constraint.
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

    /// PT2b F12: the plane-specific wants W_CAPABILITY and W_AFFINITY are retired (`RETIRED_VALUES`). Beside an
    /// accept only the wants core reads are stated: a retired one, in either shape, is a fault, never a sticky
    /// key or a constraint read under the generic name.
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

    /// INTERFACE-MOVE row 25, MC5: an accept's walk never stands beside an ATTEMPT. The accept's wants are read in a
    /// `request` or `piece(FROM_CORE)` answer only, and an ATTEMPT stands only in an `upstream` or
    /// `piece(FROM_UPSTREAM)` answer: the pair cannot arrive, so the kernel skips nothing. In a
    /// `piece(FROM_UPSTREAM)` answer the one want is the raised W_NEEDS of a failure, never an accept's walk.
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
        use busbar_plugin_abi::need::credential;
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
            None,
            None,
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
        let declaration =
            Declaration::new(0, &describe.usage_classes, &describe.attempt_classes).unwrap();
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
                None,
                None,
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

    /// E01 phase 2: a held-request CHANNEL is stated on CARRIER_DEFAULT (core's one held-request channel) and
    /// needs its head; the retired carrier numbers are refused (1.6.0).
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
            None,
            None,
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

    /// PS-8: a STORE may mark its record retained (LK_RETAIN, bounded by D_RETAIN_MAX), in the caller's scope
    /// or the instance's; a chain entry is never retained.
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
            None,
            None,
            Records::new(r.as_bytes()),
            &mut |o: PlaneOut<'_>| seen.push(label(&o)),
        )?;
        Ok(seen)
    }

    /// 1.6 growth (plane.rs FC_RETRY_ELSEWHERE, FC_MEMBER_DOWN): a plane answer may class its failure as
    /// either; a class past the last one the contract names is still malformed.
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

    /// 1.6 growth (plane.rs W_NEEDS): a need is FACT_TEXT `<want-key>=<decimal u64>` naming a capacity the
    /// plane declared (D_WANT_KEY); it rides a FORWARD (the first need) or a `piece(FROM_UPSTREAM)` answer
    /// whose ATTEMPT continues the walk (ATT_RETRY or ATT_HARD, any class: the raised need). Any other need
    /// is malformed or misplaced.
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
                None,
                None,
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

    /// D-MEDIA-GENERIC-PATH: EX_MSG takes MSG_FLUSH alone with an empty tail and MSG_PACED beside MSG_TEXT or
    /// MSG_BINARY only (never MSG_ASK, never with MSG_FLUSH); every other shape is FAULT. An empty message without
    /// MSG_FLUSH decodes as before, keeps its flags and never becomes a flush. Whether the stream is a media
    /// stream of a rendezvous exchange is core's to judge (the kernel's write of EX_MSG).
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

/// PERF-ANSWER-ONE-WALK condition 1: the old three-walk judge, kept as the differential reference.
#[cfg(test)]
#[path = "plane_old_judge.rs"]
mod old_judge;

#[cfg(test)]
#[path = "plane_answer_differential_tests.rs"]
mod answer_differential_tests;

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

    /// 1.6.0: the plane route challenge item is retired: stated in any shape, it is refused as retired,
    /// never read (the 401 challenge comes from the bound auth instance's D_CHALLENGE).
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

    /// TOOLKIND: the kinds a plane checks a grant under that no route states are kept as the
    /// image wrote them, once each, in the generic kind grammar; anything else refuses the image.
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
