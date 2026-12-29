// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Request execution on a plane route: grant checks, `render(RENDER_CATALOG)`, plane session asks (`LOOKUP`,
//! `STORE`, `ENTITLE`, `TRUST`), member failover walks, upstream chunked relays, and unit sealing.

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::pin::{pin, Pin};
use std::sync::Arc;
use std::time::{Duration, Instant};

use busbar_host::carriers::{DialError, Msg, Request, Respond, UpEvent, Upstream};
use busbar_host::kinds::{body_followed_by_end, Event, Plane};
use busbar_plugin_sdk::fail::{failed, refused};
use busbar_plugin_sdk::ffi::Status;
use busbar_plugin_sdk::host_side::codec::plane::answer::{
    decode_answer, decode_deferred_answer, Call, PlaneDeferredErr, Silent,
};
use busbar_plugin_sdk::host_side::codec::plane::out::{FactRef, PlaneOut};
use busbar_plugin_sdk::host_side::codec::plane::{
    core_carrier, encode_catalog, encode_committed, encode_entitle_answers, encode_lookup_hits,
    encode_refusal, encode_set_answers, encode_work_answers, MemberSetAnswer, WorkAnswer,
};
use busbar_plugin_sdk::host_side::HostOut;
use busbar_plugin_sdk::host_side::{
    answer::{Answer, DeferredAnswer},
    codec::plane::usage::Declaration,
};
use busbar_plugin_sdk::plane::{self as p, PlaneReq, SessionHandle, Target};
use busbar_plugin_sdk::records::{tag as g, Fixed, Records, Reply, U32Rec, U64Rec, Writer as _};
use busbar_plugin_sdk::secure::{wipe_bytes, SecureVec};
use busbar_plugin_sdk::transport as t;
use busbar_plugin_sdk::types::{Bytes, Pair, Slice, Str};

use crate::audit::{instance_cow, instance_of, intern_class, End, Ledger, Unit, UsageClasses};
use crate::channel::{Attachment, ChannelAsk, ChannelMsg, ExMsgAsk};
use crate::frozen_customer_text as fct;
use crate::grants::Grants;
use crate::pipeline::{answer_core, warn, Serving, BAD_GATEWAY};
use crate::push::{JudgeAsk, PushAsk};
use crate::snapshot::{Member, Route, Secret, Set, Walk};

// Credential and cookie headers withheld from every plane request.
const WITHHELD: [&str; 6] = [
    "authorization",
    "proxy-authorization",
    "cookie",
    fct::HEADER_API_KEY,
    fct::HEADER_GOOG_API_KEY,
    fct::HEADER_RETIRED_ADMIN,
];
// 403 grant refusal text and RFC 6750 §3.1 `insufficient_scope` challenge.
const DENIED: &str = "Your API key does not have permission to access this resource.";
const CHALLENGE_SCOPE: &[u8] = b"Bearer error=\"insufficient_scope\"";
const DENIED_BODY: &str = r#"{"error":{"code":"forbidden","message":"Your API key does not have permission to access this resource."}}"#;
const MEDIA_NEEDS_CALLER: &str = "a media session needs a verified caller";
const MEDIA_NEEDS_CALLER_BODY: &str =
    r#"{"error":{"code":"forbidden","message":"a media session needs a verified caller"}}"#;
const NO_UPSTREAM: &str = "no upstream is available for this request";
const CONNECT_REQUIRED: &str = "upstream connection required";
const CHALLENGES_DENIED: &str = "too many upstream re-authorizations; try again later";
const RETRY_AFTER: &[u8] = b"1";
/// The most rounds of asks one request's answers may chain before core stops answering them.
const ASK_ROUNDS: usize = 16;
/// How often, and how many times more, an out-of-band line is offered to a stdio output queue that is full.
const EMIT_RETRY: Duration = Duration::from_millis(20);
const EMIT_TRIES: u32 = 100;
/// How often an idle wait looks whether its caller left.
const CALLER_POLL: Duration = Duration::from_secs(1);
/// The least silence between two reads of a response body that ends it: a stream pauses for longer than its head may take.
const BODY_IDLE: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 300 });

/// Out-of-band line emitter callback for `--stdio` sessions (`carrier_id, line_bytes -> emitted`).
pub(crate) type LineEmitFn = dyn Fn(u64, &[u8]) -> bool + Send + Sync;

/// Line-carrier context for `--stdio` sessions: carrier id, out-of-band EMIT sink, stop signal, and detached cap.
pub(crate) struct LineContext {
    pub(crate) carrier: u64,
    pub(crate) emit: Arc<LineEmitFn>,
    pub(crate) stop: tokio::sync::watch::Receiver<bool>,
    pub(crate) detached: Arc<tokio::sync::Semaphore>,
    pub(crate) permit: std::sync::Mutex<Option<tokio::sync::OwnedSemaphorePermit>>,
}

impl std::fmt::Debug for LineContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LineContext")
            .field("carrier", &self.carrier)
            .finish()
    }
}

/// Who a unit is metered under: the node's ledger, and the caller's key and its group when a key was presented.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Meter<'m> {
    pub(crate) ledger: &'m Ledger,
    pub(crate) key: Option<&'m str>,
    pub(crate) group: Option<&'m str>,
    /// The key table the key stands in (its live answer is cut once it no longer does), what its credential was
    /// verified at, and the delegated token ids it came through.
    pub(crate) keys: Option<&'m crate::authn::Keys>,
    pub(crate) held: Option<(&'m crate::authn::Held, &'m [String])>,
    /// The operator's own egress (a plane's admin verb, [`crate::pipeline::Node::admin_verb`]): the one place a sighting
    /// fetch (W_SIGHT) may reach a member.
    pub(crate) operator: bool,
    /// `telemetry.response_headers.route_policy`: stamp `x-busbar-route-policy` and `x-busbar-route-target` on served calls.
    pub(crate) route_headers: bool,
    /// Core issuer and delegated client id when authenticated via an issuer-minted access token.
    pub(crate) minted_via: Option<(&'m str, &'m str)>,
    /// Sealed record carried by a core-issued resource ticket (`PlaneReq.ticket_record`).
    pub(crate) ticket_record: &'m [u8],
    /// Whether this request authenticated via a core-issued resource ticket (blocks re-issuing tickets).
    pub(crate) ticketed: bool,
    /// Owning node and verified caller principal (for plane-scoped `CREDENTIAL` delegation intents).
    pub(crate) node: Option<&'m crate::pipeline::Node>,
    pub(crate) principal: Option<&'m crate::authn::Principal>,
    /// Line-carrier session state (`--stdio`), `None` for HTTP/network exchanges.
    pub(crate) line: Option<&'m LineContext>,
    /// Upstream response head budget (`limits.upstream_request_timeout_secs`, default 300 s).
    pub(crate) head_timeout: Duration,
    /// What the unit may spend, for a hook's child call: usage past it cuts the exchange.
    pub(crate) cap: Option<&'m crate::hooks::ChildCap>,
}

impl_one! {
    fn cached_mono() -> Instant { busbar_plugin_sdk::host_side::cached_mono_instant() }
    /// Serves `request` on the plane route `route` matched, for a caller holding `grants`; `id` is its request id. The
    /// unit is sealed under `meter` when it ends, however it ended.
    pub(crate) async fn run<R: Respond>(serving: &Serving, route: &Route, request: &Request, id: u64, caller: (&Grants, Option<&str>, &[&str]), meter: Meter<'_>, out: &mut R) { let cell = std::cell::RefCell::new(crate::pipeline::Wrapped::new(out, None)); let state = Cell::new(crate::pipeline::AsyncState::Idle); let dyn_out = crate::pipeline::DynOut::new(&cell, &state); let scan = crate::pipeline::scan_head(&request.head); let inner = std::pin::pin!(run_dyn(serving, route, (request, &scan), id, caller, meter, dyn_out)); crate::pipeline::drive_loop(&cell, &state, inner).await; }
    fn request_path_of(head: &[u8]) -> String { Records::new(head).flatten().find(|r| r.tag == g::H_PATH).and_then(|r| r.text().ok()).unwrap_or("").split('?').next().unwrap_or("").to_owned() }
    impl Meter<'_> { fn issues_as_itself(&self) -> bool { !self.ticketed && !matches!(self.principal, Some(crate::authn::Principal::Delegate { .. })) } }
}

/// Single non-generic exchange implementation driven via [`crate::pipeline::DynOut`].
pub(crate) async fn run_dyn(
    serving: &Serving,
    route: &Route,
    (request, scan): (&Request, &crate::pipeline::HeadScan<'_>),
    id: u64,
    (grants, subject, extra_catalog): (&Grants, Option<&str>, &[&str]),
    meter: Meter<'_>,
    out: crate::pipeline::DynOut<'_>,
) {
    let since = cached_mono();
    let arrived_ms = crate::trust::cached_wall_ms();
    // Declared before the unit's guard, so it is given back only once the unit is sealed.
    let mut hold = None;
    // The client side and its unit are filled in where they stay, not built elsewhere and moved here. Not live until then:
    // a half-stated unit is never sealed.
    let mut unsealed = Unsealed {
        client: ToClient::new(out),
        works: &serving.works,
        route,
        ledger: meter.ledger,
        since,
        live: false,
    };
    let client = &mut unsealed.client;
    client.unit.request_id = id;
    client.unit.arrived_ms = arrived_ms;
    client.unit.instance = instance_cow(&serving.snapshot.term);
    client.unit.key = meter.key.map(str::to_owned);
    client.unit.group = meter.group.map(str::to_owned);
    client.unit.minted_via = meter
        .minted_via
        .map(|(issuer, client)| (issuer.to_owned(), client.to_owned()));
    client.unit.money = route.money;
    client.unit.counted = route.charges.as_ref().is_some_and(Vec::is_empty);
    client.unit.entry_span = meter
        .ledger
        .has_traces()
        .then(|| {
            serving
                .snapshot
                .entry_span(route, Records::new(&request.head))
                .map(str::to_owned)
        })
        .flatten();
    client.cold = (serving.has_output_hooks || serving.has_send_hooks).then(|| {
        Box::new(ToClientCold {
            output_gate_buf: serving.has_output_hooks.then(SecureVec::new),
            request_path: Some(request_path_of(&request.head)),
            ..ToClientCold::default()
        })
    });
    // Wire post-response `FB_SETTLE` callback only when the verifying auth plugin declares `FB_SETTLE`.
    wire_auth_settle(client, serving, route.id, meter, scan.method);
    client.records = Some(&serving.records);
    client.who.subject = subject;
    client.who.provider = match meter.principal {
        // A ticket a key was issued names no provider: its caller is the key itself.
        Some(crate::authn::Principal::Identity { provider, .. }) => {
            Some(provider.as_str()).filter(|p| !p.is_empty())
        }
        _ => None,
    };
    client.keys = meter.keys;
    client.push = serving.push.as_deref().map(|hub| (hub, meter.node));
    client.grants = Some(grants);
    client.operator = meter.operator;
    client.record_labels = meter.ledger.has_traces();
    client.route_headers = meter.route_headers.then_some(route.id);
    client.line_emit = meter.line.map(|l| l.emit.as_ref());
    client.head_timeout = meter.head_timeout;
    client.cap = meter.cap;
    let held = meter.keys.zip(meter.key).zip(meter.held);
    client.standing = held.and_then(|((keys, id), (held, ids))| {
        crate::standing::Standing::admit(keys, id, held, ids)
    });
    client.extra_plane_slots.0 = Some(meter.ledger);
    client.issues_self = meter.issues_as_itself();
    unsealed.live = true;
    let client = &mut unsealed.client;
    let mut handed_off = false;
    // Flat H1 passthrough runs synchronously through plane request + upstream head prep, then awaits ONLY upstream I/O;
    // any non-flat path (hooks, catalog, channels, BYOK, failover, errors) is boxed out of this future frame.
    let served = dispatch_exchange(
        (serving, route, (request, scan), id),
        (grants, subject, extra_catalog, meter),
        client,
        (&mut hold, &mut handed_off, since),
    )
    .await;
    if handed_off {
        unsealed.live = false;
        return;
    }
    if served.is_ok() && client.error.is_none() && client.needs_output_gate() {
        let term = serving.snapshot.term.as_str();
        let _ = Box::pin(drain_output_gate(serving, term, client)).await;
    }
    let clean = served.is_ok() && client.error.is_none();
    if !client.pending_runs.is_empty() || !clean {
        finish_client_runs(&serving.works, clean, client);
    }
    if clean && client.error.is_none() {
        if !client.writes.is_empty() || !client.pending_emits.is_empty() {
            Box::pin(client.settle()).await;
        }
    } else {
        client.clear_writes();
        client.pending_runs.clear();
    }
    if served.is_ok() && client.error.is_none() {
        if let Some(why) = client.standing.as_ref().and_then(|st| st.now_lost()) {
            let standing = client.standing.clone();
            let status = u32::from(client.unit.status);
            let _ = cut_lost(standing.as_ref(), why, client, status);
        } else {
            if client.has_auth_settle() && client.head.is_some() && !client.began {
                Box::pin(client.run_auth_settle()).await;
            }
            if let Err(why) = client.emit_pending_end() {
                client.error = Some(why);
            }
            if client.error.is_none() {
                client.record_flush();
                if client.out.has_pending() {
                    let _ = client.flush().await;
                }
            }
        }
    }
    let failed = served.err().or(client.error.take());
    let core_failed = |client: &mut ToClient<'_>| {
        answer_core(&mut client.out, 502, BAD_GATEWAY, &[]);
        client.unit.status = 502;
        client.unit.body_bytes = BAD_GATEWAY.len() as u64;
        if client.unit.end != End::CallerGone {
            client.unit.end = End::Failed;
        }
    };
    if let Some(why) = failed {
        client.clear_pending_response();
        warn(&format!("exchange failed: {why}"));
        if client.began {
            client.out.cut();
            if client.unit.end == End::Completed {
                client.unit.end = End::Failed;
            }
        } else if client.billing_unavailable {
            answer_core(&mut client.out, 503, crate::pipeline::UNAVAILABLE, &[]);
            client.unit.status = 503;
            client.unit.body_bytes = crate::pipeline::UNAVAILABLE.len() as u64;
            client.unit.end = End::Refused("durability_unavailable");
        } else if client.unit.end != End::Refused("revoked") {
            core_failed(client);
        }
    } else if !client.ended
        && !client.began
        && client.unit.end != End::Refused("revoked")
        && client.unit.end != End::CallerGone
    {
        core_failed(client);
    } else if !client.ended {
        client.out.cut();
        if client.unit.end == End::Completed {
            client.unit.end = End::Failed;
        }
    }
    let mut unit = std::mem::take(&mut client.unit);
    client.pending_runs.clear();
    let slots = client.extra_plane_slots.take();
    let walked_set = client.walked_set.take();
    unsealed.live = false;
    finish_unit(&mut unit, route, since);
    if let Some(hooks) = &serving.hooks {
        let notify_attached = unit_hooks(serving, &unit, walked_set.as_deref());
        if hooks.has_notify_work(&notify_attached) {
            let outcome = tap_outcome(&unit);
            hooks.notify_exchange(
                (&notify_attached, unit.group.as_deref()),
                unit.status,
                unit.member.as_deref(),
                outcome,
            );
        }
    }
    if unit.attempts == 0 && matches!(unit.end, End::Refused("hook_veto")) {
        if let Some(h) = hold.as_mut() {
            h.refund();
        }
    }
    meter.ledger.seal_with_slots(unit, slots);
    drop(hold);
}

impl_one! {
    /// The unit's own end: the classes its route charges, and how long it took.
    fn finish_unit(unit: &mut Unit, route: &Route, since: Instant) { if let Some(allowed) = &route.charges { unit.classes.retain(|(class, _)| allowed.iter().any(|name| name.as_str() == class.as_ref())); } let took = cached_mono().saturating_duration_since(since); unit.total_us = u64::try_from(took.as_micros()).unwrap_or(u64::MAX); }
    /// The word a response tap is told: `ok` for an answer below 400, `rejected_by_gate` for one a gate blocked at any stage.
    fn tap_outcome(unit: &Unit) -> &'static str { match unit.end { _ if unit.hook.is_some() || unit.end == End::Refused("hook_veto") => "rejected_by_gate", End::Completed if unit.status < 400 => "ok", End::Completed | End::Failed => "failed", End::Refused(why) => why, End::CallerGone => "caller_gone" } }
}

/// A request's client side until its unit is sealed. Dropped before that (a worker ending its drain window drops what still
/// runs, a child dispatch times out), it seals the unit as failed, so what was spent upstream is billed and audited.
struct Unsealed<'c, 'o> {
    client: ToClient<'o>,
    works: &'c crate::pipeline::WorkBook,
    route: &'c Route,
    ledger: &'c Ledger,
    since: Instant,
    live: bool,
}

impl Drop for Unsealed<'_, '_> {
    fn drop(&mut self) {
        if !self.live {
            return;
        }
        let client = &mut self.client;
        finish_client_runs(self.works, false, client);
        let mut unit = std::mem::take(&mut client.unit);
        if unit.end == End::Completed {
            unit.end = End::Failed;
        }
        finish_unit(&mut unit, self.route, self.since);
        self.ledger
            .seal_with_slots(unit, client.extra_plane_slots.take());
    }
}

impl_one! {
    /// The unit and classes a run's final usage is billed as: to the key that opened it, once. Nothing is billed for a run that
    /// was claimed, has expired or is another caller's (BUSBAR-7117). A run this book never held (its node restarted) is billed
    /// to the caller stating it, once for its reference.
    pub(crate) fn apply_run_usage_classes( works: &crate::pipeline::WorkBook, subject: Option<&str>, run_ref: &str, run_classes: UsageClasses, unit: &Unit, ) -> Option<(Unit, UsageClasses)> { if run_classes.is_empty() { return None; } let split_for = match works.claim_run_usage(run_ref, subject) { crate::pipeline::RunClaim::AlreadyClaimed | crate::pipeline::RunClaim::Expired | crate::pipeline::RunClaim::SubjectMismatch => return None, crate::pipeline::RunClaim::Claimed(entry) => Some(entry), crate::pipeline::RunClaim::Missing => None, }; let mut run_unit = unit.clone(); run_unit.classes.clear(); run_unit.request_fees = Some(0); run_unit.money = true; if let Some(entry) = split_for { if entry.key.is_some() { run_unit.key = entry.key; }; if entry.group.is_some() { run_unit.group = entry.group; } } Some((run_unit, run_classes)) }
}

/// One `I_ISSUE_FOR_RESOURCE` ask stated by a plane.
struct IssueAsk {
    check: u32,
    flags: u32,
    ttl_s: u64,
    resource: String,
    record: Vec<u8>,
}

/// One `CREDENTIAL` ask stated by a plane.
struct CredAsk {
    check: u32,
    flags: u32,
    argument: Vec<u8>,
}

/// One `WORK` (`WORK_OPEN` / `WORK_FIND` / `WORK_SETTLE`) ask stated by a plane.
struct WorkAsk {
    check: u32,
    op: u32,
    target: Option<String>,
    reference: Option<String>,
    /// What `WORK_OPEN` states; the codec refuses one without it.
    lifetime_s: Option<u32>,
}

const MSG_MASK: u32 = t::MSG_TEXT | t::MSG_BINARY | t::MSG_FIN;
const MAX_OUTPUT_GATE_BYTES: usize = 16 * 1024 * 1024;

impl_one! {
    fn transport_msg_kind(flags: u32) -> Option<u64> { if flags & t::MSG_BINARY != 0 { Some(busbar_plugin_sdk::hook::MESSAGE_BINARY) } else if flags & t::MSG_TEXT != 0 { Some(busbar_plugin_sdk::hook::MESSAGE_TEXT) } else { None } }
    fn plane_msg_kind(flags: u32) -> Option<u64> { if flags & p::MSG_BINARY != 0 { Some(busbar_plugin_sdk::hook::MESSAGE_BINARY) } else if flags & p::MSG_TEXT != 0 { Some(busbar_plugin_sdk::hook::MESSAGE_TEXT) } else { None } }
    fn effective_wire_format<'a>(serving: &'a Serving, protocol: &'a str, member: Option<&str>) -> &'a str { let term = serving.snapshot.term.as_str(); if !protocol.is_empty() && protocol != term { return protocol; } member.and_then(|n| serving.snapshot.members.iter().find(|m| m.name == n)).map(|m| m.protocol.as_str()).filter(|p| !p.is_empty()).unwrap_or(term) }
    async fn gate_ex_msgs(serving: &Serving, protocol: &str, chans: &[Attachment], ex_msgs: &mut [ExMsgAsk], client: &mut ToClient<'_>) -> bool {
        let Some(hooks) = serving.hooks.as_ref() else { return false; };
        let attached = unit_hooks(serving, &client.unit, client.walked_set.as_deref());
        if !hooks.has_send_work(&attached) { return false; }
        let (term, wire) = (serving.snapshot.term.as_str(), effective_wire_format(serving, protocol, client.unit.member.as_deref()));
        for msg in ex_msgs.iter_mut().filter(|m| chans.iter().any(|a| a.exchange() == m.exchange)) {
            let meta = crate::hooks::HookMeta::send(term, client.unit.provider.as_deref().unwrap_or(""), term, plane_msg_kind(msg.flags));
            let path = client.request_path().unwrap_or("/");
            if let Err(reject) = hooks.gate_send((&attached, client.unit.group.as_deref()), ("MSG", path, wire), &mut msg.bytes, false, meta).await { reject_hook(None, client, &reject); return true; }
        }
        false
    }
}

/// The hooks screening `unit`'s answer: its section's, its member's, those of the set it was admitted under and those of
/// the set its walk is on (`walked`), so a fallback set's gates screen what the fallback serves.
fn unit_hooks<'a>(serving: &'a Serving, unit: &Unit, walked: Option<&str>) -> Vec<&'a str> {
    let member = unit
        .member
        .as_deref()
        .and_then(|n| serving.snapshot.members.iter().find(|m| m.name == n));
    set_hooks(serving, [unit.named.as_deref(), walked], member)
}

impl_one! {
    /// The hooks of the section, of the admitted and the walked set (once when they are one) and of `member`.
    fn set_hooks<'a>( serving: &'a Serving, [admitted, walked]: [Option<&str>; 2], member: Option<&'a Member>, ) -> Vec<&'a str> { let set_of = |name: Option<&str>| name.and_then(|n| serving.snapshot.sets.iter().find(|s| s.name == n)); let mut out = section_and_entry_hooks(serving, set_of(admitted).map(Walk::Set), member); if let Some(set) = set_of(walked).filter(|_| walked != admitted) { out.extend(set.hooks.iter().map(String::as_str)); } out }
}

/// Collects hook names attached to `serving`'s section and optionally the active walk or member.
fn section_and_entry_hooks<'a>(
    serving: &'a Serving,
    walk: Option<Walk<'a>>,
    member: Option<&'a Member>,
) -> Vec<&'a str> {
    let mut out: Vec<&'a str> = serving
        .snapshot
        .section_hooks
        .iter()
        .map(String::as_str)
        .collect();
    if let Some(walk) = walk {
        match walk {
            Walk::Set(set) => out.extend(set.hooks.iter().map(String::as_str)),
            Walk::Member(at) => {
                if let Some(m) = serving.snapshot.members.get(at) {
                    out.extend(m.hooks.iter().map(String::as_str));
                }
            }
        }
    }
    if let Some(m) = member {
        out.extend(m.hooks.iter().map(String::as_str));
    }
    out
}

#[derive(Default)]
struct SessionAsks {
    channels: Vec<ChannelAsk>,
    ch_ready: Vec<(u32, Vec<u8>)>,
    ex_msgs: Vec<ExMsgAsk>,
    signals: Vec<(u32, Vec<u8>)>,
    lookups: Vec<(u32, u32, Vec<u8>)>,
    entitles: Vec<(u32, String)>,
    wake_at: Option<u64>,
    finish: bool,
}

impl SessionAsks {
    fn extend(&mut self, other: Self) {
        self.channels.extend(other.channels);
        self.ch_ready.extend(other.ch_ready);
        self.ex_msgs.extend(other.ex_msgs);
        self.signals.extend(other.signals);
        self.lookups.extend(other.lookups);
        self.entitles.extend(other.entitles);
        if other.wake_at.is_some() {
            self.wake_at = other.wake_at;
        }
        self.finish |= other.finish;
    }

    fn take(&mut self, item: &PlaneOut<'_>) -> bool {
        match item {
            PlaneOut::Channel {
                exchange,
                carrier,
                flags,
                framing,
                key,
                head,
            } => self.channels.push(ChannelAsk {
                exchange: *exchange,
                carrier: *carrier,
                flags: *flags,
                framing: *framing,
                key: (*key).to_owned(),
                head: head.rest().into(),
            }),
            PlaneOut::ChReady { exchange, tail } => self.ch_ready.push((*exchange, tail.to_vec())),
            PlaneOut::ExMsg {
                exchange,
                flags,
                bytes,
                ..
            } => self.ex_msgs.push(ExMsgAsk {
                exchange: *exchange,
                flags: *flags,
                bytes: (*bytes).into(),
            }),
            PlaneOut::Signal { flags, key } => self.signals.push((*flags, key.to_vec())),
            PlaneOut::Lookup { flags, limit, key } => {
                self.lookups.push((*flags, *limit, key.to_vec()));
            }
            PlaneOut::Entitle { check, grant } => {
                self.entitles.push((*check, (*grant).to_owned()));
            }
            PlaneOut::WakeAt(at) => self.wake_at = Some(*at),
            PlaneOut::Finish => self.finish = true,
            _ => return false,
        }
        true
    }

    fn mark_ready(&mut self, chans: &[Attachment]) {
        for (ex, tail) in self.ch_ready.drain(..) {
            if let Some(att) = chans.iter().find(|a| a.exchange() == ex) {
                att.mark_ready(&tail);
            }
        }
    }

    async fn flush(
        &mut self,
        serving: &Serving,
        (protocol, walked): (&str, bool),
        chans: &mut [Attachment],
        client: &mut ToClient<'_>,
    ) -> Result<(), String> {
        // Output is screened first: a refused answer writes, signals and sends nothing.
        if client.error.is_none() {
            let _ = drain_output_gate(serving, protocol, client).await;
        }
        if let Some(why) = client.error.clone() {
            client.clear_writes();
            self.signals.clear();
            client.pending_runs.clear();
            return Err(why);
        }
        if client.vetoed {
            self.signals.clear();
            self.ex_msgs.clear();
            return Ok(());
        }
        if !self.ex_msgs.is_empty()
            && gate_ex_msgs(serving, protocol, chans, &mut self.ex_msgs, client).await
        {
            self.signals.clear();
            self.ex_msgs.clear();
            client.pending_runs.clear();
            return Ok(());
        }
        if !client.pending_runs.is_empty()
            && (!client.writes.is_empty() || !self.signals.is_empty())
        {
            admit_run_usage(serving, client)?;
        }
        client.settle().await;
        fire_signals(serving, &mut self.signals, client.who);
        self.mark_ready(chans);
        for msg in self.ex_msgs.drain(..) {
            if let Some(att) = chans.iter_mut().find(|a| a.exchange() == msg.exchange) {
                if let Err(why) = att.send(msg.flags, &msg.bytes).await {
                    if !walked || att.is_watch() {
                        client.upstream_fault = true;
                        return Err(why);
                    }
                    // The walk reads what it still holds, then tells the plane it is lost, as when its peer died.
                    att.fall_out(&why);
                }
            }
        }
        Ok(())
    }
}

/// Upstream body captured inline from `Plane::request` when `RQ_INLINE_TARGET` succeeded.
enum InlineBody {
    Empty,
    Unchanged,
    Owned(SecureVec),
}

/// Speculative upstream exchange 0 plan emitted inline during `Plane::request` for `member_idx`.
struct InlineUp {
    member_idx: usize,
    flags: u32,
    head: HeadBuf,
    seen_defaults: u64,
    outbound: u32,
    saw_method: bool,
    saw_path: bool,
    head_full: bool,
    aborted: bool,
    /// The plane stated an authorization the member's own replaces, unless the exchange turns out uncredentialed.
    replaced_auth: bool,
    body: InlineBody,
}

/// What one plane answer asked of core: a forward, the member its walk names, its LOOKUP and its ENTITLE asks.
#[derive(Default)]
struct Asks<'s> {
    forward: bool,
    member: Option<Cow<'s, str>>,
    inline_up: Option<InlineUp>,
    /// The turn the inline candidate was picked on, for the walk to start from.
    lead: Option<crate::pipeline::LeadTurn<'s>>,
    sess: SessionAsks,
    issues: Vec<IssueAsk>,
    creds: Vec<CredAsk>,
    works: Vec<WorkAsk>,
    /// Projected content/conversation document emitted under `RQ_PROJECT`: `(bytes, content_type)`.
    content: Option<(SecureVec, Option<String>)>,
    /// Projected facts emitted under `RQ_PROJECT` (`PJ_MEMBER..=PJ_TEXT_COMPLETE`).
    project_facts: Vec<(u32, crate::hooks::ProjectFact)>,
    /// Projected named fields emitted under `RQ_PROJECT` (`PROJECT_FIELD`).
    project_fields: Vec<(String, busbar_plugin_sdk::secure::SecureString)>,
    pushes: Vec<PushAsk>,
    judges: Vec<JudgeAsk>,
    /// `MEMBER_SET_HEALTH` asks `(check, set_name)` answered via `P_SET`.
    set_healths: Vec<(u32, String)>,
    /// Capacity needs stated with `FORWARD` (`W_NEEDS`, e.g. `axles=3`).
    needs: Vec<(String, u64)>,
    /// Sticky affinity key stated with `FORWARD` (`W_STICKY`).
    sticky: Option<String>,
    /// The configured upstream the forward is pinned to (W_UPSTREAM), and whether it is a sighting (W_SIGHT).
    upstream: Option<String>,
    /// Whether the forward not yet walked stated that pin.
    pinned: bool,
    /// The one provider whose members the forward may walk (W_PROVIDER).
    provider: Option<String>,
    sight: bool,
    /// Its SIGHT and TRUST intents.
    trust: crate::trust::Asked,
    /// `DETACH`: keep the session alive after its response or for its listen stream, for the longest TTL stated and
    /// woken by a signal under any of the keys stated.
    detach: Option<(u64, Vec<Vec<u8>>)>,
    /// `RENDEZVOUS(RV_ACCEPT)`: `(exchange, offer_desc)` from a media session door.
    rv_accept: Option<(u32, busbar_plugin_sdk::secure::SecureString)>,
}

async fn exchange_after_request<'s, 'm>(
    (serving, route, request): (&'s Serving, &Route, &Request),
    (grants, subject, meter): (&Grants, Option<&str>, Meter<'m>),
    (req, session, mut buf, mut asks): (&PlaneReq<'_>, Option<SessionHandle>, HostOut, Asks<'s>),
    client: &mut ToClient<'_>,
    (hold_slot, handed_off, since): (&mut Option<crate::audit::Hold<'m>>, &mut bool, Instant),
) -> Result<(), String> {
    let plane = &serving.plane;
    let Some(mut session) = session else {
        if drain_output_gate(serving, serving.snapshot.term.as_str(), client)
            .await
            .is_some()
        {
            return Ok(());
        }
        if let Some(why) = client.error.clone() {
            return Err(why);
        }
        admit_run_usage(serving, client)?;
        client.settle().await;
        fire_signals(serving, &mut asks.sess.signals, client.who);
        fire_signals(serving, &mut client.pending_signals, client.who);
        return Ok(());
    };
    // Routes that check ENTITLE/ISSUE before forwarding (e.g. ephemeral-secret mints) evaluate
    // section route gates first so a gate's refusal answers and audits before any entitlement
    // denial, provider dial, or ticket mint.
    if let Some(hooks) = serving
        .hooks
        .as_ref()
        .filter(|_| !asks.forward && (!asks.sess.entitles.is_empty() || !asks.issues.is_empty()))
    {
        let section_hooks = section_and_entry_hooks(serving, None, None);
        if hooks.has_route_work(None, &section_hooks) {
            let (mut eligible, mut limits) = (Vec::new(), Vec::new());
            let route_content = asks
                .content
                .as_ref()
                .map(|(b, ct)| (b.as_slice(), ct.as_deref()))
                .or_else(|| (!request.body.is_empty()).then_some((request.body.as_slice(), None)));
            let slots = client.child_slots();
            let caller = client.caller_key(hooks, &section_hooks);
            let rv = crate::hooks::RouteView {
                candidates: &[],
                signals: &[],
                content: route_content,
                project_facts: &asks.project_facts,
                project_fields: &asks.project_fields,
                child: meter.node.map(|node| crate::hooks::ChildContext {
                    node,
                    key: meter.key,
                    group: meter.group,
                    subject,
                    slots: &slots,
                    provider: client.who.provider,
                }),
                group: meter.group,
                skip_gates: None,
                identity: caller.as_ref().map(|k| (k.id.as_str(), k.name.as_str())),
                order: &[],
            };
            if let Err(reject) = hooks
                .rank_route_restricted((None, &section_hooks), &rv, &mut eligible, &mut limits)
                .await
            {
                reject_hook(Some((plane, req, &request.body)), client, &reject);
                drop(session);
                return Ok(());
            }
            // A restriction needs members to act on: the walk asks its gate again.
            client.section_route_screened = limits.is_empty();
        }
    }
    // Apply queued STORE/DELETE writes first, then answer LOOKUP/ENTITLE/trust asks until none remain.
    let mut session_chans: Vec<Attachment> = Vec::new();
    let ctx = (serving, route, grants, meter);
    macro_rules! drain {
        () => {
            drain_asks(
                ctx,
                (&mut session, &mut buf),
                (&mut asks, &mut session_chans, hold_slot),
                client,
            )
            .await?
        };
    }
    if asks.detach.is_some() && hold_slot.is_none() && meter.group.is_some() {
        let rc = route.charges.as_deref();
        match admit_line_early(meter.ledger, (meter.group, route.money, rc), client) {
            Ok(hold) => *hold_slot = Some(hold),
            Err(over) => {
                client.clear_writes();
                asks.sess.signals.clear();
                client.clear_pending_response();
                refuse_exhausted((plane, &mut session, &mut buf, client), &over);
                return Ok(());
            }
        }
    }
    if let Some((_, keys)) = &asks.detach {
        client.listen(&serving.signals, keys.clone());
    }
    drain!();
    if asks.rv_accept.is_some() && !client.session_closed && !client.vetoed {
        return Box::pin(finish_rendezvous(
            (serving, route, request),
            (grants, subject, meter),
            (req, session, &mut buf),
            (&mut asks, &mut session_chans, client),
            (hold_slot, handed_off, since),
        ))
        .await;
    }
    if asks.forward && !client.session_closed && !client.vetoed {
        asks.forward = false;
        let denied = run_forward(
            (serving, route, grants, meter),
            (req, &request.head, &request.body),
            (&mut session, &mut buf),
            (&mut asks, client, hold_slot),
        )
        .await?;
        if denied {
            drop(session);
            return deny(serving, req, &request.body, client);
        }
        if !client.session_closed {
            drain!();
        }
    }
    if let Some((ttl_s, keys)) = client.cold.as_deref_mut().and_then(|c| c.detached.take()) {
        let (ttl, dst) = asks.detach.get_or_insert_with(|| (0, Vec::new()));
        *ttl = (*ttl).max(ttl_s);
        dst.extend(keys);
    }
    if asks.detach.is_some() && !asks.sess.finish && !client.session_closed && !client.vetoed {
        if let Some(early) = Box::pin(finish_detach(
            (serving, route, request),
            (grants, meter),
            (req, &mut session, &mut buf),
            (&mut asks, &mut session_chans, client, hold_slot),
        ))
        .await?
        {
            return Ok(early);
        }
    }
    drop(session_chans);
    finish_session(serving, session, &mut buf, &mut asks.sess.signals, client).await
}

#[cfg(test)]
async fn exchange<'m>(
    serving: &Serving,
    route: &Route,
    request: &Request,
    id: u64,
    (grants, subject, extra_catalog): (&Grants, Option<&str>, &[&str]),
    meter: Meter<'m>,
    client: &mut ToClient<'_>,
    handoff: (&mut Option<crate::audit::Hold<'m>>, &mut bool, Instant),
) -> Result<(), String> {
    let scan = crate::pipeline::scan_head(&request.head);
    dispatch_exchange(
        (serving, route, (request, &scan), id),
        (grants, subject, extra_catalog, meter),
        client,
        handoff,
    )
    .await
}

impl_one! {
    type FlatReq<'s, 'r> = (&'s Serving, &'r Route, (&'r Request, &'r crate::pipeline::HeadScan<'r>), u64); type WalkLast = (u16, u32, &'static str); type LastUp = Option<(u32, Option<Vec<u8>>)>;
    /// One prepared flat attempt. A request dropped while its upstream works drops it whole: the slot goes back before the lane is free.
    struct FlatH1<'s, 'r> { began: Option<Instant>, send_body: SendBody<'r>, head: HeadBuf, buf: HostOut, session: SessionHandle, budget_guard: crate::pipeline::BudgetGuard<'s>, lease: crate::pipeline::LaneLease<'s>, rem_order: crate::pipeline::Ordered<'s>, member: &'s Member, at: usize, walk: Walk<'s> }
    struct SlowAfter<'s> { session: Option<SessionHandle>, buf: HostOut, asks: Asks<'s> }
    struct Preplanned<'s> { at: usize, member: &'s Member, lease: crate::pipeline::LaneLease<'s>, budget_guard: crate::pipeline::BudgetGuard<'s>, ch_ctx: Option<ChanLoop>, inline_up: Option<InlineUp>, headed: bool }
    struct WalkResume<'s> { rem_order: Option<crate::pipeline::Ordered<'s>>, any_eligible: bool, hops: u64, n: usize, indeterminate_stop: bool, last: WalkLast, last_upstream: LastUp, needs: Vec<(String, u64)>, began: Option<Instant>, connect: Option<Option<String>>, denied: bool, visited: Vec<usize> }
    struct FlatResume<'s> { walk: Walk<'s>, session: SessionHandle, buf: HostOut, resume: WalkResume<'s>, preplanned: Option<Preplanned<'s>> }
    enum PreparedExchange<'s> { Flat, Done(Result<(), String>), AfterRequest(Box<SlowAfter<'s>>), Resume(Box<FlatResume<'s>>) }
    enum PlainDone { ServedOrDone(Tried), Channels(Box<ChanLoop>), WalkTimedOut(bool) }
    fn walk_state_init<'s>(seconds: u64, resume: Option<WalkResume<'s>>) -> WalkResume<'s> { resume.unwrap_or_else(|| WalkResume { rem_order: None, any_eligible: false, hops: 0, n: 0, indeterminate_stop: false, last: (502, refused::R_NO_ROUTE, "the upstream failed"), last_upstream: None, needs: Vec::new(), began: (seconds != u64::MAX).then(cached_mono), connect: None, denied: false, visited: Vec::new() }) }
    fn walk_left(began: Option<Instant>, seconds: u64) -> Duration { match began { Some(at) => Duration::from_secs(seconds).saturating_sub(cached_mono().saturating_duration_since(at)), None => Duration::MAX } }
    fn failover_last(indeterminate: bool, left: Duration, fallback: WalkLast) -> WalkLast { if !indeterminate && left.is_zero() { (503, refused::R_NO_ROUTE, NO_UPSTREAM) } else { fallback } }
    const NOT_TRUSTED: WalkLast = (403, refused::R_NOT_TRUSTED, "the counterparty is not trusted");
    /// The walk's answer after its `n`th member failed with `next`: not trusted only while no member before it failed otherwise.
    fn walk_last((last, n): (WalkLast, usize), next: WalkLast) -> WalkLast { if n > 1 && next.1 == refused::R_NOT_TRUSTED && last.1 != refused::R_NOT_TRUSTED { (503, refused::R_NO_ROUTE, NO_UPSTREAM) } else { next } }
    fn settle_served_lane(serving: &Serving, at: usize, lease: crate::pipeline::LaneLease<'_>, budget_guard: crate::pipeline::BudgetGuard<'_>, breaker: busbar_config::Breaker, client: &ToClient<'_>, (status, retry_after_s, force_penalize): (u32, Option<u64>, bool)) { if client.unit.end != End::Completed || matches!(status, 0 | 401 | 403) || (client.byok.is_some() && status == 429) || (!force_penalize && callers_fault(status, client.byok.is_some())) { serving.leave_lane_neutral(at, lease); } else if (status >= 400 || force_penalize) && retry_after_s.is_some() { serving.leave_lane_retry(at, lease, false, breaker, retry_after_s); } else { serving.leave_lane_with(at, lease, !force_penalize && status < 400, breaker); }; if !force_penalize && spends_budget(status, client) { budget_guard.keep(); } }
    /// Whether a member's answer spends its `max_requests` slot: a 101, or a 2xx the caller got whole or left part-way. A
    /// 2xx whose upstream body failed gives it back.
    fn spends_budget(status: u32, client: &ToClient<'_>) -> bool { match (status, client.unit.status) { (101, 101) => true, (200..=299, 200..=299) => client.unit.end == End::Completed || caller_left(client), _ => false } }
    fn caller_left(client: &ToClient<'_>) -> bool { client.unit.end == End::CallerGone && client.began }
    /// The slot of an attempt that ended without a served answer: spent when the caller left after a 2xx or 101 head, else given back.
    fn settle_cut_budget(budget_guard: crate::pipeline::BudgetGuard<'_>, client: &ToClient<'_>) { if caller_left(client) && spends_budget(u32::from(client.unit.status), client) { budget_guard.keep(); } }
    fn settle_truncated_lane(serving: &Serving, at: usize, lease: crate::pipeline::LaneLease<'_>, budget_guard: crate::pipeline::BudgetGuard<'_>, breaker: busbar_config::Breaker, client: &mut ToClient<'_>, (neutral, retry_after_s): (bool, Option<u64>)) { settle_cut_budget(budget_guard, client); if client.unit.end != End::CallerGone { if neutral { serving.leave_lane_neutral(at, lease); } else { serving.leave_lane_retry(at, lease, false, breaker, retry_after_s); } client.unit.end = End::Failed; } else { serving.leave_lane_neutral(at, lease); } }
    fn finish_walk_exhausted((serving, plane, session, buf, client): (&Serving, &Plane, &mut SessionHandle, &mut HostOut, &mut ToClient<'_>), (start_walk, visited): (Walk<'_>, &[&str]), (any_eligible, denied, connect): (bool, bool, Option<Option<String>>), (last, last_upstream): (WalkLast, LastUp)) -> Result<(), String> { let synth_ra = || match serving.soonest_cooldown_s(start_walk, visited) { Some(s) => Cow::Owned(s.to_string().into_bytes()), None => Cow::Borrowed(RETRY_AFTER) }; if !any_eligible { client.cold_mut().exhaust_retry = Some(ExhaustRetry::Core(synth_ra())); client.unit.end = End::Refused("no_route"); return exhausted((plane, session, buf, client), (503, refused::R_NO_ROUTE, NO_UPSTREAM, None)); } else if denied { return exhausted((plane, session, buf, client), (403, refused::R_DENIED, CHALLENGES_DENIED, None)); } else if let Some(url) = connect { return exhausted((plane, session, buf, client), (403, refused::R_CONNECT_REQUIRED, CONNECT_REQUIRED, url.as_deref())); } let down = |name: &&str| serving.snapshot.sets.iter().find(|s| s.name == *name).is_some_and(|s| s.members.iter().any(|&at| client.only.admits(serving, at) && serving.within_budget(at) && !serving.lane_ready(at))); let (status, code, text) = if last.1 == refused::R_NOT_TRUSTED && visited.iter().any(down) { (503, refused::R_NO_ROUTE, NO_UPSTREAM) } else { last }; client.cold_mut().exhaust_retry = match last_upstream { Some((up_status, raw_ra)) => Some(ExhaustRetry::Upstream { up_status, raw_ra, synth_ra: synth_ra() }), None if status == 503 => Some(ExhaustRetry::Core(synth_ra())), None => None }; exhausted((plane, session, buf, client), (status, code, text, None)) }
    fn next_fallback_set<'s>(serving: &'s Serving, current_walk: Walk<'s>, visited: &[&str]) -> Option<Walk<'s>> { let members = &serving.snapshot.members; let provider = |s: &Set| Some(&members.get(*s.members.first()?)?.provider); match current_walk { Walk::Set(set) => set.fallback.as_deref().filter(|n| !visited.contains(n)).and_then(|n| serving.snapshot.sets.iter().find(|s| s.name == n)).filter(|fb| fb.caller == set.caller && (set.caller.is_none() || provider(fb) == provider(set))).map(Walk::Set), Walk::Member(_) => None } }
    /// An attempt that ended in an error counts against the member only when the member caused it: a store, billing or audit
    /// outage of the gateway's own benches no lane.
    fn leave_lane_err(serving: &Serving, at: usize, lease: crate::pipeline::LaneLease<'_>, breaker: busbar_config::Breaker, client: &ToClient<'_>) { if !client.upstream_fault || client.unit.end == End::CallerGone || client.standing.as_ref().and_then(|s| s.now_lost()).is_some() { serving.leave_lane_neutral(at, lease); } else { serving.leave_lane_with(at, lease, false, breaker); } }
    fn is_member_flat_eligible(serving: &Serving, walk: Walk<'_>, at: usize, m: &Member) -> bool { if !serving.member_flat_ok(at) { return false; } let caps_empty = !serving.set_has_caps(walk) || match walk { Walk::Set(s) => s.members.iter().position(|&i| i == at).and_then(|p| s.capacities.get(p)).is_none_or(Vec::is_empty), Walk::Member(_) => true }; caps_empty && (!serving.trust.holds(&m.name) || (serving.trust.destination(&m.name) == p::DISTRUST_NONE && !serving.trust.due(&m.name, crate::trust::cached_wall_ms()))) }
    async fn race_standing<T>(standing: Option<&crate::standing::Standing<'_>>, io: Pin<&mut impl std::future::Future<Output = T>>) -> Result<T, &'static str> { let Some(st) = standing else { return Ok(io.await); }; let lost = pin!(st.lost()); or_lost(io, lost).await }
    async fn finish_session(serving: &Serving, session: SessionHandle, buf: &mut HostOut, signals: &mut Vec<(u32, Vec<u8>)>, client: &mut ToClient<'_>) -> Result<(), String> {
        if client.session_closed { session.retire(); } else { let (answer, had_err) = (Plane::end_deferred(session, buf)?, client.error.is_some()); let walked = walk_deferred(&serving.plane, Call::End, answer, &mut |item| { if let PlaneOut::Signal { flags, key } = item { signals.push((flags, key.to_vec())); } else { client.take(item); } }); client.finish_answer(walked.is_ok()); walked?; if let Some(why) = client.error.clone() { if !had_err && !client.billing_unavailable && why.contains("plane audit") { if let Some(l) = client.extra_plane_slots.0 { l.record_plane_audit_overflow(1); } } return Err(why); } }
        if client.needs_output_gate() && drain_output_gate(serving, serving.snapshot.term.as_str(), client).await.is_some() { return Ok(()); }
        if let Some(why) = client.error.clone() { return Err(why); }; if !client.pending_runs.is_empty() { admit_run_usage(serving, client)?; }; if !client.writes.is_empty() || !client.pending_emits.is_empty() { client.settle().await; }; if !signals.is_empty() { fire_signals(serving, signals, client.who); }; if !client.pending_signals.is_empty() { fire_signals(serving, &mut client.pending_signals, client.who); } Ok(())
    }
    async fn dispatch_exchange<'s, 'm, 'r>(req_ctx: FlatReq<'s, 'r>, (grants, subject, extra_catalog, meter): (&Grants, Option<&str>, &[&str], Meter<'m>), client: &mut ToClient<'_>, handoff: (&mut Option<crate::audit::Hold<'m>>, &mut bool, Instant)) -> Result<(), String> {
        // Before anything is admitted or sent: a request the audit writer is behind on waits for it instead of adding to its queue.
        if meter.ledger.plane_rows_crowded() { Box::pin(meter.ledger.pace_plane_rows()).await; }
        let mut flat = None;
        match prepare_exchange(req_ctx, (grants, subject, extra_catalog, meter), client, handoff.0, &mut flat) {
            PreparedExchange::Flat => run_flat_h1(req_ctx, (subject, meter), &mut flat, client, handoff.0).await, PreparedExchange::Done(res) => res,
            PreparedExchange::AfterRequest(slow) => Box::pin(exchange_after_request_boxed(req_ctx, (grants, subject, meter), *slow, client, handoff)).await,
            PreparedExchange::Resume(resume) => Box::pin(resume_flat_walk(req_ctx, (subject, meter), *resume, client, handoff.0)).await,
        }
    }
    thread_local! { static SPARE_ID: Cell<Option<Vec<u8>>> = const { Cell::new(None) }; }
    /// This worker's reused buffer for a request's identity records; what was written of it is wiped before it goes back.
    struct WipedId { buf: Vec<u8>, used: usize }
    impl WipedId { fn take() -> Self { Self { buf: SPARE_ID.try_with(Cell::take).ok().flatten().unwrap_or_else(|| vec![0u8; 512]), used: 0 } } }
    impl Drop for WipedId { fn drop(&mut self) { wipe_bytes(&mut self.buf[..self.used]); let buf = std::mem::take(&mut self.buf); let _ = SPARE_ID.try_with(|spare| spare.set(Some(buf))); } }
    fn prepare_exchange<'s, 'm, 'r>((serving, route, (request, scan), id): FlatReq<'s, 'r>, (grants, subject, extra_catalog, meter): (&Grants, Option<&str>, &[&str], Meter<'m>), client: &mut ToClient<'_>, hold_slot: &mut Option<crate::audit::Hold<'m>>, out_flat: &mut Option<FlatH1<'s, 'r>>) -> PreparedExchange<'s> {
        let strips: &[String] = match meter.principal { Some(crate::authn::Principal::Identity { facts, .. }) => facts.strips.as_slice(), _ => &[] };
        let (mut inline_hdrs, mut spill_hdrs, mut id_stack) = ([Pair { name: Str::EMPTY, value: Bytes::EMPTY }; 8], Vec::new(), WipedId::take());
        let (method, path, query, inline_len, hdr_upgrade) = extract_req_head(scan, strips, &serving.snapshot, &mut inline_hdrs, &mut spill_hdrs);
        let (headers_slice, (plane, snapshot)) = (if spill_hdrs.is_empty() { &inline_hdrs[..inline_len] } else { &spill_hdrs[..] }, (&serving.plane, &serving.snapshot));
        let ((is_line, catalog, walked), term) = ((route.flags & p::ROUTE_LINE != 0, route.flags & p::ROUTE_CATALOG != 0, route.scope & p::SCOPE_WALK != 0), snapshot.term.as_str());
        let ((cand, lead), (id_len, id_reply, has_inline_cand)) = { let (c, l) = pick_inline_candidate(serving, route, grants, catalog, is_line, walked); let id_res = encode_identity_and_candidate(subject, c.map(|(_, m)| m), &mut id_stack); ((c, l), id_res) };
        let req = PlaneReq { route: route.id, flags: (p::RQ_PROJECT * u32::from(serving.has_project_hooks)) | (p::RQ_INLINE_TARGET * u32::from(has_inline_cand)), auth: if route.caller == 0 { p::CALLER_HOLDER } else { route.caller }, _r: 0, method: Str::new(method), path: Str::new(path), query: Str::new(query), headers: Slice::new(headers_slice), identity: Bytes::new(id_reply.as_ref().map_or(&id_stack.buf[..id_len], Reply::as_bytes)), request_id: id, carrier: meter.line.map_or(0, |l| l.carrier), work: Str::EMPTY, ticket_record: Bytes::new(meter.ticket_record) };
        let (cand, route_kind, byok) = (has_inline_cand.then_some(cand).flatten(), snapshot.kind(route.id).unwrap_or(term), serving.has_any_caller && grants.holds(crate::grants::CALLER));
        if (!is_line && (catalog || walked || route.scope & p::SCOPE_SELECTED != 0) && ((!grants.holds(term) && !grants.holds(route_kind) && !byok) || (walked && !catalog && !byok && !grants.reaches_any(term, |n| snapshot.walk(n).is_some())))) || (route.issues && (subject.is_none() || !meter.issues_as_itself())) { return PreparedExchange::Done(deny(serving, &req, &request.body, client)); }
        if is_line && hold_slot.is_none() && meter.group.is_some() { match admit_line_early(meter.ledger, (meter.group, route.money, route.charges.as_deref()), client) { Ok(hold) => *hold_slot = Some(hold), Err(over) => return PreparedExchange::Done(refuse_limit(serving, &req, &request.body, client, &over)) } }
        let mut buf = Plane::buffer();
        if catalog { let mut names: Vec<&str> = snapshot.names().into_iter().filter(|name| grants.permits(term, name)).collect(); for &extra in extra_catalog { if !names.contains(&extra) { names.push(extra); } } let mut listed = Reply::new(); if encode_catalog(&mut listed, &names).is_err() { return PreparedExchange::Done(Err("the listing does not fit".to_owned())); } let answer = match plane.render_deferred(&mut buf, &req, p::RENDER_CATALOG, listed.as_bytes()) { Ok(a) => a, Err(why) => return PreparedExchange::Done(Err(why)) }; let res = walk_deferred(plane, Call::Render, answer, &mut |item| client.take(item)); client.finish_answer(res.is_ok()); return PreparedExchange::Done(res); }
        let (session, answer) = match plane.request_deferred(&mut buf, &req, &request.body) { Ok(pair) => pair, Err(why) => return PreparedExchange::Done(Err(why)) };
        let mut asks = Asks { lead, ..Asks::default() }; if let Err(why) = absorb_request(serving, answer, cand, &request.body, &mut asks, client) { return PreparedExchange::Done(Err(why)); }
        let Some(mut session) = session else { if client.error.is_none() && client.writes.is_empty() && client.pending_runs.is_empty() && asks.sess.signals.is_empty() && client.pending_signals.is_empty() && !client.needs_output_gate() { return PreparedExchange::Done(Ok(())); } return PreparedExchange::AfterRequest(Box::new(SlowAfter { session: None, buf, asks })); };
        let has_upgrade = route.route_has_upgrade || hdr_upgrade;
        // Hooks that would see this walk need the boxed path; a runtime with none in its scope does not.
        let can_flat = !serving.has_send_hooks && !serving.has_output_hooks && !serving.has_project_hooks && meter.line.is_none() && route.route_can_flat && !has_upgrade && asks.forward && asks.sticky.is_none() && !client.session_closed && !client.vetoed && client.error.is_none() && !asks.pending(client) && asks.sess.channels.is_empty() && asks.sess.signals.is_empty() && asks.sess.ch_ready.is_empty() && asks.sess.ex_msgs.is_empty() && asks.sess.wake_at.is_none() && !asks.sess.finish && asks.detach.is_none() && asks.rv_accept.is_none() && asks.needs.is_empty() && asks.upstream.is_none() && asks.provider.is_none() && !asks.sight && client.writes.is_empty() && client.pending_runs.is_empty() && client.pending_emits.is_empty() && client.pending_signals.is_empty();
        if !can_flat { return PreparedExchange::AfterRequest(Box::new(SlowAfter { session: Some(session), buf, asks })); }
        let named = asks.member.take().or_else(|| match (&snapshot.members[..], &snapshot.sets[..]) { ([only], []) => Some(Cow::Borrowed(only.name.as_str())), _ => None });
        let walk = named.as_deref().and_then(|name| snapshot.walk(name).filter(|&w| snapshot.caller_of(w).is_none() && grants.permits(term, name) && !matches!(w, Walk::Set(set) if set.failover.0 == 0 || set.hedge.is_some())).filter(|&w| !serving.walk_is_hooked(w)));
        let mut first_ok_at = None;
        let Some(walk) = walk.filter(|&w| serving.first_usable(w, asks.lead.as_ref()).and_then(|i| snapshot.members.get(i).filter(|m| is_member_flat_eligible(serving, w, i, m)).map(|_| { first_ok_at = Some(i); })).is_some()) else { asks.member = named; return PreparedExchange::AfterRequest(Box::new(SlowAfter { session: Some(session), buf, asks })); };
        let (name, next_named) = (named.as_deref().unwrap_or(""), matches!(walk, Walk::Set(_)).then_some(named.as_deref().unwrap_or("")));
        if let Some(standing) = client.standing.as_mut() { standing.walked = Some((term.to_owned(), name.to_owned())); }
        let (walk_candidates, scope) = (meter.group.is_some().then(|| walk_candidate_names(serving, walk, &asks.needs, &client.only)).flatten(), (meter.group, Some(client.unit.instance.as_ref()), next_named.or(client.unit.named.as_deref())));
        match admit_walk_step(meter.ledger, hold_slot, scope, (walk_candidates.as_deref(), route.charges.as_deref()), (Some(client.unit.arrived_ms), route.money, is_billed(client), matches!(walk, Walk::Set(_))), client) { Ok(hold) => { if let Some(set_name) = next_named { client.unit.named = Some(serving.intern_set_name(set_name)); }; if let Some(hold) = hold { *hold_slot = Some(hold); } } Err(over) => { refuse_exhausted((plane, &mut session, &mut buf, client), &over); asks.forward = false; return PreparedExchange::AfterRequest(Box::new(SlowAfter { session: Some(session), buf, asks })); } }
        client.routed = true; serving.note_walk(walk); let (mut order, seconds) = (serving.order_sticky(walk, None, &mut asks.lead), match walk { Walk::Set(set) => set.failover.1, Walk::Member(_) => u64::MAX });
        let (began, mut chosen, default_last) = ((seconds != u64::MAX).then(cached_mono), None, (502, refused::R_NO_ROUTE, "the upstream failed"));
        for at in &mut order { if !serving.lane_usable(at) { continue; }; let Some(member) = snapshot.members.get(at) else { continue; }; let (Some(lease), Some(budget_guard)) = (serving.try_enter_lane(at), serving.reserve_budget(at)) else { continue; }; if let Err(over) = reprice_step(hold_slot, meter.group, &client.unit, (member.name.as_str(), route.money, is_billed(client))) { drop((budget_guard, lease)); refuse_exhausted((plane, &mut session, &mut buf, client), &over); asks.forward = false; return PreparedExchange::AfterRequest(Box::new(SlowAfter { session: Some(session), buf, asks })); } chosen = Some((at, member, lease, budget_guard)); break; }
        let Some((at, member, lease, budget_guard)) = chosen else { return PreparedExchange::Resume(Box::new(FlatResume { walk, session, buf, resume: WalkResume { rem_order: Some(order), any_eligible: false, hops: 0, n: 0, indeterminate_stop: false, last: default_last, last_upstream: None, needs: Vec::new(), began, connect: None, denied: false, visited: Vec::new() }, preplanned: None })); };
        set_unit_member(serving, at, member, &mut client.unit); client.unit.attempts = 1;
        if first_ok_at != Some(at) && !is_member_flat_eligible(serving, walk, at, member) { return PreparedExchange::Resume(Box::new(FlatResume { walk, session, buf, resume: WalkResume { rem_order: Some(order), any_eligible: true, hops: 0, n: 1, indeterminate_stop: false, last: default_last, last_upstream: None, needs: Vec::new(), began, connect: None, denied: false, visited: vec![at] }, preplanned: Some(Preplanned { at, member, lease, budget_guard, ch_ctx: None, inline_up: asks.inline_up.take(), headed: false }) })); }
        let breaker = match walk { Walk::Set(s) => s.breaker, Walk::Member(_) => busbar_config::BREAKER };
        if let Some(up) = asks.inline_up.take().filter(|up| up.member_idx == at && up.flags == 0) { return match finish_inline_upstream(serving, member, &request.body, up) { Ok((head, send_body)) => { drop(buf); *out_flat = Some(FlatH1 { walk, at, member, rem_order: order, lease, budget_guard, session, buf: HostOut::default(), head, send_body, began }); PreparedExchange::Flat }, Err(why) => { drop(budget_guard); leave_lane_err(serving, at, lease, breaker, client); PreparedExchange::Done(Err(why)) } }; }
        match plan_upstream(serving, member, &request.body, &mut session, &mut buf, &target_of(member), client) {
            Ok(UpstreamPlan::Fast((head, send_body))) => { drop(buf); *out_flat = Some(FlatH1 { walk, at, member, rem_order: order, lease, budget_guard, session, buf: HostOut::default(), head, send_body, began }); PreparedExchange::Flat },
            Ok(UpstreamPlan::Declined) => { drop(budget_guard); serving.leave_lane_neutral(at, lease); let last = failover_last(false, walk_left(began, seconds), (502, refused::R_NO_ROUTE, "the plane declined the member")); PreparedExchange::Resume(Box::new(FlatResume { walk, session, buf, resume: WalkResume { rem_order: Some(order), any_eligible: true, hops: 1, n: 1, indeterminate_stop: false, last, last_upstream: None, needs: Vec::new(), began, connect: None, denied: false, visited: vec![at] }, preplanned: None })) }
            Ok(UpstreamPlan::Slow(ups)) => PreparedExchange::Resume(Box::new(FlatResume { walk, session, buf, resume: WalkResume { rem_order: Some(order), any_eligible: true, hops: 0, n: 1, indeterminate_stop: false, last: default_last, last_upstream: None, needs: Vec::new(), began, connect: None, denied: false, visited: vec![at] }, preplanned: Some(Preplanned { at, member, lease, budget_guard, ch_ctx: Some(ChanLoop::from_ups(ups)), inline_up: None, headed: false }) })),
            Err(why) => { drop(budget_guard); leave_lane_err(serving, at, lease, breaker, client); PreparedExchange::Done(Err(why)) }
        }
    }
    /// Ends a flat walk's session, or keeps it on for the `DETACH` an answer it relayed stated.
    async fn finish_flat<'s, 'm>(req_ctx: FlatReq<'s, '_>, (subject, meter): (Option<&str>, Meter<'m>), (session, mut buf): (SessionHandle, HostOut), client: &mut ToClient<'_>, hold_slot: &mut Option<crate::audit::Hold<'m>>) -> Result<(), String> { let Some(grants) = client.grants.filter(|_| client.has_detached() && !client.session_closed) else { return finish_session(req_ctx.0, session, &mut buf, &mut Vec::new(), client).await; }; Box::pin(exchange_after_request_boxed(req_ctx, (grants, subject, meter), SlowAfter { session: Some(session), buf, asks: Asks::default() }, client, (hold_slot, &mut false, cached_mono()))).await }
    /// Flat single-attempt H1 passthrough: sync keep-alive checkout + sync `emit_direct` send, ONE `.await` on upstream read.
    /// `flat` stays with the caller while the upstream works and is taken once, by the branch that settles it.
    async fn run_flat_h1<'s, 'm, 'r>(req_ctx: FlatReq<'s, 'r>, (subject, meter): (Option<&str>, Meter<'m>), flat: &mut Option<FlatH1<'s, 'r>>, client: &mut ToClient<'_>, hold_slot: &mut Option<crate::audit::Hold<'m>>) -> Result<(), String> {
        let (serving, Some(FlatH1 { walk, at, member, session, buf, head, send_body, began, .. })) = (req_ctx.0, flat.as_mut()) else { return Ok(()); }; let (walk, at, member, began) = (*walk, *at, *member, *began);
        let (seconds, breaker) = match walk { Walk::Set(set) => (set.failover.1, set.breaker), Walk::Member(_) => (u64::MAX, busbar_config::BREAKER) };
        let (attempt_started, answered, headed, sent, standing) = (cached_mono(), Cell::new(client.began), Cell::new(false), Cell::new(false), client.standing.clone()); let walk_dl = began.map(|s| tokio::time::Instant::from_std(s) + Duration::from_secs(seconds)); let attempt_dl = serving.snapshot.attempt_timeout(walk, at).and_then(|t| tokio::time::Instant::from_std(attempt_started).checked_add(t));
        let done = drive_plain_http((serving, session, buf), (member, meter.ledger), (head, send_body), (&answered, &headed, &sent, walk_dl, attempt_dl, true), (client, standing.as_ref(), hold_slot.as_mut())).await;
        serving.record_lane_latency(at, u64::try_from(cached_mono().saturating_duration_since(attempt_started).as_micros()).unwrap_or(u64::MAX));
        let (Some(FlatH1 { rem_order, lease, budget_guard, session, mut buf, .. }), mut no_signals) = (flat.take(), Vec::new()) else { return Ok(()); };
        match done {
            Ok(PlainDone::ServedOrDone(Tried::Served { status, retry_after_s, force_penalize })) => { settle_served_lane(serving, at, lease, budget_guard, breaker, client, (status, retry_after_s, force_penalize)); finish_flat(req_ctx, (subject, meter), (session, buf), client, hold_slot).await }
            Ok(PlainDone::ServedOrDone(Tried::Truncated { neutral, retry_after_s })) => { settle_truncated_lane(serving, at, lease, budget_guard, breaker, client, (neutral, retry_after_s)); finish_flat(req_ctx, (subject, meter), (session, buf), client, hold_slot).await }
            Ok(PlainDone::ServedOrDone(Tried::Neutral)) => { if sent.get() && client.unit.end == End::CallerGone { budget_guard.keep(); } serving.leave_lane_neutral(at, lease); finish_flat(req_ctx, (subject, meter), (session, buf), client, hold_slot).await }
            Ok(PlainDone::ServedOrDone(Tried::Failed { status, code, text, unpenalized, indeterminate, upstream, needs, retry_after_s, .. })) => { drop(budget_guard); if !unpenalized && client.unit.end != End::CallerGone { serving.leave_lane_retry(at, lease, false, breaker, retry_after_s); } else { serving.leave_lane_neutral(at, lease); }; if client.unit.end == End::CallerGone { return finish_session(serving, session, &mut buf, &mut no_signals, client).await; } let last = failover_last(indeterminate, walk_left(began, seconds), (status, code, text)); Box::pin(resume_flat_walk(req_ctx, (subject, meter), FlatResume { walk, session, buf, resume: WalkResume { rem_order: Some(rem_order), any_eligible: true, hops: 1, n: 1, indeterminate_stop: indeterminate, last, last_upstream: upstream.map(|u| *u), needs, began, connect: None, denied: false, visited: vec![at] }, preplanned: None }, client, hold_slot)).await }
            Ok(PlainDone::WalkTimedOut(sent_any)) => { drop(budget_guard); if client.unit.end != End::CallerGone { serving.leave_lane_with(at, lease, false, breaker); } else { serving.leave_lane_neutral(at, lease); return finish_session(serving, session, &mut buf, &mut no_signals, client).await; } let last = if sent_any || attempt_first(walk_dl, attempt_dl) { (504, refused::R_NO_ROUTE, "the upstream timed out") } else { (503, refused::R_NO_ROUTE, NO_UPSTREAM) }; let indeterminate_stop = !attempt_first(walk_dl, attempt_dl); Box::pin(resume_flat_walk(req_ctx, (subject, meter), FlatResume { walk, session, buf, resume: WalkResume { rem_order: Some(rem_order), any_eligible: true, hops: 1, n: 1, indeterminate_stop, last, last_upstream: None, needs: Vec::new(), began, connect: None, denied: false, visited: vec![at] }, preplanned: None }, client, hold_slot)).await }
            Ok(PlainDone::Channels(ch_ctx)) => Box::pin(resume_flat_walk(req_ctx, (subject, meter), FlatResume { walk, session, buf, resume: WalkResume { rem_order: Some(rem_order), any_eligible: true, hops: 0, n: 1, indeterminate_stop: false, last: (502, refused::R_NO_ROUTE, "the upstream failed"), last_upstream: None, needs: Vec::new(), began, connect: None, denied: false, visited: vec![at] }, preplanned: Some(Preplanned { at, member, lease, budget_guard, ch_ctx: Some(*ch_ctx), inline_up: None, headed: true }) }, client, hold_slot)).await,
            Err(err) => { settle_cut_budget(budget_guard, client); leave_lane_err(serving, at, lease, breaker, client); Err(err) }
        }
    }
    #[cold] async fn exchange_after_request_boxed<'s, 'm>((serving, route, (request, scan), id): FlatReq<'s, '_>, (grants, subject, meter): (&Grants, Option<&str>, Meter<'m>), slow: SlowAfter<'s>, client: &mut ToClient<'_>, handoff: (&mut Option<crate::audit::Hold<'m>>, &mut bool, Instant)) -> Result<(), String> {
        let strips: &[String] = match meter.principal { Some(crate::authn::Principal::Identity { facts, .. }) => facts.strips.as_slice(), _ => &[] };
        let (mut inline_hdrs, mut spill_hdrs, mut id_stack) = ([Pair { name: Str::EMPTY, value: Bytes::EMPTY }; 8], Vec::new(), WipedId::take());
        let (method, path, query, inline_len, _) = extract_req_head(scan, strips, &serving.snapshot, &mut inline_hdrs, &mut spill_hdrs);
        let (headers_slice, (id_len, id_reply, _)) = (if spill_hdrs.is_empty() { &inline_hdrs[..inline_len] } else { &spill_hdrs[..] }, encode_identity_and_candidate(subject, None, &mut id_stack));
        let req = PlaneReq { route: route.id, flags: 0, auth: if route.caller == 0 { p::CALLER_HOLDER } else { route.caller }, _r: 0, method: Str::new(method), path: Str::new(path), query: Str::new(query), headers: Slice::new(headers_slice), identity: Bytes::new(id_reply.as_ref().map_or(&id_stack.buf[..id_len], Reply::as_bytes)), request_id: id, carrier: meter.line.map_or(0, |l| l.carrier), work: Str::EMPTY, ticket_record: Bytes::new(meter.ticket_record) };
        exchange_after_request((serving, route, request), (grants, subject, meter), (&req, slow.session, slow.buf, slow.asks), client, handoff).await
    }
    #[cold] async fn resume_flat_walk<'s, 'm>((serving, route, (request, scan), id): FlatReq<'s, '_>, (subject, meter): (Option<&str>, Meter<'m>), fr: FlatResume<'s>, client: &mut ToClient<'_>, hold_slot: &mut Option<crate::audit::Hold<'m>>) -> Result<(), String> {
        let FlatResume { walk, mut session, mut buf, mut resume, preplanned } = fr;
        let strips: &[String] = match meter.principal { Some(crate::authn::Principal::Identity { facts, .. }) => facts.strips.as_slice(), _ => &[] };
        let (mut inline_hdrs, mut spill_hdrs, mut id_stack) = ([Pair { name: Str::EMPTY, value: Bytes::EMPTY }; 8], Vec::new(), WipedId::take());
        let (method, path, query, inline_len, _) = extract_req_head(scan, strips, &serving.snapshot, &mut inline_hdrs, &mut spill_hdrs);
        let (headers_slice, (id_len, id_reply, _)) = (if spill_hdrs.is_empty() { &inline_hdrs[..inline_len] } else { &spill_hdrs[..] }, encode_identity_and_candidate(subject, None, &mut id_stack));
        let req = PlaneReq { route: route.id, flags: 0, auth: if route.caller == 0 { p::CALLER_HOLDER } else { route.caller }, _r: 0, method: Str::new(method), path: Str::new(path), query: Str::new(query), headers: Slice::new(headers_slice), identity: Bytes::new(id_reply.as_ref().map_or(&id_stack.buf[..id_len], Reply::as_bytes)), request_id: id, carrier: 0, work: Str::EMPTY, ticket_record: Bytes::new(meter.ticket_record) };
        let mut no_signals = Vec::new();
        if let Some(Preplanned { at, member, lease, budget_guard, ch_ctx, inline_up, headed: pre_headed }) = preplanned {
            let ((seconds, breaker), began) = (match walk { Walk::Set(s) => (s.failover.1, s.breaker), Walk::Member(_) => (u64::MAX, busbar_config::BREAKER) }, resume.began);
            let left = || walk_left(began, seconds);
            if ch_ctx.is_none() && serving.trust.holds(&member.name) && Box::pin(verify_step(serving, meter.ledger, member, Some(left()), client.conn_caller().as_deref())).await { drop(budget_guard); serving.leave_lane_neutral(at, lease); resume.last = failover_last(false, left(), (403, refused::R_NOT_TRUSTED, "the counterparty is not trusted")); } else {
                let caps = match walk { Walk::Set(s) => s.members.iter().position(|&m| m == at).and_then(|p| s.capacities.get(p)).map_or(&[][..], Vec::as_slice), Walk::Member(_) => &[][..] };
                let (attempt_started, answered, headed, sent, standing) = (cached_mono(), Cell::new(client.began || pre_headed), Cell::new(pre_headed), Cell::new(pre_headed), client.standing.clone());
                let budgets = ((matches!(walk, Walk::Set(_)) && seconds != u64::MAX).then(left), serving.snapshot.attempt_timeout(walk, at)); let (walk_deadline, attempt_deadline) = deadlines(attempt_started, budgets);
                let meta = AttemptMeta { answered: &answered, headed: &headed, sent: &sent, walk_deadline, attempt_deadline, no: 1, flags: 0, rewrote: false, member_idx: at, inline_up, req: &req, req_body: &request.body };
                let attempt = Box::pin(exchanges_slow((serving, &mut session, &mut buf), (member, caps, meter.ledger), meta, (client, standing.as_ref(), hold_slot.as_mut()), ch_ctx));
                let outcome = if budgets == (None, None) { attempt.await } else { let mut r = Box::pin(before_head_with(budgets, (&answered, &headed, &sent), attempt)).await; client.out.cancel_sync().await; judge_bounded(&mut r, (&answered, &headed), (attempt_started, budgets, true)); r };
                serving.record_lane_latency(at, u64::try_from(cached_mono().saturating_duration_since(attempt_started).as_micros()).unwrap_or(u64::MAX));
                match outcome {
                    Ok(Tried::Truncated { neutral, retry_after_s }) => { settle_truncated_lane(serving, at, lease, budget_guard, breaker, client, (neutral, retry_after_s)); return finish_flat((serving, route, (request, scan), id), (subject, meter), (session, buf), client, hold_slot).await; }
                    Ok(Tried::Neutral) => { if sent.get() && client.unit.end == End::CallerGone { budget_guard.keep(); } serving.leave_lane_neutral(at, lease); return finish_flat((serving, route, (request, scan), id), (subject, meter), (session, buf), client, hold_slot).await; }
                    Ok(Tried::Served { status, retry_after_s, force_penalize }) => { settle_served_lane(serving, at, lease, budget_guard, breaker, client, (status, retry_after_s, force_penalize)); return finish_flat((serving, route, (request, scan), id), (subject, meter), (session, buf), client, hold_slot).await; }
                    Ok(Tried::Failed { status, code, text, unpenalized, indeterminate, upstream, needs, retry_after_s, challenge }) => { if let Some(u) = upstream { resume.last_upstream = Some(*u); } let settled = if challenge.is_some() { let caller = client.conn_caller(); settle_challenge(serving, member, caller.as_deref(), challenge).await } else { None }; match settled { None if !unpenalized && client.unit.end != End::CallerGone => serving.leave_lane_retry(at, lease, false, breaker, retry_after_s), _ => serving.leave_lane_neutral(at, lease) } drop(budget_guard); if client.unit.end == End::CallerGone { return finish_session(serving, session, &mut buf, &mut no_signals, client).await; } resume.hops += 1; match settled { Some(Settled::Denied) => resume.denied = true, Some(Settled::Connect(url)) => resume.connect = Some(url), _ => {} } resume.needs = needs; resume.indeterminate_stop = indeterminate; resume.last = failover_last(indeterminate, left(), (status, code, text)); }
                    Err(err) => { settle_cut_budget(budget_guard, client); leave_lane_err(serving, at, lease, breaker, client); return Err(err); }
                }
            }
        }
        let walk_in = WalkInput { sticky: None, req: &req, req_body: &request.body, inline_up: None, projected: None, project_facts: &[], project_fields: &[], child_ctx: None, group: meter.group, money: route.money };
        let needs = std::mem::take(&mut resume.needs);
        walk_members_with(serving, &mut session, (walk, false, meter.ledger, &mut *hold_slot), needs, (walk_in, None, Some(resume)), &mut buf, client).await?;
        finish_flat((serving, route, (request, scan), id), (subject, meter), (session, buf), client, hold_slot).await
    }
}

impl_one! {
    /// Shows a media session, before it is answered, to the request-stage gates not asked yet, with the member it will be
    /// walked to.
    #[cold] async fn gate_accept(serving: &Serving, hooks: &crate::hooks::HookRuntime, (body, subject, meter): (&[u8], Option<&str>, Meter<'_>), named: Option<&str>, asks: &Asks<'_>, client: &mut ToClient<'_>) -> Result<(), crate::hooks::HookReject> { use busbar_plugin_sdk::hook as h; use busbar_plugin_sdk::host_side::codec::hook as hcodec; let snap = &serving.snapshot; let walk = match (named, &snap.members[..], &snap.sets[..]) { (Some(name), ..) => snap.walk(name), (None, [_], []) => Some(Walk::Member(0)), _ => None }; let attached = section_and_entry_hooks(serving, walk, None); if !hooks.has_route_work(None, &attached) { return Ok(()); } let (set, at) = match walk { Some(Walk::Set(set)) => (Some(set), set.members.first().copied()), Some(Walk::Member(at)) => (None, Some(at)), None => (None, None) }; let label = set.and_then(|s| s.labels.first()); let tags: Vec<&str> = label.map_or_else(Vec::new, |l| l.tags.iter().map(String::as_str).collect()); let caps: Vec<(&str, u64)> = set.and_then(|s| s.capacities.first()).map_or_else(Vec::new, |caps| caps.iter().map(|(k, v)| (k.as_str(), *v)).collect()); let (candidates, mut eligible): (Vec<hcodec::CandidateIn<'_>>, Vec<usize>) = at.and_then(|at| { let m = snap.members.get(at)?; Some((hcodec::CandidateIn { rec: candidate_rec(serving, set.map(|s| (s, 0)), at, 0), member: &m.name, provider: &m.provider, tier: label.and_then(|l| l.tier.as_deref()), tags: &tags, capacity: &caps, cost_terms: &[] }, at)) }).into_iter().unzip(); let signals: Vec<(u32, hcodec::ViewFact<'_>)> = set.map(|s| (h::S_SET, hcodec::ViewFact::Text(&s.name))).into_iter().collect(); let content = asks.content.as_ref().map(|(b, ct)| (b.as_slice(), ct.as_deref())).or_else(|| (!body.is_empty()).then_some((body, None))); let ran: Vec<&str> = snap.section_hooks.iter().map(String::as_str).collect(); let (slots, caller) = (client.child_slots(), client.caller_key(hooks, &attached)); let rv = crate::hooks::RouteView { candidates: &candidates, signals: &signals, content, project_facts: &asks.project_facts, project_fields: &asks.project_fields, child: meter.node.map(|node| crate::hooks::ChildContext { node, key: meter.key, group: meter.group, subject, slots: &slots, provider: client.who.provider }), group: meter.group, skip_gates: client.section_route_screened.then_some(ran.as_slice()), identity: caller.as_ref().map(|k| (k.id.as_str(), k.name.as_str())), order: set.map_or(&[], |s| s.members.as_slice()) }; hooks.rank_route((None, &attached), &rv, &mut eligible).await }
    /// Outlined cold path for media rendezvous (`RENDEZVOUS(RV_ACCEPT)`) so `exchange_after_request`'s future frame stays compact.
    #[cold] async fn finish_rendezvous<'s, 'm>( (serving, route, request): (&'s Serving, &Route, &Request), (grants, subject, meter): (&Grants, Option<&str>, Meter<'m>), (req, mut session, buf): (&PlaneReq<'_>, SessionHandle, &mut HostOut), (asks, session_chans, client): (&mut Asks<'s>, &mut Vec<Attachment>, &mut ToClient<'_>), (hold_slot, handed_off, since): (&mut Option<crate::audit::Hold<'m>>, &mut bool, Instant), ) -> Result<(), String> { let Some((rv_ex, offer)) = asks.rv_accept.take() else { return Ok(()); }; let (plane, term) = (&serving.plane, serving.snapshot.term.as_str()); let admitted_member = asks.member.as_deref().map(str::to_owned); if !rv_accept_allowed( subject, meter.principal, grants, term, admitted_member.as_deref(), ) { if subject.is_none() || matches!( meter.principal, None | Some(crate::authn::Principal::Anonymous) ) { let extra = [("www-authenticate", CHALLENGE_SCOPE)]; client.set_stamp("www-authenticate", Cow::Borrowed(CHALLENGE_SCOPE)); return render_refusal( serving, req, &request.body, client, ( 403, refused::R_DENIED, "denied", MEDIA_NEEDS_CALLER, MEDIA_NEEDS_CALLER_BODY, &extra, ), ); } return deny(serving, req, &request.body, client); }; if let Some(hooks) = serving.hooks.as_ref() { if let Err(reject) = gate_accept(serving, hooks, (&request.body, subject, meter), admitted_member.as_deref(), asks, client).await { reject_hook(Some((plane, req, &request.body)), client, &reject); drop(session); return Ok(()); } }; if let Err(over) = admit_rv( (serving, meter.ledger, hold_slot), (meter.group, route.money, route.charges.as_deref()), client, admitted_member.as_deref(), ) { refuse_exhausted((plane, &mut session, buf, client), &over); drop(session); return Ok(()); } #[cfg(not(feature = "dtls"))] { let _ = ( rv_ex, offer, admitted_member, since, handed_off, session_chans, ); drop(session); Err("no datagram transport available for media rendezvous".into()) } #[cfg(feature = "dtls")] { let listen = route .media_listen .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)); let Some(datagram) = serving.datagram.as_ref().filter(|_| plane.describe().flatten().any(|r| r.tag == p::tag::D_ROUTE_MEDIA && r.pod::<p::RouteMediaRec>().is_ok_and(|m| m.route == route.id))) else { return Err("no datagram transport available for media rendezvous".into()); }; let Some(assoc_permits) = serving.datagram_caps.try_acquire(route.id) else { drop(session); answer_core( &mut client.out, 503, crate::pipeline::UNAVAILABLE, &[("retry-after", RETRY_AFTER)], ); client.unit.status = 503; client.unit.body_bytes = crate::pipeline::UNAVAILABLE.len() as u64; client.unit.end = End::Refused("capacity"); client.ended = true; return Ok(()); }; let reach = crate::rendezvous::media_reach(listen, serving.snapshot.outbound_allow_private); let (caller_leg, local_desc) = crate::rendezvous::DatagramLeg::accept(datagram, rv_ex, listen, reach, &offer).await?; let answer = Plane::piece_on_deferred( &mut session, buf, p::FROM_CORE, rv_ex, p::P_RENDEZVOUS, &local_desc, )?; absorb(serving, Call::Piece(p::FROM_CORE), answer, asks, client)?; if client.session_closed { session.mark_retired(); } drain_asks( (serving, route, grants, meter), (&mut session, buf), (asks, session_chans, hold_slot), client, ) .await?; if drain_output_gate(serving, term, client).await.is_some() { return Ok(()); }; if let Some(why) = client.error.clone() { return Err(why); } admit_run_usage(serving, client)?; client.settle().await; fire_signals(serving, &mut asks.sess.signals, client.who); if client.barred() { return Ok(()); } client.emit_pending_end()?; client.record_flush(); let _ = client.flush().await; if client.session_closed { session.retire(); return Ok(()); }; if let Some(node) = meter.node { let ledger_arc = node.ledger_arc(); let mut owned_hold = hold_slot .take() .map(|h| h.into_owned(std::sync::Arc::clone(&ledger_arc))); if let Some(h) = owned_hold.as_mut() { h.add_plane_slots( std::mem::take(&mut client.extra_plane_slots.1), std::mem::take(&mut client.extra_plane_slots.2), ); } let unit = std::mem::take(&mut client.unit); crate::rendezvous::spawn_held_call(crate::rendezvous::HeldCall { serving: crate::rendezvous::HeldServing { snapshot: serving.snapshot.clone(), plane: std::sync::Arc::clone(&serving.plane), transport: std::sync::Arc::clone(&serving.transport), datagram: std::sync::Arc::clone(datagram), records: serving.records.clone(), signals: std::sync::Arc::clone(&serving.signals), works: std::sync::Arc::clone(&serving.works), trust: std::sync::Arc::clone(&serving.trust), hooks: serving.hooks.clone(), minters: serving.minters.clone(), }, route: route.clone(), grants: grants.clone(), ledger: ledger_arc, group: meter.group.map(str::to_owned), subject: client.who.scope().map(Cow::into_owned), unit, hold: owned_hold, since, session, caller_leg, admitted_member, wake_at: asks.sess.wake_at.take(), forward_pending: asks.forward, forward_member: asks .forward .then(|| asks.member.take().map(Cow::into_owned)) .flatten(), finish: asks.sess.finish, standing: client .standing .take() .map(|s| s.into_owned(node.keys_arc())), permits: assoc_permits, }); *handed_off = true; return Ok(()); } let answer = Plane::end_deferred(session, buf)?; let had_err = client.error.is_some(); let walked = walk_deferred(plane, Call::End, answer, &mut |item| { if let PlaneOut::Signal { flags, key } = item { asks.sess.signals.push((flags, key.to_vec())); } else { client.take(item); } }); client.finish_answer(walked.is_ok()); walked?; if let Some(why) = client.error.clone() { if !had_err && !client.billing_unavailable && why.contains("plane audit") { if let Some(l) = client.extra_plane_slots.0 { l.record_plane_audit_overflow(1); } } return Err(why); }; if drain_output_gate(serving, term, client).await.is_some() { return Ok(()); }; if let Some(why) = client.error.clone() { return Err(why); } admit_run_usage(serving, client)?; client.settle().await; fire_signals(serving, &mut asks.sess.signals, client.who); Ok(()) } }
}

impl_one! {
    /// Outlined cold path for detached/listen sessions (`DETACH`) so `exchange_after_request`'s future frame stays compact.
    #[cold] async fn finish_detach<'s, 'm>( (serving, route, request): (&'s Serving, &Route, &Request), (grants, meter): (&Grants, Meter<'m>), (req, session, buf): (&PlaneReq<'_>, &mut SessionHandle, &mut HostOut), (asks, session_chans, client, hold_slot): ( &mut Asks<'s>, &mut Vec<Attachment>, &mut ToClient<'_>, &mut Option<crate::audit::Hold<'m>>, ), ) -> Result<Option<()>, String> { let Some((ttl_s, keys)) = asks.detach.take().filter(|_| !asks.sess.finish && !client.session_closed) else { return Ok(None); }; let _detach_permit = match meter.line { Some(line) => match Arc::clone(&line.detached).try_acquire_owned() { Ok(dp) => Some(dp), Err(_) => { client.clear_pending_response(); (client.began, client.ended, client.unit.body_bytes) = (false, false, 0); client.out.cut(); let msg = "detached stdio session limit reached"; let fb = r#"{"error":{"code":"detached_limit","message":"detached stdio session limit reached"}}"#; render_refusal( serving, req, &request.body, client, (503, failed::F_UNAVAILABLE, "detached_limit", msg, fb, &[]), )?; return Ok(Some(())); } }, None => None, }; if drain_output_gate(serving, serving.snapshot.term.as_str(), client) .await .is_some() { return Ok(Some(())); }; if let Some(why) = client.error.clone() { return Err(why); } client.listen(&serving.signals, keys); let response_open = !client.ended; if !response_open { admit_run_usage(serving, client)?; client.settle().await; fire_signals(serving, &mut asks.sess.signals, client.who); if client.barred() { return Ok(Some(())); } client.emit_pending_end()?; } client.record_flush(); let _ = client.flush().await; if let Some(line) = meter.line { if let Ok(mut slot) = line.permit.lock() { let _ = slot.take(); } } let (mut gone, mut gone_at) = (false, tokio::time::Instant::now() + CALLER_POLL); let mut deadline = Instant::now() + Duration::from_secs(ttl_s.clamp(1, 3600)); let mut standing = client.standing.take(); let mut line_stop = meter.line.map(|l| l.stop.clone()); loop { if asks.sess.finish || client.session_closed || client.vetoed || (response_open && client.ended) { break; } let now = Instant::now(); let again = client.cold.as_deref_mut().and_then(|c| c.detached.take()); if let Some((_, keys)) = &again { client.listen(&serving.signals, keys.clone()); } for (ttl_s, _) in asks.detach.take().into_iter().chain(again) { deadline = deadline.max(now + Duration::from_secs(ttl_s.clamp(1, 3600))); } if now >= deadline { break; } let Some(mut sig_guard) = client.cold.as_deref_mut().and_then(|c| c.listen.take()) else { break; }; client.who.listener = 0; let ttl_rem = deadline.saturating_duration_since(now); let step = tokio::select! { sig = sig_guard.recv() => sig, () = wait_gone(&client.out, &mut gone_at), if response_open => { gone = true; client.unit.end = End::CallerGone; Some((p::P_CLIENT_GONE, Arc::default())) } () = wait_wake(asks.sess.wake_at) => { asks.sess.wake_at = None; Some((p::P_TIMER, Arc::default())) } () = tokio::time::sleep(ttl_rem) => None, () = wait_line_stop(&mut line_stop) => None, why = wait_lost(standing.as_ref()) => { if let Some(st) = standing.as_ref() { if response_open { let status = u32::from(client.unit.status); let _ = revoked(st, why, client, status); return Ok(Some(())); } st.say(why); client.out.cut(); } None } }; let Some((pflags, pbytes)) = step else { break; }; client.cold_mut().listen = Some(sig_guard); let answer = Plane::piece_deferred(session, buf, p::FROM_CORE, pflags, &pbytes)?; absorb(serving, Call::Piece(p::FROM_CORE), answer, asks, client)?; if client.session_closed { session.mark_retired(); } drain_asks( (serving, route, grants, meter), (session, buf), (asks, session_chans, hold_slot), client, ) .await?; if gone { if !client.pending_runs.is_empty() { admit_run_usage(serving, client)?; } break; }; if !client.session_closed && !client.vetoed && asks.forward { asks.forward = false; client.standing = standing.take(); let denied = run_forward( (serving, route, grants, meter), (req, &request.head, &request.body), (session, buf), (asks, client, hold_slot), ) .await?; standing = client.standing.take(); if denied { if !client.began { client.clear_pending_response(); deny(serving, req, &request.body, client)?; return Ok(Some(())); } break; }; if !client.session_closed { drain_asks( (serving, route, grants, meter), (session, buf), (asks, session_chans, hold_slot), client, ) .await?; } }; if response_open { if drain_output_gate(serving, serving.snapshot.term.as_str(), client).await.is_some() || client.vetoed { break; } let flush_res = match client.flush_pending() { Ok(()) => client.flush().await, Err(e) => Err(e), }; if flush_res.is_err() { if !client.session_closed { if let Ok(ans) = Plane::piece_deferred(session, buf, p::FROM_CORE, p::P_CLIENT_GONE, &[]) { absorb(serving, Call::Piece(p::FROM_CORE), ans, asks, client)?; if !client.pending_runs.is_empty() && (!client.writes.is_empty() || !asks.sess.signals.is_empty()) { admit_run_usage(serving, client)?; } client.settle().await; fire_signals(serving, &mut asks.sess.signals, client.who); } } break; } } } client.standing = standing; Ok(None) }
}

impl_one! {
/// Atomically admits and meters every staged `RunUsage` batch before effects or response completion (`E_END`).
fn admit_run_usage(serving: &Serving, client: &mut ToClient<'_>) -> Result<(), String> { admit_run_usage_with(&serving.works, client) }
impl_one! {
    fn admit_run_usage_with(works: &crate::pipeline::WorkBook, client: &mut ToClient<'_>) -> Result<(), String> { let Some(ledger) = client.extra_plane_slots.0 else { client.pending_runs.clear(); return Ok(()); }; while let Some((run_ref, run_classes)) = client.pending_runs.first().cloned() { let scope = client.who.scope(); if ledger.try_admit_and_meter_run(|| apply_run_usage_classes(works, scope.as_deref(), &run_ref, run_classes, &client.unit)).is_err() { client.pending_runs.clear(); client.billing_unavailable = true; let why = "money billing durability unavailable".to_owned(); client.error = Some(why.clone()); return Err(why); } client.pending_runs.remove(0); } Ok(()) }
}
// Admits staged `RunUsage` before clearing non-billing writes when `served` failed after disconnect accounting.
fn finish_client_runs(works: &crate::pipeline::WorkBook, ok: bool, client: &mut ToClient<'_>) {
    let _ = admit_run_usage_with(works, client);
    if !ok {
        client.clear_writes();
        client.pending_runs.clear();
    }
}

fn refuse_exhausted((plane, session, buf, client): (&Plane, &mut SessionHandle, &mut HostOut, &mut ToClient<'_>), over: &crate::audit::Refused) {
    let (status, code, reason) = over_refusal(over);
    client.unit.end = End::Refused(reason);
    if let Some(secs) = over.retry_s { client.set_stamp("retry-after", Cow::Owned(secs.to_string().into_bytes())); }
    let rendered = exhausted((plane, session, buf, client), (status, code, over.text.as_str(), None));
    if (rendered.is_err() || !client.has_response()) && !client.began && client.error.is_none() {
        client.clear_pending_response();
        let body = format!(r#"{{"error":{{"code":"{reason}","message":{}}}}}"#, busbar_host::errors::quote(&over.text));
        let retry_bytes = over.retry_s.map(|s| s.to_string().into_bytes());
        let extra: Vec<_> = retry_bytes.as_deref().map(|b| ("retry-after", b)).into_iter().collect();
        answer_core(&mut client.out, status, &body, &extra);
        (client.unit.status, client.unit.body_bytes, client.began, client.ended) = (status, body.len() as u64, true, true);
    }
}
}

impl_one! {
    /// Keeps the last `cap` bytes of `tail` and then `bytes`, copying no byte that is not kept.
    fn push_output_tail(tail: &mut SecureVec, bytes: &[u8], cap: usize) { if cap == 0 || bytes.is_empty() { return; } let kept = &bytes[bytes.len().saturating_sub(cap)..]; let over = (tail.len() + kept.len()).saturating_sub(cap); tail.consume(over); tail.extend_from_slice(kept); }
    /// Drains buffered `STAGE_OUTPUT` hook chunks for any response path (upstream HTTP, channels, SSE, stdio, DETACH,
    /// and plane-direct responses). Returns `Some(status)` if an output hook rejected the response.
    async fn drain_output_gate(serving: &Serving, protocol: &str, client: &mut ToClient<'_>) -> Option<u32> {
        let has_data = client.cold.as_deref().is_some_and(|c| c.output_gate_buf.as_ref().is_some_and(|b| b.len() > c.output_gate_held) || !c.output_gate_msgs.is_empty());
        let pending_head = client.has_output_gate() && client.head.is_some();
        let gate_ended = client.cold.as_deref().is_some_and(|c| c.output_gate_ended);
        if !has_data && !gate_ended && client.pending_emits.is_empty() && !pending_head { return client.veto_status; }
        let attached = unit_hooks(serving, &client.unit, client.walked_set.as_deref());
        let (term, wire_format) = (serving.snapshot.term.as_str(), if !protocol.is_empty() { protocol } else { serving.snapshot.term.as_str() });
        // An out-of-band line is a whole message of its own, screened (and optionally rewritten) before `settle` sends it.
        if let Some(hooks) = serving.hooks.as_ref().filter(|h| h.has_output_work(&attached)) {
            let mut emits = std::mem::take(&mut client.pending_emits);
            for (_, line) in &mut emits {
                let meta = crate::hooks::HookMeta::output(term, client.unit.provider.as_deref().unwrap_or(""), None);
                let path = client.request_path().unwrap_or("");
                if let Err(reject) = hooks.gate_output((&attached, client.unit.group.as_deref()), (wire_format, "application/json", path), &[], line, true, meta).await { reject_hook(None, client, &reject); return Some(u32::from(reject.status)); }
            }
            client.pending_emits = emits;
        }
        if !has_data && !gate_ended {
            if let Some(head) = client.head.as_mut().filter(|_| serving.hooks.as_ref().is_some_and(|h| h.has_rw_output_gate(&attached))) {
                if let Err(why) = head.adjust_content_length(None) { client.error.get_or_insert(why); }
            }
            return client.veto_status;
        }
        let (mut chunk, mut msgs, is_final) = match client.cold.as_deref_mut() {
            Some(c) => {
                c.output_gate_held = 0;
                c.output_gate_msg_bytes = 0;
                (c.output_gate_buf.as_mut().map(std::mem::take).unwrap_or_default(), std::mem::take(&mut c.output_gate_msgs), std::mem::take(&mut c.output_gate_ended))
            }
            None => (SecureVec::new(), Vec::new(), false),
        };
        let emit_all = |client: &mut ToClient<'_>, chunk: &[u8], msgs: &[(u32, SecureVec)]| {
            let res = if !msgs.is_empty() { (if chunk.is_empty() { Ok(()) } else { client.emit_gated(chunk, false) }).and_then(|()| client.emit_gated_msgs(msgs, is_final)) } else { client.emit_gated(chunk, is_final) };
            if let Err(why) = res { client.error.get_or_insert(why); }
        };
        let Some(hooks) = serving.hooks.as_ref().filter(|h| h.has_output_work(&attached)) else { emit_all(client, &chunk, &msgs); return None; };
        let (overlap, tail_cap) = (hooks.max_output_overlap(&attached), hooks.output_tail_cap(&attached).max(16 * 1024));
        let asked = client.cold.as_deref_mut().is_some_and(|c| std::mem::take(&mut c.ask_pending));
        let mut rewritten = false;
        if !chunk.is_empty() || (msgs.is_empty() && is_final) {
            let (orig_len, chunk_final) = (chunk.len(), is_final && msgs.is_empty());
            let holdback = if asked || chunk_final { 0 } else { overlap };
            let meta = crate::hooks::HookMeta::output(term, client.unit.provider.as_deref().unwrap_or(""), None);
            let (path, resp_ct, tail) = client.cold.as_deref().map_or(("", "", &[][..]), |c| (c.request_path.as_deref().unwrap_or(""), c.response_content_type.as_deref().unwrap_or(""), c.output_gate_tail.as_slice()));
            match hooks.gate_output_window((&attached, client.unit.group.as_deref()), (wire_format, resp_ct, path), tail, &mut chunk, (holdback, chunk_final), meta).await {
                Ok(changed) => {
                    if changed { rewritten = true; client.unit.body_bytes = client.unit.body_bytes.saturating_sub(orig_len as u64).saturating_add(chunk.len() as u64); }
                    let release_len = chunk.len().saturating_sub(holdback);
                    let c = client.cold_mut();
                    push_output_tail(&mut c.output_gate_tail, &chunk[..release_len], tail_cap);
                    if release_len < chunk.len() {
                        let held = if release_len == 0 { std::mem::take(&mut chunk) } else { let h = SecureVec::from(&chunk[release_len..]); chunk.truncate(release_len); h };
                        c.output_gate_held = held.len();
                        if let Some(buf) = c.output_gate_buf.as_mut() { *buf = held; }
                    }
                }
                Err(reject) => { client.unit.body_bytes = client.unit.body_bytes.saturating_sub(orig_len as u64); reject_hook(None, client, &reject); return Some(u32::from(reject.status)); }
            }
        }
        let msg_count = msgs.len();
        for (idx, (flags, payload)) in msgs.iter_mut().enumerate() {
            let msg_fin = (*flags & t::MSG_FIN) != 0 || (is_final && idx + 1 == msg_count);
            let msg_kind = transport_msg_kind(*flags);
            let (path, resp_ct, tail) = client.cold.as_deref().map_or(("", "", &[][..]), |c| (c.request_path.as_deref().unwrap_or(""), c.response_content_type.as_deref().unwrap_or(""), c.output_gate_tail.as_slice()));
            let msg_ct = if msg_kind == Some(busbar_plugin_sdk::hook::MESSAGE_BINARY) { "application/octet-stream" } else if !resp_ct.is_empty() { resp_ct } else { "application/json" };
            let meta = crate::hooks::HookMeta::output(term, client.unit.provider.as_deref().unwrap_or(""), msg_kind);
            match hooks.gate_output((&attached, client.unit.group.as_deref()), (wire_format, msg_ct, path), tail, payload, msg_fin, meta).await {
                Ok(changed) => {
                    rewritten |= changed;
                    let c = client.cold_mut();
                    if msg_fin { c.output_gate_tail.clear(); } else { push_output_tail(&mut c.output_gate_tail, payload, tail_cap); }
                }
                Err(reject) => { reject_hook(None, client, &reject); return Some(u32::from(reject.status)); }
            }
        }
        // Rewritten HTTP bodies (or multi-chunk streams with an RW output gate) must not emit stale Content-Length.
        if let Some(head) = client.head.as_mut().filter(|_| rewritten || (!is_final && hooks.has_rw_output_gate(&attached))) {
            if let Err(why) = head.adjust_content_length((is_final && msgs.is_empty()).then_some(chunk.len())) { client.error.get_or_insert(why); return None; }
        }
        if !chunk.is_empty() || !msgs.is_empty() || is_final { emit_all(client, &chunk, &msgs); }
        None
    }
}

impl_one! {
    /// Fires queued `SIGNAL` notifications after `client.settle()` has committed records.
    fn fire_signals(serving: &Serving, signals: &mut Vec<(u32, Vec<u8>)>, who: Who<'_>) { if signals.is_empty() { return; } let scope = who.scope(); for (flags, key) in signals.drain(..) { let from = (scope.as_deref(), who.listener); serving.signals.signal_from(flags, &key, from); } }
}

/// Settles queued records, fires pending signals, and flushes `CH_READY` / `EX_MSG` notifications.
/// Resolves and answers queued `FROM_CORE` asks (including `CHANNEL` / `CH_READY` / `EX_MSG` / `SIGNAL`).
async fn drain_asks<'s, 'm>(
    ctx: (&'s Serving, &Route, &Grants, Meter<'m>),
    state: (&mut SessionHandle, &mut HostOut),
    work: (
        &mut Asks<'s>,
        &mut Vec<Attachment>,
        &mut Option<crate::audit::Hold<'m>>,
    ),
    client: &mut ToClient<'_>,
) -> Result<(), String> {
    let (serving, route, grants, meter) = ctx;
    let (session, buf) = state;
    let (asks, session_chans, hold_slot) = work;
    let term = serving.snapshot.term.as_str();
    asks.sess
        .flush(serving, (term, false), session_chans, client)
        .await?;
    if client.session_closed || client.vetoed {
        client.failed.clear();
        return Ok(());
    }
    let mut rounds = 0;
    while !client.session_closed
        && (asks.pending(client) || !asks.sess.channels.is_empty())
        && rounds < ASK_ROUNDS
    {
        rounds += 1;
        for ch in std::mem::take(&mut asks.sess.channels) {
            if client.session_closed {
                break;
            }
            let target_name = crate::channel::watch_upstream(&ch.head)
                .or_else(|| asks.upstream.clone())
                .or_else(|| asks.member.as_deref().map(str::to_owned));
            let member = target_name
                .as_deref()
                .and_then(|n| {
                    serving
                        .snapshot
                        .members
                        .iter()
                        .find(|m| m.upstream == n || m.name == n)
                })
                .or(match serving.snapshot.members.as_slice() {
                    [only] => Some(only),
                    _ => None,
                });
            let attached = match member {
                Some(m) => {
                    // A channel presents Busbar's key: a member or set that takes the caller's own is never reached by one.
                    let granted = (m.caller.is_none()
                        && (grants.permits(term, &m.name) || grants.permits(term, &m.upstream)))
                        || serving.snapshot.sets.iter().any(|s| {
                            s.caller.is_none()
                                && s.members.iter().any(|&i| {
                                    serving
                                        .snapshot
                                        .members
                                        .get(i)
                                        .is_some_and(|sm| sm.name == m.name)
                                })
                                && grants.permits(term, &s.name)
                        });
                    let admitted = if !granted {
                        Err((
                            403,
                            refused::R_DENIED,
                            "caller is not granted access to channel member".to_owned(),
                        ))
                    } else if !(meter.operator && asks.sight)
                        && verify_step(
                            serving,
                            meter.ledger,
                            m,
                            None,
                            client.conn_caller().as_deref(),
                        )
                        .await
                    {
                        let why = "the counterparty is not trusted".to_owned();
                        Err((403, refused::R_NOT_TRUSTED, why))
                    } else {
                        let scope = (
                            meter.group,
                            Some(client.unit.instance.as_ref()),
                            client.unit.named.as_deref(),
                        );
                        admit_or_top_up(
                            (meter.ledger, hold_slot),
                            scope,
                            Some(&[m.name.as_str()]),
                            Some(client.unit.arrived_ms),
                            (route.money, route.charges.as_deref()),
                            &mut client.extra_plane_slots,
                        )
                        .map_err(|over| {
                            let (st, code, _) = over_refusal(&over);
                            (st, code, over.text)
                        })
                    };
                    match admitted {
                        Ok(prev) => attach_channel(serving, m, &[], client.who, &ch)
                            .await
                            .map(|att| (att, m))
                            .map_err(|why| {
                                restore_hold_floor(hold_slot, prev);
                                (502, refused::R_NO_ROUTE, why)
                            }),
                        Err(why) => Err(why),
                    }
                }
                None => Err((
                    502,
                    refused::R_NO_ROUTE,
                    "channel target member not found".to_owned(),
                )),
            };
            match attached {
                Ok((att, m)) => {
                    (client.routed, client.member_answered) = (true, true);
                    lock_hold_floor(hold_slot, &mut client.unit, (&m.name, &m.provider));
                    let bytes = att.attach_bytes()?;
                    let ex = att.exchange();
                    session_chans.push(att);
                    let answer = Plane::piece_on_deferred(
                        session,
                        buf,
                        p::FROM_CORE,
                        ex,
                        p::P_CHANNEL,
                        &bytes,
                    )?;
                    absorb(serving, Call::Piece(p::FROM_CORE), answer, asks, client)?;
                    if client.session_closed {
                        session.mark_retired();
                        break;
                    }
                }
                Err((status, code, why)) => {
                    let refusal = refusal_of((status, code, &why, None))?;
                    let answer = Plane::piece_on_deferred(
                        session,
                        buf,
                        p::FROM_CORE,
                        ch.exchange,
                        p::P_ERROR,
                        refusal.as_bytes(),
                    )?;
                    absorb(serving, Call::Piece(p::FROM_CORE), answer, asks, client)?;
                    if client.session_closed {
                        session.mark_retired();
                        break;
                    }
                }
            }
        }
        if !client.session_closed && asks.pending(client) {
            for (flags, bytes) in answers(serving, route, grants, asks, client, meter).await? {
                if client.session_closed {
                    break;
                }
                let answer = Plane::piece_deferred(session, buf, p::FROM_CORE, flags, &bytes)?;
                absorb(serving, Call::Piece(p::FROM_CORE), answer, asks, client)?;
                if client.session_closed {
                    session.mark_retired();
                    break;
                }
            }
        }
        asks.sess
            .flush(serving, (term, false), session_chans, client)
            .await?;
        if client.session_closed || client.vetoed {
            client.failed.clear();
            break;
        }
    }
    Ok(())
}

/// Runs one `FORWARD` walk; returns `Ok(true)` when the caller must be answered with `deny(...)`.
async fn run_forward<'s, 'm>(
    ctx: (&'s Serving, &Route, &Grants, Meter<'m>),
    incoming: (&PlaneReq<'_>, &[u8], &[u8]),
    state: (&mut SessionHandle, &mut HostOut),
    out: (
        &mut Asks<'s>,
        &mut ToClient<'_>,
        &mut Option<crate::audit::Hold<'m>>,
    ),
) -> Result<bool, String> {
    let (serving, route, grants, meter) = ctx;
    let (req, req_head, req_body) = incoming;
    let (session, buf) = state;
    let (asks, client, hold_slot) = out;
    let inline_up = asks.inline_up.take();
    let lead = asks.lead.take();
    let (plane, snapshot) = (&serving.plane, &serving.snapshot);
    let term = snapshot.term.as_str();
    // One forward's caller key, constraints and fallback set never reach the session's next forward.
    client.byok = None;
    client.walked_set = None;
    client.only = Only {
        provider: asks.provider.take(),
        member: None,
    };
    let pin_stated = std::mem::take(&mut asks.pinned);
    let pinned = asks
        .upstream
        .as_deref()
        .and_then(|upstream| snapshot.members.iter().position(|m| m.upstream == upstream));
    let sighted = crate::trust::sighting(meter.operator, asks.sight, pinned);
    let name_of = |at: usize| {
        snapshot
            .members
            .get(at)
            .map(|m| Cow::Borrowed(m.name.as_str()))
    };
    let named: Option<Cow<'_, str>> = match sighted {
        Err(()) => None,
        Ok(Some(at)) => name_of(at),
        // A stated pin is the only way to a member: it narrows the set the plane named when that set holds it, and one
        // that names no member reaches none.
        Ok(None) if pin_stated => {
            let stated = asks.member.take();
            client.only.member = pinned;
            pinned.and_then(|at| {
                stated
                    .filter(|name| matches!(snapshot.walk(name), Some(Walk::Set(s)) if s.members.contains(&at)))
                    .or_else(|| name_of(at))
            })
        }
        Ok(None) => {
            asks.member
                .take()
                .or_else(|| match (&snapshot.members[..], &snapshot.sets[..]) {
                    ([only], []) => Some(Cow::Borrowed(only.name.as_str())),
                    _ => None,
                })
        }
    };
    let resolved = named
        .as_deref()
        .and_then(|name| snapshot.walk(name).map(|walk| (name, walk)));
    let walk_term = |walk: Walk<'_>| match snapshot.caller_of(walk) {
        Some(_) => crate::grants::CALLER,
        None => term,
    };
    match resolved {
        None if sighted.is_err() => {
            warn(
                "a sighting fetch was stated outside an operator egress, or pins no member; no member is reached",
            );
            client.unit.end = End::Refused("not_trusted");
            exhausted(
                (plane, session, buf, client),
                (
                    403,
                    refused::R_NOT_TRUSTED,
                    "the counterparty is not trusted",
                    None,
                ),
            )?;
        }
        None => {
            if named
                .as_deref()
                .is_some_and(|name| !grants.permits(term, name))
            {
                return Ok(true);
            }
            if let Some(name) = route
                .money
                .then_some(named.as_deref())
                .flatten()
                .filter(|name| meter.ledger.unpriced(&client.unit.instance, name))
            {
                client.unit.end = End::Refused("no_rate");
                let text = format!("{}{name}'", fct::NO_RATE_PREFIX);
                exhausted(
                    (plane, session, buf, client),
                    (400, refused::R_INVALID, &text, None),
                )?;
            } else {
                client.unit.end = End::Refused("not_found");
                exhausted(
                    (plane, session, buf, client),
                    (
                        404,
                        refused::R_NOT_FOUND,
                        "the requested resource was not found",
                        None,
                    ),
                )?;
            }
        }
        Some((name, walk)) if !grants.permits(walk_term(walk), name) => {
            return Ok(true);
        }
        // W_PROVIDER: a walk that provider serves no member of is refused before any is picked or dialled.
        Some((_, walk)) if !client.only.reaches(serving, walk) => {
            client.unit.end = End::Refused("provider_unserved");
            exhausted(
                (plane, session, buf, client),
                (
                    404,
                    refused::R_NOT_FOUND,
                    "no member of this destination is served by the requested provider",
                    None,
                ),
            )?;
        }
        Some((name, walk)) => {
            client.routed = true;
            if let Some(standing) = client.standing.as_mut() {
                standing.walked = Some((walk_term(walk).to_owned(), name.to_owned()));
            }
            let next_named = matches!(walk, Walk::Set(_)).then_some(name);
            let mut refused_key = false;
            if let Some(caller) = snapshot.caller_of(walk) {
                match crate::byok::presented(caller, Records::new(req_head)) {
                    Some(key) => {
                        let line = if caller.bearer {
                            format!("Bearer {key}")
                        } else {
                            key.to_owned()
                        };
                        client.byok = Some(SecureVec::from(line.into_bytes()));
                    }
                    None => {
                        client.unit.end = End::Refused("auth_required");
                        client.set_stamp("www-authenticate", crate::byok::challenge(caller).into());
                        let text = crate::byok::absent(caller);
                        let code = refused::R_AUTH_REQUIRED;
                        exhausted((plane, session, buf, client), (401, code, &text, None))?;
                        refused_key = true;
                    }
                }
            }
            let walk_candidates = (meter.group.is_some() && !refused_key)
                .then(|| walk_candidate_names(serving, walk, &asks.needs, &client.only))
                .flatten();
            let arrived_ms = Some(client.unit.arrived_ms);
            let inst = client.unit.instance.as_ref();
            let scope = (
                meter.group,
                Some(inst),
                next_named.or(client.unit.named.as_deref()),
            );
            let defer = matches!(walk, Walk::Set(_));
            let admitted = (!refused_key).then(|| {
                let cands = walk_candidates.as_deref();
                let opts = (arrived_ms, route.money, is_billed(client), defer);
                let ch = route.charges.as_deref();
                admit_walk_step(meter.ledger, hold_slot, scope, (cands, ch), opts, client)
            });
            match admitted {
                None => {}
                Some(Ok(hold)) => {
                    if let Some(set_name) = next_named {
                        client.unit.named = Some(serving.intern_set_name(set_name));
                    }
                    if let Some(hold) = hold {
                        *hold_slot = Some(hold);
                    }
                    let initial_needs = std::mem::take(&mut asks.needs);
                    let projected = asks
                        .content
                        .as_ref()
                        .map(|(b, ct)| (b.as_slice(), ct.as_deref()));
                    let slots = serving.hooks.is_some().then(|| client.child_slots());
                    let asked = meter.node.zip(slots.as_ref());
                    let child_ctx = asked.map(|(node, slots)| crate::hooks::ChildContext {
                        node,
                        slots,
                        key: meter.key,
                        group: meter.group,
                        subject: client.who.subject,
                        provider: client.who.provider,
                    });
                    serving.note_walk(walk);
                    let walk_in = WalkInput {
                        sticky: asks.sticky.as_deref(),
                        req,
                        req_body,
                        inline_up,
                        projected,
                        project_facts: &asks.project_facts,
                        project_fields: &asks.project_fields,
                        child_ctx: child_ctx.as_ref(),
                        group: meter.group,
                        money: route.money,
                    };
                    walk_members_with(
                        serving,
                        session,
                        (walk, asks.sight, meter.ledger, hold_slot),
                        initial_needs,
                        (walk_in, lead, None),
                        buf,
                        client,
                    )
                    .await?;
                }
                Some(Err(over)) => {
                    refuse_exhausted((plane, session, buf, client), &over);
                }
            }
        }
    }
    Ok(false)
}

impl Asks<'_> {
    /// Whether core owes the plane an answer.
    fn pending(&self, client: &ToClient<'_>) -> bool {
        !self.sess.lookups.is_empty()
            || !self.sess.entitles.is_empty()
            || !self.issues.is_empty()
            || !self.creds.is_empty()
            || !self.works.is_empty()
            || !self.pushes.is_empty()
            || !self.judges.is_empty()
            || !self.set_healths.is_empty()
            || !client.failed.is_empty()
            || !client.committed.is_empty()
            || self.trust.pending()
    }
}

pub(crate) type CorePieceQueues<'a> = (
    &'a mut Vec<(u32, u32, Vec<u8>)>,
    &'a mut Vec<(u32, u32, u32, u32)>,
    &'a mut Vec<(u32, String)>,
);

/// Encodes pending store lookups, committed-record acks, and entitlement checks into `FROM_CORE` pieces.
pub(crate) async fn append_core_pieces(
    (records, term): (&crate::records::Records, &str),
    caller: Option<&[u8; 32]>,
    grants: Option<&Grants>,
    (lookups, committed, entitles): CorePieceQueues<'_>,
    pieces: &mut Vec<(u32, SecureVec)>,
) -> Result<(), String> {
    if !lookups.is_empty() {
        let asked = std::mem::take(lookups);
        let found = records
            .find_many(&asked, caller)
            .await
            .map_err(|_| "the record store is unavailable".to_owned())?;
        let mut hits = Reply::new();
        for (at, rows) in found.into_iter().enumerate() {
            let at = u32::try_from(at).unwrap_or(u32::MAX);
            for (k, v) in rows {
                encode_lookup_hits(&mut hits, &[(at, k.as_slice(), v.as_slice())])
                    .map_err(|_| "the lookup hits do not fit".to_owned())?;
            }
        }
        pieces.push((p::P_LOOKUP, hits.into_secure()));
    }
    if !committed.is_empty() {
        let mut arg = Reply::new();
        encode_committed(&mut arg, committed)
            .map_err(|_| "the commit answers do not fit".to_owned())?;
        committed.clear();
        pieces.push((p::P_COMMITTED, arg.into_secure()));
    }
    if !entitles.is_empty() {
        let granted: Vec<(u32, bool)> = entitles
            .drain(..)
            .map(|(check, grant)| {
                let ok = grants.is_some_and(|g| {
                    let (kind, name) = grant.split_once(':').unwrap_or((term, grant.as_str()));
                    g.permits(kind, name) || (kind != term && g.permits(term, name))
                });
                (check, ok)
            })
            .collect();
        let mut arg = Reply::new();
        encode_entitle_answers(&mut arg, &granted)
            .map_err(|_| "the entitle answers do not fit".to_owned())?;
        pieces.push((p::P_ENTITLE, arg.into_secure()));
    }
    Ok(())
}

// Encodes `FROM_CORE` pieces in order: `P_STORE_FAILED`, `P_LOOKUP`, `P_COMMITTED`, `P_ENTITLE`, `P_JUDGED`, `P_ISSUED`,
// `P_CREDENTIAL`, `P_WORK`, `P_PUSH`, `P_SET`, `P_TRUST`.
async fn answers(
    serving: &Serving,
    route: &Route,
    grants: &Grants,
    asks: &mut Asks<'_>,
    client: &mut ToClient<'_>,
    meter: Meter<'_>,
) -> Result<Vec<(u32, SecureVec)>, String> {
    let term = serving.snapshot.term.as_str();
    if !client.pending_runs.is_empty()
        && (!client.writes.is_empty() || !asks.sess.signals.is_empty())
    {
        admit_run_usage(serving, client)?;
    }
    if client.error.is_none() && drain_output_gate(serving, term, client).await.is_some() {
        return Ok(Vec::new());
    }
    client.settle().await;
    fire_signals(serving, &mut asks.sess.signals, client.who);
    let mut pieces = drain_core_pieces(
        serving,
        client,
        Some(grants),
        &mut asks.sess.lookups,
        &mut asks.sess.entitles,
    )
    .await?;
    if let Some(bytes) = crate::push::answer_judges(&mut asks.judges).await? {
        pieces.push((p::P_JUDGED, bytes.into()));
    }
    if let Some(bytes) = issue_tickets(client, &mut asks.issues)? {
        pieces.push((p::P_ISSUED, bytes));
    }
    if let Some(bytes) = answer_credentials(serving, route, meter, &mut asks.creds).await? {
        pieces.push((p::P_CREDENTIAL, bytes));
    }
    if let Some(bytes) = answer_works(serving, client, &mut asks.works)? {
        pieces.push((p::P_WORK, bytes.into()));
    }
    if let Some(bytes) = answer_pushes(client, &mut asks.pushes)? {
        pieces.push((p::P_PUSH, bytes.into()));
    }
    if !asks.set_healths.is_empty() {
        use std::sync::atomic::Ordering::Relaxed;
        let out: Vec<MemberSetAnswer> = asks
            .set_healths
            .drain(..)
            .map(|(check, name)| {
                let Some(set) = serving.snapshot.sets.iter().find(|s| s.name == name) else {
                    return MemberSetAnswer {
                        check,
                        status: refused::R_NOT_FOUND,
                        usable: false,
                        inflight: 0,
                        trip_count: 0,
                    };
                };
                let (mut usable, mut inflight, mut trip_count) = (false, 0u64, 0u64);
                for &idx in &set.members {
                    usable |= serving.lane_usable(idx);
                    if let Some(lane) = serving.lanes.get(idx) {
                        inflight = inflight.saturating_add(
                            u64::try_from(lane.hot.inflight.load(Relaxed)).unwrap_or(u64::MAX),
                        );
                        trip_count = trip_count.saturating_add(lane.trips.load(Relaxed));
                    }
                }
                MemberSetAnswer {
                    check,
                    status: 0,
                    usable,
                    inflight,
                    trip_count,
                }
            })
            .collect();
        let mut arg = Reply::new();
        encode_set_answers(&mut arg, &out)
            .map_err(|_| "the member-set health answers do not fit".to_owned())?;
        pieces.push((p::P_SET, arg.into_secure()));
    }
    // The sightings applied, the trust asks answered by the instance's trust book.
    // No member is in hand yet: a sighting stated here is not recorded.
    if let Some(bytes) = asks.trust.answer(&serving.trust, None)? {
        pieces.push((p::P_TRUST, bytes.into()));
    }
    Ok(pieces)
}

impl_one! {
    /// Answers any `I_ISSUE_FOR_RESOURCE` asks in `issues` into a `P_ISSUED` payload (`I_ISSUED` records).
    fn issue_tickets( client: &ToClient<'_>, issues: &mut Vec<IssueAsk>, ) -> Result<Option<SecureVec>, String> { if issues.is_empty() { return Ok(None); } let mut arg = Reply::new(); for ask in issues.drain(..) { let once = ask.flags & p::ISSUE_ONCE != 0; let issued = match (client.issues_self, client.keys, client.who.subject) { (true, Some(keys), Some(subject)) => keys.issue_ticket(crate::authn::TicketSpec { subject: subject.to_owned(), provider: client.who.provider.map(str::to_owned), grants: client.grants.cloned().unwrap_or_default(), group: client.unit.group.clone(), key: client.unit.key.clone(), plane: client.unit.instance.as_ref().to_owned(), resource: ask.resource, record: ask.record, once, ttl_s: ask.ttl_s, }), _ => None, }; let wrote = match issued { Some((token, expires_at_s)) => arg.put_pod_tail( p::tag::I_ISSUED, &p::IssuedRec { check: ask.check, status: 0, expires_at_s, }, Secret(token).0.as_bytes(), ), None => arg.put_pod( p::tag::I_ISSUED, &p::IssuedRec { check: ask.check, status: refused::R_DENIED, expires_at_s: 0, }, ), }; if wrote.is_err() { return Err("the issued credential does not fit".to_owned()); } } Ok(Some(arg.into_secure())) }
}

/// Answers queued `CREDENTIAL` intents (`MINT` / `REVOKE`) into a `P_CREDENTIAL` payload.
async fn answer_credentials(
    serving: &Serving,
    route: &Route,
    meter: Meter<'_>,
    creds: &mut Vec<CredAsk>,
) -> Result<Option<SecureVec>, String> {
    use busbar_plugin_sdk::host_side::codec::plane::credential_answer;
    use busbar_plugin_sdk::need::{credential, need_status};
    if creds.is_empty() {
        return Ok(None);
    }
    let instance = instance_of(&serving.snapshot.term);
    let allowed_kinds: Vec<&str> = serving
        .snapshot
        .kinds
        .iter()
        .map(|(_, k)| k.as_str())
        .collect();
    let holder_route = route.caller == p::CALLER_HOLDER;
    let mut arg = Reply::new();
    for ask in creds.drain(..) {
        let holder = meter.node.zip(meter.principal).filter(|(node, principal)| {
            holder_route
                && matches!(
                    principal,
                    crate::authn::Principal::Key { .. } | crate::authn::Principal::Delegate { .. }
                )
                && crate::token_exchange::plane_delegation_allowed(node, instance)
        });
        let (status, exp, pair) = match (holder, ask.flags) {
            (None, _) => (need_status::DENIED, 0, None),
            (Some((node, principal)), credential::MINT) => {
                match crate::token_exchange::delegate_for_plane(
                    node,
                    principal,
                    instance,
                    &allowed_kinds,
                    &ask.argument,
                ) {
                    Some((id, tok, exp)) => (need_status::OK, exp, Some((id, Secret(tok)))),
                    None => (need_status::DENIED, 0, None),
                }
            }
            (Some((node, principal)), credential::REVOKE) => {
                let st = match std::str::from_utf8(&ask.argument) {
                    Ok(id) => match node.keys_arc().revoke_delegate_async(principal, id).await {
                        Ok(true) => need_status::OK,
                        Ok(false) => need_status::ABSENT,
                        Err(_) => need_status::UNAVAILABLE,
                    },
                    Err(_) => need_status::INVALID,
                };
                (st, 0, None)
            }
            (Some(_), _) => (need_status::INVALID, 0, None),
        };
        let borrowed = pair.as_ref().map(|(id, tok)| (id.as_str(), tok.0.as_str()));
        credential_answer(&mut arg, ask.check, status, exp, borrowed)
            .map_err(|_| "credential answer does not fit".to_owned())?;
    }
    Ok(Some(arg.into_secure()))
}

impl_one! {
    /// Answers queued `WORK` (`WORK_OPEN`, `WORK_FIND`, `WORK_SETTLE`) asks into a `P_WORK` payload.
    fn answer_works( serving: &Serving, client: &ToClient<'_>, works: &mut Vec<WorkAsk>, ) -> Result<Option<Vec<u8>>, String> { if works.is_empty() { return Ok(None); } let scope = client.who.scope(); let mut owned: Vec<(u32, u32, u32, String, String)> = Vec::with_capacity(works.len()); for ask in works.drain(..) { let err = |code: u32| (ask.check, code, 0, String::new(), String::new()); let row = match ask.op { p::WORK_OPEN if scope.is_none() => err(refused::R_AUTH_REQUIRED), p::WORK_OPEN => match serving.works.open_for( scope.as_deref(), client.unit.key.as_deref(), client.unit.group.as_deref(), ask.target.as_deref().unwrap_or(""), ask.lifetime_s.unwrap_or_default(), ) { Some(r) => (ask.check, 0, p::WORK_LIVE, r, String::new()), None => err(refused::R_RATE_LIMITED), }, p::WORK_FIND => { let reference = ask.reference.as_deref().unwrap_or(""); match serving.works.find(reference, scope.as_deref()) { Some((state, target)) => (ask.check, 0, state, reference.to_owned(), target), None => err(refused::R_NOT_FOUND), } } p::WORK_SETTLE => { let reference = ask.reference.as_deref().unwrap_or(""); if serving.works.settle(reference, scope.as_deref()) { (ask.check, 0, p::WORK_SETTLED, String::new(), String::new()) } else { err(refused::R_NOT_FOUND) } } _ => err(refused::R_INVALID), }; owned.push(row); } let views: Vec<WorkAnswer<'_>> = owned.iter().map(|(check, status, state, reference, target)| WorkAnswer { check: *check, status: *status, state: *state, reference: reference.as_str(), target: target.as_str(), }).collect(); let mut arg = Reply::new(); encode_work_answers(&mut arg, &views).map_err(|_| "the work answers do not fit".to_owned())?; Ok(Some(arg.as_bytes().to_vec())) }
}

/// Collects `PushTarget`, `PushHeld`, and `Push` intents into `out`.
fn take_push(item: &PlaneOut<'_>, out: &mut Vec<PushAsk>) -> bool {
    match item {
        PlaneOut::PushTarget {
            check,
            flags,
            ttl_s,
            recs,
        } => {
            if *flags & p::PT_DELETE != 0 {
                out.push(PushAsk::DeleteTarget {
                    check: *check,
                    raw: recs.rest().into(),
                });
            } else {
                out.push(PushAsk::SetTarget {
                    check: *check,
                    ttl_s: *ttl_s,
                    raw: recs.rest().into(),
                });
            }
            true
        }
        PlaneOut::PushHeld { ttl_s, recs } => {
            out.push(PushAsk::Held {
                ttl_s: *ttl_s,
                raw: recs.rest().into(),
            });
            true
        }
        PlaneOut::Push { ttl_s, recs } => {
            out.push(PushAsk::Addressed {
                ttl_s: *ttl_s,
                raw: recs.rest().into(),
            });
            true
        }
        _ => false,
    }
}

/// Answers queued push intents via `client.push` into a `P_PUSH` payload.
fn answer_pushes(
    client: &ToClient<'_>,
    pushes: &mut Vec<PushAsk>,
) -> Result<Option<Vec<u8>>, String> {
    if pushes.is_empty() {
        return Ok(None);
    }
    if let Some((hub, node)) = client.push {
        let caller = (client.who.subject, client.who.provider, node);
        return hub.answer_asks(&client.unit.instance, caller, pushes);
    }
    let mut out = Reply::new();
    let mut answered = false;
    for ask in pushes.drain(..) {
        let Some((tag, check)) = (match ask {
            crate::push::PushAsk::SetTarget { check, .. }
            | crate::push::PushAsk::DeleteTarget { check, .. } => {
                Some((p::tag::PUSH_TARGET, check))
            }
            crate::push::PushAsk::Held { .. } => Some((p::tag::PUSH, 0)),
            crate::push::PushAsk::Addressed { .. } => None,
        }) else {
            continue;
        };
        answered = true;
        out.put_pod(
            tag,
            &p::PushAns {
                check,
                status: refused::R_UNSUPPORTED,
            },
        )
        .map_err(|_| "push refusal does not fit".to_owned())?;
    }
    Ok(answered.then(|| out.as_bytes().to_vec()))
}

/// Extracts `W_NEEDS`, `IssueForResource`, or `Work` asks common to both `absorb` and `Relay::feed_from`.
fn take_common_ask(
    item: &PlaneOut<'_>,
    needs: &mut Vec<(String, u64)>,
    issues: &mut Vec<IssueAsk>,
    works: &mut Vec<WorkAsk>,
) -> bool {
    match item {
        PlaneOut::Want(p::W_NEEDS, FactRef::Text(text))
        | PlaneOut::Fact(p::W_NEEDS, FactRef::Text(text)) => {
            if let Some((k, v)) = text.split_once('=') {
                if let Ok(n) = v.parse::<u64>() {
                    needs.push((k.to_owned(), n));
                }
            }
            true
        }
        PlaneOut::IssueForResource {
            check,
            flags,
            ttl_s,
            resource,
            record,
        } => {
            issues.push(IssueAsk {
                check: *check,
                flags: *flags,
                ttl_s: *ttl_s,
                resource: (*resource).to_owned(),
                record: record.map_or_else(Vec::new, <[u8]>::to_vec),
            });
            true
        }
        PlaneOut::Work {
            check,
            op,
            target,
            reference,
            lifetime_s,
        } => {
            works.push(WorkAsk {
                check: *check,
                op: *op,
                target: target.map(str::to_owned),
                reference: reference.map(str::to_owned),
                lifetime_s: *lifetime_s,
            });
            true
        }
        _ => false,
    }
}

impl_one! {
    /// One plane answer: what it asks of core into `asks`, its client records out; a `DETACH` it states is listened for at once.
    fn absorb<'s>(serving: &'s Serving, call: Call, answer: DeferredAnswer<'_>, asks: &mut Asks<'s>, client: &mut ToClient<'_>) -> Result<(), String> { absorb_inner(serving, call, answer, (None, &[]), asks, client)?; if let Some((_, keys)) = &asks.detach { client.listen(&serving.signals, keys.clone()); } Ok(()) }
    /// Request answer decoder with optional speculative inline upstream capture for `cand`.
    fn absorb_request<'s>(serving: &'s Serving, answer: DeferredAnswer<'_>, cand: Option<(usize, &Member)>, req_body: &[u8], asks: &mut Asks<'s>, client: &mut ToClient<'_>) -> Result<(), String> { absorb_inner(serving, Call::Request, answer, (cand, req_body), asks, client) }
    fn take_inline_up(inline: &mut Option<InlineUp>, (cand_idx, member): (usize, &Member), cand_up_t: Option<&busbar_host::kinds::Transport>, req_body: &[u8], item: &PlaneOut<'_>) -> bool { if !matches!(item, PlaneOut::UpMethod(_) | PlaneOut::UpPath(_) | PlaneOut::UpOriginPath | PlaneOut::Header(..) | PlaneOut::KnownHeader(..) | PlaneOut::UpBody(_) | PlaneOut::UpBodyUnchanged | PlaneOut::UpEnd | PlaneOut::UpScope(_) | PlaneOut::UpCarrier { .. } | PlaneOut::UpProtocol(_) | PlaneOut::UpNew { .. } | PlaneOut::UpMsg { .. } | PlaneOut::UpOpen) { return false; } let up = inline.get_or_insert_with(|| InlineUp { member_idx: cand_idx, flags: 0, head: HeadBuf::take(), seen_defaults: 0, outbound: 0, saw_method: false, saw_path: false, head_full: false, aborted: false, replaced_auth: false, body: InlineBody::Empty }); if !up.aborted { match item { PlaneOut::UpMethod(m) if !up.saw_method => { up.saw_method = true; up.head_full |= up.head.put_text(g::H_METHOD, m).is_err(); } PlaneOut::UpPath(p) if !up.saw_path => { up.saw_path = true; let joined = join_prefix(&member.prefix, p, false); up.head_full |= up.head.put_text(g::H_PATH, &joined).is_err(); up.head_full |= up.head.put_text(g::H_AUTHORITY, &member.authority).is_err(); up.head_full |= up.head.put_text(g::H_SCHEME, &member.scheme).is_err(); } PlaneOut::Header(..) | PlaneOut::KnownHeader(..) => { up.replaced_auth |= member.credential.is_some() && up.outbound != p::OUTBOUND_NONE && item.header().is_some_and(|(id, ..)| id == busbar_plugin_sdk::slab::known_header::AUTHORIZATION); if let Some((id, name, value)) = item.header().filter(|&(id, ..)| !matches!(id, busbar_plugin_sdk::slab::known_header::ACCEPT_ENCODING | busbar_plugin_sdk::slab::known_header::CONTENT_LENGTH | busbar_plugin_sdk::slab::known_header::TRANSFER_ENCODING) && !(member.credential.is_some() && up.outbound != p::OUTBOUND_NONE && id == busbar_plugin_sdk::slab::known_header::AUTHORIZATION)) { if let Some(up_t) = cand_up_t { for (i, (d, _)) in up_t.defaults().enumerate().take(64) { if d.eq_ignore_ascii_case(name) { up.seen_defaults |= 1u64 << i; } } } up.head_full |= up.head.put_pair_known(g::PAIR, id, name, value, 0).is_err(); } } PlaneOut::UpBodyUnchanged => up.body = InlineBody::Unchanged, PlaneOut::UpBody(b) => match &mut up.body { InlineBody::Empty => up.body = if *b == req_body { InlineBody::Unchanged } else { InlineBody::Owned((*b).into()) }, InlineBody::Unchanged => { let mut v = SecureVec::from(req_body); v.extend_from_slice(b); up.body = InlineBody::Owned(v); } InlineBody::Owned(v) => v.extend_from_slice(b), }, PlaneOut::UpEnd => {} PlaneOut::UpScope("") => {} PlaneOut::UpCarrier { carrier, outbound }
    if plain(*carrier) && !(up.replaced_auth && *outbound == p::OUTBOUND_NONE) => up.outbound = *outbound, _ => up.aborted = true, } } true }
}

fn absorb_inner<'s>(
    serving: &'s Serving,
    call: Call,
    answer: DeferredAnswer<'_>,
    (cand, req_body): (Option<(usize, &Member)>, &[u8]),
    asks: &mut Asks<'s>,
    client: &mut ToClient<'_>,
) -> Result<(), String> {
    let plane = &serving.plane;
    let has_hooks = serving.hooks.is_some();
    let cand_up_t = cand.map(|(_, m)| serving.dial_transport(None, &m.scheme).0);
    let mut inline: Option<InlineUp> = None;
    let walked = walk_deferred(plane, call, answer, &mut |item| {
        if asks.sess.take(&item)
            || take_push(&item, &mut asks.pushes)
            || take_common_ask(&item, &mut asks.needs, &mut asks.issues, &mut asks.works)
        {
            return;
        }
        if asks.forward
            && cand.is_some_and(|c| take_inline_up(&mut inline, c, cand_up_t, req_body, &item))
        {
            return;
        }
        match item {
            PlaneOut::Forward { .. } => asks.forward = true,
            PlaneOut::FinishClosed => client.session_closed = true,
            PlaneOut::Want(p::W_MEMBER, FactRef::Text(name))
            | PlaneOut::Fact(p::W_MEMBER, FactRef::Text(name)) => {
                asks.member = Some(serving.intern_walk_name(name));
            }
            PlaneOut::MemberSetHealth { check, set } => {
                asks.set_healths.push((check, set.to_owned()))
            }
            PlaneOut::Judge {
                check, flags, dest, ..
            } => asks.judges.push(JudgeAsk {
                check,
                flags,
                dest: dest.to_owned(),
            }),
            PlaneOut::Want(p::W_STICKY, FactRef::Text(key))
            | PlaneOut::Fact(p::W_STICKY, FactRef::Text(key)) => {
                if !key.is_empty() {
                    asks.sticky = Some(key.to_owned());
                }
            }
            PlaneOut::Credential {
                check,
                flags,
                argument,
            } => {
                asks.creds.push(CredAsk {
                    check,
                    flags,
                    argument: argument.to_vec(),
                });
            }
            PlaneOut::Conversation(bytes) => asks.content = Some((bytes.into(), None)),
            PlaneOut::Content {
                content_type,
                bytes,
            } => {
                asks.content = Some((bytes.into(), Some(content_type.to_owned())));
            }
            // An operator verb pins its forward to one configured upstream (W_UPSTREAM), as a sighting fetch (W_SIGHT).
            PlaneOut::Want(p::W_UPSTREAM, FactRef::Text(name)) => {
                (asks.upstream, asks.pinned) = (Some(name.to_owned()), true);
            }
            PlaneOut::Want(p::W_PROVIDER, FactRef::Text(name))
            | PlaneOut::Fact(p::W_PROVIDER, FactRef::Text(name)) => {
                asks.provider = Some(name.to_owned());
            }
            PlaneOut::ProjectField(name, val) => {
                asks.project_fields.push((name.to_owned(), val.into()));
            }
            PlaneOut::Fact(key, fact) => {
                let in_pj = has_hooks
                    && (busbar_plugin_sdk::fail::fact::PJ_MEMBER
                        ..=busbar_plugin_sdk::fail::fact::PJ_TEXT_COMPLETE)
                        .contains(&key);
                match fact {
                    FactRef::Text(val) => {
                        if in_pj {
                            asks.project_facts
                                .push((key, crate::hooks::ProjectFact::Text(val.into())));
                        }
                        if client.record_labels {
                            record_label_fact(plane, &mut client.unit, key, val);
                        }
                    }
                    FactRef::U(n) => {
                        client.note_ask(key, n);
                        if in_pj {
                            asks.project_facts
                                .push((key, crate::hooks::ProjectFact::U(n)));
                        }
                        if client.record_labels {
                            record_label_u(plane, &mut client.unit, key, n);
                        }
                    }
                }
            }
            PlaneOut::Want(p::W_SIGHT, FactRef::U(1)) => asks.sight = true,
            PlaneOut::Detach { ttl_s, key, .. } => {
                let (ttl, keys) = asks.detach.get_or_insert_with(|| (0, Vec::new()));
                *ttl = (*ttl).max(ttl_s);
                if !keys.iter().any(|held| held.as_slice() == key) {
                    keys.push(key.to_vec());
                }
            }
            PlaneOut::Rendezvous {
                exchange,
                flags,
                description,
            } if flags & p::RV_ACCEPT != 0 => {
                asks.rv_accept = Some((exchange, description.into()));
            }
            other => {
                if let Some(other) = asks.trust.take(other) {
                    client.take(other);
                }
            }
        }
    });
    client.finish_answer(walked.is_ok());
    walked?;
    if let Some(up) = inline.filter(|u| !u.aborted && !u.head_full && (u.saw_method || u.saw_path))
    {
        asks.inline_up = Some(up);
    }
    if let Some(why) = client.error.clone() {
        return Err(why);
    }
    Ok(())
}

type RefusalSpec<'a> = (
    u16,
    u32,
    &'static str,
    &'a str,
    &'a str,
    &'a [(&'a str, &'a [u8])],
);

fn render_refusal(
    serving: &Serving,
    req: &PlaneReq<'_>,
    body: &[u8],
    client: &mut ToClient<'_>,
    spec: RefusalSpec<'_>,
) -> Result<(), String> {
    let (status, code, reason, text, fallback, extra) = spec;
    client.unit.end = End::Refused(reason);
    let mut arg = refusal_of((status, code, text, None))?;
    if !body.is_empty() {
        let _ = arg.put_parts_secret(p::tag::BODY, &[body]);
    }
    let mut buf = Plane::buffer();
    let rendered = serving
        .plane
        .render_deferred(&mut buf, req, p::RENDER_REFUSAL, arg.as_bytes())
        .and_then(|answer| {
            let r = walk_deferred(&serving.plane, Call::Render, answer, &mut |item| {
                client.take(item)
            });
            client.finish_answer(r.is_ok());
            r
        });
    if let Err(why) = &rendered {
        warn(&format!(
            "a plane could not render a refusal; core's answer is used: {why}"
        ));
    }
    if (rendered.is_err() || !client.has_response()) && !client.began && client.error.is_none() {
        client.clear_pending_response();
        answer_core(&mut client.out, status, fallback, extra);
        (client.unit.status, client.unit.body_bytes) = (status, fallback.len() as u64);
        (client.began, client.ended) = (true, true);
    }
    Ok(())
}

// A media session (`RENDEZVOUS(RV_ACCEPT)`) requires a verified caller identity and an admitted member grant.
fn rv_accept_allowed(
    subject: Option<&str>,
    principal: Option<&crate::authn::Principal>,
    grants: &Grants,
    term: &str,
    admitted_member: Option<&str>,
) -> bool {
    subject.is_some()
        && !matches!(principal, None | Some(crate::authn::Principal::Anonymous))
        && admitted_member.map_or_else(|| grants.holds(term), |name| grants.permits(term, name))
}

fn deny(
    serving: &Serving,
    req: &PlaneReq<'_>,
    body: &[u8],
    client: &mut ToClient<'_>,
) -> Result<(), String> {
    client.set_stamp("www-authenticate", Cow::Borrowed(CHALLENGE_SCOPE));
    let extra = [("www-authenticate", CHALLENGE_SCOPE)];
    render_refusal(
        serving,
        req,
        body,
        client,
        (
            403,
            refused::R_DENIED,
            "denied",
            DENIED,
            DENIED_BODY,
            &extra,
        ),
    )
}

fn over_refusal(over: &crate::audit::Refused) -> (u16, u32, &'static str) {
    match over.metric {
        _ if over.stalled => (503, failed::F_UNAVAILABLE, "durability_unavailable"),
        _ if over.disabled => (403, refused::R_DENIED, "denied"),
        _ if over.unpriced => (409, refused::R_CONFLICT, "unpriced_class"),
        busbar_config::Metric::Budget if over.unit_budget => (402, refused::R_BUDGET, "budget"),
        busbar_config::Metric::Budget => (429, refused::R_BUDGET, "budget"),
        _ => (429, refused::R_RATE_LIMITED, "rate_limited"),
    }
}

/// Renders a pre-dispatch group/budget/rate-limit refusal in the plane's own wire envelope (`render(RENDER_REFUSAL)`
/// with the request body lent so JSON-RPC errors echo the caller's request id).
fn refuse_limit(
    serving: &Serving,
    req: &PlaneReq<'_>,
    body: &[u8],
    client: &mut ToClient<'_>,
    over: &crate::audit::Refused,
) -> Result<(), String> {
    let (status, code, reason) = over_refusal(over);
    let retry_bytes = over.retry_s.map(|s| s.to_string().into_bytes());
    let mut extra: Vec<(&str, &[u8])> = Vec::new();
    if let Some(bytes) = retry_bytes.as_deref() {
        client.set_stamp("retry-after", Cow::Owned(bytes.to_vec()));
        extra.push(("retry-after", bytes));
    }
    let fb = format!(
        r#"{{"error":{{"code":"{reason}","message":{}}}}}"#,
        busbar_host::errors::quote(&over.text)
    );
    render_refusal(
        serving,
        req,
        body,
        client,
        (status, code, reason, &over.text, &fb, &extra),
    )
}

fn reject_hook(
    render: Option<(&Plane, &PlaneReq<'_>, &[u8])>,
    client: &mut ToClient<'_>,
    reject: &crate::hooks::HookReject,
) {
    client.clear_pending_response();
    client.clear_writes();
    client.veto_status = Some(u32::from(reject.status));
    client.unit.end = if client.unit.attempts > 0 {
        End::Failed
    } else {
        End::Refused("hook_veto")
    };
    client.unit.hook.clone_from(&reject.hook);
    if client.began {
        client.out.cut();
        (client.ended, client.vetoed) = (true, true);
        return;
    }
    if let Some((plane, req, body)) = render {
        let mut arg = Reply::new();
        if encode_refusal(&mut arg, reject.status, refused::R_POLICY, &reject.message).is_ok() {
            if !body.is_empty() {
                let _ = arg.put_parts_secret(p::tag::BODY, &[body]);
            }
            let mut rbuf = Plane::buffer();
            let ok = plane
                .render(&mut rbuf, req, p::RENDER_REFUSAL, arg.as_bytes())
                .and_then(|ans| {
                    let r = walk(plane, Call::Render, &ans, &mut |it| client.take(it));
                    client.finish_answer(r.is_ok());
                    r
                })
                .is_ok();
            if !ok {
                client.clear_pending_response();
            } else if !reject.headers.is_empty() {
                if let Some(head) = client.head.as_mut() {
                    for (name, value) in &reject.headers {
                        let _ = head.put_pair(g::PAIR, name, value);
                    }
                }
            }
        }
    }
    if !client.has_response() && client.error.is_none() {
        client.clear_pending_response();
        let body = format!(
            r#"{{"error":{{"code":"hook_rejected","message":{}}}}}"#,
            busbar_host::errors::quote(&reject.message)
        );
        let rid =
            (client.unit.request_id != 0).then(|| format!("r_{:016x}", client.unit.request_id));
        let mut hdrs: Vec<(&str, &[u8])> = rid
            .as_deref()
            .map(|r| ("x-request-id", r.as_bytes()))
            .into_iter()
            .collect();
        for (name, value) in &reject.headers {
            hdrs.push((name.as_str(), value.as_slice()));
        }
        answer_core(&mut client.out, reject.status, &body, &hdrs);
        (client.unit.status, client.unit.body_bytes) = (reject.status, body.len() as u64);
        (client.began, client.ended) = (true, true);
    }
    // Latched last, so the refusal rendered above is the only output that got through.
    client.vetoed = true;
}

/// The members one forward may walk, on every pick, retry and fallback: its stated provider's (W_PROVIDER) and the one
/// its pin names (W_UPSTREAM).
#[derive(Default)]
struct Only {
    provider: Option<String>,
    member: Option<usize>,
}

impl Only {
    fn admits(&self, serving: &Serving, at: usize) -> bool {
        self.member.is_none_or(|only| only == at)
            && self.provider.as_deref().is_none_or(|provider| {
                let member = serving.snapshot.members.get(at);
                member.is_some_and(|m| m.provider == provider)
            })
    }

    /// Whether `walk` itself holds a member this admits (true of any walk when nothing is stated).
    fn reaches(&self, serving: &Serving, walk: Walk<'_>) -> bool {
        match walk {
            _ if self.provider.is_none() => true,
            Walk::Set(set) => set.members.iter().any(|&at| self.admits(serving, at)),
            Walk::Member(at) => self.admits(serving, at),
        }
    }
}

/// Request context carried into `walk_members_with`.
struct WalkInput<'a> {
    sticky: Option<&'a str>,
    req: &'a PlaneReq<'a>,
    req_body: &'a [u8],
    inline_up: Option<InlineUp>,
    projected: Option<(&'a [u8], Option<&'a str>)>,
    project_facts: &'a [(u32, crate::hooks::ProjectFact)],
    project_fields: &'a [(String, busbar_plugin_sdk::secure::SecureString)],
    child_ctx: Option<&'a crate::hooks::ChildContext<'a>>,
    group: Option<&'a str>,
    money: bool,
}

/// Attempt metadata carried into `exchanges_held` / `exchanges_slow`.
struct AttemptMeta<'a> {
    answered: &'a Cell<bool>,
    headed: &'a Cell<bool>,
    sent: &'a Cell<bool>,
    walk_deadline: Option<tokio::time::Instant>,
    attempt_deadline: Option<tokio::time::Instant>,
    no: u32,
    flags: u32,
    rewrote: bool,
    member_idx: usize,
    inline_up: Option<InlineUp>,
    req: &'a PlaneReq<'a>,
    req_body: &'a [u8],
}

impl_one! {
    fn usable_set_members<'a>(serving: &'a Serving, set: &Set, needs: &[(String, u64)], only: &Only) -> Vec<&'a str> { set.members.iter().copied().enumerate().filter(|&(pos, idx)| only.admits(serving, idx) && serving.lane_usable(idx) && !needs.iter().any(|(key, min)| set.capacities.get(pos).map_or(&[][..], Vec::as_slice).iter().find(|(k, _)| k == key).is_none_or(|(_, have)| *have < *min))).filter_map(|(_, idx)| serving.snapshot.members.get(idx).map(|m| m.name.as_str())).collect() }
    /// The members a call of `walk` that states no need may be served by, for its expected cost.
    pub(crate) fn expected_members<'a>(serving: &'a Serving, walk: Walk<'_>) -> Vec<&'a str> { walk_candidate_names(serving, walk, &[], &Only::default()).unwrap_or_default() }
    fn walk_candidate_names<'a>(serving: &'a Serving, walk: Walk<'_>, needs: &[(String, u64)], only: &Only) -> Option<Vec<&'a str>> { match walk { Walk::Member(idx) => serving.snapshot.members.get(idx).map(|m| vec![m.name.as_str()]), Walk::Set(set) => { let u = usable_set_members(serving, set, needs, only); if !u.is_empty() { Some(u) } else { set.fallback.as_deref().and_then(|fb| serving.snapshot.sets.iter().find(|s| s.name == fb)).map(|fb| usable_set_members(serving, fb, needs, only)).filter(|v| !v.is_empty()) } } } }
    fn resolve_rv_candidates<'a>(serving: &'a Serving, target: Option<&'a str>) -> (Option<String>, Option<Vec<&'a str>>) { let Some(t) = target else { return (None, None); }; if let Some(set) = serving.snapshot.sets.iter().find(|s| s.name == t) { let m: Vec<&str> = set.members.first().copied().and_then(|idx| serving.snapshot.members.get(idx).map(|m| m.name.as_str())).into_iter().collect(); (Some(set.name.clone()), Some(m)) } else { (None, Some(vec![t])) } }
    fn admit_or_top_up<'l>((ledger, hold_slot): (&'l Ledger, &mut Option<crate::audit::Hold<'l>>), scope: (Option<&str>, Option<&str>, Option<&str>), cands: Option<&[&str]>, arrived_ms: Option<u64>, (money, charges): (bool, Option<&[String]>), extra_slots: &mut ExtraPlaneSlots<'_>) -> Result<Option<u128>, crate::audit::Refused> { if let Some(hold) = hold_slot.as_mut() { cands.map_or(Ok(Some(0)), |c| hold.top_up_candidates(scope, c, arrived_ms, money).map(Some)) } else { ledger.admit_for_route(scope, cands, arrived_ms, (money, false), charges, extra_slots.1 + extra_slots.2).map(|h| { *hold_slot = Some(h); None }) } }
    fn admit_rv<'l>((serving, ledger, hold_slot): (&Serving, &'l Ledger, &mut Option<crate::audit::Hold<'l>>), (group, money, charges): (Option<&str>, bool, Option<&[String]>), client: &mut ToClient<'_>, target: Option<&str>) -> Result<(), crate::audit::Refused> { let (rv_set, rv_cands) = resolve_rv_candidates(serving, target); let eff = client.unit.named.as_deref().or(rv_set.as_deref()); let scope = (group, Some(client.unit.instance.as_ref()), eff); let res = if let Some(hold) = hold_slot.as_mut() { if client.unit.named.is_none() && rv_set.is_some() { hold.admit_scoped_and_reprice(scope, rv_cands.as_deref(), Some(client.unit.arrived_ms), (money, false)) } else { rv_cands.as_deref().map_or(Ok(()), |c| hold.reprice_for_candidates(scope, c, Some(client.unit.arrived_ms), money)) } } else { ledger.admit_for_route(scope, rv_cands.as_deref(), Some(client.unit.arrived_ms), (money, false), charges, client.extra_plane_slots.1 + client.extra_plane_slots.2).map(|h| { *hold_slot = Some(h); }) }; if res.is_ok() { if let Some(set_name) = rv_set { client.unit.named = Some(serving.intern_set_name(&set_name)); } } res }
    fn lock_hold_floor(h: &mut Option<crate::audit::Hold<'_>>, unit: &mut crate::audit::Unit, (m, p): (&str, &str)) { unit.attempts = unit.attempts.max(1); if unit.member.is_none() { unit.member = Some(Arc::from(m)); unit.provider = Some(Arc::from(p)); }; if let Some(h) = h.as_mut() { h.lock_floor(); } }
    fn restore_hold_floor(h: &mut Option<crate::audit::Hold<'_>>, to: Option<u128>) { match to { Some(floor) => { if let Some(h) = h.as_mut() { h.restore_floor(floor); } } None => { if let Some(mut h) = h.take() { h.refund(); } } } }
    fn admit_line_early<'l>(ledger: &'l Ledger, (group, money, charges): (Option<&str>, bool, Option<&[String]>), client: &mut ToClient<'_>) -> Result<crate::audit::Hold<'l>, crate::audit::Refused> { let scope = (group, Some(client.unit.instance.as_ref()), client.unit.named.as_deref()); admit_new_walk(ledger, scope, (None, charges), Some(client.unit.arrived_ms), (money, true), &client.extra_plane_slots) }
    /// Raises the hold to what the unit has spent. It prices the unit under the ledger's node-wide locks, so it is called only
    /// when the unit's usage moved.
    fn raise_hold(hold: Option<&mut crate::audit::Hold<'_>>, client: &ToClient<'_>) { if client.unit.money && client.unit.group.is_some() && !client.unit.classes.is_empty() { if let Some(h) = hold { let _ = h.budget_dried(client.unit.group.as_deref(), &client.unit); } } }
    /// Whether an upgraded session has spent its budget: judged when its own usage moved, else once each 200 ms for what others spent.
    fn budget_hit(hold: Option<&mut crate::audit::Hold<'_>>, ledger: &Ledger, client: &ToClient<'_>, (priced, due): (&mut u64, &mut Instant)) -> bool { let now = Instant::now(); if client.usage_moves == *priced && now < *due { return false; } (*priced, *due) = (client.usage_moves, now + Duration::from_millis(200)); let (group, unit) = (client.unit.group.as_deref(), &client.unit); match hold { Some(h) => h.budget_dried(group, unit), None => ledger.budget_dried(group, unit) } }
    fn is_billed(c: &ToClient<'_>) -> bool { c.began || c.unit.member.is_some() || c.unit.attempts > 0 }
    fn admit_walk_step<'l>(ledger: &'l Ledger, hold_slot: &mut Option<crate::audit::Hold<'l>>, scope: (Option<&str>, Option<&str>, Option<&str>), (cands, charges): (Option<&[&str]>, Option<&[String]>), (arrived_ms, money, dispatched, defer): (Option<u64>, bool, bool, bool), client: &ToClient<'_>) -> Result<Option<crate::audit::Hold<'l>>, crate::audit::Refused> { if hold_slot.is_some() { admit_existing_walk(hold_slot, scope, cands, (arrived_ms, money, dispatched, defer)).map(|()| None) } else { admit_new_walk(ledger, scope, (cands, charges), arrived_ms, (money, defer), &client.extra_plane_slots).map(Some) } }
    fn admit_existing_walk(hold_slot: &mut Option<crate::audit::Hold<'_>>, scope: (Option<&str>, Option<&str>, Option<&str>), cands: Option<&[&str]>, (arrived_ms, money, dispatched, defer): (Option<u64>, bool, bool, bool)) -> Result<(), crate::audit::Refused> { let Some(hold) = hold_slot.as_mut() else { return Ok(()); }; let locked = hold.is_locked(); let res = hold.admit_scoped_and_reprice(scope, cands, arrived_ms, (money, defer)); if res.is_err() && !locked && !dispatched { if let Some(mut h) = hold_slot.take() { h.refund(); } } res }
    fn admit_new_walk<'l>(ledger: &'l Ledger, scope: (Option<&str>, Option<&str>, Option<&str>), (cands, charges): (Option<&[&str]>, Option<&[String]>), arrived_ms: Option<u64>, opts: (bool, bool), extra: &ExtraPlaneSlots<'_>) -> Result<crate::audit::Hold<'l>, crate::audit::Refused> { ledger.admit_for_route(scope, cands, arrived_ms, opts, charges, extra.1 + extra.2) }
    fn reprice_step(hold_slot: &mut Option<crate::audit::Hold<'_>>, group: Option<&str>, unit: &crate::audit::Unit, (member, money, billed): (&str, bool, bool)) -> Result<(), crate::audit::Refused> { let Some(h) = hold_slot.as_mut() else { return Ok(()); }; let locked = h.is_locked(); let res = h.reprice_for_candidates((group, Some(unit.instance.as_ref()), unit.named.as_deref()), &[member], Some(unit.arrived_ms), money); if res.is_err() && !locked && !billed { if let Some(mut h) = hold_slot.take() { h.refund(); } } res }
}

#[cfg(test)]
async fn walk_members(
    serving: &Serving,
    session: &mut SessionHandle,
    ctx: (Walk<'_>, bool, &Ledger, &mut Option<crate::audit::Hold<'_>>),
    initial_needs: Vec<(String, u64)>,
    input: WalkInput<'_>,
    buf: &mut HostOut,
    client: &mut ToClient<'_>,
) -> Result<(), String> {
    walk_members_with(
        serving,
        session,
        ctx,
        initial_needs,
        (input, None, None),
        buf,
        client,
    )
    .await
}

/// The members of `walk` in turn (a set's from its next turn), each within its lifetime budget, until one serves;
/// when none may, or none did, the plane is told the walk is exhausted.
async fn walk_members_with<'s>(
    serving: &'s Serving,
    session: &mut SessionHandle,
    (start_walk, sight, ledger, hold_slot): (
        Walk<'s>,
        bool,
        &Ledger,
        &mut Option<crate::audit::Hold<'_>>,
    ),
    initial_needs: Vec<(String, u64)>,
    (input, mut lead, resume): (
        WalkInput<'_>,
        Option<crate::pipeline::LeadTurn<'_>>,
        Option<WalkResume<'s>>,
    ),
    buf: &mut HostOut,
    client: &mut ToClient<'_>,
) -> Result<(), String> {
    let WalkInput {
        sticky,
        req,
        req_body,
        mut inline_up,
        projected,
        project_facts,
        project_fields,
        child_ctx,
        group,
        money,
    } = input;
    let plane = &serving.plane;
    let (mut current_walk, mut visited_sets, mut visited_len) = (start_walk, [""; 5], 0usize);
    let mut rewrites = crate::hooks::Rewrites::default();
    // Fallback sets share the original request's hop cap and wall clock.
    let (max_hops, seconds) = match start_walk {
        Walk::Set(set) => set.failover,
        Walk::Member(_) => (u64::MAX, u64::MAX),
    };
    let WalkResume {
        rem_order: mut first_order,
        mut any_eligible,
        mut hops,
        mut n,
        indeterminate_stop: mut initial_indeterminate_stop,
        mut last,
        mut last_upstream,
        began,
        mut connect,
        mut denied,
        visited: mut visited_members,
        ..
    } = walk_state_init(seconds, resume);
    let mut needs = initial_needs;
    let left = || walk_left(began, seconds);
    for _depth in 0..5usize {
        let (strategy, breaker) = match current_walk {
            Walk::Set(set) => {
                if let Some(slot) = visited_sets.get_mut(visited_len) {
                    *slot = set.name.as_str();
                    visited_len += 1;
                }
                client.hedge.clone_from(&set.hedge);
                client.hedge_breaker = set.breaker;
                (set.strategy.as_deref(), set.breaker)
            }
            Walk::Member(_) => {
                client.hedge = None;
                client.hedge_breaker = busbar_config::BREAKER;
                (None, busbar_config::BREAKER)
            }
        };
        let set_pos = |at: usize| match current_walk {
            Walk::Set(set) => set.members.iter().position(|&m| m == at).map(|p| (set, p)),
            Walk::Member(_) => None,
        };
        let walk_attached = if serving.hooks.is_some() && !sight {
            section_and_entry_hooks(serving, Some(current_walk), None)
        } else {
            Vec::new()
        };
        let order = if let Some(rem) = first_order.take() {
            rem
        } else if let Some(hooks) = serving
            .hooks
            .as_ref()
            .filter(|h| !sight && h.has_route_work(strategy, &walk_attached))
        {
            match Box::pin(rank_and_rewrite_walk(
                (serving, hooks, session, buf, client),
                (current_walk, sticky, strategy, &walk_attached),
                RankReq {
                    req,
                    req_body,
                    projected,
                    project_facts,
                    project_fields,
                    child_ctx,
                },
                (&mut lead, &mut rewrites),
            ))
            .await
            {
                Some(eligible) => crate::pipeline::Ordered::Many(eligible.into_iter()),
                None => return Ok(()),
            }
        } else {
            serving.order_sticky(current_walk, sticky, &mut lead)
        };
        let mut indeterminate_stop = std::mem::take(&mut initial_indeterminate_stop);
        if !indeterminate_stop {
            for at in order {
                if hops >= max_hops || left().is_zero() {
                    break;
                }
                if visited_members.contains(&at)
                    || !client.only.admits(serving, at)
                    || !serving.lane_usable(at)
                    || !rewrites.admits_tags(
                        set_pos(at)
                            .and_then(|(s, p)| s.labels.get(p))
                            .map_or(&[], |l| l.tags.as_slice()),
                    )
                {
                    continue;
                }
                let Some(member) = serving.snapshot.members.get(at) else {
                    continue;
                };
                let caps = set_pos(at)
                    .and_then(|(s, pos)| s.capacities.get(pos))
                    .map_or(&[][..], Vec::as_slice);
                if needs.iter().any(|(key, min)| {
                    caps.iter()
                        .find(|(k, _)| k == key)
                        .is_none_or(|(_, have)| *have < *min)
                }) {
                    continue;
                }
                // Dropped on any path that settles no outcome below, the lease frees its slot and moves no breaker.
                let Some(lease) = serving.try_enter_lane(at) else {
                    continue;
                };
                client.hedge_probe = lease.probe;
                let Some(budget_guard) = serving.reserve_budget(at) else {
                    continue;
                };
                visited_members.push(at);
                let step_args = (member.name.as_str(), money, is_billed(client));
                if let Err(over) = reprice_step(hold_slot, group, &client.unit, step_args) {
                    drop(budget_guard);
                    refuse_exhausted((plane, session, buf, client), &over);
                    return Ok(());
                }
                any_eligible = true;
                n += 1;
                let attempt_no = u32::try_from(n).unwrap_or(u32::MAX);
                set_unit_member(serving, at, member, &mut client.unit);
                client.member_answered = false;
                client.unit.attempts = attempt_no;
                // Verify trust-book counterparties before dialing (sighting fetches are operator-only and bypass this gate).
                if !sight
                    && serving.trust.holds(&member.name)
                    && Box::pin(verify_step(
                        serving,
                        ledger,
                        member,
                        Some(left()),
                        client.conn_caller().as_deref(),
                    ))
                    .await
                {
                    last = walk_last((last, n), failover_last(false, left(), NOT_TRUSTED));
                    continue;
                }
                let rewrote = rewrites.doc.is_some();
                let target = (attempt_no, if sight { p::TGT_SIGHT } else { 0 });
                let attempt_started = cached_mono();
                let answered = Cell::new(client.began);
                let headed = Cell::new(false);
                let sent = Cell::new(false);
                let bounded = matches!(start_walk, Walk::Set(_)) && seconds != u64::MAX;
                let own = serving.snapshot.attempt_timeout(current_walk, at);
                let budgets = (bounded.then(left), own);
                let (walk_deadline, attempt_deadline) = deadlines(attempt_started, budgets);
                let meta = AttemptMeta {
                    answered: &answered,
                    headed: &headed,
                    sent: &sent,
                    walk_deadline,
                    attempt_deadline,
                    no: target.0,
                    flags: target.1,
                    rewrote,
                    member_idx: at,
                    inline_up: if attempt_no == 1 && !rewrote {
                        inline_up.take()
                    } else {
                        None
                    },
                    req,
                    req_body,
                };
                // The client keeps its own standing: the attempt's idle WAKE_AT wait watches it there.
                let standing = client.standing.clone();
                let outcome = if budgets == (None, None) {
                    exchanges_held(
                        serving,
                        session,
                        (member, caps, ledger),
                        meta,
                        buf,
                        client,
                        standing.as_ref(),
                        hold_slot.as_mut(),
                    )
                    .await
                } else {
                    let half = Duration::from_secs(seconds) / 2;
                    Box::pin(run_bounded_attempt(
                        (serving, session),
                        (member, caps, ledger),
                        (meta, standing.as_ref()),
                        (buf, client, hold_slot.as_mut()),
                        (attempt_started, budgets, hops == 0, half),
                    ))
                    .await
                };
                let attempt_now = cached_mono();
                serving.record_lane_latency(
                    at,
                    u64::try_from(
                        attempt_now
                            .saturating_duration_since(attempt_started)
                            .as_micros(),
                    )
                    .unwrap_or(u64::MAX),
                );
                match outcome {
                    Ok(Tried::Truncated {
                        neutral,
                        retry_after_s,
                    }) => {
                        settle_truncated_lane(
                            serving,
                            at,
                            lease,
                            budget_guard,
                            breaker,
                            client,
                            (neutral, retry_after_s),
                        );
                        return Ok(());
                    }
                    Ok(Tried::Neutral) => {
                        if sent.get() && client.unit.end == End::CallerGone {
                            budget_guard.keep();
                        }
                        serving.leave_lane_neutral(at, lease);
                        return Ok(());
                    }
                    Ok(Tried::Served {
                        status,
                        retry_after_s,
                        force_penalize,
                    }) => {
                        settle_served_lane(
                            serving,
                            at,
                            lease,
                            budget_guard,
                            breaker,
                            client,
                            (status, retry_after_s, force_penalize),
                        );
                        return Ok(());
                    }
                    Ok(Tried::Failed {
                        status,
                        code,
                        text,
                        unpenalized,
                        indeterminate,
                        upstream,
                        needs: raised,
                        retry_after_s,
                        challenge,
                    }) => {
                        if let Some(u) = upstream {
                            last_upstream = Some(*u);
                        }
                        // Settle challenged caller bindings; caller-mode failures never bench the member.
                        let settled = if challenge.is_some() {
                            let caller = client.conn_caller();
                            Box::pin(settle_challenge(
                                serving,
                                member,
                                caller.as_deref(),
                                challenge,
                            ))
                            .await
                        } else {
                            None
                        };
                        match settled {
                            None if !unpenalized && client.unit.end != End::CallerGone => {
                                serving.leave_lane_retry(at, lease, false, breaker, retry_after_s)
                            }
                            _ => serving.leave_lane_neutral(at, lease),
                        }
                        if client.unit.end == End::CallerGone {
                            return Ok(());
                        }
                        hops += 1;
                        // Re-auth cap denies the walk; otherwise preserve the first minted connect URL for exhaustion.
                        match settled {
                            Some(Settled::Denied) => denied = true,
                            Some(Settled::Connect(url)) if !matches!(connect, Some(Some(_))) => {
                                connect = Some(url);
                            }
                            _ => {}
                        }
                        for (key, min) in raised {
                            if let Some((_, existing)) = needs.iter_mut().find(|(k, _)| *k == key) {
                                *existing = (*existing).max(min);
                            } else {
                                needs.push((key, min));
                            }
                        }
                        let next = failover_last(indeterminate, left(), (status, code, text));
                        last = walk_last((last, n), next);
                        if indeterminate {
                            indeterminate_stop = true;
                            break;
                        }
                    }
                    Err(err) => {
                        settle_cut_budget(budget_guard, client);
                        leave_lane_err(serving, at, lease, breaker, client);
                        return Err(err);
                    }
                }
            }
        }
        if indeterminate_stop || hops >= max_hops || left().is_zero() {
            break;
        }
        match next_fallback_set(serving, current_walk, &visited_sets[..visited_len]) {
            Some(fb) => {
                // The unit stays billed to the set it was admitted under; its gates are the walked set's as well.
                let from_set = match current_walk {
                    Walk::Set(set) => set.name.as_str(),
                    Walk::Member(_) => "",
                };
                crate::metrics::count(
                    "busbar_failovers_total",
                    &[
                        (crate::frozen_customer_text::METRIC_LABEL_GROUP, from_set),
                        ("reason", "fallback_set"),
                    ],
                    1,
                );
                if let Walk::Set(set) = fb {
                    client.walked_set = Some(serving.intern_set_name(&set.name));
                }
                current_walk = fb;
            }
            None => break,
        }
    }
    finish_walk_exhausted(
        (serving, plane, session, buf, client),
        (start_walk, &visited_sets[..visited_len]),
        (any_eligible, denied, connect),
        (last, last_upstream),
    )
}

impl_one! {
    /// Hands a hook's `rewritten` document to the plane. A key the plane does not declare, a plane that refuses it, or an
    /// error in its answer refuses the request: the original, which the hook changed, is never forwarded in its place.
    fn apply_rewrite((plane, session, buf, client): (&Plane, &mut SessionHandle, &mut HostOut, &mut ToClient<'_>), rewritten: &[u8]) -> Result<(), crate::hooks::HookReject> {
        let declared: Vec<&str> = plane.describe().flatten().filter(|r| r.tag == p::tag::D_REWRITE_KEY).filter_map(|r| r.text().ok()).collect();
        let mut all = true;
        let keys_ok = declared.is_empty() || (busbar_plugin_sdk::spans::scan(rewritten, 0, |m| { all = all && declared.iter().any(|k| m.is(k)); }).is_some() && all);
        let applied = keys_ok && Plane::rewrite(session, buf, rewritten).is_ok_and(|answer| { let r = walk(plane, Call::Rewrite, &answer, &mut |item| client.take(item)); client.finish_answer(r.is_ok()); r.is_ok() });
        // The error is taken: the refusal is the answer, and a client in error renders none.
        if client.error.take().is_none() && applied { return Ok(()); }
        Err(crate::hooks::HookReject { status: 503, message: "request rewrite failed".to_owned(), hook: None, headers: Vec::new() })
    }
    /// Verifies `member` before dial: runs a bounded, single-flight coalesced `probe(TGT_SIGHT)` when due, records durable trust audit rows (leader only) and telemetry counters, and fails closed (`true`) when distrusted.
    async fn verify_step(serving: &Serving, ledger: &Ledger, member: &Member, deadline: Option<Duration>, caller: Option<&str>) -> bool { let party = member.name.as_str(); if !serving.trust.holds(party) { return false; }
        let plane_inst = instance_of(&serving.snapshot.term); let now_ms = crate::trust::now_ms(); let mono = busbar_plugin_sdk::host_side::cached_mono_ns(); let now_mono = (mono != 0).then_some(mono); let (before_drift, before_q) = (serving.trust.drift_observations(party), serving.trust.is_quarantined(party)); let (mut is_leader, mut sighted) = (false, false); let due = serving.plane.verify_manifest() && serving.trust.due_with_mono(party, now_ms, now_mono) && serving.plane.methods() & p::M_PROBE != 0; let missing_grant = member.connection.is_some() && (due || serving.trust.destination(party) == p::DISTRUST_UNSIGHTED) && match (serving.connections.as_ref(), caller) { (Some(c), Some(sub)) => matches!(c.read_grant(serving.plugin_name(), serving.instance_name(), sub, party).await, Some(None)), _ => true }; if due && !missing_grant { let began = Instant::now(); loop { let deadline = deadline.map(|rem| rem.saturating_sub(began.elapsed())); match serving.trust.begin_verify_flight(party) { crate::trust::VerifyFlight::Leader(guard) => { is_leader = true; let before_seq = serving.trust.sighting_seq(party); let shortened = deadline.is_some_and(|rem| rem < crate::probe::PROBE_TIMEOUT); let timeout = deadline.map_or(crate::probe::PROBE_TIMEOUT, |rem| rem.min(crate::probe::PROBE_TIMEOUT)); let started = Instant::now(); let res = Box::pin(busbar_host::carriers::within(timeout, probe_sight(serving, member))).await; crate::metrics::registry().observe("busbar_trust_verify_duration_seconds", &[("plane", plane_inst)], started.elapsed().as_secs_f64()); match res { Some(Ok(ProbeOutcome::Declined)) => {} Some(Ok(ProbeOutcome::Ok)) if serving.trust.sighting_seq(party) > before_seq => sighted = true, None if shortened => { drop(guard); return true; } _ => serving.trust.record_probe_failure(party, crate::trust::now_ms()), } guard.complete(); break; } crate::trust::VerifyFlight::Wait(waiter) => match busbar_host::carriers::within(deadline.unwrap_or(Duration::MAX), waiter).await { Some(true) => break, Some(false) => {} None => return true }, } } } let verdict = serving.trust.destination(party); let (after_drift, after_q) = (serving.trust.drift_observations(party), serving.trust.is_quarantined(party)); let drifted_now = is_leader && after_drift > before_drift; let outcome = match verdict { p::DISTRUST_CHANGED => "drifted", _ if drifted_now => "drifted", p::DISTRUST_NONE => "verified", p::DISTRUST_QUARANTINED => "quarantined", _ => "unverified" }; crate::metrics::count("busbar_trust_verify_total", &[("plane", plane_inst), ("outcome", outcome)], 1); if drifted_now { ledger.admin_async("trust_drift", &format!("plane={plane_inst} destination={party}"), "rejected", "kernel").await; }
        if is_leader && after_q && !before_q { ledger.admin_async("trust_quarantined", &format!("plane={plane_inst} destination={party}"), "rejected", "kernel").await; }
        if verdict == p::DISTRUST_NONE || (missing_grant && verdict == p::DISTRUST_UNSIGHTED) || (!serving.plane.verify_manifest() && verdict == p::DISTRUST_CHANGED && !after_q) { if sighted && !drifted_now && verdict == p::DISTRUST_NONE { ledger.admin_async("trust_verified", &format!("plane={plane_inst} destination={party}"), "allowed", "kernel").await; } return false; } warn(&format!("destination_unverified: {party}")); if let Some(resource) = serving.trust.unverified(plane_inst, party, distrust_word(verdict)) { ledger.admin_async("destination_unverified", &resource, "rejected", "kernel").await; } true }
    /// The nearer of two deadlines, and the instants two budgets end at when both start at `from`.
    fn nearer(a: Option<tokio::time::Instant>, b: Option<tokio::time::Instant>) -> Option<tokio::time::Instant> { match (a, b) { (Some(a), Some(b)) => Some(a.min(b)), (a, b) => a.or(b) } }
    fn deadlines(from: Instant, (walk, attempt): Budgets) -> (Option<tokio::time::Instant>, Option<tokio::time::Instant>) { let at = |left: Duration| tokio::time::Instant::from_std(from).checked_add(left); (walk.and_then(at), attempt.and_then(at)) }
    /// Whether the attempt's own cap ends it, not the walk's: only then may another member be tried after the request was sent.
    fn attempt_first(walk: Option<tokio::time::Instant>, attempt: Option<tokio::time::Instant>) -> bool { attempt.is_some_and(|a| walk.is_none_or(|w| a <= w)) }
    fn bound_expired(sent: bool, by_attempt: bool) -> Tried { match (sent, by_attempt) { (false, false) => Tried::fail(503, refused::R_NO_ROUTE, NO_UPSTREAM, true), (_, true) => Tried::fail(504, refused::R_NO_ROUTE, "the upstream timed out", !sent), (true, false) => Tried::timed_out() } }
    /// What is left of a walk's budget and of the attempt's own cap, when it has them.
    type Budgets = (Option<Duration>, Option<Duration>);
    /// A failure that spares its member counts against it after all when a bound it had a `fair` share of ran out before it answered.
    fn judge_bounded(res: &mut Result<Tried, String>, (answered, headed): (&Cell<bool>, &Cell<bool>), (began, (walk, attempt), fair): (Instant, Budgets, bool)) { if let Ok(Tried::Failed { unpenalized, .. }) = res { let gone = |b: Option<Duration>| b.is_some_and(|b| b <= began.elapsed()); *unpenalized &= answered.get() || !fair || !(gone(walk) || (!headed.get() && gone(attempt))); } }
    #[cold] async fn run_bounded_attempt((serving, session): (&Serving, &mut SessionHandle), (member, caps, ledger): (&Member, &[(String, u64)], &Ledger), (meta, standing): (AttemptMeta<'_>, Option<&crate::standing::Standing<'_>>), (buf, client, hold): (&mut HostOut, &mut ToClient<'_>, Option<&mut crate::audit::Hold<'_>>), (began, budgets, first_hop, half): (Instant, Budgets, bool, Duration)) -> Result<Tried, String> { let fair = first_hop || budgets.1.is_some_and(|t| budgets.0.is_none_or(|w| t <= w)) || budgets.0.is_some_and(|w| w >= half); let (answered, headed, sent) = (meta.answered, meta.headed, meta.sent); let attempt = exchanges_held(serving, session, (member, caps, ledger), meta, buf, client, standing, hold); let mut res = Box::pin(before_head_with(budgets, (answered, headed, sent), attempt)).await; client.out.cancel_sync().await; judge_bounded(&mut res, (answered, headed), (began, budgets, fair)); res }
    struct RankReq<'a> { req: &'a PlaneReq<'a>, req_body: &'a [u8], projected: Option<(&'a [u8], Option<&'a str>)>, project_facts: &'a [(u32, crate::hooks::ProjectFact)], project_fields: &'a [(String, busbar_plugin_sdk::secure::SecureString)], child_ctx: Option<&'a crate::hooks::ChildContext<'a>> }
    /// What a gate is shown of the member `at`, which stands at its place in `set` and at `pos` among the candidates.
    fn candidate_rec(serving: &Serving, set: Option<(&Set, usize)>, at: usize, pos: usize) -> busbar_plugin_sdk::hook::CandidateRec { use busbar_plugin_sdk::hook as h; let weight = set.and_then(|(s, p)| s.weights.get(p)).and_then(|&w| u32::try_from(w).ok()).unwrap_or(1); let lane = serving.lane_status(at, None, None); let (us, free) = (lane.latency_us, lane.available_concurrency); h::CandidateRec { index: u32::try_from(pos).unwrap_or(0), flags: h::C_HAS_BREAKER | (h::C_HAS_LATENCY * u32::from(us.is_some())), latency_ms: us.unwrap_or(0) / 1000, budget_remaining_micros: 0, error_rate_ppm: 0, breaker: if lane.usable { h::BREAKER_CLOSED } else { h::BREAKER_OPEN }, rate_headroom_ppm: 0, latency_p95_ms: 0, weight, available_concurrency: free.and_then(|n| u32::try_from(n).ok()).unwrap_or(u32::MAX) } }
    /// Runs a set's rewrite hooks first (even when no member is currently usable, so redaction persists across failover),
    /// then ranks its members and runs its route gates against the rewritten document.
    #[cold] async fn rank_and_rewrite_walk<'a>((serving, hooks, session, buf, client): (&'a Serving, &crate::hooks::HookRuntime, &mut SessionHandle, &mut HostOut, &mut ToClient<'_>), (current_walk, sticky, strategy, walk_attached): (Walk<'a>, Option<&str>, Option<&str>, &[&str]), r: RankReq<'_>, (lead, rewrites): (&mut Option<crate::pipeline::LeadTurn<'_>>, &mut crate::hooks::Rewrites)) -> Option<Vec<usize>> { use busbar_plugin_sdk::hook as h; use busbar_plugin_sdk::host_side::codec::hook as hcodec; let RankReq { req, req_body, projected, project_facts, project_fields, child_ctx } = r; let plane = &serving.plane; let set_pos = |at: usize| match current_walk { Walk::Set(set) => set.members.iter().position(|&m| m == at).map(|p| (set, p)), Walk::Member(_) => None }; let mut sigs = Vec::new(); if let Walk::Set(set) = current_walk { sigs.push((h::S_SET, hcodec::ViewFact::Text(&set.name))); } let scope = (walk_attached, client.unit.group.as_deref()); let able = projected.filter(|_| plane.methods() & p::M_REWRITE != 0); let applied = if let Some((doc, ct)) = able { match hooks.rewrite_request(scope, &sigs, (doc, ct), rewrites).await { Ok(true) => apply_rewrite((plane, session, buf, client), rewrites.doc.as_deref().unwrap_or(doc)), Ok(false) => Ok(()), Err(reject) => Err(reject) } } else if plane.methods() & p::M_REWRITE == 0 || !req_body.is_empty() { hooks.unrewritable(scope) } else { Ok(()) }; if let Err(reject) = applied { reject_hook(Some((plane, req, req_body)), client, &reject); return None; } let mut eligible: Vec<usize> = serving.order_sticky(current_walk, sticky, lead).filter(|&at| client.only.admits(serving, at) && serving.lane_usable(at) && rewrites.admits_tags(set_pos(at).and_then(|(s, p)| s.labels.get(p)).map_or(&[], |l| l.tags.as_slice()))).collect(); let cap_slices: Vec<Vec<(&str, u64)>> = eligible.iter().map(|&at| set_pos(at).and_then(|(s, p)| s.capacities.get(p)).map(|caps| caps.iter().map(|(k, v)| (k.as_str(), *v)).collect()).unwrap_or_default()).collect(); let labels: Vec<(Option<&str>, Vec<&str>)> = eligible.iter().map(|&at| set_pos(at).and_then(|(s, p)| s.labels.get(p)).map(|l| (l.tier.as_deref(), l.tags.iter().map(String::as_str).collect())).unwrap_or_default()).collect(); let instance = instance_of(&serving.snapshot.term); let prices: Vec<Vec<(String, Option<f64>, f64)>> = eligible.iter().map(|&at| match (client.extra_plane_slots.0, serving.snapshot.members.get(at)) { (Some(ledger), Some(m)) => ledger.cost_terms(instance, &m.name), _ => Vec::new() }).collect(); let terms: Vec<Vec<hcodec::CostTermIn<'_>>> = prices.iter().map(|p| p.iter().map(|(class, price, units)| hcodec::CostTermIn { class, price_per_unit: *price, expected_units: *units }).collect()).collect(); let candidates: Vec<hcodec::CandidateIn<'_>> = eligible.iter().enumerate().filter_map(|(pos, &at)| { let m = serving.snapshot.members.get(at)?; Some(hcodec::CandidateIn { rec: candidate_rec(serving, set_pos(at), at, pos), member: &m.name, provider: &m.provider, tier: labels.get(pos).and_then(|l| l.0), tags: labels.get(pos).map_or(&[], |l| l.1.as_slice()), capacity: cap_slices.get(pos).map_or(&[], Vec::as_slice), cost_terms: terms.get(pos).map_or(&[], Vec::as_slice) }) }).collect(); let rewritten = rewrites.doc.as_deref(); let route_content = projected.map(|(doc, ct)| (rewritten.unwrap_or(doc), ct)).or_else(|| (!req_body.is_empty()).then_some((req_body, None))); let mut skip_section: Vec<&str> = Vec::new(); if client.section_route_screened { skip_section.extend(serving.snapshot.section_hooks.iter().map(String::as_str)); } let caller = client.caller_key(hooks, walk_attached); let rv = crate::hooks::RouteView { candidates: &candidates, signals: &sigs, content: route_content, project_facts, project_fields, child: child_ctx.copied(), group: client.unit.group.as_deref(), skip_gates: client.section_route_screened.then_some(skip_section.as_slice()), identity: caller.as_ref().map(|k| (k.id.as_str(), k.name.as_str())), order: match current_walk { Walk::Set(set) => &set.members, Walk::Member(_) => &[] } }; if let Err(reject) = hooks.rank_route_restricted((strategy, walk_attached), &rv, &mut eligible, &mut rewrites.restrict_tags).await { reject_hook(Some((plane, req, req_body)), client, &reject); return None; }; if !std::mem::replace(&mut client.request_noted, true) { let kind = route_content.and_then(|(_, kind)| kind); let content = rewrites.doc.as_deref().map(|doc| (doc, kind)).or(route_content); hooks.notify_request((walk_attached, client.unit.group.as_deref()), &sigs, content); } Some(eligible) }
    fn distrust_word(verdict: u32) -> &'static str { match verdict { p::DISTRUST_UNSIGHTED => "unsighted", p::DISTRUST_QUARANTINED => "quarantined", p::DISTRUST_NOT_APPROVED => "not_approved", p::DISTRUST_CHANGED => "changed", p::DISTRUST_UNKNOWN_ITEM => "unknown_item", _ => "unknown", } }
    /// Whether `status` faults the request, not the member: a 4xx but a credential's or a limit's (401, 403, 429), which is
    /// the caller's only on its own credential (`own`), and a timeout (408), which never is.
    fn callers_fault(status: u32, own: bool) -> bool { match status { 401 | 403 | 429 => own, _ => status != 408 && (400..500).contains(&status), } }
    fn is_retryable_status(status: u32) -> bool { matches!(status, 408 | 429 | 500..=599) }
    fn error_body_deadline(head_timeout: Duration, walk_deadline: Option<tokio::time::Instant>) -> (tokio::time::Instant, Duration) { let now = tokio::time::Instant::now(); let mut cap = head_timeout.min(Duration::from_secs(5)); if let Some(left) = walk_deadline.map(|d| d.saturating_duration_since(now)) { let margin = left.saturating_sub(Duration::from_millis(20)); cap = cap.min((left / 2).max(Duration::from_millis(50)).min(margin)); } (now + cap, cap) }
    fn extract_retry_after(piece: &[u8]) -> Option<Vec<u8>> { Records::new(piece).flatten().filter(|r| r.tag == g::PAIR).filter_map(|r| r.pair().ok()).find(|(n, v)| n.len() == 11 && n.eq_ignore_ascii_case("retry-after") && !v.trim_ascii().is_empty()).map(|(_, v)| v.trim_ascii().to_vec()) }
    /// Cold-path extraction of upstream challenge headers (e.g. `payment-required`, `www-authenticate`, `proxy-authenticate`).
    fn extract_challenge_headers(piece: &[u8]) -> Vec<(Box<str>, Vec<u8>)> { let (mut out, mut total) = (Vec::new(), 0usize); for (name, value) in Records::new(piece).flatten().filter(|r| r.tag == g::PAIR).filter_map(|r| r.pair().ok()) { let keep = name.eq_ignore_ascii_case("payment-required") || name.eq_ignore_ascii_case("www-authenticate") || name.eq_ignore_ascii_case("proxy-authenticate"); if !keep || value.len() > busbar_plugin_sdk::auth::CHALLENGE_MAX { continue; } total = total.saturating_add(name.len() + value.len()); if out.len() >= busbar_plugin_sdk::auth::CHALLENGE_FIELDS_MAX || total > busbar_plugin_sdk::auth::CHALLENGE_BYTES_MAX { break; } out.push((Box::from(name.to_ascii_lowercase()), value.to_vec())); } out }
    fn wire_auth_settle(client: &mut ToClient<'_>, serving: &Serving, route_id: u32, meter: Meter<'_>, method: &str) { let Some(crate::authn::Principal::Identity { provider, subject, facts, .. }) = meter.principal else { return }; let auth = serving.route_chains.iter().find(|(id, _)| *id == route_id).and_then(|(_, c)| c.settle_auth(provider)).or_else(|| meter.node.and_then(|n| n.auth_chain().settle_auth(provider))); if let Some(auth) = auth { client.cold_mut().auth_settle = Some(AuthSettle { auth, subject: subject.clone(), context: facts.settle_ctx.clone().unwrap_or_default(), method: method.to_owned() }); } }
    type OutboundChallenge = (u16, Vec<(Box<str>, Vec<u8>)>);
    async fn retry_outbound_challenge(serving: &Serving, member: &Member, minter: &busbar_host::mint::Minter, up_transport: &busbar_host::kinds::Transport, mut saved: UpEx, (ch_status, ch_headers): OutboundChallenge) -> Option<UpEx> { let joined = join_prefix(&member.prefix, saved.path.as_deref().unwrap_or("/"), saved.origin); let url = format!("{}://{}{joined}", member.scheme, member.authority); let method = saved.method.as_deref().unwrap_or("POST"); let mut req_lines: Vec<(&str, &[u8])> = saved.headers.iter().map(|(n, v)| (n.as_str(), v.as_slice())).collect(); for (n, v) in up_transport.defaults() { if !req_lines.iter().any(|(h, _)| h.eq_ignore_ascii_case(n)) { req_lines.push((n, v)); } } let ch_pairs: Vec<(&str, &[u8])> = ch_headers.iter().map(|(n, v)| (n.as_ref(), v.as_slice())).collect(); let source = (serving.snapshot.term.as_str(), member.name.as_str(), member.upstream.as_str()); let (signed_hdrs, signed_query) = minter.sign_for_challenge((method, &url), &req_lines, &saved.body, saved.scope.as_deref(), (ch_status, &ch_pairs), source).await.ok()?; for (name, val) in signed_hdrs { saved.headers.retain(|(e, _)| !e.eq_ignore_ascii_case(&name)); saved.headers.push((name.into_string(), val)); } if !signed_query.is_empty() { let mut p = saved.path.take().unwrap_or_else(|| "/".to_owned()); for (k, v) in signed_query { p.push(if p.contains('?') { '&' } else { '?' }); p.push_str(&k); p.push('='); p.push_str(&String::from_utf8_lossy(&v)); } saved.path = Some(p); } Some(saved) }
    fn parse_retry_after_raw(raw: &[u8]) -> Option<u64> { busbar_plugin_sdk::date::retry_after(raw, crate::trust::now_ms() / 1000) }
    /// Warns of and counts one dial refused because the far end is not the destination configured, by what refused it.
    pub(crate) fn note_untrusted(set: Option<&str>, lane: &str, why: &str) { warn(&format!("member {lane} was not trusted: {why}")); let trigger = if why.contains("not valid for name") || why.contains("NotValidForName") { "name_mismatch" } else if why.contains("is pinned to") || why.contains("no readable key") { "pin_mismatch" } else if why.contains("UnknownIssuer") { "unknown_issuer" } else { "other" }; crate::metrics::count("busbar_upstream_untrusted_total", &[(crate::frozen_customer_text::METRIC_LABEL_GROUP, set.unwrap_or("")), ("lane", lane), ("trigger", trigger)], 1); }
    /// Logs why `lane` was not dialled and gives what the asker is told instead: status, refusal code and a text that names no address.
    pub(crate) fn note_dial(set: Option<&str>, lane: &str, e: &DialError) -> (u16, u32, &'static str) { if let DialError::Untrusted(why) = e { note_untrusted(set, lane, why); return (403, refused::R_NOT_TRUSTED, "the counterparty is not trusted"); } warn(&format!("member {lane}: was not dialled: {e}")); if matches!(e, DialError::Refused(_)) { (503, refused::R_NO_ROUTE, NO_UPSTREAM) } else { (502, refused::R_NO_ROUTE, "the upstream could not be reached") } }
    fn mark_answered(answered: Option<&Cell<bool>>, client: &ToClient<'_>) { if let Some(a) = answered { if !a.get() && client.has_response() { a.set(true); } } }
    fn effective_retry_after(relay: &Relay<'_>, unpenalized: bool) -> Option<u64> { if unpenalized { return None; } let wire_http_date = relay.raw_retry_after.as_deref().filter(|r| !r.is_empty() && !r.iter().all(u8::is_ascii_digit)); if let Some(secs) = wire_http_date.and_then(parse_retry_after_raw) { return (secs > 0).then_some(secs); } let wire_num = (relay.penalize_override || is_retryable_status(relay.status)).then(|| relay.raw_retry_after.as_deref().and_then(parse_retry_after_raw).filter(|&s| s > 0)).flatten(); match (relay.retry_after_s, wire_num) { (Some(a), Some(b)) => Some(a.max(b)), (a, b) => a.or(b) } }
    fn failed_attempt(relay: Relay<'_>, (first_only, sent_any, head_timed_out): (bool, bool, bool), (own, byok, unpenalized, retry_after_s): (bool, bool, bool, Option<u64>), challenge: Option<Challenge>) -> Tried { let head_safe = relay.fed_head && (matches!(relay.status, 503 | 529) || (relay.status == 429 && !own)); let indeterminate = sent_any && !(first_only && (relay.not_processed || ((relay.safe_failover || head_safe) && !relay.unsafe_attempt))); let (status, text) = if head_timed_out && !relay.headed && sent_any { (504, "the upstream timed out") } else if byok && matches!(relay.status, 401 | 403) { (u16::try_from(relay.status).unwrap_or(401), "upstream rejected caller credential") } else if matches!(relay.status, 429 | 503 | 529) { (503, NO_UPSTREAM) } else { (502, "the upstream failed") }; Tried::Failed { status, code: refused::R_NO_ROUTE, text, unpenalized, indeterminate, upstream: relay.fed_head.then(|| Box::new((relay.status, relay.raw_retry_after))), needs: relay.needs, retry_after_s, challenge } }
}

/// What one attempt came to.
enum Tried {
    /// The plane has handled the refusal. It says nothing about the member's health.
    Neutral,
    /// A reply that started but never reached its end cannot be replayed or charged.
    Truncated {
        neutral: bool,
        retry_after_s: Option<u64>,
    },
    /// The member answered (its head reached the plane): the client has its answer, whatever its status.
    Served {
        status: u32,
        retry_after_s: Option<u64>,
        force_penalize: bool,
    },
    /// Nothing reached the client: the walk may try the next member; the refusal if none serves.
    Failed {
        status: u16,
        code: u32,
        text: &'static str,
        /// `true` when the failure is not the member's (a capacity mismatch, the caller's own fault or credential, a
        /// counterparty not trusted, a request never sent): its lane's streak and cooldown stand.
        unpenalized: bool,
        /// `true` when request bytes were written without confirmed non-execution (RFC 9110 §9.2.2: stop walk).
        indeterminate: bool,
        /// Upstream status and optional raw `Retry-After` header bytes when a response head reached the plane.
        upstream: Option<Box<(u32, Option<Vec<u8>>)>>,
        /// Capacity needs raised by the plane (`W_NEEDS`, e.g. `context_max=8001`).
        needs: Vec<(String, u64)>,
        /// Optional `Retry-After` delta-seconds reported by the plane or upstream header.
        retry_after_s: Option<u64>,
        challenge: Option<Challenge>,
    },
}

impl Tried {
    impl_one! {
        fn served(status: u32) -> Self { Self::Served { status, retry_after_s: None, force_penalize: false } }
        fn fail(status: u16, code: u32, text: &'static str, unpenalized: bool) -> Self { Self::Failed { status, code, text, unpenalized, indeterminate: false, upstream: None, needs: Vec::new(), retry_after_s: None, challenge: None, } }
        fn timed_out() -> Self { Self::Failed { status: 504, code: refused::R_NO_ROUTE, text: "the upstream timed out", unpenalized: false, indeterminate: true, upstream: None, needs: Vec::new(), retry_after_s: None, challenge: None, } }
    }
}

/// What core owes the plane now, as `FROM_CORE` pieces: the store writes that failed, then the answers of its lookups,
/// commits and entitlement asks.
async fn drain_core_pieces(
    serving: &Serving,
    client: &mut ToClient<'_>,
    grants: Option<&Grants>,
    lookups: &mut Vec<(u32, u32, Vec<u8>)>,
    entitles: &mut Vec<(u32, String)>,
) -> Result<Vec<(u32, SecureVec)>, String> {
    let caller = (!lookups.is_empty()).then(|| client.caller()).flatten();
    let mut pieces: Vec<(u32, SecureVec)> = client
        .failed
        .drain(..)
        .map(|k| (p::P_STORE_FAILED, k.into()))
        .collect();
    append_core_pieces(
        (&serving.records, serving.snapshot.term.as_str()),
        caller.as_ref(),
        grants,
        (lookups, &mut client.committed, entitles),
        &mut pieces,
    )
    .await?;
    Ok(pieces)
}

// Exchanges for one member attempt. A live answer admitted on a key is cut, as revoked, once the key no longer stands, on
// whichever exchange it is reading: never retried elsewhere.
impl_one! {
    async fn gate_send_payload<B: crate::hooks::GateBuf>(serving: &Serving, member: &Member, (sets, group): ([Option<&str>; 2], Option<&str>), (method, path, ct, retry, message_kind): (&str, &str, &str, bool, Option<u64>), payload: &mut B) -> Result<(), crate::hooks::HookReject> {
        let Some(hooks) = serving.hooks.as_ref() else { return Ok(()); };
        let attached = set_hooks(serving, sets, Some(member));
        if !hooks.has_send_work(&attached) { return Ok(()); }
        let meta = crate::hooks::HookMeta::send(serving.snapshot.term.as_str(), member.provider.as_str(), "upstream", message_kind);
        hooks.gate_send_ct((&attached, group), (method, path, &member.protocol), ct, payload, retry, meta).await.map(|_| ())
    }
}

impl_one! {
    /// Keeps `sent` synchronized with `Upstream::wrote_any()` across sends, deferred reads, and cancellation drops.
    struct TrackedUp<'a>(Option<Box<Upstream>>, &'a Cell<bool>);
    impl<'a> TrackedUp<'a> {
        fn new(up: Box<Upstream>, sent: &'a Cell<bool>) -> Self { Self(Some(up), sent) }
        fn sync(&self) { if self.0.as_deref().is_some_and(Upstream::wrote_any) { self.1.set(true); } }
        fn into_inner(mut self) -> Box<Upstream> { self.sync(); self.0.take().expect("TrackedUp inner") }
    }
    impl std::ops::Deref for TrackedUp<'_> { type Target = Upstream; fn deref(&self) -> &Upstream { self.0.as_ref().expect("TrackedUp inner") } }
    impl std::ops::DerefMut for TrackedUp<'_> { fn deref_mut(&mut self) -> &mut Upstream { self.0.as_mut().expect("TrackedUp inner") } }
    impl Drop for TrackedUp<'_> { fn drop(&mut self) { self.sync(); } }
    /// The end of a flush to the caller: one that failed tells the plane the caller left, so it can meter partial upstream spend.
    fn flushed_or_gone(serving: &Serving, (plane, session, buf): (&Plane, &mut SessionHandle, &mut HostOut), client: &mut ToClient<'_>, relay: &mut Relay<'_>, flushed: Result<(), String>) -> Result<(), String> { if flushed.is_err() && !client.session_closed && relay.feed_from(plane, session, buf, client, (p::FROM_CORE, p::P_CLIENT_GONE), &[]).is_ok() && !client.pending_runs.is_empty() { let _ = admit_run_usage(serving, client); } flushed }
    /// Tells the plane that its exchange `id`, opened after exchange 0, could not be sent, and sends what it answers to that.
    async fn refuse_later(serving: &Serving, member: &Member, (session, buf, client, ch_ctx): (&mut SessionHandle, &mut HostOut, &mut ToClient<'_>, &mut ChanLoop), answered: &Cell<bool>, (id, why): (u32, &str)) -> Result<(), String> { let mut relay = Relay::new(id, None, (serving, &member.upstream)); relay.fail(&serving.plane, session, buf, client, why)?; flush_relay_ups(serving, (session, buf, member), client, &mut relay.ups, ch_ctx, answered).await }
    async fn flush_relay_ups(serving: &Serving, ctx: (&mut SessionHandle, &mut HostOut, &Member), client: &mut ToClient<'_>, ups: &mut Ups, ch_ctx: &mut ChanLoop, answered: &Cell<bool>) -> Result<(), String> { mark_answered(Some(answered), client); serving.trust.flush().await; let (session, buf, member) = ctx; apply_ups(serving, (&mut *session, &mut *buf, member), client, ups, ch_ctx, true, Some(answered)).await?; client.record_flush(); let flushed = client.flush().await; if flushed.is_ok() { return flushed; } let mut relay = Relay::new(0, None, (serving, &member.upstream)); flushed_or_gone(serving, (&serving.plane, session, buf), client, &mut relay, flushed) }
    #[cfg(test)]
    async fn before_head(left: Duration, answered: &Cell<bool>, sent: &Cell<bool>, attempt: impl std::future::Future<Output = Result<Tried, String>>) -> Result<Tried, String> { before_head_with((Some(left), None), (answered, answered, sent), attempt).await }
    /// Cover credential lookup, dial, send and headers with the walk and/or per-attempt deadline.
    /// `attempt_left` stops applying once response headers arrive (`headed`) and allows failover on expiry;
    /// `walk_left` stops applying once the client is answered (`answered`).
    async fn before_head_with((walk_left, attempt_left): Budgets, (answered, headed, sent): (&Cell<bool>, &Cell<bool>, &Cell<bool>), attempt: impl std::future::Future<Output = Result<Tried, String>>) -> Result<Tried, String> { let started = cached_mono(); let by_attempt = { let mut attempt = pin!(attempt); 'cut: { if let Some(cap) = attempt_left.filter(|&a| walk_left.is_none_or(|w| a <= w)) { match tokio::time::timeout(cap, attempt.as_mut()).await { Ok(done) => return done, Err(_) if answered.get() || headed.get() => {} Err(_) => break 'cut true } } let Some(walk) = walk_left.filter(|_| !answered.get()) else { return attempt.await; }; match tokio::time::timeout(walk.saturating_sub(started.elapsed()), attempt.as_mut()).await { Ok(done) => return done, Err(_) if answered.get() => return attempt.await, Err(_) => false } } }; Ok(bound_expired(sent.get(), by_attempt)) }
}

#[cfg(test)]
async fn exchanges(
    serving: &Serving,
    session: &mut SessionHandle,
    (member, caps, ledger): (&Member, &[(String, u64)], &Ledger),
    meta: AttemptMeta<'_>,
    buf: &mut HostOut,
    client: &mut ToClient<'_>,
    standing: Option<&crate::standing::Standing<'_>>,
) -> Result<Tried, String> {
    exchanges_held(
        serving,
        session,
        (member, caps, ledger),
        meta,
        buf,
        client,
        standing,
        None,
    )
    .await
}

impl_one! {
    /// One attempt on `member`: the plane's exchange 0, then every exchange its answers open (UP_NEW), each dialled in
    /// turn, its request sent and every piece of its answer fed through the plane on its own exchange, the client's
    /// records out as they come. An exchange 0 that fails lets the walk try the next member, as does a later one the
    /// plane classes a failure before the client has anything; any other later exchange that fails is the plane's to
    /// render (P_ERROR on that exchange).
    async fn exchanges_held( serving: &Serving, session: &mut SessionHandle, (member, caps, ledger): (&Member, &[(String, u64)], &Ledger), mut meta: AttemptMeta<'_>, buf: &mut HostOut, client: &mut ToClient<'_>, standing: Option<&crate::standing::Standing<'_>>, hold: Option<&mut crate::audit::Hold<'_>>, ) -> Result<Tried, String> { let (def_t, _) = serving.dial_transport(None, &member.scheme); let upgrades = |r: &Route| r.id == meta.req.route && r.flags & p::ROUTE_UPGRADE != 0; let has_upgrade = meta .req .headers .get() .iter() .any(|h| h.name.len() == 7 && h.name.get().eq_ignore_ascii_case("upgrade")) || serving.snapshot.routes.iter().any(upgrades); if !has_upgrade && member.mints.is_none() && member.command.is_none() && member.bearer_lease.is_none() && !serving.has_send_hooks && !serving.has_output_hooks && member_minter(serving, member).is_none() && !def_t.messages() && caps.is_empty() && member.params.is_empty() { if let Some(up) = meta.inline_up.take().filter(|up| { up.member_idx == meta.member_idx && meta.no == 1 && meta.flags == up.flags && !meta.rewrote && client.byok.is_none() }) { let (head, send_body) = finish_inline_upstream(serving, member, meta.req_body, up)?; return plain_http_attempt( serving, session, (member, ledger), meta, (head, send_body), buf, (client, standing, hold), ) .await; } let mut target = target_of(member); target.attempt = meta.no; target.flags = meta.flags; match plan_upstream( serving, member, meta.req_body, session, buf, &target, client, )? { UpstreamPlan::Declined => { return Ok(Tried::fail( 502, refused::R_NO_ROUTE, "the plane declined the member", true, )); } UpstreamPlan::Fast((head, send_body)) => { return plain_http_attempt( serving, session, (member, ledger), meta, (head, send_body), buf, (client, standing, hold), ) .await; } UpstreamPlan::Slow(ups) => { return Box::pin(exchanges_slow( (serving, session, buf), (member, caps, ledger), meta, (client, standing, hold), Some(ChanLoop::from_ups(ups)), )) .await; } } } Box::pin(exchanges_slow( (serving, session, buf), (member, caps, ledger), meta, (client, standing, hold), None, )) .await }
}

impl_one! {
    enum CommittedRead { Events(bool, Vec<UpEvent>), Err(String), ClientGone, Idle, StandingLost(&'static str), }  async fn read_committed_body( up: &mut Upstream, out: &mut crate::pipeline::DynOut<'_>, standing: Option<&crate::standing::Standing<'_>>, idle: tokio::time::Instant, ) -> CommittedRead { let outcome = { let cancel = out.cancelled(); tokio::pin!(cancel); let lost = wait_lost(standing); tokio::pin!(lost); tokio::select! { biased; why = &mut lost => CommittedRead::StandingLost(why), () = &mut cancel => CommittedRead::ClientGone, res = up.read_events_until(idle) => match res { Ok(Some((more, events))) => CommittedRead::Events(more, events), Ok(None) => CommittedRead::Idle, Err(e) => CommittedRead::Err(e), }, } }; out.cancel_sync().await; outcome } fn handle_client_gone( serving: &Serving, (plane, session, buf): (&Plane, &mut SessionHandle, &mut HostOut), client: &mut ToClient<'_>, relay: &mut Relay<'_>, ) { client.unit.end = End::CallerGone; client.out.cut(); if !client.session_closed && relay .feed_from( plane, session, buf, client, (p::FROM_CORE, p::P_CLIENT_GONE), &[], ) .is_ok() && !client.pending_runs.is_empty() { let _ = admit_run_usage(serving, client); } }
}

impl_one! {
    /// An attempt's answered, headed and sent marks, its walk and per-attempt deadlines, and whether its plaintext was judged.
    type Bounds<'a> = (&'a Cell<bool>, &'a Cell<bool>, &'a Cell<bool>, Option<tokio::time::Instant>, Option<tokio::time::Instant>, bool);
    async fn plain_http_attempt(serving: &Serving, session: &mut SessionHandle, (member, ledger): (&Member, &Ledger), meta: AttemptMeta<'_>, (mut head, send_body): (HeadBuf, SendBody<'_>), buf: &mut HostOut, (client, standing, mut hold): (&mut ToClient<'_>, Option<&crate::standing::Standing<'_>>, Option<&mut crate::audit::Hold<'_>>)) -> Result<Tried, String> {
        let done = if let Some(hedge) = client.hedge.clone().filter(|h| h.max_extra > 0 && !client.hedge_probe && !client.began && send_body.len() <= h.max_body_bytes) {
            let breaker = client.hedge_breaker;
            Box::pin(hedge_plain_http((serving, session, buf), (member, meta.member_idx, breaker, ledger), (&head, &send_body), (&hedge, (meta.answered, meta.headed, meta.sent, meta.walk_deadline, meta.attempt_deadline, false)), (client, standing, hold.as_deref_mut()))).await?
        } else {
            drive_plain_http((serving, session, buf), (member, ledger), (&mut head, &send_body), (meta.answered, meta.headed, meta.sent, meta.walk_deadline, meta.attempt_deadline, false), (client, standing, hold.as_deref_mut())).await?
        };
        match done { PlainDone::ServedOrDone(t) => Ok(t), PlainDone::WalkTimedOut(sent_any) => Ok(bound_expired(sent_any, attempt_first(meta.walk_deadline, meta.attempt_deadline))), PlainDone::Channels(ch) => Box::pin(exchanges_slow((serving, session, buf), (member, &[], ledger), meta, (client, standing, hold), Some(*ch))).await }
    }
    async fn drive_plain_http((serving, session, buf): (&Serving, &mut SessionHandle, &mut HostOut), (member, ledger): (&Member, &Ledger), (head, send_body): (&mut HeadBuf, &[u8]), (answered, headed, sent, walk_deadline, attempt_deadline, skip_plaintext): Bounds<'_>, (client, standing, mut hold): (&mut ToClient<'_>, Option<&crate::standing::Standing<'_>>, Option<&mut crate::audit::Hold<'_>>)) -> Result<PlainDone, String> {
        let (plane, since, tls, reach) = (&serving.plane, cached_mono(), member.tls.as_ref(), member.egress_reach());
        let pre_head_dl = nearer(walk_deadline, attempt_deadline); if !skip_plaintext && (matches!(member.scheme.as_str(), "http" | "ws") || member.tls.is_none()) { let in_clear = member.credential.is_some() || client.byok.is_some(); if let Some((status, text)) = member.plaintext_refusal(in_clear) { if serving.should_audit_plaintext_refused(member, crate::trust::now_ms()) { ledger.admin_async("egress.insecure_transport_refused", &format!("provider:{}", member.provider), "rejected", "kernel").await; } return Ok(PlainDone::ServedOrDone(Tried::fail(status, refused::R_NO_ROUTE, text, true))); }; if in_clear && !serving.mark_plaintext_audited(member) { ledger.admin_async("egress.credential_in_clear_admitted", &format!("provider:{}", member.provider), "applied", "kernel").await; } }
        let ((up_transport, up_alpn), mut relay, mut extra_ch_ctx, mut allow_cache, mut head_timed_out, mut walk_timed_out) = (serving.dial_transport(None, &member.scheme), Relay::new(0, Some(since), (serving, &member.upstream)), None::<ChanLoop>, true, false, false);
        let up = 'dial: { *buf = HostOut::default();
            let (mut up, _) = loop {
                if let Some(why) = standing.and_then(|st| st.now_lost()) { return Ok(PlainDone::ServedOrDone(cut_lost(standing, why, client, 0))); }
                let cached = allow_cache.then(|| Upstream::take_cached(up_transport, &member.host, member.port, tls, reach)).flatten();
                let (up, reused) = if let Some(up) = cached { (up, true) } else { let dial_fut = async { let f = Upstream::dial_judged(up_transport, &member.host, member.port, tls, reach, up_alpn); match pre_head_dl { Some(wd) => tokio::time::timeout_at(wd, f).await.map_err(|_| ()), None => Ok(f.await) } }; match race_standing(standing, pin!(dial_fut)).await { Err(why) => return Ok(PlainDone::ServedOrDone(cut_lost(standing, why, client, 0))), Ok(Err(())) => { walk_timed_out = true; break 'dial None; } Ok(Ok(Ok(up))) => (up, false), Ok(Ok(Err(DialError::Untrusted(why)))) => { note_untrusted(client.walked_set.as_deref().or(client.unit.named.as_deref()), &member.name, &why); return Ok(PlainDone::ServedOrDone(Tried::fail(403, refused::R_NOT_TRUSTED, "the counterparty is not trusted", true))); } Ok(Ok(Err(why))) => { let msg = format!("was not dialled: {why}"); warn(&format!("member {}: {msg}", member.name)); let (fail_status, text) = if msg.starts_with("was not dialled: egress to ") { (503, NO_UPSTREAM) } else { (502, "the upstream could not be reached") }; return Ok(PlainDone::ServedOrDone(Tried::Failed { status: fail_status, code: refused::R_NO_ROUTE, text, unpenalized: false, indeterminate: sent.get(), upstream: None, needs: Vec::new(), retry_after_s: None, challenge: None })); } } };
                let mut up = TrackedUp::new(up, sent);
                let send_res = match up.try_send_now(head.as_bytes(), send_body) { Ok(true) => { up.sync(); Ok(()) } Ok(false) => { up.sync(); let fl = async { match pre_head_dl { Some(wd) => tokio::time::timeout_at(wd, up.flush_pending()).await.map_err(|_| ()), None => Ok(up.flush_pending().await) } }; let r = race_standing(standing, pin!(fl)).await; up.sync(); match r { Err(why) => return Ok(PlainDone::ServedOrDone(cut_lost(standing, why, client, 0))), Ok(Err(())) => { walk_timed_out = true; break 'dial None; } Ok(Ok(r)) => r } } Err(why) => { up.sync(); Err(why) } };
                match send_res { Ok(()) => break (up, reused), Err(_) if reused && !sent.get() => { allow_cache = false; continue; } Err(why) => { warn(&format!("member {}: {why}", member.name)); return Ok(PlainDone::ServedOrDone(Tried::Failed { status: 502, code: refused::R_NO_ROUTE, text: "the upstream could not be reached", unpenalized: up.refused(), indeterminate: sent.get(), upstream: None, needs: Vec::new(), retry_after_s: None, challenge: None })); } }
            }; drop(std::mem::take(head));
            let (head_deadline, mut err_deadline) = (tokio::time::Instant::from_std(cached_mono()) + client.head_timeout, None::<(tokio::time::Instant, Duration)>);
            let mut priced = 0u64;
            head_timed_out = false;
            loop {
                *buf = HostOut::default(); let (mut deferred, mut need_settle, mut coalesced_end, mut cut, mut client_gone) = (Vec::<UpEvent>::new(), false, false, None, false);
                let awaiting_commit = !relay.headed || (!client.has_response() && is_retryable_status(relay.status));
                let read = if !awaiting_commit { let idle = tokio::time::Instant::from_std(cached_mono()) + client.body_idle(); match read_committed_body(&mut up, &mut client.out, standing, idle).await { CommittedRead::StandingLost(why) => { up.sync(); cut = Some(why); Ok(false) } CommittedRead::ClientGone => { up.sync(); handle_client_gone(serving, (plane, &mut *session, &mut *buf), client, &mut relay); up.cut().await; client_gone = true; Ok(false) } CommittedRead::Events(more, events) => { up.sync(); deferred = events; Ok(more) } CommittedRead::Idle => { up.sync(); head_timed_out = true; Ok(false) } CommittedRead::Err(e) => { up.sync(); Err(e) } } } else { let read_dl = if !relay.headed { pre_head_dl.map_or(head_deadline, |wd| head_deadline.min(wd)) } else { let ed = err_deadline.map_or(head_deadline, |(at, _)| at); walk_deadline.map_or(ed, |wd| ed.min(wd)) }; let coalesce = plane.single_ask() && !relay.headed; let mut on_event = |event: Event<'_>| { dispatch_up_event((plane, &mut *session, &mut *buf, &mut *client, &mut relay, answered), (&mut need_settle, &mut coalesced_end, &mut deferred), event); if relay.headed && !headed.get() { headed.set(true); } }; let got = race_standing(standing, pin!(up.read_until_coalesced(Some(read_dl), coalesce, &mut on_event))).await; up.sync(); match got { Err(why) => { cut = Some(why); Ok(false) } Ok(Ok(None)) => { if !relay.headed && pre_head_dl.is_some_and(|wd| wd <= head_deadline) { walk_timed_out = true; } else { head_timed_out = true; } Ok(false) } Ok(Ok(Some(more))) => Ok(more), Ok(Err(e)) => Err(e) } };
                client.void_end(&relay, head_timed_out || read.is_err()); if let Some(why) = cut { return Ok(PlainDone::ServedOrDone(cut_lost(standing, why, client, relay.status))); }; if client_gone { break; }; if walk_timed_out || (head_timed_out && !relay.ended) { if head_timed_out { let (stage, bound) = match err_deadline { Some((_, cap)) if relay.headed => ("retryable error body", cap), _ if !relay.headed => ("response head", client.head_timeout), _ => ("response body read", client.body_idle()) }; warn(&format!("member {}: {stage} timed out after {bound:?}", member.name)); } break; }
                let more = match read { Ok(more) => { if need_settle || !deferred.is_empty() { let ch_ctx = extra_ch_ctx.get_or_insert_with(|| ChanLoop::from_ups(Ups::default())); if need_settle { Box::pin(settle_midstream(serving, (&mut *session, &mut *buf, member), client, &mut relay, answered, ch_ctx)).await?; }; if !deferred.is_empty() { Box::pin(feed_up_events(serving, (&mut *session, &mut *buf, member), client, &mut relay, answered, deferred, ch_ctx)).await?; } }; if err_deadline.is_none() && relay.headed && is_retryable_status(relay.status) { err_deadline = Some(error_body_deadline(client.head_timeout, walk_deadline)); } Ok(more) } Err(why) => Err(why) };
                if client.usage_moves != priced { priced = client.usage_moves; raise_hold(hold.as_deref_mut(), client); }
                if let Some(why) = standing.and_then(|st| st.now_lost()) { return Ok(PlainDone::ServedOrDone(cut_lost(standing, why, client, relay.status))); }
                let defer_final = relay.ended && client.can_defer_final_flush(); if !defer_final { client.record_flush(); }
                client.listen_detached(&serving.signals); if !defer_final && client.out.has_pending() { let raced = race_standing(standing, pin!(client.flush())).await; let flushed = match raced { Ok(done) => done, Err(why) => { client.out.cancel_sync().await; return Ok(PlainDone::ServedOrDone(cut_lost(standing, why, client, relay.status))); } }; if !client.session_closed && flushed.is_err() && relay.feed_from(plane, session, buf, client, (p::FROM_CORE, p::P_CLIENT_GONE), &[]).is_ok() && !client.pending_runs.is_empty() { let _ = admit_run_usage(serving, client); } flushed?; }
                if let Some(why) = relay.error.take() { client.upstream_fault = client.error.is_none(); return Err(why); }; if client.out.upgrade() { if client.ended { up.close(t::CR_NORMAL).await; } break; }; if std::mem::take(&mut relay.up_cut) { up.cut().await; relay.ended |= client.ended; break; }
                match more { Ok(true) if !relay.ended && !relay.retry && !client.session_closed => continue, Ok(_) => break, Err(why) => { warn(&format!("member {}: {why}", member.name)); break; } }
            }
            Some(up.into_inner())
        };
        if let Some(up) = up.filter(|u| relay.done() && u.reusable()) { up.release_judged(up_transport, &member.host, member.port, tls, reach); };
        // A session that already answered is told of an upstream that died before its head: no other member may be tried.
        let headless = !relay.headed && !client.session_closed && client.has_response();
        if !relay.ended && !relay.retry && !client.session_closed && (relay.headed || headless) && client.unit.end != End::CallerGone { let why = if head_timed_out { "the upstream timed out before its reply ended" } else { "the upstream failed before its reply ended" }; relay.fail(plane, session, buf, client, why)?; }
        mark_answered(Some(answered), client);
        let pre_commit_fail = !relay.headed || ((relay.retry || head_timed_out || ((!relay.ended || relay.reset) && is_retryable_status(relay.status))) && !client.has_response());
        if pre_commit_fail { relay.ups.sess.wake_at = None; }; if serving.trust.has_owed() { serving.trust.flush().await; }
        let has_followups = !relay.ups.out.is_empty() || !relay.ups.sess.channels.is_empty() || !relay.ups.sess.ch_ready.is_empty() || !relay.ups.sess.ex_msgs.is_empty() || !relay.ups.sess.signals.is_empty() || !relay.ups.sess.lookups.is_empty() || !relay.ups.sess.entitles.is_empty() || relay.ups.sess.wake_at.is_some() || !client.writes.is_empty() || !client.pending_emits.is_empty() || !client.failed.is_empty() || !client.committed.is_empty() || !client.pending_runs.is_empty();
        if has_followups { let ch_ctx = extra_ch_ctx.get_or_insert_with(|| ChanLoop::from_ups(Ups::default())); Box::pin(apply_ups(serving, (&mut *session, &mut *buf, member), client, &mut relay.ups, ch_ctx, !pre_commit_fail, Some(answered))).await?; }
        if walk_timed_out && !client.has_response() { return Ok(PlainDone::WalkTimedOut(sent.get())); }
        let pre_commit_fail = pre_commit_fail && !client.has_response();
        let own = client.byok.is_some();
        let unpenalized = relay.unpenalized || (own && (matches!(relay.status, 401 | 403 | 429) || relay.rate_limited)) || (!relay.penalize_override && callers_fault(relay.status, own));
        let eff_retry_after = effective_retry_after(&relay, unpenalized);
        if pre_commit_fail { return Ok(PlainDone::ServedOrDone(failed_attempt(relay, (true, sent.get(), head_timed_out), (own, own, unpenalized, eff_retry_after), None))); }
        let truncated = headless || relay.reset || (!relay.ended && !relay.retry && !(client.session_closed && client.ended));
        if let Some(mut ch_ctx) = (!client.session_closed).then_some(extra_ch_ctx).flatten().filter(|c| !c.finished && !c.is_idle()) { ch_ctx.first = (truncated, truncated && unpenalized, relay.penalize_override, eff_retry_after); return Ok(PlainDone::Channels(Box::new(ch_ctx))); }
        if truncated { Ok(PlainDone::ServedOrDone(Tried::Truncated { neutral: unpenalized, retry_after_s: if unpenalized { None } else { eff_retry_after } })) } else if unpenalized { Ok(PlainDone::ServedOrDone(Tried::Neutral)) } else { Ok(PlainDone::ServedOrDone(Tried::Served { status: if relay.status == 0 { u32::from(client.unit.status) } else { relay.status }, retry_after_s: eff_retry_after, force_penalize: relay.penalize_override })) }
    }
}

impl_one! {
    fn head_status(head: &[u8]) -> Option<u32> { Records::new(head) .flatten() .find(|r| r.tag == g::H_STATUS) .and_then(|r| r.pod::<U32Rec>().ok()) .map(|s| s.value) } type ExtraSlot<'s> = ( crate::pipeline::LaneLease<'s>, crate::pipeline::BudgetGuard<'s>, );   type HeldAnswer<'s> = ( u32, bool, Box<Upstream>, Vec<UpEvent>, bool, Option<ExtraSlot<'s>>, ); enum HedgeLegDone<'s> { Headers { attempt: u32, status: u32, up: Box<Upstream>, events: Vec<UpEvent>, more: bool, extra_slot: Option<ExtraSlot<'s>>, }, Failed { untrusted: bool, egress_refused: bool, refused: bool, sent_any: bool, why: String, extra_slot: Option<ExtraSlot<'s>>, }, Cancelled { sent_any: bool, extra_slot: Option<ExtraSlot<'s>>, }, } enum HedgeRace<'s> { Winner { attempt: u32, up: Box<Upstream>, events: Vec<UpEvent>, more: bool, extra_slot: Option<ExtraSlot<'s>>, }, ClientCancelled, StandingLost(&'static str), TimedOut, AllFailed, } async fn next_leg_done<T>( legs: &mut [Pin<Box<dyn std::future::Future<Output = T> + '_>>], ) -> (usize, T) { std::future::poll_fn(|cx| { for (i, leg) in legs.iter_mut().enumerate() { if let std::task::Poll::Ready(out) = leg.as_mut().poll(cx) { return std::task::Poll::Ready((i, out)); } } std::task::Poll::Pending }) .await } async fn drive_hedge_leg<'s>( attempt: u32, mut allow_cache: bool, (transport, host, port): (&busbar_host::kinds::Transport, &str, u16), (tls, reach, alpn): ( Option<&busbar_host::tls::Client>, busbar_host::egress::Reach, Option<&str>, ), (head_bytes, body_bytes): (&[u8], &[u8]), sent: &Cell<bool>, mut cancel_rx: tokio::sync::watch::Receiver<bool>, extra_slot: Option<ExtraSlot<'s>>, ) -> HedgeLegDone<'s> { let mut up = loop { let cached = allow_cache .then(|| Upstream::take_cached(transport, host, port, tls, reach)) .flatten(); let (up, reused) = if let Some(up) = cached { (up, true) } else { let dialed = tokio::select! { biased; _ = cancel_rx.wait_for(|c| *c) => { return HedgeLegDone::Cancelled { sent_any: false, extra_slot, }; } res = Upstream::dial_judged(transport, host, port, tls, reach, alpn) => res, }; match dialed { Ok(up) => (up, false), Err(DialError::Untrusted(why)) => { return HedgeLegDone::Failed { untrusted: true, egress_refused: false, refused: false, sent_any: false, why, extra_slot, }; } Err(why) => { let msg = why.to_string(); let egress_refused = msg.starts_with("egress to "); return HedgeLegDone::Failed { untrusted: false, egress_refused, refused: false, sent_any: false, why: msg, extra_slot, }; } } }; let mut up = TrackedUp::new(up, sent); let send_res = tokio::select! { biased; _ = cancel_rx.wait_for(|c| *c) => { up.sync(); let sent_any = up.wrote_any(); up.cut().await; return HedgeLegDone::Cancelled { sent_any, extra_slot, }; } res = up.send(head_bytes, body_bytes) => { up.sync(); res } }; match send_res { Ok(()) => break up, Err(_) if reused && !up.wrote_any() && !up.refused() => { allow_cache = false; continue; } Err(why) => { let (sent_any, refused) = (up.wrote_any(), up.refused()); up.cut().await; return HedgeLegDone::Failed { untrusted: false, egress_refused: false, refused, sent_any, why, extra_slot, }; } } }; let mut all_events = Vec::new(); loop { let step = tokio::select! { biased; _ = cancel_rx.wait_for(|c| *c) => { up.sync(); let sent_any = up.wrote_any(); up.cut().await; return HedgeLegDone::Cancelled { sent_any, extra_slot, }; } res = up.read_events() => res, }; up.sync(); match step { Ok((more, events)) => { let status = events.iter().find_map(|ev| match ev { UpEvent::Head { head, .. } => head_status(head), _ => None, }); all_events.extend(events); if let Some(status) = status { return HedgeLegDone::Headers { attempt, status, up: up.into_inner(), events: all_events, more, extra_slot, }; }
    if !more { let sent_any = up.wrote_any(); return HedgeLegDone::Failed { untrusted: false, egress_refused: false, refused: false, sent_any, why: "upstream closed before response headers".into(), extra_slot, }; } } Err(why) => { let sent_any = up.wrote_any(); return HedgeLegDone::Failed { untrusted: false, egress_refused: false, refused: false, sent_any, why, extra_slot, }; } } } } #[cold] async fn hedge_plain_http( (serving, session, buf): (&Serving, &mut SessionHandle, &mut HostOut), (member, member_idx, breaker, ledger): (&Member, usize, busbar_config::Breaker, &Ledger), (head, send_body): (&HeadBuf, &[u8]), (hedge, (answered, headed, sent, walk_deadline, attempt_deadline, _)): ( &busbar_config::Hedge, Bounds<'_>, ), (client, standing, mut hold): ( &mut ToClient<'_>, Option<&crate::standing::Standing<'_>>, Option<&mut crate::audit::Hold<'_>>, ), ) -> Result<PlainDone, String> { let (plane, since, tls, reach) = ( &serving.plane, cached_mono(), member.tls.as_ref(), member.egress_reach(), );  let pre_head_dl = nearer(walk_deadline, attempt_deadline); if matches!(member.scheme.as_str(), "http" | "ws") || member.tls.is_none() { let in_clear = member.credential.is_some() || client.byok.is_some(); if let Some((status, text)) = member.plaintext_refusal(in_clear) { if serving.should_audit_plaintext_refused(member, crate::trust::now_ms()) { ledger .admin_async( "egress.insecure_transport_refused", &format!("provider:{}", member.provider), "rejected", "kernel", ) .await; } return Ok(PlainDone::ServedOrDone(Tried::fail( status, refused::R_NO_ROUTE, text, true, ))); }
    if in_clear && !serving.mark_plaintext_audited(member) { ledger .admin_async( "egress.credential_in_clear_admitted", &format!("provider:{}", member.provider), "applied", "kernel", ) .await; } }
    if let Some(why) = standing.and_then(|st| st.now_lost()) { return Ok(PlainDone::ServedOrDone(cut_lost(standing, why, client, 0))); } let (up_transport, up_alpn) = serving.dial_transport(None, &member.scheme); let max_attempts = 1usize + usize::from(hedge.max_extra); let after = Duration::from_millis(hedge.after_ms.max(1)); let retry_on = &hedge.retry_on_status; let own = client.byok.is_some(); let head_timeout = client.head_timeout; let head_deadline = tokio::time::Instant::from_std(since) + head_timeout; let overall_deadline = pre_head_dl.map_or(head_deadline, |wd| head_deadline.min(wd)); let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false); let mut dispatched = 0usize; let mut last_retryable: Option<HeldAnswer<'_>> = None; let mut last_fail: Option<(bool, bool, bool, String)> = None; let mut leg1_failed = false; let leg1_sent = Cell::new(false); let head_bytes = head.as_bytes(); fn settle_extra( serving: &Serving, member_idx: usize, breaker: busbar_config::Breaker, slot: Option<ExtraSlot<'_>>, failed: bool, sent_any: bool, ) { if let Some((lease, budget)) = slot { if sent_any { budget.keep(); }
    if failed { serving.leave_lane_with(member_idx, lease, false, breaker); } else { serving.leave_lane_neutral(member_idx, lease); } } } let race = { let mut legs: Vec<Pin<Box<dyn std::future::Future<Output = HedgeLegDone<'_>> + '_>>> = Vec::with_capacity(max_attempts); let mut next_hedge: Option<Pin<Box<tokio::time::Sleep>>> = None; macro_rules! dispatch_one { () => {{ let extra_slot = if dispatched == 0 { None } else { match serving.try_enter_lane(member_idx).filter(|l| !l.probe) { Some(lease) => match serving.reserve_budget(member_idx) { Some(budget) => Some((lease, budget)), None => { serving.leave_lane_neutral(member_idx, lease); next_hedge = None; None } }, None => { next_hedge = None; None } } }; if dispatched == 0 || extra_slot.is_some() { let allow_cache = dispatched == 0; dispatched += 1; let attempt_no = u32::try_from(dispatched).unwrap_or(u32::MAX); let leg = drive_hedge_leg( attempt_no, allow_cache, (up_transport, &member.host, member.port), (tls, reach, up_alpn), (head_bytes, send_body), sent, cancel_rx.clone(), extra_slot, ); let leg1_sent = &leg1_sent; legs.push(Box::pin(async move { let done = leg.await; if attempt_no == 1 { leg1_sent.set(!matches!(done, HedgeLegDone::Failed { sent_any: false, .. } | HedgeLegDone::Cancelled { sent_any: false, .. })); } done })); next_hedge = (dispatched < max_attempts).then(|| Box::pin(tokio::time::sleep(after))); } }}; } dispatch_one!(); let cancel_client = client.out.cancelled(); tokio::pin!(cancel_client); let standing_fut = wait_lost(standing); tokio::pin!(standing_fut); let deadline_sleep = tokio::time::sleep_until(overall_deadline); tokio::pin!(deadline_sleep); let outcome = loop { if legs.is_empty() { break HedgeRace::AllFailed; } tokio::select! { () = &mut cancel_client => { break HedgeRace::ClientCancelled; } why = &mut standing_fut => { break HedgeRace::StandingLost(why); } () = &mut deadline_sleep => { break HedgeRace::TimedOut; } () = async { match next_hedge.as_mut() { Some(s) => s.await, None => std::future::pending().await, } } => { dispatch_one!(); } (idx, done) = next_leg_done(&mut legs) => { drop(legs.swap_remove(idx)); match done { HedgeLegDone::Headers { attempt, status, up, events, more, extra_slot } => { sent.set(true); let is_retry = u16::try_from(status) .is_ok_and(|s| retry_on.contains(&s)); if is_retry { let penalize = !(own && matches!(status, 401 | 403 | 429)); if let Some((_, prev_pen, mut prev_up, _, _, prev_slot)) = last_retryable.replace((attempt, penalize, up, events, more, extra_slot)) { prev_up.cut().await; if prev_slot.is_none() && prev_pen { leg1_failed = true; } settle_extra(serving, member_idx, breaker, prev_slot, prev_pen, true); }
    if dispatched < max_attempts { dispatch_one!(); }
    if legs.is_empty() { if let Some((a, _, u, evs, m, sl)) = last_retryable.take() { break HedgeRace::Winner { attempt: a, up: u, events: evs, more: m, extra_slot: sl }; } break HedgeRace::AllFailed; } } else { break HedgeRace::Winner { attempt, up, events, more, extra_slot }; } } HedgeLegDone::Failed { untrusted, egress_refused, refused, sent_any, why, extra_slot } => { if sent_any { sent.set(true); } let penalize = !untrusted && !refused; if extra_slot.is_none() && penalize { leg1_failed = true; } settle_extra(serving, member_idx, breaker, extra_slot, penalize, sent_any); last_fail = Some((untrusted, egress_refused, refused, why)); if dispatched < max_attempts && !untrusted && !egress_refused && !refused { dispatch_one!(); } } HedgeLegDone::Cancelled { sent_any, extra_slot } => { if sent_any { sent.set(true); } settle_extra(serving, member_idx, breaker, extra_slot, false, sent_any); } } } } }; let _ = cancel_tx.send(true); for leg in legs.drain(..) { match leg.await { HedgeLegDone::Cancelled { sent_any, extra_slot, } => { if sent_any { sent.set(true); } settle_extra(serving, member_idx, breaker, extra_slot, false, sent_any); } HedgeLegDone::Failed { untrusted, refused, sent_any, extra_slot, .. } => { if sent_any { sent.set(true); } let penalize = !untrusted && !refused; if extra_slot.is_none() && penalize { leg1_failed = true; } settle_extra(serving, member_idx, breaker, extra_slot, penalize, sent_any); } HedgeLegDone::Headers { mut up, extra_slot, .. } => { sent.set(true); up.cut().await; settle_extra(serving, member_idx, breaker, extra_slot, false, true); } } } outcome }; client.out.cancel_sync().await; client.unit.attempts = client .unit .attempts .max(u32::try_from(dispatched).unwrap_or(u32::MAX)); let (win_attempt, won, init_events, init_more, win_slot) = match race { HedgeRace::Winner { attempt, up, events, more, extra_slot, } => { if let Some((_, prev_pen, mut prev_up, _, _, prev_slot)) = last_retryable.take() { prev_up.cut().await; if prev_slot.is_none() && prev_pen { leg1_failed = true; } settle_extra(serving, member_idx, breaker, prev_slot, prev_pen, true); } (attempt, up, events, more, extra_slot) } HedgeRace::ClientCancelled => { if let Some((_, _, mut prev_up, _, _, prev_slot)) = last_retryable.take() { prev_up.cut().await; settle_extra(serving, member_idx, breaker, prev_slot, false, true); } client.unit.end = End::CallerGone; client.out.cut(); return Ok(PlainDone::ServedOrDone(Tried::Neutral)); } HedgeRace::StandingLost(why) => { if let Some((_, _, mut prev_up, _, _, prev_slot)) = last_retryable.take() { prev_up.cut().await; settle_extra(serving, member_idx, breaker, prev_slot, false, true); } return Ok(PlainDone::ServedOrDone(cut_lost(standing, why, client, 0))); } HedgeRace::TimedOut => { if let Some((a, _, u, evs, m, sl)) = last_retryable.take() { (a, u, evs, m, sl) } else if pre_head_dl.is_some_and(|wd| wd <= head_deadline) { return Ok(PlainDone::WalkTimedOut(sent.get())); } else { warn(&format!( "member {}: hedged response head timed out after {:?}", member.name, head_timeout )); return Ok(PlainDone::ServedOrDone(Tried::timed_out())); } } HedgeRace::AllFailed => { if let Some((a, _, u, evs, m, sl)) = last_retryable.take() { (a, u, evs, m, sl) } else { let (untrusted, egress_refused, refused, why) = last_fail.unwrap_or((false, false, false, "the upstream could not be reached".into())); if untrusted { note_untrusted(client.walked_set.as_deref().or(client.unit.named.as_deref()), &member.name, &why); return Ok(PlainDone::ServedOrDone(Tried::Failed { status: 403, code: refused::R_NOT_TRUSTED, text: "the counterparty is not trusted", unpenalized: true, indeterminate: sent.get(), upstream: None, needs: Vec::new(), retry_after_s: None, challenge: None, })); } warn(&format!("member {}: {why}", member.name)); let (fail_status, text) = if egress_refused { (503, NO_UPSTREAM) } else { (502, "the upstream could not be reached") }; return Ok(PlainDone::ServedOrDone(Tried::Failed { status: fail_status, code: refused::R_NO_ROUTE, text, unpenalized: refused, indeterminate: sent.get(), upstream: None, needs: Vec::new(), retry_after_s: None, challenge: None, })); } } }; let mut up = won; headed.set(true); if let Some((lease, budget)) = win_slot {   if leg1_sent.get() { budget.keep(); } serving.leave_lane_neutral(member_idx, lease); }
    if leg1_failed && win_attempt > 1 { serving.record_lane_failure(member_idx, breaker); } let mut relay = Relay::new(0, Some(since), (serving, &member.upstream)); let mut ch_ctx = ChanLoop::from_ups(Ups::default()); Box::pin(feed_up_events( serving, (&mut *session, &mut *buf, member), client, &mut relay, answered, init_events, &mut ch_ctx, )) .await?; let mut err_deadline = (relay.headed && is_retryable_status(relay.status)) .then(|| error_body_deadline(client.head_timeout, walk_deadline)); let mut head_timed_out = false; let mut priced = client.usage_moves; raise_hold(hold.as_deref_mut(), client); let defer_final = relay.ended && client.can_defer_final_flush(); if !defer_final { client.record_flush(); }
    if !defer_final && client.out.has_pending() { let raced = race_standing(standing, pin!(client.flush())).await; let flushed = match raced { Ok(done) => done, Err(why) => { client.out.cancel_sync().await; up.cut().await; return Ok(PlainDone::ServedOrDone(cut_lost( standing, why, client, relay.status, ))); } }; if !client.session_closed && flushed.is_err() && relay .feed_from( plane, session, buf, client, (p::FROM_CORE, p::P_CLIENT_GONE), &[], ) .is_ok() && !client.pending_runs.is_empty() { let _ = admit_run_usage(serving, client); } flushed?; }
    if let Some(why) = relay.error.take() { up.cut().await; client.upstream_fault = client.error.is_none(); return Err(why); }
    if init_more && !relay.ended && !relay.retry && !client.session_closed && !client.out.upgrade() { let mut up = TrackedUp::new(up, sent); loop { let (mut deferred, mut need_settle, mut coalesced_end, mut cut, mut client_gone) = (Vec::<UpEvent>::new(), false, false, None, false); let awaiting_commit = !relay.headed || (!client.has_response() && is_retryable_status(relay.status)); let read = if !awaiting_commit { let idle = tokio::time::Instant::from_std(cached_mono()) + client.body_idle(); match read_committed_body(&mut up, &mut client.out, standing, idle).await { CommittedRead::StandingLost(why) => { up.sync(); cut = Some(why); Ok(false) } CommittedRead::ClientGone => { up.sync(); handle_client_gone( serving, (plane, &mut *session, &mut *buf), client, &mut relay, ); up.cut().await; client_gone = true; Ok(false) } CommittedRead::Events(more, events) => { up.sync(); deferred = events; Ok(more) } CommittedRead::Idle => { up.sync(); head_timed_out = true; Ok(false) } CommittedRead::Err(e) => { up.sync(); Err(e) } } } else { let read_dl = if !relay.headed { walk_deadline.map_or(head_deadline, |wd| head_deadline.min(wd)) } else { let ed = err_deadline.map_or(head_deadline, |(at, _)| at); walk_deadline.map_or(ed, |wd| ed.min(wd)) }; let mut on_event = |event: Event<'_>| { dispatch_up_event( ( plane, &mut *session, &mut *buf, &mut *client, &mut relay, answered, ), (&mut need_settle, &mut coalesced_end, &mut deferred), event, ); }; let got = race_standing( standing, pin!(up.read_until_coalesced(Some(read_dl), false, &mut on_event)), ) .await; up.sync(); match got { Err(why) => { cut = Some(why); Ok(false) } Ok(Ok(None)) => { head_timed_out = true; Ok(false) } Ok(Ok(Some(more))) => Ok(more), Ok(Err(e)) => Err(e), } }; client.void_end(&relay, head_timed_out || read.is_err()); if let Some(why) = cut { return Ok(PlainDone::ServedOrDone(cut_lost( standing, why, client, relay.status, ))); }
    if client_gone { break; }
    if head_timed_out && !relay.ended { let (stage, bound) = match err_deadline { Some((_, cap)) if relay.headed => ("retryable error body", cap), _ if !relay.headed => ("response head", client.head_timeout), _ => ("response body read", client.body_idle()), }; warn(&format!( "member {}: {stage} timed out after {bound:?}", member.name )); break; } let more = match read { Ok(more) => { if need_settle { Box::pin(settle_midstream( serving, (&mut *session, &mut *buf, member), client, &mut relay, answered, &mut ch_ctx, )) .await?; }
    if !deferred.is_empty() { Box::pin(feed_up_events( serving, (&mut *session, &mut *buf, member), client, &mut relay, answered, deferred, &mut ch_ctx, )) .await?; }
    if err_deadline.is_none() && relay.headed && is_retryable_status(relay.status) { err_deadline = Some(error_body_deadline(client.head_timeout, walk_deadline)); } Ok(more) } Err(why) => Err(why), }; if client.usage_moves != priced { priced = client.usage_moves; raise_hold(hold.as_deref_mut(), client); }
    if let Some(why) = standing.and_then(|st| st.now_lost()) { return Ok(PlainDone::ServedOrDone(cut_lost( standing, why, client, relay.status, ))); } let defer_final = relay.ended && client.can_defer_final_flush(); if !defer_final { client.record_flush(); }
    if !defer_final && client.out.has_pending() { let raced = race_standing(standing, pin!(client.flush())).await; let flushed = match raced { Ok(done) => done, Err(why) => { client.out.cancel_sync().await; return Ok(PlainDone::ServedOrDone(cut_lost( standing, why, client, relay.status, ))); } }; if !client.session_closed && flushed.is_err() && relay .feed_from( plane, session, buf, client, (p::FROM_CORE, p::P_CLIENT_GONE), &[], ) .is_ok() && !client.pending_runs.is_empty() { let _ = admit_run_usage(serving, client); } flushed?; }
    if let Some(why) = relay.error.take() { client.upstream_fault = client.error.is_none(); return Err(why); }
    if client.out.upgrade() { if client.ended { up.close(t::CR_NORMAL).await; } break; }; if std::mem::take(&mut relay.up_cut) { up.cut().await; relay.ended |= client.ended; break; } match more { Ok(true) if !relay.ended && !relay.retry && !client.session_closed => continue, Ok(_) => break, Err(why) => { warn(&format!("member {}: {why}", member.name)); break; } } } let up = up.into_inner(); if relay.done() && up.reusable() { up.release_judged(up_transport, &member.host, member.port, tls, reach); } } else if relay.done() && up.reusable() { up.release_judged(up_transport, &member.host, member.port, tls, reach); }
    if !relay.ended && !relay.retry && !client.session_closed && relay.headed && client.unit.end != End::CallerGone { let why = if head_timed_out { "the upstream timed out before its reply ended" } else { "the upstream failed before its reply ended" }; relay.fail(plane, session, buf, client, why)?; } mark_answered(Some(answered), client); let pre_commit_fail = !relay.headed || ((relay.retry || head_timed_out || ((!relay.ended || relay.reset) && is_retryable_status(relay.status))) && !client.has_response()); if pre_commit_fail { relay.ups.sess.wake_at = None; }
    if serving.trust.has_owed() { serving.trust.flush().await; } let has_followups = !relay.ups.out.is_empty() || !relay.ups.sess.channels.is_empty() || !relay.ups.sess.ch_ready.is_empty() || !relay.ups.sess.ex_msgs.is_empty() || !relay.ups.sess.signals.is_empty() || !relay.ups.sess.lookups.is_empty() || !relay.ups.sess.entitles.is_empty() || relay.ups.sess.wake_at.is_some() || !client.writes.is_empty() || !client.pending_emits.is_empty() || !client.failed.is_empty() || !client.committed.is_empty() || !client.pending_runs.is_empty(); if has_followups { Box::pin(apply_ups( serving, (&mut *session, &mut *buf, member), client, &mut relay.ups, &mut ch_ctx, !pre_commit_fail, Some(answered), )) .await?; } let pre_commit_fail = pre_commit_fail && !client.has_response(); let own = client.byok.is_some(); let unpenalized = relay.unpenalized || (own && (matches!(relay.status, 401 | 403 | 429) || relay.rate_limited)) || (!relay.penalize_override && callers_fault(relay.status, own)); let eff_retry_after = effective_retry_after(&relay, unpenalized); if pre_commit_fail { return Ok(PlainDone::ServedOrDone(failed_attempt( relay, (true, sent.get(), head_timed_out), (own, own, unpenalized, eff_retry_after), None, ))); } let truncated = relay.reset || (!relay.ended && !relay.retry && !(client.session_closed && client.ended)); if !client.session_closed && !ch_ctx.finished && !ch_ctx.is_idle() { ch_ctx.first = (truncated, truncated && unpenalized, relay.penalize_override, eff_retry_after); return Ok(PlainDone::Channels(Box::new(ch_ctx))); }
    if truncated { Ok(PlainDone::ServedOrDone(Tried::Truncated { neutral: unpenalized, retry_after_s: if unpenalized { None } else { eff_retry_after }, })) } else if unpenalized { Ok(PlainDone::ServedOrDone(Tried::Neutral)) } else { Ok(PlainDone::ServedOrDone(Tried::Served { status: if relay.status == 0 { u32::from(client.unit.status) } else { relay.status }, retry_after_s: eff_retry_after, force_penalize: relay.penalize_override, })) } }
}

#[cold]
async fn exchanges_slow(
    (serving, session, buf): (&Serving, &mut SessionHandle, &mut HostOut),
    (member, caps, ledger): (&Member, &[(String, u64)], &Ledger),
    meta: AttemptMeta<'_>,
    (client, standing, mut hold): (
        &mut ToClient<'_>,
        Option<&crate::standing::Standing<'_>>,
        Option<&mut crate::audit::Hold<'_>>,
    ),
    preplanned: Option<ChanLoop>,
) -> Result<Tried, String> {
    let AttemptMeta {
        answered,
        headed,
        sent,
        walk_deadline,
        attempt_deadline,
        no: attempt_no,
        flags,
        rewrote,
        member_idx,
        inline_up,
        req,
        req_body,
    } = meta;
    let plane = &serving.plane;
    let cred_unavail =
        |code, own| Tried::fail(503, code, "native outbound credential unavailable", own);
    // Resolve minted credentials before dialing so uncredentialed requests never leave the gateway.
    let minted = match minted_lines(serving, member, None).await {
        Ok(lines) => lines,
        Err(code) => return Ok(cred_unavail(code, false)),
    };
    let (def_t, _) = serving.dial_transport(None, &member.scheme);
    let inline_plan = if preplanned.is_some() {
        None
    } else {
        inline_up
            .filter(|up| {
                up.member_idx == member_idx
                    && attempt_no == 1
                    && flags == up.flags
                    && caps.is_empty()
                    && !rewrote
                    && minted.is_empty()
                    && !serving.has_send_hooks
                    && member.command.is_none()
                    && member.bearer_lease.is_none()
                    && member_minter(serving, member).is_none()
                    && !def_t.messages()
                    && client.byok.is_none()
            })
            .map(|up| finish_inline_upstream(serving, member, req_body, up))
            .transpose()?
    };
    let (mut fast_ex, mut ch_ctx) = if let Some(ch_ctx) = preplanned {
        (None, ch_ctx)
    } else if let Some(fast) = inline_plan {
        (Some(fast), ChanLoop::from_ups(Ups::default()))
    } else {
        let cap_values: Vec<String> = caps.iter().map(|(_, v)| v.to_string()).collect();
        let kept = member
            .params
            .iter()
            .filter(|(k, _)| caps.iter().all(|(ck, _)| ck != k));
        let kept = kept.map(|(k, v)| (k.as_str(), v.as_str()));
        let named = kept.chain(
            caps.iter()
                .zip(&cap_values)
                .map(|((k, _), v)| (k.as_str(), v.as_str())),
        );
        let param_pairs: Vec<Pair<'_>> = named
            .map(|(k, v)| Pair {
                name: Str::new(k),
                value: Bytes::new(v.as_bytes()),
            })
            .collect();
        let mut target = target_of(member);
        target.attempt = attempt_no;
        target.flags = flags;
        target.params = Slice::new(&param_pairs);
        match open_upstream_plan(
            serving, member, req_body, &minted, session, buf, &target, client,
        )? {
            UpstreamPlan::Declined => {
                return Ok(Tried::fail(
                    502,
                    refused::R_NO_ROUTE,
                    "the plane declined the member",
                    true,
                ));
            }
            UpstreamPlan::Fast(fast) => (Some(fast), ChanLoop::from_ups(Ups::default())),
            UpstreamPlan::Slow(ups) => (None, ChanLoop::from_ups(ups)),
        }
    };
    let since = cached_mono();
    let tls = member.tls.as_ref();
    let stop_on_client_end = !client.ended;
    let (mut status, mut dialled, mut had_channel) = (0, 0, false);
    let (mut truncated, mut neutral, mut served_force_penalize, mut served_retry_after) =
        ch_ctx.first;
    let (mut cut, mut quiet_by) = (None, None);
    let mut challenge_retried_ids: Vec<u32> = Vec::new();
    loop {
        if !ch_ctx.pending_chans.is_empty() {
            had_channel = true;
            let (to, marks) = ((&mut *session, &mut *buf, &mut *client), (answered, sent));
            let at = (serving, member, &minted[..]);
            let (lost, failed) = drain_channels(at, to, &mut ch_ctx, Some(marks)).await?;
            truncated |= lost && !headed.get();
            if let Some(failed) = failed {
                return Ok(failed);
            }
            let (ctx, mut none) = ((&mut *session, &mut *buf, member), Ups::default());
            flush_relay_ups(serving, ctx, client, &mut none, &mut ch_ctx, answered).await?;
        }
        if let Some(status) = client.veto_status {
            return Ok(Tried::served(status));
        }
        if ch_ctx.finished
            || client.session_closed
            || (stop_on_client_end && client.ended && !client.has_detached())
        {
            break;
        }
        let fast = fast_ex.take();
        let ex_opt = if fast.is_some() {
            None
        } else {
            ch_ctx.extra.pop_front()
        };
        if fast.is_none() && ex_opt.is_none() {
            let Some((att_idx, att)) = ch_ctx
                .attachments
                .iter_mut()
                .enumerate()
                .find(|(_, a)| !a.is_watch())
            else {
                break;
            };
            let (att_ex, mut lost) = (att.exchange(), false);
            sent.set(true);
            let (mut timer, wake_at) = (false, ch_ctx.wake_at);
            let fresh = tokio::time::Instant::now() + Duration::from_secs(30);
            let by = quiet_by.take().unwrap_or(fresh);
            let msg_opt = tokio::select! {
                res = tokio::time::timeout_at(by, att.recv()) => res.ok().flatten(),
                () = wait_wake(wake_at), if wake_at.is_some() => { timer = true; None }
                why = wait_lost(standing) => {
                    cut = Some(why);
                    None
                }
            };
            if let (Some(why), Some(st)) = (cut, standing) {
                return Ok(revoked(st, why, client, status));
            }
            let mut relay = Relay::new(att_ex, None, (serving, &member.upstream));
            match msg_opt {
                None if timer => {
                    (ch_ctx.wake_at, quiet_by) = (None, Some(by));
                    let f = (p::FROM_CORE, p::P_TIMER);
                    relay.feed_from(plane, session, buf, client, f, &[])?;
                }
                Some(ChannelMsg::Message { bytes, .. }) => {
                    answered.set(true);
                    client.member_answered = true;
                    let f = (p::FROM_UPSTREAM, p::P_TEXT | p::P_FIN);
                    relay.retry |= relay.feed_from(plane, session, buf, client, f, &bytes)?;
                }
                dead => {
                    lost = !client.ended && !headed.get();
                    ch_ctx.attachments.remove(att_idx);
                    let why = match dead {
                        Some(ChannelMsg::Died(why)) => why,
                        _ => "the channel timed out, ended or fell behind".to_owned(),
                    };
                    warn(&format!("member {}: {why}", member.name));
                    relay.fail(plane, session, buf, client, &why)?;
                }
            }
            let ctx = (&mut *session, &mut *buf, member);
            flush_relay_ups(serving, ctx, client, &mut relay.ups, &mut ch_ctx, answered).await?;
            truncated |= lost && (client.has_response() || ch_ctx.is_idle());
            // The call may have run: the lane is charged, and no other member is asked to run it again.
            if let Some(failed) = failed_channel(relay, client, true) {
                return Ok(failed);
            }
            continue;
        }
        dialled += 1;
        if dialled > MAX_EXCHANGES {
            return Err("the plane opened more upstream exchanges than one attempt may".into());
        }
        // Standing is judged before every dial and send, the first and each retry's.
        if let Some((why, standing)) =
            standing.and_then(|standing| standing.now_lost().map(|why| (why, standing)))
        {
            return Ok(revoked(standing, why, client, status));
        }
        let mut ex = ex_opt.unwrap_or_default();
        let first = ex.id == 0;
        let can_outbound_challenge = !challenge_retried_ids.contains(&ex.id)
            && ex.outbound != p::OUTBOUND_NONE
            && member_minter(serving, member).is_some_and(|m| m.outbound_challenge());
        let mut saved_for_challenge = can_outbound_challenge.then(|| UpEx {
            id: ex.id,
            method: ex.method.clone(),
            path: ex.path.clone(),
            origin: ex.origin,
            headers: ex.headers.clone(),
            body: ex.body.clone(),
            framed: ex.framed,
            open_body: ex.open_body,
            ended: ex.ended,
            chunks: Vec::new(),
            protocol: ex.protocol.clone(),
            outbound: p::OUTBOUND_NONE,
            scope: ex.scope.clone(),
        });
        let (bare, presented, mut chain_state, frame_minter, head, send_body, in_clear) =
            if let Some((head, send_body)) = fast {
                let in_clear = member.credential.is_some() || client.byok.is_some();
                (false, None, None, None, head, send_body, in_clear)
            } else {
                {
                    let m = ex.method.as_deref().unwrap_or("POST");
                    let p = ex.path.as_deref().unwrap_or("/");
                    let sets = [client.unit.named.as_deref(), client.walked_set.as_deref()];
                    let scope = (sets, client.unit.group.as_deref());
                    let ct = ex
                        .headers
                        .iter()
                        .find(|(n, _)| n.eq_ignore_ascii_case("content-type"))
                        .and_then(|(_, v)| std::str::from_utf8(v).ok())
                        .unwrap_or("");
                    let payloads = (!(ex.open_body && ex.body.is_empty()))
                        .then_some((None, &mut ex.body))
                        .into_iter()
                        .chain(ex.chunks.iter_mut().map(|(f, c)| (*f, c)));
                    for (flags, payload) in payloads {
                        if let Err(reject) = gate_send_payload(
                            serving,
                            member,
                            scope,
                            (m, p, ct, attempt_no > 1, flags.and_then(plane_msg_kind)),
                            payload,
                        )
                        .await
                        {
                            reject_hook(Some((plane, req, req_body)), client, &reject);
                            return Ok(Tried::served(u32::from(reject.status)));
                        }
                    }
                }
                let caller = client.conn_caller();
                let resolved = resolve_caller_grant(serving, member, &ex, caller.as_deref()).await;
                let bare = matches!(resolved, CallerGrant::Bare);
                let (caller_grant, presented) = match resolved {
                    CallerGrant::Lines(lines, presented) => (lines, presented),
                    CallerGrant::Bare => {
                        ex.outbound = p::OUTBOUND_NONE;
                        let carriers = &serving.snapshot.caller_carriers;
                        ex.headers.retain(|(name, _)| !is_withheld(name, carriers));
                        (Vec::new(), None)
                    }
                    CallerGrant::Connect(url) => {
                        let mut relay =
                            Relay::new(ex.id, first.then_some(since), (serving, &member.upstream));
                        relay.fail_connect(plane, session, buf, client, url.as_deref())?;
                        let ctx = (&mut *session, &mut *buf, member);
                        flush_relay_ups(
                            serving,
                            ctx,
                            client,
                            &mut relay.ups,
                            &mut ch_ctx,
                            answered,
                        )
                        .await?;
                        if first {
                            emit_neutral_connect_required(client, url.as_deref());
                        }
                        if ch_ctx.finished
                            || (stop_on_client_end && client.ended && !client.has_detached())
                        {
                            break;
                        }
                        continue;
                    }
                    CallerGrant::Failed(code) if first => return Ok(cred_unavail(code, true)),
                    CallerGrant::Failed(_) => {
                        neutral = true;
                        let why = "a later upstream exchange could not present caller grant";
                        let to = (&mut *session, &mut *buf, &mut *client, &mut ch_ctx);
                        refuse_later(serving, member, to, answered, (ex.id, why)).await?;
                        continue;
                    }
                };
                let uncredentialed = ex.outbound == p::OUTBOUND_NONE;
                let (up_t, _) = serving.dial_transport(ex.protocol.as_deref(), &member.scheme);
                let ex_minted = match !uncredentialed && ex.scope.is_some() {
                    true => match minted_lines(serving, member, ex.scope.as_deref()).await {
                        Ok(m) => Some(m),
                        Err(code) if first => return Ok(cred_unavail(code, false)),
                        Err(_) => {
                            neutral = true;
                            let why = "a scoped upstream exchange could not mint";
                            let to = (&mut *session, &mut *buf, &mut *client, &mut ch_ctx);
                            refuse_later(serving, member, to, answered, (ex.id, why)).await?;
                            continue;
                        }
                    },
                    false => None,
                };
                let signing = match uncredentialed {
                    true => Ok((Vec::new(), Vec::new(), None, None)),
                    false => signed(serving, member, (&ex, up_t)).await,
                };
                let (signed, query, chain_state, frame_minter) = match signing {
                    Ok(out) => out,
                    Err(code) if first => return Ok(cred_unavail(code, false)),
                    Err(_) => {
                        neutral = true;
                        let why = "a later upstream exchange could not be signed";
                        let to = (&mut *session, &mut *buf, &mut *client, &mut ch_ctx);
                        refuse_later(serving, member, to, answered, (ex.id, why)).await?;
                        continue;
                    }
                };
                let lease = member.bearer_lease.as_ref();
                let lease_header = if let Some(lease) = lease.filter(|_| !uncredentialed) {
                    match lease.resolve_async(&member.name).await {
                        crate::snapshot::Lease::Value(val) => Some((
                            Box::<str>::from("authorization"),
                            SecureVec::from(val.0.as_bytes()),
                        )),
                        crate::snapshot::Lease::Revoked if first => {
                            return Ok(Tried::fail(
                                503,
                                failed::F_UNAVAILABLE,
                                "upstream credential unavailable",
                                false,
                            ));
                        }
                        crate::snapshot::Lease::Revoked => {
                            neutral = true;
                            let why = "upstream credential unavailable";
                            let to = (&mut *session, &mut *buf, &mut *client, &mut ch_ctx);
                            refuse_later(serving, member, to, answered, (ex.id, why)).await?;
                            continue;
                        }
                    }
                } else {
                    None
                };
                let caller = client
                    .byok
                    .as_ref()
                    .map(|key| (Box::<str>::from("authorization"), key.clone()));
                let lines: Vec<(Box<str>, SecureVec)> = ex_minted
                    .as_deref()
                    .unwrap_or(&minted)
                    .iter()
                    .cloned()
                    .chain(signed)
                    .chain(lease_header)
                    .chain(caller_grant)
                    .chain(caller)
                    .filter(|_| !uncredentialed)
                    .collect();
                let carriers = &serving.snapshot.caller_carriers;
                let head = head_of(|| up_t.defaults(), carriers, member, &ex, &lines, &query)?;
                let in_clear = (member.credential.is_some() && !uncredentialed)
                    || !lines.is_empty()
                    || !query.is_empty();
                let body = SendBody::Owned(std::mem::take(&mut ex.body));
                (
                    bare,
                    presented,
                    chain_state,
                    frame_minter,
                    head,
                    body,
                    in_clear,
                )
            };
        let (up_transport, mut up_alpn) =
            serving.dial_transport(ex.protocol.as_deref(), &member.scheme);
        let mut relay = Relay::new(ex.id, first.then_some(since), (serving, &member.upstream));
        if can_outbound_challenge {
            relay.intercept_challenge = member_minter(serving, member).cloned();
        }
        relay.ups.sess.wake_at = ch_ctx.wake_at.take_if(|_| ch_ctx.attachments.is_empty());
        // Sighting fetches are plain HTTP request/reply only; framed follow-up exchanges are refused.
        if flags & p::TGT_SIGHT != 0 && !first && ex.framed {
            let why = "a sighting fetch is one plain HTTP request and reply";
            relay.fail(plane, session, buf, client, why)?;
            let ctx = (&mut *session, &mut *buf, member);
            flush_relay_ups(serving, ctx, client, &mut relay.ups, &mut ch_ctx, answered).await?;
            continue;
        }
        // Plaintext egress requires explicit acceptance; cleartext credentials are allowed only on loopback.
        if matches!(member.scheme.as_str(), "http" | "ws") || member.tls.is_none() {
            if let Some((status, text)) = member.plaintext_refusal(in_clear) {
                if serving.should_audit_plaintext_refused(member, crate::trust::now_ms()) {
                    let res = format!("provider:{}", member.provider);
                    let act = "egress.insecure_transport_refused";
                    ledger.admin_async(act, &res, "rejected", "kernel").await;
                }
                if first {
                    return Ok(Tried::fail(status, refused::R_NO_ROUTE, text, true));
                }
                // Exchange 0 was sent: its request is never replayed on another member.
                neutral = true;
                relay.fail(plane, session, buf, client, text)?;
                let ctx = (&mut *session, &mut *buf, member);
                flush_relay_ups(serving, ctx, client, &mut relay.ups, &mut ch_ctx, answered)
                    .await?;
                continue;
            }
            if in_clear && !serving.mark_plaintext_audited(member) {
                let res = format!("provider:{}", member.provider);
                let act = "egress.credential_in_clear_admitted";
                ledger.admin_async(act, &res, "applied", "kernel").await;
            }
        }
        let reach = member.egress_reach();
        let is_msg = up_transport.messages();
        if ex.open_body && !is_msg && up_alpn.is_none() {
            up_alpn = Some(if tls.is_some() { "h2" } else { "h2c" });
        }
        let open_stream = is_msg || ex.open_body;
        let fresh_only = ex.protocol.is_some() || open_stream;
        let mut init_chunks = std::mem::take(&mut ex.chunks);
        let mut head_timed_out = false;
        let mut walk_timed_out = false;
        let up_conn = 'dial: {
            let mut allow_cache = !fresh_only;
            let (h, p) = (member.host.as_str(), member.port);
            let (mut up, _) = loop {
                let mut reused = false;
                let dialed = if !allow_cache {
                    Upstream::dial_judged(up_transport, h, p, tls, reach, up_alpn)
                        .await
                        .map(|up| (up, false))
                } else {
                    Upstream::checkout_judged(&serving.transport, h, p, tls, reach).await
                };
                let reached = match dialed {
                    Ok((up, false)) if open_stream => {
                        if ex.open_body && (is_msg || !up.is_multiplex()) {
                            Err((
                                "open-body stream requires a multiplexed byte-stream transport"
                                    .to_owned(),
                                false,
                            ))
                        } else {
                            let mut up = TrackedUp::new(up, sent);
                            let opened = up.open(head.as_bytes()).await;
                            up.sync();
                            let res = if opened.is_ok() && ex.open_body {
                                let mut r = Ok(());
                                for (mf, mb) in init_chunks.drain(..) {
                                    if r.is_ok() {
                                        r = send_up_chunk(
                                            &mut up,
                                            frame_minter.as_deref(),
                                            &mut chain_state,
                                            false,
                                            (mf.unwrap_or(0), &mb),
                                        )
                                        .await;
                                        up.sync();
                                    }
                                }
                                r
                            } else {
                                opened
                            };
                            let refused = up.refused();
                            res.map(|()| (up, false)).map_err(|w| (w, refused))
                        }
                    }
                    Ok((up, r)) => {
                        reused = r;
                        let mut up = TrackedUp::new(up, sent);
                        let res = up.send(head.as_bytes(), &send_body).await;
                        up.sync();
                        let refused = up.refused();
                        res.map(|()| (up, r)).map_err(|w| (w, refused))
                    }
                    Err(DialError::Untrusted(why)) => {
                        let named = client.unit.named.as_deref();
                        let set = client.walked_set.as_deref().or(named);
                        note_untrusted(set, &member.name, &why);
                        let text = "the counterparty is not trusted";
                        if first {
                            return Ok(Tried::fail(403, refused::R_NOT_TRUSTED, text, true));
                        }
                        neutral = true;
                        relay.fail(plane, session, buf, client, text)?;
                        let ctx = (&mut *session, &mut *buf, member);
                        let ups = &mut relay.ups;
                        flush_relay_ups(serving, ctx, client, ups, &mut ch_ctx, answered).await?;
                        break 'dial None;
                    }
                    Err(why) => Err((format!("was not dialled: {why}"), false)),
                };
                match reached {
                    Ok(pair) => break pair,
                    Err((_, false))
                        if reused && !sent.get() && first && dialled == 1 && !had_channel =>
                    {
                        allow_cache = false;
                        continue;
                    }
                    Err((why, refused)) => {
                        warn(&format!("member {}: {why}", member.name));
                        let egress_refused = why.starts_with("was not dialled: egress to ");
                        let (fail_status, text) = if egress_refused {
                            (503, NO_UPSTREAM)
                        } else {
                            (502, "the upstream could not be reached")
                        };
                        if first {
                            return Ok(Tried::Failed {
                                status: fail_status,
                                code: refused::R_NO_ROUTE,
                                text,
                                unpenalized: refused,
                                indeterminate: sent.get(),
                                upstream: None,
                                needs: Vec::new(),
                                retry_after_s: None,
                                challenge: None,
                            });
                        }
                        relay.fail(plane, session, buf, client, text)?;
                        let ctx = (&mut *session, &mut *buf, member);
                        let ups = &mut relay.ups;
                        flush_relay_ups(serving, ctx, client, ups, &mut ch_ctx, answered).await?;
                        break 'dial None;
                    }
                }
            };
            if is_msg {
                relay.up_chunks.extend(init_chunks);
            }
            relay.up_end = ex.open_body && ex.ended;
            let (mut client_upgraded, mut client_closed, mut priced) = (false, false, 0u64);
            let mut budget_at = Instant::now();
            let (mut pending_msg, mut up_last) = (SecureVec::new(), false);
            let poll_budget = client.unit.money && client.unit.group.is_some();
            let head_deadline = tokio::time::Instant::from_std(cached_mono()) + client.head_timeout;
            let mut err_deadline: Option<(tokio::time::Instant, Duration)> = None;
            let has_standing = standing.is_some();
            let mut lost = pin!(wait_lost(standing));
            // D_SESSION_CEILING_S: the longest an upgraded session of this plane lives, counted from its request.
            let ceiling = serving.snapshot.session_ceiling_s.and_then(|s| {
                tokio::time::Instant::from_std(since).checked_add(Duration::from_secs(s))
            });
            head_timed_out = false;
            walk_timed_out = false;
            let cur_status = |r: &Relay<'_>| if r.headed { r.status } else { status };
            let minter_ref = frame_minter.as_deref();
            loop {
                let own_cut = relay.up_cut && client.ended;
                if (!is_msg || relay.headed)
                    && drain_upstream(&mut relay, &mut up, minter_ref, &mut chain_state, is_msg)
                        .await
                {
                    relay.ended |= own_cut && !relay.reset;
                    up.sync();
                    break;
                }
                up.sync();
                if client_upgraded {
                    ch_ctx.defer_wake = true;
                    if client.ended || client.session_closed {
                        up.close(t::CR_NORMAL).await;
                        break;
                    }
                    if ceiling.is_some_and(|at| tokio::time::Instant::from_std(cached_mono()) >= at)
                    {
                        let end = (p::END_DEADLINE, t::CR_TIMEOUT);
                        end_upgraded(
                            (serving, session, buf),
                            (client, &mut *up),
                            end,
                            End::Completed,
                        )
                        .await;
                        let st = cur_status(&relay);
                        return Ok(Tried::served(st));
                    }
                    let judged = (&mut priced, &mut budget_at);
                    if budget_hit(hold.as_deref_mut(), ledger, client, judged) {
                        let end = (p::END_BUDGET_EXHAUSTED, t::CR_REVOKED);
                        end_upgraded(
                            (serving, session, buf),
                            (client, &mut *up),
                            end,
                            End::Refused("budget"),
                        )
                        .await;
                        return Ok(Tried::served(cur_status(&relay)));
                    }
                    let wake_at = relay.ups.sess.wake_at;
                    enum Step {
                        Up(Result<(bool, Vec<UpEvent>), String>),
                        Client(Msg),
                        Lost(&'static str),
                        Timer,
                        BudgetTick,
                    }
                    let step = tokio::select! {
                        biased;
                        why = &mut lost, if has_standing => Step::Lost(why),
                        () = wait_wake(wake_at) => Step::Timer,
                        () = tokio::time::sleep_until(ceiling.unwrap_or(head_deadline)), if client_upgraded && ceiling.is_some() => Step::BudgetTick,
                        () = tokio::time::sleep(Duration::from_millis(200)), if poll_budget => Step::BudgetTick,
                        msg = client.out.message(), if !client_closed && (relay.ended || !up.paused()) => Step::Client(msg),
                        more = async { if up_last && !client_closed { tokio::task::yield_now().await; } up.read_events().await }, if !relay.ended => Step::Up(more),
                    };
                    client.out.cancel_sync().await;
                    // After a step of the upstream the caller's next message is looked for first.
                    up_last = matches!(step, Step::Up(_));
                    match step {
                        Step::BudgetTick => continue,
                        Step::Lost(why) => {
                            let end = (p::END_REVOKED, t::CR_REVOKED);
                            end_upgraded(
                                (serving, session, buf),
                                (client, &mut *up),
                                end,
                                End::Failed,
                            )
                            .await;
                            return Ok(cut_lost(standing, why, client, cur_status(&relay)));
                        }
                        Step::Timer => {
                            relay.ups.sess.wake_at = None;
                            let p = (p::FROM_CORE, p::P_TIMER);
                            let _ = relay.feed_from(plane, session, buf, client, p, &[])?;
                        }
                        Step::Client(Msg::Message { flags, mut bytes }) => {
                            let sets = [client.unit.named.as_deref(), client.walked_set.as_deref()];
                            // A send gate screens a message whole: the pieces of a long one wait for its last.
                            if (flags & t::MSG_FIN == 0 || !pending_msg.is_empty())
                                && serving.hooks.as_ref().is_some_and(|h| {
                                    h.has_send_work(&set_hooks(serving, sets, Some(member)))
                                })
                            {
                                pending_msg.extend_from_slice(&bytes);
                                if pending_msg.len() > busbar_host::carriers::BODY_MAX {
                                    return Err("a client message too long to screen".into());
                                }
                                if flags & t::MSG_FIN == 0 {
                                    continue;
                                }
                                bytes = std::mem::take(&mut pending_msg);
                            }
                            let m = ex.method.as_deref().unwrap_or("POST");
                            let p = ex.path.as_deref().unwrap_or("/");
                            let scope = (sets, client.unit.group.as_deref());
                            if let Err(reject) = gate_send_payload(
                                serving,
                                member,
                                scope,
                                (m, p, "", false, transport_msg_kind(flags)),
                                &mut bytes,
                            )
                            .await
                            {
                                let end = (p::END_POLICY_BLOCKED, t::CR_REVOKED);
                                end_upgraded(
                                    (serving, session, buf),
                                    (client, &mut *up),
                                    end,
                                    End::Refused("hook_veto"),
                                )
                                .await;
                                client.unit.hook.clone_from(&reject.hook);
                                return Ok(Tried::served(u32::from(reject.status)));
                            }
                            let p = (p::FROM_CLIENT, msg_to_piece(flags));
                            let _ = relay.feed_from(plane, session, buf, client, p, &bytes)?;
                        }
                        Step::Client(Msg::Closed) => {
                            client_closed = true;
                            let p = (p::FROM_CLIENT, p::P_END);
                            let _ = relay.feed_from(plane, session, buf, client, p, &[])?;
                        }
                        Step::Client(msg @ (Msg::Gone | Msg::Draining)) => {
                            let gone = matches!(msg, Msg::Gone);
                            if gone {
                                client.unit.end = End::CallerGone;
                                let p = (p::FROM_CORE, p::P_CLIENT_GONE);
                                let _ = relay.feed_from(plane, session, buf, client, p, &[]);
                                let _ = drain_upstream(
                                    &mut relay,
                                    &mut up,
                                    minter_ref,
                                    &mut chain_state,
                                    is_msg,
                                )
                                .await;
                            }
                            if client.error.is_none() {
                                ch_ctx.draining = true;
                                let _ = apply_ups(
                                    serving,
                                    (&mut *session, &mut *buf, member),
                                    client,
                                    &mut relay.ups,
                                    &mut ch_ctx,
                                    true,
                                    Some(answered),
                                )
                                .await;
                            }
                            if gone {
                                up.close(t::CR_NORMAL).await;
                            } else {
                                let end = (p::END_DRAINING, t::CR_DRAIN);
                                end_upgraded(
                                    (serving, session, buf),
                                    (client, &mut *up),
                                    end,
                                    End::Failed,
                                )
                                .await;
                            }
                            return Ok(Tried::served(cur_status(&relay)));
                        }
                        Step::Up(Ok((more, events))) => {
                            up.sync();
                            let ctx = (&mut *session, &mut *buf, member);
                            feed_up_events(
                                serving,
                                ctx,
                                client,
                                &mut relay,
                                answered,
                                events,
                                &mut ch_ctx,
                            )
                            .await?;
                            if !more && !relay.ended && relay.error.is_none() && !relay.retry {
                                relay.end(plane, session, buf, client);
                            }
                        }
                        // Once the caller closed, the upstream's own close may well come as an error.
                        Step::Up(Err(_)) if client_closed => {
                            up.sync();
                            if !relay.ended {
                                relay.end(plane, session, buf, client);
                            }
                        }
                        Step::Up(Err(why)) => {
                            up.sync();
                            warn(&format!("member {}: {why}", member.name));
                            if !relay.ended {
                                (relay.ended, relay.reset) = (true, true);
                                let why = "the upstream failed before its reply ended";
                                relay.fail(plane, session, buf, client, why)?;
                            }
                        }
                    }
                    // Every step that fed the plane (a caller's message or close included) settles before the next.
                    let ctx = (&mut *session, &mut *buf, member);
                    settle_midstream(serving, ctx, client, &mut relay, answered, &mut ch_ctx)
                        .await?;
                    let gated = drain_output_gate(serving, &member.protocol, client).await;
                    if let Some(status) = gated.or(client.veto_status) {
                        let end = (p::END_POLICY_BLOCKED, t::CR_REVOKED);
                        end_upgraded(
                            (serving, session, buf),
                            (client, &mut *up),
                            end,
                            End::Refused("hook_veto"),
                        )
                        .await;
                        return Ok(Tried::served(status));
                    }
                    client.record_flush();
                    let flushed = client.flush().await;
                    let state = (&**plane, &mut *session, &mut *buf);
                    flushed_or_gone(serving, state, client, &mut relay, flushed)?;
                    if let Some(why) = relay.error.take() {
                        client.upstream_fault = client.error.is_none();
                        return Err(why);
                    }
                    let own_cut = relay.up_cut && client.ended;
                    if (!is_msg || relay.headed)
                        && drain_upstream(&mut relay, &mut up, minter_ref, &mut chain_state, is_msg)
                            .await
                    {
                        relay.ended |= own_cut && !relay.reset;
                        up.sync();
                        break;
                    }
                    up.sync();
                    if client.ended || client.session_closed {
                        up.close(t::CR_NORMAL).await;
                        break;
                    }
                    if relay.ended && (client_closed || is_msg || relay.reset) {
                        if !client.ended && !client_closed {
                            // A failed upstream is no orderly end: the caller is told to come back.
                            client.out.close(if relay.reset {
                                t::CR_DRAIN
                            } else {
                                t::CR_NORMAL
                            });
                            let _ = client.flush().await;
                        }
                        break;
                    }
                    continue;
                }
                let mut deferred: Vec<UpEvent> = Vec::new();
                let (mut need_settle, mut coalesced_end, mut client_gone) = (false, false, false);
                let need_head = !relay.headed;
                // Both bounds are exchange 0's, until it is answered.
                let bounds =
                    (first && !answered.get()).then_some((walk_deadline, attempt_deadline));
                let (walk_dl, attempt_dl) = bounds.unwrap_or_default();
                let pre_head_dl = nearer(walk_dl, attempt_dl);
                let awaiting_commit =
                    need_head || (!client.has_response() && is_retryable_status(relay.status));
                let read = if !awaiting_commit {
                    let idle = tokio::time::Instant::from_std(cached_mono()) + client.body_idle();
                    match read_committed_body(&mut up, &mut client.out, standing, idle).await {
                        CommittedRead::StandingLost(why) => {
                            cut = Some(why);
                            Ok(false)
                        }
                        CommittedRead::ClientGone => {
                            handle_client_gone(
                                serving,
                                (plane, &mut *session, &mut *buf),
                                client,
                                &mut relay,
                            );
                            up.cut().await;
                            client_gone = true;
                            Ok(false)
                        }
                        CommittedRead::Events(more, events) => {
                            deferred = events;
                            Ok(more)
                        }
                        CommittedRead::Idle => {
                            head_timed_out = true;
                            Ok(false)
                        }
                        CommittedRead::Err(e) => Err(e),
                    }
                } else {
                    let read_dl = if need_head {
                        pre_head_dl.map_or(head_deadline, |wd| head_deadline.min(wd))
                    } else {
                        let ed = err_deadline.map_or(head_deadline, |(at, _)| at);
                        walk_dl.map_or(ed, |wd| ed.min(wd))
                    };
                    let wake_at = relay.ups.sess.wake_at;
                    let mut on_event = |event: Event<'_>| {
                        dispatch_up_event(
                            (
                                plane,
                                &mut *session,
                                &mut *buf,
                                &mut *client,
                                &mut relay,
                                answered,
                            ),
                            (&mut need_settle, &mut coalesced_end, &mut deferred),
                            event,
                        );
                        headed.set(headed.get() || relay.headed);
                    };
                    let coalesce = plane.single_ask() && need_head;
                    let mut timer_fired = false;
                    let res = tokio::select! {
                        biased;
                        why = &mut lost, if has_standing => { cut = Some(why); Ok(false) }
                        () = wait_wake(wake_at), if wake_at.is_some() => { timer_fired = true; Ok(true) }
                        read = up.read_until_coalesced(Some(read_dl), coalesce, &mut on_event) => match read {
                            Ok(None) => { head_timed_out = true; Ok(false) }
                            Ok(Some(more)) => Ok(more),
                            Err(e) => Err(e),
                        }
                    };
                    if timer_fired {
                        relay.ups.sess.wake_at = None;
                        let _ = relay.feed_from(
                            plane,
                            session,
                            buf,
                            client,
                            (p::FROM_CORE, p::P_TIMER),
                            &[],
                        )?;
                    }
                    res
                };
                client.void_end(&relay, head_timed_out || read.is_err());
                up.sync();
                if head_timed_out {
                    walk_timed_out = need_head && pre_head_dl.is_some_and(|wd| wd <= head_deadline);
                    let (stage, bound) = match err_deadline {
                        Some((_, cap)) if relay.headed => ("retryable error body", cap),
                        _ if walk_timed_out => ("response head", since.elapsed()),
                        _ if !relay.headed => ("response head", client.head_timeout),
                        _ => ("response body read", client.body_idle()),
                    };
                    warn(&format!(
                        "member {}: {stage} timed out after {bound:?}",
                        member.name
                    ));
                    break;
                }
                if let (Some(why), Some(st)) = (cut, standing) {
                    return Ok(revoked(st, why, client, cur_status(&relay)));
                }
                if client_gone {
                    break;
                }
                let more = match read {
                    Ok(more) => {
                        if need_settle {
                            let ctx = (&mut *session, &mut *buf, member);
                            settle_midstream(
                                serving,
                                ctx,
                                client,
                                &mut relay,
                                answered,
                                &mut ch_ctx,
                            )
                            .await?;
                        }
                        if !deferred.is_empty() {
                            let ctx = (&mut *session, &mut *buf, member);
                            feed_up_events(
                                serving,
                                ctx,
                                client,
                                &mut relay,
                                answered,
                                deferred,
                                &mut ch_ctx,
                            )
                            .await?;
                        }
                        if err_deadline.is_none()
                            && relay.headed
                            && is_retryable_status(relay.status)
                        {
                            err_deadline = Some(error_body_deadline(client.head_timeout, walk_dl));
                        }
                        Ok(more)
                    }
                    Err(why) => Err(why),
                };
                if client.usage_moves != priced {
                    priced = client.usage_moves;
                    raise_hold(hold.as_deref_mut(), client);
                }
                let gated = drain_output_gate(serving, &member.protocol, client).await;
                if let Some(status) = gated.or(client.veto_status) {
                    return Ok(Tried::served(status));
                }
                let defer_final = relay.ended && client.can_defer_final_flush();
                let hold_head = client.output_gate_held() > 0
                    || (client.head.is_some()
                        && client.unit.status != 101
                        && !relay.ended
                        && client.has_output_gate()
                        && serving.hooks.as_ref().is_some_and(|h| {
                            let walked = client.walked_set.as_deref();
                            h.max_output_overlap(&unit_hooks(serving, &client.unit, walked)) > 0
                        }));
                if !defer_final && !hold_head {
                    client.record_flush();
                }
                if !defer_final && client.out.has_pending() {
                    let flushed = if has_standing {
                        let res = tokio::select! {
                            flushed = client.flush() => flushed,
                            why = &mut lost => { cut = Some(why); Ok(()) }
                        };
                        client.out.cancel_sync().await;
                        res
                    } else {
                        client.flush().await
                    };
                    if let (Some(why), Some(st)) = (cut, standing.as_ref()) {
                        return Ok(revoked(st, why, client, cur_status(&relay)));
                    }
                    let state = (&**plane, &mut *session, &mut *buf);
                    flushed_or_gone(serving, state, client, &mut relay, flushed)?;
                } else if let Some(st) = standing {
                    if let Some(why) = st.now_lost() {
                        return Ok(revoked(st, why, client, cur_status(&relay)));
                    }
                }
                client_upgraded |= client.out.upgrade();
                if let Some(why) = relay.error.take() {
                    client.upstream_fault = client.error.is_none();
                    return Err(why);
                }
                if client_upgraded {
                    ch_ctx.defer_wake = true;
                    if client.ended || client.session_closed {
                        up.close(t::CR_NORMAL).await;
                        break;
                    }
                    continue;
                }
                match more {
                    Ok(true) if !relay.ended && !relay.retry && !client.session_closed => continue,
                    Ok(_) => break,
                    Err(why) => {
                        warn(&format!("member {}: {why}", member.name));
                        break;
                    }
                }
            }
            Some(up.into_inner())
        };
        let Some(up) = up_conn else {
            continue;
        };
        if relay.done() && up.reusable() && ex.protocol.is_none() && !open_stream {
            up.release_judged(&serving.transport, &member.host, member.port, tls, reach);
        }
        // Single outbound challenge retry (`STYLE_OUTBOUND_CHALLENGE`, e.g. HTTP 402 PAYMENT-REQUIRED / 401):
        if let (Some(ch), Some(saved), Some(minter)) = (
            relay.outbound_challenge.take(),
            saved_for_challenge.take(),
            member_minter(serving, member),
        ) {
            challenge_retried_ids.push(saved.id);
            let fut = retry_outbound_challenge(serving, member, minter, up_transport, saved, ch);
            if let Some(resigned) = Box::pin(fut).await {
                ch_ctx.extra.push_front(resigned);
                continue;
            }
        }
        // Deliver mandatory P_ERROR synchronously before any async flush/deferred work can run.
        // A session that already answered is told of an upstream that died before its head: no other member may be tried.
        let headless = first && !relay.headed && !client.session_closed && client.has_response();
        if !relay.ended
            && !relay.retry
            && !client.session_closed
            && (relay.headed || !first || headless)
            && client.unit.end != End::CallerGone
        {
            let why = if head_timed_out {
                "the upstream timed out before its reply ended"
            } else {
                "the upstream failed before its reply ended"
            };
            relay.fail(plane, session, buf, client, why)?;
        }
        mark_answered(Some(answered), client);
        let pre_commit_fail = (first && !relay.headed)
            || ((relay.retry
                || (first
                    && (head_timed_out
                        || ((!relay.ended || relay.reset) && is_retryable_status(relay.status)))))
                && !client.has_response());
        if pre_commit_fail {
            relay.ups.sess.wake_at = None;
        }
        serving.trust.flush().await;
        let ctx = (&mut *session, &mut *buf, member);
        apply_ups(
            serving,
            ctx,
            client,
            &mut relay.ups,
            &mut ch_ctx,
            !pre_commit_fail,
            Some(answered),
        )
        .await?;
        if let Some(status) = client.veto_status {
            return Ok(Tried::served(status));
        }
        if walk_timed_out && !client.has_response() {
            let by_attempt = attempt_first(walk_deadline, attempt_deadline);
            return Ok(bound_expired(sent.get(), by_attempt));
        }
        let pre_commit_fail = pre_commit_fail && !client.has_response();
        let own = bare || presented.is_some() || client.byok.is_some();
        let unpenalized = relay.unpenalized
            || (own && (matches!(relay.status, 401 | 403 | 429) || relay.rate_limited))
            || (!relay.penalize_override && callers_fault(relay.status, own));
        let eff_retry_after = effective_retry_after(&relay, unpenalized);
        if pre_commit_fail {
            let challenge = relay
                .challenge
                .take()
                .filter(|_| bare || presented.is_some())
                .map(|(text, ch_status)| (text, ch_status, presented));
            let first_only = first && dialled == 1 && !had_channel;
            return Ok(failed_attempt(
                relay,
                (first_only, sent.get(), head_timed_out),
                (own, client.byok.is_some(), unpenalized, eff_retry_after),
                challenge,
            ));
        }
        if relay.headed {
            truncated |= relay.reset
                || (!relay.ended && !relay.retry && !(client.session_closed && client.ended));
            neutral |= unpenalized;
            status = relay.status;
            if eff_retry_after.is_some() {
                served_retry_after = eff_retry_after;
            }
            if relay.penalize_override {
                served_force_penalize = true;
            }
        } else if headless {
            truncated = true;
            neutral |= unpenalized;
        }
        if client.unit.end == End::CallerGone {
            break;
        }
    }
    if truncated {
        return Ok(Tried::Truncated {
            neutral,
            retry_after_s: if neutral { None } else { served_retry_after },
        });
    }
    if neutral {
        return Ok(Tried::Neutral);
    }
    let final_status = if status == 0 {
        u32::from(client.unit.status)
    } else {
        status
    };
    Ok(Tried::Served {
        status: final_status,
        retry_after_s: served_retry_after,
        force_penalize: served_force_penalize,
    })
}

/// Mutable state shared across one attempt's (or probe's) channel and HTTP exchange loop.
struct ChanLoop {
    /// The verdict a probe's plane stated as its channel was attached, or could not be.
    probe_ok: Option<bool>,
    extra: std::collections::VecDeque<UpEx>,
    pending_chans: std::collections::VecDeque<ChannelAsk>,
    attachments: Vec<Attachment>,
    finished: bool,
    draining: bool,
    defer_wake: bool,
    /// A `WAKE_AT` stated while a channel was attached: the channel's wait keeps it.
    wake_at: Option<u64>,
    /// What exchange 0 came to when it ran apart: truncated, neutral, penalized all the same, its `Retry-After`.
    first: (bool, bool, bool, Option<u64>),
}

impl ChanLoop {
    impl_one! { fn from_ups(ups: Ups) -> Self { Self { probe_ok: None, extra: ups.out.into(), pending_chans: ups.sess.channels.into(), attachments: Vec::new(), finished: ups.sess.finish, draining: false, defer_wake: false, wake_at: ups.sess.wake_at, first: Default::default(), } } }

    impl_one! { fn is_idle(&self) -> bool { !self.finished && self.extra.is_empty() && self.pending_chans.is_empty() && self.attachments.is_empty() } }
}

impl_one! {
    async fn settle_midstream(serving: &Serving, state: (&mut SessionHandle, &mut HostOut, &Member), client: &mut ToClient<'_>, relay: &mut Relay<'_>, answered: &Cell<bool>, ctx: &mut ChanLoop) -> Result<(), String> { if !needs_midstream_settle(client, relay) { return Ok(()); }; if client.out.upgrade() || client.unit.status == 101 || relay.status == 101 { ctx.defer_wake = true; } apply_ups(serving, state, client, &mut relay.ups, ctx, false, Some(answered)).await?; let (chunks, end, cut) = std::mem::take(&mut relay.ups.live); relay.up_chunks.extend(chunks); relay.up_end |= end; relay.up_cut |= cut; Ok(()) }
}

/// Feeds owned upstream transport events to the plane in order, settling mid-stream core asks between events so
/// multi-step store publications (e.g. LOOKUP -> COMMIT) complete before the next `FROM_UPSTREAM` piece arrives.
async fn feed_up_events(
    serving: &Serving,
    state: (&mut SessionHandle, &mut HostOut, &Member),
    client: &mut ToClient<'_>,
    relay: &mut Relay<'_>,
    answered: &Cell<bool>,
    events: Vec<UpEvent>,
    ctx: &mut ChanLoop,
) -> Result<(), String> {
    let (session, buf, member) = state;
    let plane = &serving.plane;
    let mut iter = events.into_iter().peekable();
    while let Some(ev) = iter.next() {
        if relay.error.is_some() || relay.retry || client.vetoed {
            break;
        }
        let mut send_end = matches!(&ev, UpEvent::Head { end: true, .. });
        let event = match &ev {
            UpEvent::Head { head, .. } => Some(Event::Head {
                stream: 0,
                end: false,
                head: Records::new(head),
            }),
            UpEvent::Body { flags, bytes }
                if *flags == 0
                    && !bytes.is_empty()
                    && !relay.ended
                    && matches!(iter.peek(), Some(UpEvent::End)) =>
            {
                iter.next();
                relay.ended = true;
                client.tail = client.began && client.unit.status != 101;
                match relay.feed_with_body(
                    (plane, session, buf, client),
                    p::P_BODY | p::P_END,
                    bytes,
                    bytes,
                ) {
                    Ok(retry) => relay.retry |= retry,
                    Err(why) => relay.error = Some(why),
                }
                let clean =
                    relay.error.is_none() && !relay.retry && !needs_midstream_settle(client, relay);
                client.finish_tail(clean);
                None
            }
            UpEvent::Body { flags, bytes } => Some(Event::Body {
                stream: 0,
                flags: *flags,
                bytes,
            }),
            UpEvent::Trailers(pairs) => Some(Event::Trailers {
                stream: 0,
                pairs: Records::new(pairs),
            }),
            UpEvent::End => Some(Event::End(0)),
            UpEvent::Reset(np) => Some(Event::Reset(0, *np)),
        };
        if let Some(event) = event {
            relay.on(plane, session, buf, client, event);
        }
        if matches!(ev, UpEvent::Head { .. })
            && !answered.get()
            && (client.has_response() || (relay.headed && !is_retryable_status(relay.status)))
        {
            answered.set(true);
        }
        drop(ev);
        loop {
            mark_answered(Some(answered), client);
            settle_midstream(
                serving,
                (session, buf, member),
                client,
                relay,
                answered,
                ctx,
            )
            .await?;
            if !send_end || relay.error.is_some() || relay.retry || client.vetoed {
                break;
            }
            send_end = false;
            relay.on(plane, session, buf, client, Event::End(0));
        }
    }
    Ok(())
}

/// Applies channel/signal/HTTP outputs produced by one plane piece answer in strict contract order:
/// `settle()` -> `Signal` -> `ChReady` -> `ExMsg` -> `FROM_CORE` (`P_STORE_FAILED` / `P_LOOKUP` / `P_COMMITTED` / `P_ENTITLE`)
/// -> `UpNew` / `Channel` / `Finish`.
async fn apply_ups(
    serving: &Serving,
    state: (&mut SessionHandle, &mut HostOut, &Member),
    client: &mut ToClient<'_>,
    ups: &mut Ups,
    ctx: &mut ChanLoop,
    allow_wake: bool,
    answered: Option<&Cell<bool>>,
) -> Result<(), String> {
    let (session, buf, member) = state;
    let (plane, walked) = (&serving.plane, (member.protocol.as_str(), true));
    for _ in 0..ASK_ROUNDS {
        client.listen_detached(&serving.signals);
        ups.sess
            .flush(serving, walked, &mut ctx.attachments, client)
            .await?;
        if client.vetoed {
            return Ok(());
        }
        if client.session_closed {
            client.failed.clear();
            ctx.finished = true;
            break;
        }
        if !ups.out.is_empty() {
            ctx.extra.extend(ups.out.drain(..));
        }
        if !ups.sess.channels.is_empty() {
            ctx.pending_chans.extend(ups.sess.channels.drain(..));
        }
        ctx.finished |= ups.sess.finish;
        let has_immediate = !client.failed.is_empty()
            || !client.committed.is_empty()
            || !ups.sess.lookups.is_empty()
            || !ups.sess.entitles.is_empty();
        if ctx.draining {
            ups.sess.wake_at = None;
        }
        let mut wake_now = ups
            .sess
            .wake_at
            .is_some_and(|at| at <= busbar_plugin_sdk::host_side::refresh_mono_ns());
        if allow_wake
            && !has_immediate
            && !wake_now
            && (!client.ended || client.has_detached())
            && !ctx.defer_wake
            && ctx.is_idle()
        {
            if let Some(at) = ups.sess.wake_at {
                // Sleeps to the plane's deadline in steps, each re-checking what is left and whether the caller is
                // still there, and writing what was framed; a caller gone or a lost standing ends the wait.
                loop {
                    let left = at.saturating_sub(busbar_plugin_sdk::host_side::refresh_mono_ns());
                    let step = Duration::from_nanos(left).min(CALLER_POLL);
                    if left == 0 {
                        break;
                    }
                    tokio::select! {
                        () = tokio::time::sleep(step) => {
                            busbar_plugin_sdk::host_side::refresh_mono_ns();
                            if client.flush().await.is_err() || client.out.is_gone() {
                                client.unit.end = End::CallerGone;
                                let mut relay = Relay::new(0, None, (serving, &member.upstream));
                                let gone = (p::FROM_CORE, p::P_CLIENT_GONE);
                                if relay.feed_from(plane, session, buf, client, gone, &[]).is_ok()
                                    && !client.pending_runs.is_empty()
                                {
                                    let _ = admit_run_usage(serving, client);
                                }
                                return Err("the caller left while the plane waited".to_owned());
                            }
                        }
                        why = wait_lost(client.standing.as_ref()) => { let st = client.standing.clone(); let _ = cut_lost(st.as_ref(), why, client, 0); return Err(format!("the caller's standing ended: {why}")); }
                    }
                }
                wake_now = true;
            }
        }
        if !has_immediate && !wake_now {
            ctx.wake_at = ups.sess.wake_at.filter(|_| allow_wake).or(ctx.wake_at);
            break;
        }
        let mut pieces = drain_core_pieces(
            serving,
            client,
            client.grants,
            &mut ups.sess.lookups,
            &mut ups.sess.entitles,
        )
        .await?;
        if wake_now {
            (ups.sess.wake_at, ctx.wake_at) = (None, None);
            pieces.push((p::P_TIMER, SecureVec::new()));
        }
        for (pflags, pbytes) in pieces {
            if client.session_closed {
                break;
            }
            let mut relay = Relay::new(0, None, (serving, &member.upstream));
            relay.feed_from(plane, session, buf, client, (p::FROM_CORE, pflags), &pbytes)?;
            mark_answered(answered, client);
            serving.trust.flush().await;
            ups.absorb(relay);
        }
    }
    // A veto here latches `client.veto_status`, which the attempt reads as soon as this returns.
    let _ = drain_output_gate(serving, &member.protocol, client).await;
    Ok(())
}

impl_one! {
    async fn attach_channel(serving: &Serving, member: &Member, minted: &[(Box<str>, SecureVec)], who: Who<'_>, ch: &ChannelAsk) -> Result<Attachment, String> { let h = (Arc::clone(&serving.plane), Arc::clone(&serving.transport), Arc::clone(&serving.signals)); serving.channels.attach(h, member, minted, who.scope().as_deref(), ch).await }
    /// The failed attempt a lost channel is when the plane classed it one and the client has nothing; `sent`: a call went out on it.
    fn failed_channel(relay: Relay<'_>, client: &ToClient<'_>, sent: bool) -> Option<Tried> { let (unpenalized, after) = (relay.unpenalized, effective_retry_after(&relay, relay.unpenalized)); (relay.retry && !client.has_response() && !client.vetoed && !client.session_closed).then(|| failed_attempt(relay, (false, sent, false), (false, false, unpenalized, after), None)) }
    /// Attaches every channel asked for; says whether one was lost under an open answer, and the attempt it failed. `marks`: its answered and sent cells.
    async fn drain_channels(target: (&Serving, &Member, &[(Box<str>, SecureVec)]), state: (&mut SessionHandle, &mut HostOut, &mut ToClient<'_>), ctx: &mut ChanLoop, marks: Option<(&Cell<bool>, &Cell<bool>)>) -> Result<(bool, Option<Tried>), String> { let (serving, member, minted) = target; let (session, buf, client) = state; let plane = &serving.plane; let (answered, mut rounds, mut lost) = (marks.map(|(answered, _)| answered), 0usize, false); while let Some(ch) = ctx.pending_chans.pop_front() { if client.session_closed || client.vetoed { break; } rounds += 1; if rounds > MAX_EXCHANGES { return Err("the plane opened more channels than one attempt may".into()); } let attached = attach_channel(serving, member, minted, client.who, &ch).await; let dead = attached.is_err() && !client.ended; let mut relay = Relay::new(ch.exchange, None, (serving, &member.upstream)); match attached { Ok(att) => { let attach_bytes = att.attach_bytes()?; ctx.attachments.push(att); relay.feed_from(plane, session, buf, client, (p::FROM_CORE, p::P_CHANNEL), &attach_bytes)?; if let Some((_, sent)) = marks.filter(|_| !relay.ups.sess.ex_msgs.is_empty()) { sent.set(true); } } Err(why) => { warn(&format!("member {}: {why}", member.name)); relay.fail(plane, session, buf, client, &why)?; } } mark_answered(answered, client); serving.trust.flush().await; let done = apply_ups(serving, (session, buf, member), client, &mut relay.ups, ctx, true, answered).await; ctx.probe_ok = relay.ups.probe_ok.or(ctx.probe_ok); done?; lost |= dead && (client.has_response() || ctx.is_idle()); if let Some(failed) = failed_channel(relay, client, marks.is_some_and(|(_, sent)| sent.get())) { return Ok((lost, Some(failed))); } } Ok((lost, None)) }
}

/// The target of one attempt (or probe) on `member`.
pub(crate) fn target_of(member: &Member) -> Target<'_> {
    Target {
        attempt: 1,
        flags: 0,
        protocol: Str::new(&member.protocol),
        member: Str::new(member.upstream_name.as_deref().unwrap_or(&member.name)),
        base_path: Str::new(&member.prefix),
        upstream: Str::new(&member.upstream),
        provider: Str::new(&member.provider_json),
        params: Slice::EMPTY,
        admission: Bytes::EMPTY,
    }
}

/// The most upstream exchanges one attempt dials (exchange 0 and every one the plane's answers open).
const MAX_EXCHANGES: usize = 64;

/// One upstream exchange a plane states: exchange 0 (its `upstream` or `probe` answer) or one its UP_NEW opened.
#[derive(Default)]
pub(crate) struct UpEx {
    pub(crate) id: u32,
    pub(crate) method: Option<String>,
    pub(crate) path: Option<String>,
    /// UP_ORIGIN_PATH: the path is the member's origin's, never under its url's path.
    pub(crate) origin: bool,
    pub(crate) headers: Vec<(String, SecureVec)>,
    pub(crate) body: SecureVec,
    /// The exchange is not one plain HTTP request and reply: another carrier or protocol, or messages.
    pub(crate) framed: bool,
    /// UP_OPEN: exchange 0's request body stays open until UP_END / UP_CUT.
    pub(crate) open_body: bool,
    /// UP_END: an open body ends after its initial chunks.
    pub(crate) ended: bool,
    /// Ordered initial UP_BODY / UP_MSG chunks queued before the dial completes.
    pub(crate) chunks: Vec<(Option<u32>, SecureVec)>,
    /// Explicit wire protocol stated by the plane (`T_PROTOCOL`, e.g. `h2c` / `h2`).
    pub(crate) protocol: Option<String>,
    /// Outbound credential mode (`OUTBOUND_DEFAULT` / `OUTBOUND_NONE`).
    pub(crate) outbound: u32,
    /// Per-caller token scope stated by the plane (`UP_SCOPE`).
    pub(crate) scope: Option<String>,
}

/// The upstream exchanges one plane answer states, in order, and whether it declined the member.
#[derive(Default)]
struct Ups {
    out: Vec<UpEx>,
    sess: SessionAsks,
    declined: bool,
    probe_ok: Option<bool>,
    /// Whether the items go to the last exchange now (from its opener until a record of the client's).
    open: bool,
    /// What answers to core pieces state for the live exchange: its chunks, its body's end, its cut.
    live: (Vec<(Option<u32>, SecureVec)>, bool, bool),
}

impl Ups {
    impl_one! {
        fn extend(&mut self, other: Self) { self.out.extend(other.out); self.sess.extend(other.sess); self.declined |= other.declined; self.probe_ok = other.probe_ok.or(self.probe_ok); }
        /// Takes what the relay of a core piece gathered, its records for the live exchange included.
        fn absorb(&mut self, relay: Relay<'_>) { self.live.0.extend(relay.up_chunks); self.live.1 |= relay.up_end; self.live.2 |= relay.up_cut; self.extend(relay.ups); }
    }

    /// One item of a plane answer: true when it is an upstream exchange's (taken here), false when it is not.
    fn take(&mut self, item: &PlaneOut<'_>) -> bool {
        self.take_with_body(item, &[])
    }

    fn take_with_body(&mut self, item: &PlaneOut<'_>, req_body: &[u8]) -> bool {
        if self.sess.take(item) {
            return true;
        }
        match item {
            PlaneOut::UpNew {
                exchange,
                carrier,
                outbound,
            } => {
                self.out.push(UpEx {
                    id: *exchange,
                    framed: !plain(*carrier),
                    outbound: *outbound,
                    ..UpEx::default()
                });
                self.open = true;
                return true;
            }
            PlaneOut::Fact(p::F_PROBE_OK, FactRef::U(v)) => {
                self.sess.finish = true;
                self.probe_ok = Some(*v != 0);
                return false;
            }
            PlaneOut::Fact(p::F_PROBE_OK, _) => {
                self.sess.finish = true;
                return false;
            }
            PlaneOut::Attempt { verdict, .. } => {
                self.declined |= *verdict == p::ATT_DECLINE;
                return false;
            }
            _ => {}
        }
        if !self.open {
            return false;
        }
        let Some(ex) = self.out.last_mut() else {
            return false;
        };
        match item {
            PlaneOut::UpMethod(method) => ex.method = Some((*method).to_owned()),
            PlaneOut::UpPath(path) => ex.path = Some((*path).to_owned()),
            PlaneOut::UpOriginPath => ex.origin = true,
            PlaneOut::Header(name, value) | PlaneOut::KnownHeader(_, name, value) => {
                ex.headers.push(((*name).to_owned(), (*value).into()));
            }
            PlaneOut::UpBody(bytes) => {
                if ex.open_body {
                    ex.chunks.push((None, (*bytes).into()));
                } else {
                    ex.body.extend_from_slice(bytes);
                }
            }
            PlaneOut::UpBodyUnchanged => {
                if ex.open_body {
                    ex.chunks.push((None, req_body.into()));
                } else {
                    ex.body.extend_from_slice(req_body);
                }
            }
            PlaneOut::UpEnd => ex.ended = true,
            PlaneOut::UpScope(scope) => {
                if !scope.is_empty() {
                    ex.scope = Some((*scope).to_owned());
                }
            }
            PlaneOut::UpCarrier { carrier, outbound } => {
                ex.framed |= !plain(*carrier);
                ex.outbound = *outbound;
            }
            PlaneOut::UpProtocol(proto) => {
                ex.framed = true;
                ex.protocol = Some((*proto).to_owned());
            }
            PlaneOut::UpMsg { flags, bytes } => {
                ex.framed = true;
                ex.chunks.push((Some(*flags), (*bytes).into()));
            }
            PlaneOut::UpOpen => {
                ex.framed = true;
                ex.open_body = true;
                if !ex.body.is_empty() {
                    let prev = std::mem::take(&mut ex.body);
                    ex.chunks.push((None, prev));
                }
            }
            _ => {
                self.open = false;
                return false;
            }
        }
        true
    }
}

/// The request body one attempt sends: the caller's own, or the plane's rewrite, wiped wherever the attempt ends.
enum SendBody<'a> {
    Lent(&'a [u8]),
    Owned(SecureVec),
}

impl_one! { impl std::ops::Deref for SendBody<'_> { type Target = [u8]; fn deref(&self) -> &[u8] { match self { Self::Lent(b) => b, Self::Owned(v) => v } } } }

enum UpstreamPlan<'a> {
    Declined,
    Fast((HeadBuf, SendBody<'a>)),
    Slow(Ups),
}

impl_one! {
    /// Whether `carrier` is plain HTTP request and reply (the default carrier, or core's HTTP one).
    fn plain(carrier: u32) -> bool { carrier == p::CARRIER_DEFAULT || carrier == core_carrier::HTTP }
    fn full() -> String { "a client head does not fit".into() }
    #[cfg(feature = "dtls")]
    pub(crate) fn stage_usage(staged: &mut Vec<(Cow<'static, str>, u64)>, thing: &str, total: u64) { if let Some((_, prev)) = staged.iter_mut().find(|(k, _)| k.as_ref() == thing) { *prev = total; } else { staged.push((intern_class(thing), total)); } }
    fn needs_midstream_settle(client: &ToClient<'_>, relay: &Relay<'_>) -> bool { !client.vetoed && relay.error.is_none() && !relay.retry && !(client.writes.is_empty() && client.pending_emits.is_empty() && relay.ups.sess.signals.is_empty() && relay.ups.sess.lookups.is_empty() && relay.ups.sess.entitles.is_empty()) }
    fn slab_head_owned(slab: busbar_plugin_sdk::slab::ValidatedSlab<'_>) -> SecureVec { let mut r = Reply::new(); let _ = busbar_plugin_sdk::slab::encode_slab_head(slab, &mut r); SecureVec::from(r.as_bytes()) }
    fn to_owned_up_event(event: Event<'_>) -> Option<UpEvent> { match event { Event::Head { end, head, .. } => Some(UpEvent::Head { end, head: SecureVec::from(head.rest()) }), Event::SlabHead { end, slab, .. } => Some(UpEvent::Head { end, head: slab_head_owned(slab) }), Event::Whole { end, head, .. } => Some(UpEvent::Head { end, head: SecureVec::from(head.rest()) }), Event::SlabWhole { end, slab, .. } => Some(UpEvent::Head { end, head: slab_head_owned(slab) }), Event::Body { flags, bytes, .. } => Some(UpEvent::Body { flags, bytes: SecureVec::from(bytes) }), Event::Trailers { pairs, .. } => Some(UpEvent::Trailers(SecureVec::from(pairs.rest()))), Event::End(_) => Some(UpEvent::End), Event::Reset(_, np) => Some(UpEvent::Reset(np)), Event::Opened(_) | Event::Upgrade(_) | Event::Leftover(_) | Event::Full(_) | Event::Writable(_) => None } }
    fn is_core_owned_header(name: &str) -> bool { name.eq_ignore_ascii_case("accept-encoding") || name.eq_ignore_ascii_case("content-length") || name.eq_ignore_ascii_case("transfer-encoding") }
    /// The request's method and target, and the pairs lent to the plane (in `inline`, from the ninth on all in `spill`): the ones the head's
    /// scan kept, with the ids it found, else a walk of the head itself. Every filter runs on each pair either way.
    fn extract_req_head<'a>(scan: &crate::pipeline::HeadScan<'a>, strips: &[String], snap: &crate::snapshot::Snapshot, inline: &mut [Pair<'a>; 8], spill: &mut Vec<Pair<'a>>) -> (&'a str, &'a str, &'a str, usize, bool) { let (mut len, mut has_upgrade) = (0usize, false); crate::authn::with_carriers(|admitted| { let mut lend = |id: u16, name: &'a str, value: &'a [u8]| { if !strips.iter().any(|s| s.eq_ignore_ascii_case(name)) && snap.lends(name) && !is_withheld_known(id, name, &snap.caller_carriers, admitted) { has_upgrade |= name.len() == 7 && name.eq_ignore_ascii_case("upgrade"); let pair = Pair { name: Str::new(name), value: Bytes::new(value) }; if spill.is_empty() && len < inline.len() { inline[len] = pair; len += 1; } else { if spill.is_empty() { spill.extend_from_slice(&inline[..len]); } spill.push(pair); } } }; if let Some(pairs) = scan.pairs() { for &(id, name, value) in pairs { lend(id, name, value); } } else { for rec in Records::new(scan.raw).flatten().filter(|rec| rec.tag == g::PAIR) { if let Ok((name, value)) = rec.pair() { lend(busbar_plugin_sdk::slab::known_header::from_str(name), name, value); } } } }); (scan.method, scan.path, scan.query, len, has_upgrade) }
    fn pick_inline_candidate<'s>(serving: &'s Serving, route: &Route, grants: &Grants, catalog: bool, is_line: bool, walked: bool) -> (Option<(usize, &'s Member)>, Option<crate::pipeline::LeadTurn<'s>>) { if !serving.plane.single_ask() || !walked || catalog || is_line || serving.has_project_hooks || serving.has_send_hooks || route.flags & (p::ROUTE_ADMIN | p::ROUTE_RECOVERY | p::ROUTE_UPGRADE) != 0 { return (None, None); } let snap = &serving.snapshot; let Some(walk) = serving.expected_walk() else { return (None, None); }; let (set, name) = match walk { Walk::Set(set) => (Some(set), set.name.as_str()), Walk::Member(at) => (None, snap.members.get(at).map_or("", |m| m.name.as_str())) }; if !grants.permits(snap.term.as_str(), name) || snap.caller_of(walk).is_some() || set.is_some_and(|s| s.hedge.is_some() || (s.strategy.is_some() && serving.hooks.is_some())) { return (None, None); } let lead = serving.draw_turn(walk); let has_caps = serving.set_has_caps(walk); let uncapped = |idx: usize| !has_caps || set.and_then(|s| s.members.iter().position(|&m| m == idx).and_then(|at| s.capacities.get(at))).is_none_or(Vec::is_empty); let cand = serving.first_usable(walk, lead.as_ref()).and_then(|idx| snap.members.get(idx).map(|m| (idx, m))).filter(|&(idx, m)| serving.member_inline_ok(idx) && uncapped(idx) && (!serving.trust.holds(&m.name) || serving.trust.destination(&m.name) == p::DISTRUST_NONE)); (cand, lead) }
    /// The caller's subject and the candidate target as identity records: their length in `id`, or a reply that holds them when they do not fit it.
    fn encode_identity_and_candidate(subject: Option<&str>, cand: Option<&Member>, id: &mut WipedId) -> (usize, Option<Reply>, bool) { let sub = subject.filter(|s| !s.is_empty()); if sub.is_none() && cand.is_none() { return (0, None, false); } let mut target_pairs = Vec::new(); let target = cand.map(|m| { target_pairs.extend(m.params.iter().map(|(k, v)| Pair { name: Str::new(k), value: Bytes::new(v.as_bytes()) })); let mut t = target_of(m); t.params = Slice::new(&target_pairs); t }); id.used = id.buf.len(); let mut w = Fixed::new(&mut id.buf); let mut ok = true; if let Some(sub) = sub { ok &= w.put_text(g::ID_SUBJECT, sub).is_ok(); }; if ok { if let Some(ref t) = target { ok &= p::encode_candidate_target(&mut w, t).is_ok(); } }; if ok { id.used = w.len(); return (id.used, None, target.is_some()); } let mut r = Reply::new(); if let Some(sub) = sub { let _ = r.put_text(g::ID_SUBJECT, sub); } let has_cand = target.as_ref().is_some_and(|t| p::encode_candidate_target(&mut r, t).is_ok()); (0, Some(r), has_cand) }
    fn finish_inline_upstream<'a>(serving: &Serving, member: &Member, req_body: &'a [u8], mut up: InlineUp) -> Result<(HeadBuf, SendBody<'a>), String> { let (up_t, _) = serving.dial_transport(None, &member.scheme); let mut head_full = up.head_full; let mut mark = |name: &str| { for (i, (d, _)) in up_t.defaults().enumerate().take(64) { if d.eq_ignore_ascii_case(name) { up.seen_defaults |= 1u64 << i; } } }; mark("accept-encoding"); head_full |= up.head.put_raw_plain(&ACCEPT_ENCODING_IDENTITY_REC).is_err(); if let Some(credential) = member.credential.as_ref().filter(|_| up.outbound != p::OUTBOUND_NONE) { mark("authorization"); head_full |= up.head.put_pair(g::PAIR, "authorization", credential.0.as_bytes()).is_err(); } let carriers = &serving.snapshot.caller_carriers; for (i, (name, value)) in up_t.defaults().enumerate() { let present = if i < 64 { up.seen_defaults & (1u64 << i) != 0 } else { has_field(up.head.as_bytes(), name) }; if !present && !(up.outbound == p::OUTBOUND_NONE && is_withheld(name, carriers)) { head_full |= up.head.put_pair(g::PAIR, name, value).is_err(); } } let (send_body, body_len) = match up.body { InlineBody::Empty => (SendBody::Lent(&[]), 0), InlineBody::Unchanged => (SendBody::Lent(req_body), req_body.len()), InlineBody::Owned(v) => { let n = v.len(); (SendBody::Owned(v), n) } }; if body_len > 0 { head_full |= up.head.put_pod(g::H_BODY_LEN, &U64Rec { value: u64::try_from(body_len).unwrap_or(u64::MAX) }).is_err(); }; if head_full { return Err("the upstream head does not fit".into()); } Ok((up.head, send_body)) }
    fn dispatch_up_event((plane, session, buf, client, relay, answered): (&Plane, &mut SessionHandle, &mut HostOut, &mut ToClient<'_>, &mut Relay<'_>, &Cell<bool>), (need_settle, coalesced_end, deferred): (&mut bool, &mut bool, &mut Vec<UpEvent>), event: Event<'_>) { if *need_settle { match event { Event::Whole { end, head, body, .. } => { deferred.push(UpEvent::Head { end: false, head: SecureVec::from(head.rest()) }); if !body.is_empty() { deferred.push(UpEvent::Body { flags: 0, bytes: SecureVec::from(body) }); }; if end { deferred.push(UpEvent::End); } } Event::SlabWhole { end, slab, body, .. } => { deferred.push(UpEvent::Head { end: false, head: slab_head_owned(slab) }); if !body.is_empty() { deferred.push(UpEvent::Body { flags: 0, bytes: SecureVec::from(body) }); }; if end { deferred.push(UpEvent::End); } } other => { if let Some(owned) = to_owned_up_event(other) { deferred.push(owned); } } } return; }; if relay.error.is_some() || relay.retry { return; } match event { Event::SlabWhole { end, slab, body, .. } => { relay.on_whole_slab((plane, session, buf, client), slab, body, end); if !answered.get() && (client.has_response() || (relay.headed && !is_retryable_status(relay.status))) { answered.set(true); } *need_settle = needs_midstream_settle(client, relay); } Event::SlabHead { end, slab, .. } => { if end && plane.single_ask() { relay.on_head_end_slab(plane, session, buf, client, slab); *need_settle = needs_midstream_settle(client, relay); } else { relay.on(plane, session, buf, client, Event::SlabHead { stream: 0, end: false, slab }); if needs_midstream_settle(client, relay) { *need_settle = true; if end { deferred.push(UpEvent::End); } } else if end && relay.error.is_none() && !relay.retry { relay.on(plane, session, buf, client, Event::End(0)); *need_settle = needs_midstream_settle(client, relay); } }; if !answered.get() && (client.has_response() || (relay.headed && !is_retryable_status(relay.status))) { answered.set(true); } } Event::Whole { end, head, body, .. } => { relay.on_whole((plane, session, buf, client), head, body, end); if !answered.get() && (client.has_response() || (relay.headed && !is_retryable_status(relay.status))) { answered.set(true); } *need_settle = needs_midstream_settle(client, relay); } Event::Head { end, head, .. } => { if end && plane.single_ask() { relay.on_head_end(plane, session, buf, client, head); *need_settle = needs_midstream_settle(client, relay); } else { relay.on(plane, session, buf, client, Event::Head { stream: 0, end: false, head }); if needs_midstream_settle(client, relay) { *need_settle = true; if end { deferred.push(UpEvent::End); } } else if end && relay.error.is_none() && !relay.retry { relay.on(plane, session, buf, client, Event::End(0)); *need_settle = needs_midstream_settle(client, relay); } }; if !answered.get() && (client.has_response() || (relay.headed && !is_retryable_status(relay.status))) { answered.set(true); } } Event::Body { flags, bytes, .. } => { if flags == 0 && !bytes.is_empty() && !relay.ended && body_followed_by_end() { *coalesced_end = true; relay.ended = true; match relay.feed_with_body((plane, session, buf, client), p::P_BODY | p::P_END, bytes, bytes) { Ok(retry) => relay.retry |= retry, Err(why) => relay.error = Some(why), } } else { relay.on(plane, session, buf, client, Event::Body { stream: 0, flags, bytes }); } mark_answered(Some(answered), client); *need_settle = needs_midstream_settle(client, relay); } Event::Trailers { pairs, .. } => { relay.on(plane, session, buf, client, Event::Trailers { stream: 0, pairs }); mark_answered(Some(answered), client); *need_settle = needs_midstream_settle(client, relay); } Event::End(_) => { if !std::mem::take(coalesced_end) { relay.on(plane, session, buf, client, Event::End(0)); mark_answered(Some(answered), client); *need_settle = needs_midstream_settle(client, relay); } } Event::Reset(_, np) => { relay.on(plane, session, buf, client, Event::Reset(0, np)); mark_answered(Some(answered), client); *need_settle = needs_midstream_settle(client, relay); } Event::Opened(_) | Event::Upgrade(_) | Event::Leftover(_) | Event::Full(_) | Event::Writable(_) => {} } }
    fn spill_fast(head: &HeadBuf, path: Option<&str>, origin: bool, outbound: u32, body: SecureVec, declined: bool) -> Ups { let mut ex = UpEx { path: path.map(str::to_owned), origin, body, outbound, ..UpEx::default() }; for rec in Records::new(head.as_bytes()).flatten() { match rec.tag { g::H_METHOD => ex.method = rec.text().ok().map(str::to_owned), g::PAIR => { if let Ok((k, v)) = rec.pair() { ex.headers.push((k.to_owned(), v.into())); } } _ => {} } } Ups { out: vec![ex], declined, open: true, ..Ups::default() } }
    fn open_upstream_plan<'a>(serving: &Serving, member: &Member, req_body: &'a [u8], minted: &[(Box<str>, SecureVec)], session: &mut SessionHandle, buf: &mut HostOut, target: &Target<'_>, client: &mut ToClient<'_>) -> Result<UpstreamPlan<'a>, String> { let plane = &serving.plane; if member.command.is_some() && (plane.methods() & p::M_CHANNEL != 0) { let answer = Plane::channel(session, buf, target)?; let ups = requests(plane, Call::Channel, &answer, client)?; return Ok(if ups.declined { UpstreamPlan::Declined } else { UpstreamPlan::Slow(ups) }); } let (def_t, _) = serving.dial_transport(None, &member.scheme); if member.command.is_none() && !serving.has_send_hooks && minted.is_empty() && member.bearer_lease.is_none() && member_minter(serving, member).is_none() && !def_t.messages() { return plan_upstream(serving, member, req_body, session, buf, target, client); } let answer = Plane::upstream(session, buf, target)?; let ups = requests_with_body(plane, Call::Upstream, &answer, req_body, client)?; Ok(if ups.declined { UpstreamPlan::Declined } else { UpstreamPlan::Slow(ups) }) }
    /// Walks `Plane::upstream` directly into a pooled `HeadBuf` + borrowed body when exchange 0 is plain HTTP,
    /// avoiding intermediate `UpEx` / header `String`/`Vec<u8>` / body clones; spills to `Slow(Ups)` otherwise.
    fn plan_upstream<'a>(serving: &Serving, member: &Member, req_body: &'a [u8], session: &mut SessionHandle, buf: &mut HostOut, target: &Target<'_>, client: &mut ToClient<'_>) -> Result<UpstreamPlan<'a>, String> { let plane = &serving.plane; let answer = Plane::upstream_deferred(session, buf, target)?; let (up_t, _) = serving.dial_transport(None, &member.scheme); let mut head = HeadBuf::take(); let (mut head_full, mut seen_defaults, mut outbound) = (false, 0u64, 0u32); let (mut saw_method, mut saw_path, mut origin, mut declined) = (false, false, false, false); let (mut path_stack, mut path_len) = ([0u8; 192], 0usize); let (mut saw_body, mut body_matches_req, mut body_len, mut owned_body) = (false, false, 0usize, SecureVec::new()); let has_byok = client.byok.is_some(); let mut own_auth: Option<SecureVec> = None; let mut slow: Option<Ups> = None; let walked = walk_deferred(plane, Call::Upstream, answer, &mut |item| { if let Some(ups) = slow.as_mut() { if !ups.take_with_body(&item, req_body) { client.take(item); } ups.open = true; return; } match item { PlaneOut::UpMethod(m) if !saw_method => { saw_method = true; head_full |= head.put_text(g::H_METHOD, m).is_err(); } PlaneOut::UpPath(p) if !saw_path && p.len() <= path_stack.len() => { saw_path = true; path_stack[..p.len()].copy_from_slice(p.as_bytes()); path_len = p.len(); let joined = join_prefix(&member.prefix, p, origin); head_full |= head.put_text(g::H_PATH, &joined).is_err(); head_full |= head.put_text(g::H_AUTHORITY, &member.authority).is_err(); head_full |= head.put_text(g::H_SCHEME, &member.scheme).is_err(); } PlaneOut::UpOriginPath if !saw_path => origin = true, PlaneOut::Header(..) | PlaneOut::KnownHeader(..) => { use busbar_plugin_sdk::slab::known_header as kh; let replaced = (has_byok || member.credential.is_some()) && outbound != p::OUTBOUND_NONE; if let Some((_, _, value)) = item.header().filter(|&(id, ..)| replaced && id == kh::AUTHORIZATION) { own_auth = Some(SecureVec::from(value)); } else if let Some((id, name, value)) = item.header().filter(|&(id, ..)| !matches!(id, kh::ACCEPT_ENCODING | kh::CONTENT_LENGTH | kh::TRANSFER_ENCODING)) { for (i, (d, _)) in up_t.defaults().enumerate().take(64) { if d.eq_ignore_ascii_case(name) { seen_defaults |= 1u64 << i; } } head_full |= head.put_pair_known(g::PAIR, id, name, value, 0).is_err(); } } PlaneOut::UpBodyUnchanged => { (saw_body, body_matches_req, body_len) = (true, true, req_body.len()); } PlaneOut::UpBody(b) => { if !saw_body && b == req_body { (saw_body, body_matches_req, body_len) = (true, true, b.len()); } else { if body_matches_req { owned_body.extend_from_slice(req_body); body_matches_req = false; } saw_body = true; owned_body.extend_from_slice(b); body_len = owned_body.len(); } } PlaneOut::UpEnd | PlaneOut::UpScope(_) => {} PlaneOut::UpCarrier { carrier, outbound: ob }
    if plain(carrier) => outbound = ob, PlaneOut::Attempt { verdict, .. } => { declined |= verdict == p::ATT_DECLINE; client.take(item); } PlaneOut::UpMethod(_) | PlaneOut::UpPath(_) | PlaneOut::UpOriginPath | PlaneOut::UpNew { .. } | PlaneOut::UpCarrier { .. } | PlaneOut::UpProtocol(_) | PlaneOut::UpMsg { .. } | PlaneOut::UpOpen | PlaneOut::Fact(p::F_PROBE_OK, _) | PlaneOut::Channel { .. } | PlaneOut::ChReady { .. } | PlaneOut::ExMsg { .. } | PlaneOut::Signal { .. } | PlaneOut::Lookup { .. } | PlaneOut::Entitle { .. } | PlaneOut::WakeAt(_) | PlaneOut::Finish => { let raw_path = saw_path.then(|| std::str::from_utf8(&path_stack[..path_len]).unwrap_or("")); let body = if body_matches_req { SecureVec::from(req_body) } else { std::mem::take(&mut owned_body) }; let mut ups = spill_fast(&head, raw_path, origin, outbound, body, declined); if let Some(value) = own_auth.take() { ups.out[0].headers.push(("authorization".to_owned(), value)); }; if !ups.take_with_body(&item, req_body) { client.take(item); } ups.open = true; slow = Some(ups); } other => client.take(other), } }); client.finish_answer(walked.is_ok()); walked?; if let Some(why) = client.error.clone() { client.clear_writes(); return Err(why); }; if let Some(mut ups) = slow { ups.out.retain(|ex| ex.method.is_some() || ex.path.is_some()); return Ok(if ups.declined { UpstreamPlan::Declined } else { UpstreamPlan::Slow(ups) }); }; if declined { return Ok(UpstreamPlan::Declined); }; if !saw_method && !saw_path { return Ok(UpstreamPlan::Slow(Ups::default())); } let mut mark = |name: &str| { for (i, (d, _)) in up_t.defaults().enumerate().take(64) { if d.eq_ignore_ascii_case(name) { seen_defaults |= 1u64 << i; } } }; if let Some(value) = own_auth.filter(|_| outbound == p::OUTBOUND_NONE) { mark("authorization"); head_full |= head.put_pair(g::PAIR, "authorization", value.as_slice()).is_err(); }; if let Some(key) = client.byok.as_ref().filter(|_| outbound != p::OUTBOUND_NONE) { mark("authorization"); head_full |= head.put_pair(g::PAIR, "authorization", key.as_slice()).is_err(); } mark("accept-encoding"); head_full |= head.put_raw_plain(&ACCEPT_ENCODING_IDENTITY_REC).is_err(); if let Some(credential) = member.credential.as_ref().filter(|_| !has_byok && outbound != p::OUTBOUND_NONE) { mark("authorization"); head_full |= head.put_pair(g::PAIR, "authorization", credential.0.as_bytes()).is_err(); } let carriers = &serving.snapshot.caller_carriers; for (i, (name, value)) in up_t.defaults().enumerate() { let present = if i < 64 { seen_defaults & (1u64 << i) != 0 } else { has_field(head.as_bytes(), name) }; if !present && !(outbound == p::OUTBOUND_NONE && is_withheld(name, carriers)) { head_full |= head.put_pair(g::PAIR, name, value).is_err(); } }
    if body_len > 0 { head_full |= head.put_pod(g::H_BODY_LEN, &U64Rec { value: u64::try_from(body_len).unwrap_or(u64::MAX) }).is_err(); }; if head_full { return Err("the upstream head does not fit".into()); } let send_body = if body_len == 0 { SendBody::Lent(&[]) } else if body_matches_req { SendBody::Lent(req_body) } else { SendBody::Owned(owned_body) }; Ok(UpstreamPlan::Fast((head, send_body))) }
}

impl_one! {
    /// The upstream exchanges a plane's `upstream`, `channel` or `probe` answer states, routing non-upstream records (billing, audit, writes) through `client`.
    fn requests(plane: &Plane, call: Call, answer: &Answer<'_>, client: &mut ToClient<'_>) -> Result<Ups, String> { requests_with_body(plane, call, answer, &[], client) }
    fn requests_with_body(plane: &Plane, call: Call, answer: &Answer<'_>, req_body: &[u8], client: &mut ToClient<'_>) -> Result<Ups, String> { let mut ups = Ups { out: vec![UpEx::default()], open: true, ..Ups::default() }; let walked = walk(plane, call, answer, &mut |item| { if !ups.take_with_body(&item, req_body) { client.take(item); } ups.open = true; }); client.finish_answer(walked.is_ok()); walked?; if let Some(why) = client.error.clone() { client.clear_writes(); return Err(why); } ups.out.retain(|ex| ex.method.is_some() || ex.path.is_some()); Ok(ups) }
    /// Joins a member's URL path prefix with an exchange path (preserving origin-relative paths and
    /// avoiding a spurious trailing `/` when `prefix` is non-empty and `path` is `"/"` or starts with `"?"`).
    pub(crate) fn join_prefix<'a>(prefix: &'a str, path: &'a str, origin: bool) -> Cow<'a, str> { if origin || prefix.is_empty() { return Cow::Borrowed(path); }; if path == "/" { return Cow::Borrowed(prefix); }; if let Some(rest) = path.strip_prefix("/?") { return Cow::Owned(format!("{prefix}?{rest}")); } let left = prefix.trim_end_matches('/'); if !left.is_empty() && (path == left || path.strip_prefix(left).is_some_and(|r| r.starts_with('/') || r.starts_with('?'))) { return Cow::Borrowed(path); }; if path.starts_with('/') || path.starts_with('?') { Cow::Owned(format!("{left}{path}")) } else { Cow::Owned(format!("{left}/{path}")) } }
    fn append_pct_encoded(dst: &mut SecureVec, bytes: &[u8]) { const HEX: &[u8; 16] = b"0123456789ABCDEF"; for &b in bytes { if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') { dst.extend_from_slice(&[b]); } else { dst.extend_from_slice(&[b'%', HEX[(b >> 4) as usize], HEX[(b & 0x0f) as usize]]); } } }
    fn head_of<'t, D: Iterator<Item = (&'t str, &'t [u8])>>(defaults: impl Fn() -> D, carriers: &[String], member: &Member, ex: &UpEx, minted: &[(Box<str>, SecureVec)], query: &[(Box<str>, SecureVec)]) -> Result<HeadBuf, String> { let mut head = HeadBuf::take(); let mut full = false; let mut seen_defaults: u64 = 0; let mut mark_default = |name: &str| { for (i, (d, _)) in defaults().enumerate().take(64) { if d.eq_ignore_ascii_case(name) { seen_defaults |= 1u64 << i; } } }; if let Some(method) = &ex.method { full |= head.put_text(g::H_METHOD, method).is_err(); }; if let Some(path) = &ex.path { let joined = join_prefix(&member.prefix, path, ex.origin); if query.is_empty() { full |= head.put_text(g::H_PATH, &joined).is_err(); } else { let mut buf = SecureVec::new(); buf.extend_from_slice(joined.as_bytes()); let mut has_q = joined.contains('?'); for (k, v) in query { buf.extend_from_slice(if has_q { b"&" } else { b"?" }); has_q = true; append_pct_encoded(&mut buf, k.as_bytes()); buf.extend_from_slice(b"="); append_pct_encoded(&mut buf, v.as_slice()); } full |= head.put_text(g::H_PATH, std::str::from_utf8(buf.as_slice()).unwrap_or("")).is_err(); } full |= head.put_text(g::H_AUTHORITY, &member.authority).is_err(); full |= head.put_text(g::H_SCHEME, &member.scheme).is_err(); } let has_member_cred = member.credential.is_some() && minted.is_empty() && ex.outbound != p::OUTBOUND_NONE; let replaced = |name: &str| is_core_owned_header(name) || minted.iter().any(|(n, _)| n.eq_ignore_ascii_case(name)) || (has_member_cred && name.eq_ignore_ascii_case("authorization")); for (name, value) in ex.headers.iter().filter(|(name, _)| !replaced(name)) { mark_default(name); full |= head.put_pair(g::PAIR, name, value).is_err(); } for (name, value) in minted { mark_default(name); full |= head.put_pair(g::PAIR, name, value).is_err(); } mark_default("accept-encoding"); full |= head.put_raw_plain(&ACCEPT_ENCODING_IDENTITY_REC).is_err(); if let Some(credential) = member.credential.as_ref().filter(|_| minted.is_empty() && ex.outbound != p::OUTBOUND_NONE) { mark_default("authorization"); full |= head.put_pair(g::PAIR, "authorization", credential.0.as_bytes()).is_err(); } for (i, (name, value)) in defaults().enumerate() { let present = if i < 64 { seen_defaults & (1u64 << i) != 0 } else { has_field(head.as_bytes(), name) }; let bare = ex.outbound == p::OUTBOUND_NONE && is_withheld(name, carriers); if !present && !bare { full |= head.put_pair(g::PAIR, name, value).is_err(); } } if !ex.body.is_empty() && !ex.open_body { let value = u64::try_from(ex.body.len()).unwrap_or(u64::MAX); full |= head.put_pod(g::H_BODY_LEN, &U64Rec { value }).is_err(); }; if full { return Err("the upstream head does not fit".into()); } Ok(head) }
}

/// Outcome of a single active health or trust sighting probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProbeOutcome {
    Ok,
    Failed,
    Declined,
}

// Runs one active health probe on `member` (no client output).
pub(crate) async fn probe(serving: &Serving, member: &Member) -> Result<bool, String> {
    Ok(probe_sight(serving, member).await? == ProbeOutcome::Ok)
}

// Runs one active health or trust sighting probe on `member` (no client output).
pub(crate) async fn probe_sight(
    serving: &Serving,
    member: &Member,
) -> Result<ProbeOutcome, String> {
    // Driven as a request's answer is, so the waits of its client side (a WAKE_AT's flushes) complete.
    let mut sink = Discard;
    let cell = RefCell::new(crate::pipeline::Wrapped::new(&mut sink, None));
    let state = Cell::new(crate::pipeline::AsyncState::Idle);
    let said = Cell::new(None);
    {
        let out = crate::pipeline::DynOut::new(&cell, &state);
        let probing = Box::pin(probe_on(serving, member, out));
        let inner = pin!(async { said.set(Some(probing.await)) });
        crate::pipeline::drive_loop(&cell, &state, inner).await;
    }
    said.into_inner()
        .unwrap_or_else(|| Err("the probe did not end".to_owned()))
}

async fn probe_on(
    serving: &Serving,
    member: &Member,
    out: crate::pipeline::DynOut<'_>,
) -> Result<ProbeOutcome, String> {
    let started_ms = crate::trust::now_ms();
    let plane = &serving.plane;
    let minted = minted_lines(serving, member, None)
        .await
        .map_err(|code| format!("the member's credential was not minted (error_kind={code})"))?;
    let mut buf = Plane::buffer();
    // Trust-book counterparties are probed with TGT_SIGHT so Verify allows sighting fetches.
    let mut target = target_of(member);
    if serving.trust.holds(&member.name) {
        target.flags = p::TGT_SIGHT;
    }
    let (session, answer) = plane.probe(&mut buf, &target)?;
    let mut client = ToClient::new(out);
    let ups = requests(plane, Call::Probe, &answer, &mut client)?;
    let Some(mut session) = session else {
        return Ok(ProbeOutcome::Ok);
    };
    if ups.declined {
        return Ok(ProbeOutcome::Declined);
    }
    let mut read = false;
    let mut up_status = 0u32;
    let mut probe_ok = ups.probe_ok;
    let mut ch_ctx = ChanLoop::from_ups(ups);
    let mut steps = 0usize;
    while !ch_ctx.finished && !client.ended && !client.session_closed && steps < MAX_EXCHANGES {
        steps += 1;
        if !ch_ctx.pending_chans.is_empty() {
            let _ = drain_channels(
                (serving, member, &minted),
                (&mut session, &mut buf, &mut client),
                &mut ch_ctx,
                None,
            )
            .await;
            probe_ok = ch_ctx.probe_ok.take().or(probe_ok);
            continue;
        }
        if let Some(ex) = ch_ctx.extra.pop_front() {
            // A message transport takes no plain probe.
            let mut dialled = serving.dial_transport(ex.protocol.as_deref(), &member.scheme);
            if ex.protocol.is_none() && dialled.0.messages() {
                dialled = serving.transport_for(None);
            }
            let (up_transport, up_alpn) = dialled;
            let (lines, query) = probe_lines(serving, member, (&ex, up_transport), &minted).await?;
            if member
                .plaintext_refusal(
                    member.credential.is_some() || !lines.is_empty() || !query.is_empty(),
                )
                .is_some()
            {
                break;
            }
            let carriers = &serving.snapshot.caller_carriers;
            let Ok(head) = head_of(
                || up_transport.defaults(),
                carriers,
                member,
                &ex,
                &lines,
                &query,
            ) else {
                break;
            };
            let tls = member.tls.as_ref();
            let reach = member.egress_reach();
            let (host, port) = (member.host.as_str(), member.port);
            let dialed = Upstream::dial_judged(up_transport, host, port, tls, reach, up_alpn).await;
            if let Err(DialError::Untrusted(why)) = &dialed {
                note_untrusted(None, &member.name, why);
            }
            if let Ok(mut up) = dialed {
                if up.send(head.as_bytes(), &ex.body).await.is_ok() {
                    let mut relay = Relay::new(ex.id, None, (serving, &member.upstream));
                    loop {
                        let more = up
                            .read(&mut |event: Event<'_>| {
                                relay.on(plane, &mut session, &mut buf, &mut client, event);
                            })
                            .await;
                        if relay.error.is_some()
                            || relay.ended
                            || relay.retry
                            || client.session_closed
                            || !matches!(more, Ok(true))
                        {
                            if relay.ended && relay.error.is_none() {
                                read = true;
                            }
                            if relay.status != 0 {
                                up_status = relay.status;
                            }
                            break;
                        }
                    }
                    let ctx = (&mut session, &mut buf, member);
                    let _ = apply_ups(
                        serving,
                        ctx,
                        &mut client,
                        &mut relay.ups,
                        &mut ch_ctx,
                        true,
                        None,
                    )
                    .await;
                    probe_ok = relay.ups.probe_ok.or(probe_ok);
                }
            }
            continue;
        }
        let Some((att_idx, att)) = ch_ctx
            .attachments
            .iter_mut()
            .enumerate()
            .find(|(_, a)| !a.is_watch())
        else {
            break;
        };
        let att_ex = att.exchange();
        let msg_opt = tokio::time::timeout(Duration::from_secs(10), att.recv())
            .await
            .ok()
            .flatten();
        let mut relay = Relay::new(att_ex, None, (serving, &member.upstream));
        match msg_opt {
            Some(ChannelMsg::Message { bytes, .. }) => {
                read = true;
                if up_status == 0 {
                    up_status = 200;
                }
                let f = (p::FROM_UPSTREAM, p::P_TEXT | p::P_FIN);
                if relay
                    .feed_from(plane, &mut session, &mut buf, &mut client, f, &bytes)
                    .is_err()
                {
                    break;
                }
            }
            Some(ChannelMsg::Died(why)) => {
                ch_ctx.attachments.remove(att_idx);
                let _ = relay.fail(plane, &mut session, &mut buf, &mut client, &why);
                probe_ok = relay.ups.probe_ok.or(probe_ok);
                break;
            }
            None => {
                ch_ctx.attachments.remove(att_idx);
                break;
            }
        }
        let ctx = (&mut session, &mut buf, member);
        let ups = &mut relay.ups;
        let done = apply_ups(serving, ctx, &mut client, ups, &mut ch_ctx, true, None).await;
        probe_ok = relay.ups.probe_ok.or(probe_ok);
        if done.is_err() {
            break;
        }
    }
    drop(ch_ctx);
    if client.session_closed {
        session.retire();
        serving.trust.flush().await;
        let ok = probe_ok.unwrap_or(read && up_status > 0 && up_status < 500);
        return Ok(if ok {
            ProbeOutcome::Ok
        } else {
            ProbeOutcome::Failed
        });
    }
    let answer = Plane::end(session, &mut buf)?;
    let mut asked = crate::trust::Asked::default();
    walk(plane, Call::End, &answer, &mut |item| {
        if let PlaneOut::Fact(p::F_PROBE_OK, FactRef::U(v)) = item {
            probe_ok = Some(v != 0);
        } else {
            let _ = asked.take(item);
        }
    })?;
    // A probe that outlived its generation's approvals saw the upstream those named: it judges nothing.
    let mut parties = serving.snapshot.parties.iter();
    if parties.any(|(name, at)| *name == member.name && !serving.trust.declares(name, at)) {
        return Ok(ProbeOutcome::Declined);
    }
    asked.ended_for(
        &serving.trust,
        (&member.upstream, &member.name),
        read,
        Some(started_ms),
    )?;
    serving.trust.flush().await;
    let ok = probe_ok.unwrap_or(read && up_status > 0 && up_status < 500);
    Ok(if ok {
        ProbeOutcome::Ok
    } else {
        ProbeOutcome::Failed
    })
}

impl_one! {
    /// The credential lines a probe or sighting exchange carries, as a request's would: the member's minted ones, its request
    /// signature and its leased bearer; none on an exchange the plane states uncredentialed.
    async fn probe_lines( serving: &impl Mints, member: &Member, (ex, dialled): (&UpEx, &busbar_host::kinds::Transport), minted: &[(Box<str>, SecureVec)], ) -> Result<(Vec<(Box<str>, SecureVec)>, Vec<(Box<str>, SecureVec)>), String> { if ex.outbound == p::OUTBOUND_NONE { return Ok((Vec::new(), Vec::new())); } let mut lines = minted.to_vec(); let (signature, query, _, _) = signed(serving, member, (ex, dialled)).await.map_err(|code| format!("the member's probe was not signed (error_kind={code})"))?; lines.extend(signature); if let Some(lease) = &member.bearer_lease { match lease.resolve_async(&member.name).await { crate::snapshot::Lease::Value(val) => lines.push(( Box::<str>::from("authorization"), SecureVec::from(val.0.as_bytes()), )), crate::snapshot::Lease::Revoked => { return Err("the member's leased credential is unavailable".to_owned()); } } } Ok((lines, query)) }
}

/// A probe's client: nothing a plane renders for it goes anywhere.
struct Discard;

impl Respond for Discard {
    impl_one! {
        fn emit(&mut self, _pieces: u32, _arg: u32, _parts: &[&[u8]]) -> Result<(), String> { Ok(()) }
        async fn flush(&mut self) -> Result<(), String> { Ok(()) }
        fn cut(&mut self) {}
        fn has_pending(&self) -> bool { false }
        fn close(&mut self, _reason: u32) {}
    }
}

#[cfg(test)]
impl_one! {
    impl crate::pipeline::SyncRespond for Discard { fn emit(&self, _pieces: u32, _arg: u32, _parts: &[&[u8]]) -> Result<(), String> { Ok(()) } fn cut(&self) {} fn waited(&self, _upstream: Duration) {} fn upgrade(&self) -> bool { false } fn has_pending(&self) -> bool { false } fn close(&self, _reason: u32) {} }
}

/// What one upstream exchange's answer did so far.
struct Relay<'a> {
    /// The exchange it reads (0, or one the plane's UP_NEW opened).
    exchange: u32,
    /// The exchanges the plane's answers to its pieces opened, dialled after it.
    ups: Ups,
    /// The trust intents of those answers, and the serving that answers them.
    asked: crate::trust::Asked,
    serving: &'a Serving,
    /// The configured upstream the exchange was dialled to: the one party its sightings may name.
    upstream: &'a str,
    headed: bool,
    /// `true` once an upstream response head was fed to the plane (not short-circuited as a 3xx redirect).
    fed_head: bool,
    ended: bool,
    reset: bool,
    not_processed: bool,
    retry: bool,
    retry_after_s: Option<u64>,
    raw_retry_after: Option<Vec<u8>>,
    unpenalized: bool,
    penalize_override: bool,
    rate_limited: bool,
    /// `true` when the plane classified a status-verified pre-execution refusal (safe to fail over).
    safe_failover: bool,
    /// `true` when any `ATTEMPT` verdict/class was not a status-verified pre-execution refusal.
    unsafe_attempt: bool,
    /// The attempt failed with `FC_AUTH` or `FC_CHALLENGE`: the member's challenge (`F_MEMBER_REFUSAL`, empty if none)
    /// and the actual upstream HTTP status code (`401`, `402`, `403`, `407`, etc.).
    challenge: Option<(String, u16)>,
    /// Set on try 0 when the member's minter declares `STYLE_OUTBOUND_CHALLENGE` to intercept declared upstream challenges.
    intercept_challenge: Option<Arc<busbar_host::mint::Minter>>,
    /// Captured upstream challenge `(status, challenge_headers)` for a single `STYLE_OUTBOUND_CHALLENGE` retry.
    outbound_challenge: Option<OutboundChallenge>,
    /// Capacity needs raised by the plane during this attempt (`W_NEEDS`).
    needs: Vec<(String, u64)>,
    /// The status the upstream answered.
    status: u32,
    error: Option<String>,
    /// When the dial began, until the upstream's head arrives: the round trip `Server-Timing` leaves out.
    since: Option<Instant>,
    /// Live upstream outputs from mid-session `piece` calls on exchange 0, in exact order.
    up_chunks: Vec<(Option<u32>, SecureVec)>,
    up_end: bool,
    up_cut: bool,
}

impl<'a> Relay<'a> {
    impl_one! {
        fn new(exchange: u32, since: Option<Instant>, (serving, upstream): (&'a Serving, &'a str)) -> Self { Self { exchange, ups: Ups::default(), asked: crate::trust::Asked::default(), serving, upstream, headed: false, fed_head: false, ended: false, reset: false, not_processed: false, retry: false, retry_after_s: None, raw_retry_after: None, unpenalized: false, penalize_override: false, rate_limited: false, safe_failover: false, unsafe_attempt: false, challenge: None, intercept_challenge: None, outbound_challenge: None, needs: Vec::new(), status: 0, error: None, since, up_chunks: Vec::new(), up_end: false, up_cut: false } }
        fn maybe_intercept_challenge(&mut self, head_bytes: &[u8]) -> bool { let Some(minter) = self.intercept_challenge.as_ref() else { return false }; let Some(st) = u16::try_from(self.status).ok().filter(|&s| minter.handles_outbound_challenge(s)) else { return false }; self.outbound_challenge = Some((st, extract_challenge_headers(head_bytes))); (self.retry, self.unpenalized) = (true, true); true }
        fn check_status_retry(&mut self, status: u32, client: &mut ToClient<'_>) -> bool { self.headed = true; if let Some(since) = self.since.take() { client.out.waited(cached_mono().saturating_duration_since(since)); } self.status = status; if (300..400).contains(&self.status) { self.retry = true; return true; } (self.fed_head, client.member_answered) = (true, true); false }
        fn check_head_retry(&mut self, head: Records<'_>, client: &mut ToClient<'_>) -> bool { let status = head.flatten().find(|rec| rec.tag == g::H_STATUS).and_then(|rec| rec.pod::<U32Rec>().ok()).map_or(0, |status| status.value); self.check_status_retry(status, client) }
        /// Single-ask coalesced upstream response directly from validated `AnswerSlab` (zero intermediate record round-trip).
        fn on_whole_slab(&mut self, ctx: (&Plane, &mut SessionHandle, &mut HostOut, &mut ToClient<'_>), slab: busbar_plugin_sdk::slab::ValidatedSlab<'_>, body: &[u8], end: bool) { if self.error.is_some() || self.retry || self.ended { return; } self.ended = end; if self.check_status_retry(u32::from(slab.header().status), ctx.3) { return; } let Some(framed) = BodyBuf::framed_slab(slab, self.status, body) else { self.error = Some("upstream head exceeds 4 GiB".into()); return; }; if self.maybe_intercept_challenge(&framed.buf[4..framed.start]) { return; } self.raw_retry_after = if self.status >= 400 { extract_retry_after(&framed.buf[4..framed.start]) } else { None }; let flags = p::P_HEAD | p::P_BODY | if end { p::P_END } else { 0 }; match self.feed_lent(ctx, (p::FROM_UPSTREAM, flags), Lent::Framed(framed)) { Ok(retry) => self.retry |= retry, Err(why) => self.error = Some(why), } }
        /// Single-ask coalesced empty-body response directly from validated `AnswerSlab`.
        fn on_head_end_slab(&mut self, plane: &Plane, session: &mut SessionHandle, buf: &mut HostOut, client: &mut ToClient<'_>, slab: busbar_plugin_sdk::slab::ValidatedSlab<'_>) { if self.error.is_some() || self.retry || self.ended { return; } self.ended = true; if self.check_status_retry(u32::from(slab.header().status), client) { return; } let need = slab_upstream_head_bound(slab); let mut stack = [0u8; 1024]; let mut spill = Vec::new(); let dst = if need <= stack.len() { &mut stack[..need] } else { spill.resize(need, 0); spill.as_mut_slice() }; let len = encode_upstream_slab_head(slab, self.status, dst); if self.maybe_intercept_challenge(&dst[..len]) { wipe_bytes(&mut dst[..len]); return; } self.raw_retry_after = if self.status >= 400 { extract_retry_after(&dst[..len]) } else { None }; match self.feed_with_body((plane, session, buf, client), p::P_HEAD | p::P_END, &dst[..len], &[]) { Ok(retry) => self.retry |= retry, Err(why) => self.error = Some(why), } wipe_bytes(&mut dst[..len]); }
        /// Feeds a validated `AnswerSlab` response head (and optional `P_END`) to the plane without intermediate record encoding.
        fn on_slab_head(&mut self, (plane, session, buf, client): (&Plane, &mut SessionHandle, &mut HostOut, &mut ToClient<'_>), slab: busbar_plugin_sdk::slab::ValidatedSlab<'_>, end: bool) -> Result<bool, String> { if self.check_status_retry(u32::from(slab.header().status), client) { return Ok(false); } let need = slab_upstream_head_bound(slab); let mut stack = [0u8; 1024]; let mut spill = Vec::new(); let dst = if need <= stack.len() { &mut stack[..need] } else { spill.resize(need, 0); spill.as_mut_slice() }; let len = encode_upstream_slab_head(slab, self.status, dst); if self.maybe_intercept_challenge(&dst[..len]) { wipe_bytes(&mut dst[..len]); return Ok(true); } self.raw_retry_after = (self.status >= 400).then(|| extract_retry_after(&dst[..len])).flatten(); let fed = self.feed(plane, session, buf, client, p::P_HEAD, &dst[..len]); wipe_bytes(&mut dst[..len]); if end { self.ended = true; fed.and_then(|retry| if retry { Ok(true) } else { self.feed(plane, session, buf, client, p::P_END, &[]) }) } else { fed } }
        /// Single-ask coalesced upstream response: feeds `[head_len: u32 LE][head_records][body]` in ONE `piece(FROM_UPSTREAM, P_HEAD | P_BODY | [P_END])` FFI call.
        fn on_whole(&mut self, ctx: (&Plane, &mut SessionHandle, &mut HostOut, &mut ToClient<'_>), head: Records<'_>, body: &[u8], end: bool) { if self.error.is_some() || self.retry || self.ended { return; } self.ended = end; if self.check_head_retry(head, ctx.3) { return; } let Some(framed) = BodyBuf::framed(head, self.status, body) else { self.error = Some("upstream head exceeds 4 GiB".into()); return; }; if self.maybe_intercept_challenge(&framed.buf[4..framed.start]) { return; } self.raw_retry_after = if self.status >= 400 { extract_retry_after(&framed.buf[4..framed.start]) } else { None }; let flags = p::P_HEAD | p::P_BODY | if end { p::P_END } else { 0 }; match self.feed_lent(ctx, (p::FROM_UPSTREAM, flags), Lent::Framed(framed)) { Ok(retry) => self.retry |= retry, Err(why) => self.error = Some(why), } }
        /// Whether nothing more is wanted of the answer: it ended, or its attempt is over. The connection itself says if it was read whole.
        fn done(&self) -> bool { (self.ended || self.retry) && !self.reset }
        /// Single-ask coalesced empty-body response: feeds `P_HEAD | P_END` in ONE FFI call.
        fn on_head_end(&mut self, plane: &Plane, session: &mut SessionHandle, buf: &mut HostOut, client: &mut ToClient<'_>, head: Records<'_>) { if self.error.is_some() || self.retry || self.ended { return; } self.ended = true; if self.check_head_retry(head, client) { return; } let need = head.rest().len().saturating_add(32); let mut stack = [0u8; 1024]; let mut spill = Vec::new(); let dst = if need <= stack.len() { &mut stack[..need] } else { spill.resize(need, 0); spill.as_mut_slice() }; let len = encode_upstream_head(head, self.status, dst); if self.maybe_intercept_challenge(&dst[..len]) { wipe_bytes(&mut dst[..len]); return; } self.raw_retry_after = if self.status >= 400 { extract_retry_after(&dst[..len]) } else { None }; match self.feed_with_body((plane, session, buf, client), p::P_HEAD | p::P_END, &dst[..len], &[]) { Ok(retry) => self.retry |= retry, Err(why) => self.error = Some(why), } wipe_bytes(&mut dst[..len]); }
    }

    /// One event of the upstream's client session, fed to the plane as its FROM_UPSTREAM piece.
    fn on(
        &mut self,
        plane: &Plane,
        session: &mut SessionHandle,
        buf: &mut HostOut,
        client: &mut ToClient<'_>,
        event: Event<'_>,
    ) {
        if self.error.is_some() || self.retry || self.ended {
            return;
        }
        let fed = match event {
            Event::SlabWhole {
                end, slab, body, ..
            } => {
                self.on_whole_slab((plane, session, buf, client), slab, body, end);
                return;
            }
            Event::SlabHead { end, slab, .. } => {
                self.on_slab_head((plane, session, buf, client), slab, end)
            }
            Event::Whole {
                end, head, body, ..
            } => {
                self.on_whole((plane, session, buf, client), head, body, end);
                return;
            }
            Event::Head { end, head, .. } => {
                if self.check_head_retry(head, client) {
                    return;
                }
                let need = head.rest().len().saturating_add(32);
                let mut stack = [0u8; 1024];
                let mut spill = Vec::new();
                let dst = if need <= stack.len() {
                    &mut stack[..need]
                } else {
                    spill.resize(need, 0);
                    spill.as_mut_slice()
                };
                let len = encode_upstream_head(head, self.status, dst);
                if self.maybe_intercept_challenge(&dst[..len]) {
                    wipe_bytes(&mut dst[..len]);
                    return;
                }
                self.raw_retry_after = (self.status >= 400)
                    .then(|| extract_retry_after(&dst[..len]))
                    .flatten();
                let fed = self.feed(plane, session, buf, client, p::P_HEAD, &dst[..len]);
                wipe_bytes(&mut dst[..len]);
                if end {
                    self.ended = true;
                    fed.and_then(|retry| {
                        if retry {
                            Ok(true)
                        } else {
                            self.feed(plane, session, buf, client, p::P_END, &[])
                        }
                    })
                } else {
                    fed
                }
            }
            Event::Body { flags, bytes, .. } if flags != 0 => {
                self.feed(plane, session, buf, client, msg_to_piece(flags), bytes)
            }
            Event::Body { bytes, .. } if !bytes.is_empty() => {
                self.feed_with_body((plane, session, buf, client), p::P_BODY, bytes, bytes)
            }
            Event::Trailers { pairs, .. } => {
                self.feed(plane, session, buf, client, p::P_TRAILERS, pairs.rest())
            }
            Event::End(_) => {
                self.ended = true;
                self.feed(plane, session, buf, client, p::P_END, &[])
            }
            Event::Reset(_, not_processed) => {
                self.reset = true;
                self.not_processed = not_processed && !self.headed;
                if self.headed {
                    client.void_end(self, true);
                    self.ended = true;
                    self.fail(plane, session, buf, client, "the upstream reset the stream")
                        .map(|()| false)
                } else {
                    Ok(false)
                }
            }
            Event::Body { .. }
            | Event::Opened(_)
            | Event::Upgrade(_)
            | Event::Leftover(_)
            | Event::Full(_)
            | Event::Writable(_) => Ok(false),
        };
        match fed {
            Ok(retry) => self.retry |= retry,
            Err(why) => self.error = Some(why),
        }
    }

    impl_one! {
        /// `piece(FROM_UPSTREAM, exchange, flags, bytes)`: the exchanges its answer opens are kept, its client records
        /// go out. True when the plane classed the attempt a failure (ATTEMPT RETRY or HARD): core decides.
        fn feed(&mut self, plane: &Plane, session: &mut SessionHandle, buf: &mut HostOut, client: &mut ToClient<'_>, flags: u32, bytes: &[u8]) -> Result<bool, String> { self.feed_lent((plane, session, buf, client), (p::FROM_UPSTREAM, flags), Lent::Plain(bytes, &[])) }
        fn feed_with_body(&mut self, ctx: (&Plane, &mut SessionHandle, &mut HostOut, &mut ToClient<'_>), flags: u32, bytes: &[u8], raw_body: &[u8]) -> Result<bool, String> { self.feed_lent(ctx, (p::FROM_UPSTREAM, flags), Lent::Plain(bytes, raw_body)) }
        /// `piece(from, exchange, flags, bytes)` with follow-up `FROM_CORE` intent resolution.
        fn feed_from(&mut self, plane: &Plane, session: &mut SessionHandle, buf: &mut HostOut, client: &mut ToClient<'_>, first: (u32, u32), bytes: &[u8]) -> Result<bool, String> { self.feed_lent((plane, session, buf, client), first, Lent::Plain(bytes, &[])) }
        /// With no exchange open, an item only the client side takes goes there at once: none of the takers before it would.
        fn feed_lent(&mut self, (plane, session, buf, client): (&Plane, &mut SessionHandle, &mut HostOut, &mut ToClient<'_>), first: (u32, u32), mut lent: Lent<'_>) -> Result<bool, String> { if client.session_closed { return Ok(false); } let (mut from, mut flags) = first; let mut owed: Option<SecureVec> = None; let mut ex = if from == p::FROM_CORE && flags != p::P_CHANNEL { 0 } else { self.exchange }; let (mut retry, mut unpenalized, mut penalize_override, mut rate_limited, mut safe_failover, mut unsafe_attempt) = (false, false, false, false, false, false); let mut attempt_retry_after = None; let (mut auth, mut challenge) = (false, None); let (mut raised, mut issues, mut pushes, mut works) = (Vec::new(), Vec::<IssueAsk>::new(), Vec::<PushAsk>::new(), Vec::<WorkAsk>::new()); let (status, byok) = (self.status, client.byok.is_some()); for _ in 0..ASK_ROUNDS { let bytes = owed.as_deref().unwrap_or_else(|| lent.bytes()); let answer = Plane::piece_on_deferred(session, buf, from, ex, flags, bytes)?; /* An exchange one answer opened takes no record of the next. */ self.ups.open = false; let (ups, asked) = (&mut self.ups, &mut self.asked); let (up_chunks, up_end, up_cut) = (&mut self.up_chunks, &mut self.up_end, &mut self.up_cut); let walked = walk_piece_deferred(plane, from, flags, answer, &mut |item| { if !ups.open { match item { PlaneOut::Respond { .. } | PlaneOut::Header(..) | PlaneOut::KnownHeader(..) | PlaneOut::Ledger { .. } | PlaneOut::End => return client.take(item), PlaneOut::BodyUnchanged => return lent.unchanged(client), PlaneOut::FinishClosed => { client.session_closed = true; return; } _ => {} } }; if ups.take(&item) || take_push(&item, &mut pushes) || take_common_ask(&item, &mut raised, &mut issues, &mut works) { return; } match item { PlaneOut::BodyUnchanged => lent.unchanged(client), PlaneOut::FinishClosed => client.session_closed = true, PlaneOut::UpBody(b) => up_chunks.push((None, SecureVec::from(b))), PlaneOut::UpMsg { flags, bytes } => up_chunks.push((Some(flags), SecureVec::from(bytes))), PlaneOut::UpEnd => *up_end = true, PlaneOut::UpCut => *up_cut = true, PlaneOut::Attempt { verdict, class, retry_after_s, .. }
    if verdict == p::ATT_RETRY || verdict == p::ATT_HARD => { retry = true; if retry_after_s > 0 { attempt_retry_after = Some(retry_after_s); } auth |= class == p::FC_AUTH || class == p::FC_CHALLENGE; rate_limited |= class == p::FC_RATE_LIMIT; let client_4xx = (400..500).contains(&status) && status != 408; let safe_class = match class { p::FC_AUTH => matches!(status, 400 | 401 | 403) && !byok, p::FC_CHALLENGE => (400..500).contains(&status) || status == 503, p::FC_BILLING | p::FC_MEMBER_DOWN => matches!(status, 400 | 402 | 403 | 429), p::FC_RATE_LIMIT | p::FC_CONTEXT_LENGTH | p::FC_RETRY_ELSEWHERE => client_4xx, p::FC_OVERLOADED | p::FC_SERVER => matches!(status, 503 | 529), _ => false }; if safe_class { safe_failover = true; } else { unsafe_attempt = true; }; if class == p::FC_CHALLENGE || (client_4xx && matches!(class, p::FC_CONTEXT_LENGTH | p::FC_RETRY_ELSEWHERE)) { unpenalized = true; } else if matches!(class, p::FC_RATE_LIMIT | p::FC_OVERLOADED | p::FC_SERVER) { penalize_override = true; } } PlaneOut::Attempt { verdict: p::ATT_RELAY, class, retry_after_s, .. } => { unsafe_attempt = true; rate_limited |= class == p::FC_RATE_LIMIT; let client_4xx = (400..500).contains(&status) && status != 408; if class == p::FC_CLIENT || class == p::FC_CHALLENGE || (client_4xx && matches!(class, p::FC_CONTEXT_LENGTH | p::FC_RETRY_ELSEWHERE)) { unpenalized = true; } else { if matches!(class, p::FC_RATE_LIMIT | p::FC_OVERLOADED | p::FC_SERVER) { penalize_override = true; }; if retry_after_s > 0 { attempt_retry_after = Some(retry_after_s); } } } PlaneOut::Attempt { .. } => { unsafe_attempt = true; } PlaneOut::Fact(p::F_MEMBER_REFUSAL, FactRef::Text(text)) => challenge = Some(text.to_owned()), PlaneOut::Fact(key, FactRef::Text(val)) => { if client.record_labels { record_label_fact(plane, &mut client.unit, key, val); } } PlaneOut::Fact(key, FactRef::U(n)) => { client.note_ask(key, n); if client.record_labels { record_label_u(plane, &mut client.unit, key, n); } } other => { if let Some(other) = asked.take(other) { client.take(other); } } } }); client.finish_answer(walked.is_ok()); walked?; if client.session_closed { session.mark_retired(); }; if let Some(why) = client.error.clone() { client.clear_writes(); return Err(why); }; if client.session_closed { break; }; ex = 0; if let Some(worked) = answer_works(self.serving, client, &mut works)? { (from, flags, owed) = (p::FROM_CORE, p::P_WORK, Some(worked.into())); continue; }; if let Some(issued) = issue_tickets(client, &mut issues)? { (from, flags, owed) = (p::FROM_CORE, p::P_ISSUED, Some(issued)); continue; }; if let Some(pushed) = answer_pushes(client, &mut pushes)? { (from, flags, owed) = (p::FROM_CORE, p::P_PUSH, Some(pushed.into())); continue; }; if !self.asked.pending() { break; } match self.asked.answer_for(self.serving.trust.as_ref(), Some((self.upstream, self.serving.snapshot.members.iter().find(|m| m.upstream == self.upstream).map_or(self.upstream, |m| m.name.as_str()))), None)? { Some(answers) => (from, flags, owed) = (p::FROM_CORE, p::P_TRUST, Some(answers.into())), None => break } } self.unpenalized |= unpenalized; self.penalize_override |= penalize_override; self.rate_limited |= rate_limited; self.safe_failover |= safe_failover; self.unsafe_attempt |= unsafe_attempt; if attempt_retry_after.is_some() { self.retry_after_s = attempt_retry_after; }; if auth && ((400..500).contains(&self.status) || self.status == 503) { self.challenge = Some((challenge.unwrap_or_default(), u16::try_from(self.status).unwrap_or(401))); } self.needs.extend(raised); Ok(retry) }
        /// The upstream closed in order: the plane's `P_END`, its verdict kept.
        fn end(&mut self, plane: &Plane, session: &mut SessionHandle, buf: &mut HostOut, client: &mut ToClient<'_>) { self.ended = true; match self.feed(plane, session, buf, client, p::P_END, &[]) { Ok(retry) => self.retry |= retry, Err(why) => self.error = Some(why) } }
        fn fail(&mut self, plane: &Plane, session: &mut SessionHandle, buf: &mut HostOut, client: &mut ToClient<'_>, text: &str) -> Result<(), String> { let refusal = refusal_of((502, refused::R_NO_ROUTE, text, None))?; let retry = self.feed(plane, session, buf, client, p::P_ERROR, refusal.as_bytes())?; self.retry |= retry; Ok(()) }
        fn fail_connect(&mut self, plane: &Plane, session: &mut SessionHandle, buf: &mut HostOut, client: &mut ToClient<'_>, url: Option<&str>) -> Result<(), String> { let refusal = refusal_of((403, refused::R_CONNECT_REQUIRED, CONNECT_REQUIRED, url))?; self.feed(plane, session, buf, client, p::P_ERROR, refusal.as_bytes()).map(|_| ()) }
    }
}

impl_one! {
    /// Core's REFUSAL, with the `RF_CONNECT_URL` minted for the caller when there is one that fits.
    fn refusal_of((status, code, text, url): (u16, u32, &str, Option<&str>)) -> Result<Reply, String> { let mut refusal = Reply::new(); encode_refusal(&mut refusal, status, code, text).map_err(|_| "the refusal does not fit".to_owned())?; if let Some(url) = url.filter(|u| !u.is_empty() && u.len() <= crate::connections::CONNECT_URL_MAX) { refusal.put_text(p::tag::RF_CONNECT_URL, url).map_err(|_| "the connect URL does not fit".to_owned())?; } Ok(refusal) }
    /// Neutral HTTP 403 JSON refusal body for `R_CONNECT_REQUIRED`, including `connect_url` when present.
    pub(crate) fn connect_required_body(url: Option<&str>) -> String { match url.filter(|u| !u.is_empty() && u.len() <= crate::connections::CONNECT_URL_MAX) { Some(url) => format!(r#"{{"error":{{"code":"connect_required","message":{},"connect_url":{}}}}}"#, busbar_host::errors::quote(CONNECT_REQUIRED), busbar_host::errors::quote(url)), None => format!(r#"{{"error":{{"code":"connect_required","message":{}}}}}"#, busbar_host::errors::quote(CONNECT_REQUIRED)) } }
    fn emit_neutral_connect_required(client: &mut ToClient<'_>, url: Option<&str>) { if !client.has_response() && !client.began && client.error.is_none() { let body = connect_required_body(url); answer_core(&mut client.out, 403, &body, &[]); client.unit.status = 403; client.unit.body_bytes = body.len() as u64; client.unit.end = End::Refused("connect_required"); (client.began, client.ended) = (true, true); } }
    /// The walk is over with no member served: `piece(FROM_CORE, 0, P_EXHAUSTED, REFUSAL)`, which the plane renders
    /// in the caller's own protocol (or core's neutral 403 JSON with `connect_url` for `R_CONNECT_REQUIRED`).
    fn exhausted((plane, session, buf, client): (&Plane, &mut SessionHandle, &mut HostOut, &mut ToClient<'_>), refusal: (u16, u32, &str, Option<&str>)) -> Result<(), String> { if client.session_closed { return Ok(()); } let (code, url) = (refusal.1, refusal.3); let refusal = refusal_of(refusal)?; let answer = Plane::piece_deferred(session, buf, p::FROM_CORE, p::P_EXHAUSTED, refusal.as_bytes())?; let r = walk_deferred(plane, Call::Piece(p::FROM_CORE), answer, &mut |item| { client.take(item); }); client.finish_answer(r.is_ok()); if r.is_ok() && client.session_closed { session.mark_retired(); }
        if r.is_ok() && code == refused::R_CONNECT_REQUIRED { emit_neutral_connect_required(client, url); } r }
    fn is_static_hop(name: &str) -> bool { match name.len() { 2 => name.eq_ignore_ascii_case("te"), 7 => name.eq_ignore_ascii_case("trailer") || name.eq_ignore_ascii_case("upgrade"), 10 => name.eq_ignore_ascii_case("connection") || name.eq_ignore_ascii_case("keep-alive"), 16 => name.eq_ignore_ascii_case("proxy-connection"), 17 => name.eq_ignore_ascii_case("transfer-encoding"), 18 => name.eq_ignore_ascii_case("proxy-authenticate"), 19 => name.eq_ignore_ascii_case("proxy-authorization"), _ => false } }
    fn is_public_header(name: &str) -> bool { busbar_plugin_sdk::slab::is_public_header(name) }
    fn format_request_id(id: u64) -> [u8; 18] { const HEX: &[u8; 16] = b"0123456789abcdef"; let mut rid = [0u8; 18]; rid[0] = b'r'; rid[1] = b'_'; for i in 0..16 { rid[2 + i] = HEX[((id >> ((15 - i) * 4)) & 0xf) as usize]; } rid }
    fn slab_upstream_head_bound(slab: busbar_plugin_sdk::slab::ValidatedSlab<'_>) -> usize { 32usize.saturating_add(slab.pairs_bound()) }
    fn encode_upstream_slab_head(slab: busbar_plugin_sdk::slab::ValidatedSlab<'_>, status: u32, dst: &mut [u8]) -> usize { use busbar_plugin_sdk::slab::{known_header as kh, pair_flags}; let (mut conns, mut nconn, mut extra, mut custom_conn) = ([&[][..]; 4], 0usize, Vec::<&[u8]>::new(), false); let mut piece = Fixed::new(dst); let _ = piece.put_pod(g::H_STATUS, &U32Rec { value: status, _r: 0 }); for (name, value, slot) in slab.pairs() { let id = slot.known_id; if id == kh::CONNECTION || (id == kh::NONE && name.eq_ignore_ascii_case("connection")) { let t = value.trim_ascii(); if !t.is_empty() && !t.eq_ignore_ascii_case(b"keep-alive") { custom_conn = true; }; if nconn < conns.len() { conns[nconn] = value; nconn += 1; } else { extra.push(value); } continue; }; let hop = if id != kh::NONE { id == kh::TRANSFER_ENCODING } else { is_static_hop(name) }; if !name.is_empty() && !hop { let public = slot.flags & pair_flags::PUBLIC != 0 || if id != kh::NONE { kh::is_public(id) } else { is_public_header(name) }; let _ = if public { piece.put_pair_plain(g::PAIR, name, value) } else { piece.put_pair(g::PAIR, name, value) }; } }; let first = piece.len(); if !custom_conn { return first; } wipe_bytes(&mut dst[..first]); let mut piece = Fixed::new(dst); let _ = piece.put_pod(g::H_STATUS, &U32Rec { value: status, _r: 0 }); for (name, value, slot) in slab.pairs() { let id = slot.known_id; let hop = if id != kh::NONE { matches!(id, kh::CONNECTION | kh::TRANSFER_ENCODING) } else { is_static_hop(name) }; let nominated = conns[..nconn].iter().chain(&extra).any(|c| c.split(|b| *b == b',').any(|named| named.trim_ascii().eq_ignore_ascii_case(name.as_bytes()))); if !name.is_empty() && !hop && !nominated { let public = slot.flags & pair_flags::PUBLIC != 0 || if id != kh::NONE { kh::is_public(id) } else { is_public_header(name) }; let _ = if public { piece.put_pair_plain(g::PAIR, name, value) } else { piece.put_pair(g::PAIR, name, value) }; } } piece.len() }
    fn encode_upstream_head(head: Records<'_>, status: u32, dst: &mut [u8]) -> usize { use busbar_plugin_sdk::slab::known_header as kh; let (mut conns, mut nconn, mut extra, mut custom_conn) = ([&[][..]; 4], 0usize, Vec::<&[u8]>::new(), false); let mut piece = Fixed::new(dst); let _ = piece.put_pod(g::H_STATUS, &U32Rec { value: status, _r: 0 }); for rec in head.flatten().filter(|rec| rec.tag == g::PAIR) { let Ok((name, value)) = rec.pair() else { continue }; let id = kh::from_str(name); if id == kh::CONNECTION { if !value.trim_ascii().is_empty() && !value.trim_ascii().eq_ignore_ascii_case(b"keep-alive") { custom_conn = true; }; if nconn < conns.len() { conns[nconn] = value; nconn += 1; } else { extra.push(value); } continue; }; let hop = if id != kh::NONE { id == kh::TRANSFER_ENCODING } else { is_static_hop(name) }; if !name.is_empty() && !hop { let public = if id != kh::NONE { kh::is_public(id) } else { is_public_header(name) }; let _ = if public { piece.put_pair_plain(g::PAIR, name, value) } else { piece.put_pair(g::PAIR, name, value) }; } }; let first = piece.len(); if !custom_conn { return first; } wipe_bytes(&mut dst[..first]); let mut piece = Fixed::new(dst); let _ = piece.put_pod(g::H_STATUS, &U32Rec { value: status, _r: 0 }); for rec in head.flatten().filter(|rec| rec.tag == g::PAIR) { let Ok((name, value)) = rec.pair() else { continue }; let id = kh::from_str(name); let hop = if id != kh::NONE { matches!(id, kh::CONNECTION | kh::TRANSFER_ENCODING) } else { is_static_hop(name) }; let nominated = conns[..nconn].iter().chain(&extra).any(|c| c.split(|b| *b == b',').any(|named| named.trim_ascii().eq_ignore_ascii_case(name.as_bytes()))); if !name.is_empty() && !hop && !nominated { let public = if id != kh::NONE { kh::is_public(id) } else { is_public_header(name) }; let _ = if public { piece.put_pair_plain(g::PAIR, name, value) } else { piece.put_pair(g::PAIR, name, value) }; } } piece.len() }
}

/// FROM_UPSTREAM P_HEAD bytes: H_STATUS, then every field but the hop-by-hop ones (and those `connection` names).
#[cfg(test)]
fn upstream_head(head: Records<'_>) -> Reply {
    let status = head
        .flatten()
        .find(|r| r.tag == g::H_STATUS)
        .and_then(|r| r.pod::<U32Rec>().ok())
        .map_or(0, |s| s.value);
    let mut buf = vec![0u8; head.rest().len().saturating_add(32)];
    let len = encode_upstream_head(head, status, &mut buf);
    let mut reply = Reply::with_capacity(len);
    for rec in Records::new(&buf[..len]).flatten() {
        match rec.tag {
            g::H_STATUS => {
                if let Ok(s) = rec.pod::<U32Rec>() {
                    let _ = reply.put_pod(g::H_STATUS, &s);
                }
            }
            g::PAIR => {
                if let Ok((k, v)) = rec.pair() {
                    let _ = reply.put_pair(g::PAIR, k, v);
                }
            }
            _ => {}
        }
    }
    reply
}

impl_one! {
    /// Whether the head records state a field named `name`.
    pub(crate) fn has_field(head: &[u8], name: &str) -> bool { Records::new(head).flatten().filter(|rec| rec.tag == g::PAIR).any(|rec| rec.pair().is_ok_and(|(n, _)| n.eq_ignore_ascii_case(name))) }
    /// Records one plane-declared `FK_LABEL` fact onto `unit.labels` (first value stands per declared name).
    fn record_label_fact(plane: &Plane, unit: &mut Unit, key: u32, val: &str) { if val.is_empty() { return; } let Some((_, name)) = plane.label_facts().iter().find(|(k, _)| *k == key) else { return; }; if !unit.labels.iter().any(|(k, _)| k == name.as_ref()) { unit.labels.push((name.to_string(), val.to_owned())); } }
    fn record_label_u(plane: &Plane, unit: &mut Unit, key: u32, n: u64) { let Some((_, name)) = plane.label_facts().iter().find(|(k, _)| *k == key) else { return; }; if !unit.labels.iter().any(|(k, _)| k == name.as_ref()) { unit.labels.push((name.to_string(), n.to_string())); } }
    fn set_unit_member(serving: &Serving, at: usize, member: &Member, unit: &mut Unit) { if let Some((name, prov)) = serving.member_arc(at) { unit.member = Some(Arc::clone(name)); unit.provider = Some(Arc::clone(prov)); } else { unit.member = Some(Arc::from(member.name.as_str())); unit.provider = Some(Arc::from(member.provider.as_str())); } }
}

impl_one! {
    /// One plane answer, judged whole by the SDK's walk under the image's declaration, item by item into `sink`.
    pub(crate) fn walk(plane: &Plane, call: Call, answer: &Answer<'_>, sink: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), String> { walk_with_flags(plane, call, 0, answer, sink) }
    #[cfg(feature = "dtls")] pub(crate) fn walk_piece(plane: &Plane, from: u32, flags: u32, answer: &Answer<'_>, sink: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), String> { walk_with_flags(plane, Call::Piece(from), flags, answer, sink) }
    fn walk_with_flags(plane: &Plane, call: Call, piece_flags: u32, answer: &Answer<'_>, sink: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), String> { if answer.status != Status::OK { return Err(format!("the plane answered status {}", answer.status.0)); } let declaration = Declaration::legacy().with_additions(plane.additions()).with_wants(plane.want_keys()).with_projection(plane.project_keys(), plane.content_type()).with_output(plane.output_content_type()).with_piece_flags(piece_flags).with_single_ask(plane.single_ask()).with_answer_slab(plane.answer_slab()); decode_answer(call, plane.methods() & p::M_DEMUX != 0, declaration, answer.records(), sink, &mut Silent).map_err(|fault| format!("the plane's answer is refused: {fault:?}")) }
    fn walk_deferred(plane: &Plane, call: Call, answer: DeferredAnswer<'_>, sink: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), String> { walk_deferred_flags(plane, call, 0, answer, sink) }
    fn walk_piece_deferred(plane: &Plane, from: u32, flags: u32, answer: DeferredAnswer<'_>, sink: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), String> { walk_deferred_flags(plane, Call::Piece(from), flags, answer, sink) }
    fn walk_deferred_flags(plane: &Plane, call: Call, piece_flags: u32, answer: DeferredAnswer<'_>, sink: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), String> { let declaration = Declaration::legacy().with_additions(plane.additions()).with_wants(plane.want_keys()).with_projection(plane.project_keys(), plane.content_type()).with_output(plane.output_content_type()).with_piece_flags(piece_flags).with_single_ask(plane.single_ask()).with_answer_slab(plane.answer_slab()).with_known_headers(true); decode_deferred_answer(call, plane.methods() & p::M_DEMUX != 0, declaration, answer, sink, &mut Silent).map_err(|err| match err { PlaneDeferredErr::Status(s) => format!("the plane answered status {}", s.0), PlaneDeferredErr::Envelope(r) => plane.charge_fault(r), PlaneDeferredErr::Plane(f) => format!("the plane's answer is refused: {f:?}") }) }
}

/// One record write a plane stated (STORE flags, ttl, key, value; DELETE flags, key; COMMIT check, its nested
/// records), applied in order at the next answer.
enum Write {
    Store(u32, u64, Vec<u8>, SecureVec),
    Delete(u32, Vec<u8>),
    Commit(u32, SecureVec),
}

struct ExtraPlaneSlots<'o>(Option<&'o crate::audit::Ledger>, usize, usize);

impl ExtraPlaneSlots<'_> {
    /// Every slot held, handed to the seal that spends or releases it.
    fn take(&mut self) -> usize {
        std::mem::take(&mut self.1).saturating_add(std::mem::take(&mut self.2))
    }
}

impl Drop for ExtraPlaneSlots<'_> {
    impl_one! { fn drop(&mut self) { if let Some(ledger) = self.0 { ledger.release_plane_slots(self.1.saturating_add(self.2)); } } }
}

impl_one! {
    static ACCEPT_ENCODING_IDENTITY_REC: std::sync::LazyLock<Box<[u8]>> = std::sync::LazyLock::new(|| { let mut r = Reply::new(); let _ = r.put_pair(g::PAIR, "accept-encoding", b"identity"); r.as_bytes().into() });
    static NOSNIFF_PAIR_REC: std::sync::LazyLock<Box<[u8]>> = std::sync::LazyLock::new(|| { let mut r = Reply::new(); let _ = r.put_pair(g::PAIR, "x-content-type-options", b"nosniff"); r.as_bytes().into() });
    thread_local! { static SPARE_HEAD: RefCell<[Option<Vec<u8>>; 2]> = const { RefCell::new([None, None]) }; static SPARE_BODY: RefCell<[Option<Vec<u8>>; 2]> = const { RefCell::new([None, None]) }; }
    const FALLBACK_RID_BYTES: usize = 48;
    #[derive(Default)] pub(crate) struct HeadBuf { buf: Vec<u8>, len: usize, sensitive: bool }
    impl HeadBuf {
        fn take() -> Self { Self { buf: SPARE_HEAD.try_with(|s| { let mut a = s.borrow_mut(); a[0].take().or_else(|| a[1].take()) }).ok().flatten().unwrap_or_else(|| vec![0u8; 512]), len: 0, sensitive: false } }
        pub(crate) fn as_bytes(&self) -> &[u8] { &self.buf[..self.len] }
        fn put_pod<T: busbar_plugin_sdk::records::Pod>(&mut self, tag: u16, v: &T) -> Result<(), String> { self.write(|w| w.put_pod(tag, v)) }
        fn put_text(&mut self, tag: u16, text: &str) -> Result<(), String> { if tag == g::H_PATH { self.sensitive = true; self.write(|w| w.put_text_secret(tag, text)) } else { self.write(|w| w.put_text(tag, text)) } }
        fn put_pair(&mut self, tag: u16, name: &str, value: &[u8]) -> Result<(), String> { self.put_pair_extra(tag, name, value, 0) }
        fn put_rid(&mut self, request_id: u64) -> Result<(), String> { let rid = format_request_id(request_id); self.put_pair_known(g::PAIR, busbar_plugin_sdk::slab::known_header::X_REQUEST_ID, "x-request-id", &rid, 0) }
        fn put_pair_extra(&mut self, tag: u16, name: &str, value: &[u8], extra: usize) -> Result<(), String> { self.put_pair_known(tag, busbar_plugin_sdk::slab::known_header::NONE, name, value, extra) }
        fn put_pair_known(&mut self, tag: u16, id: u16, name: &str, value: &[u8], extra: usize) -> Result<(), String> { let raw = 16usize.checked_add(name.len()).and_then(|n| n.checked_add(value.len())).and_then(|n| n.checked_add(7)).ok_or_else(full)?; let end = self.len.checked_add(raw & !7).ok_or_else(full)?; if end > 16 * 1024 * 1024 { return Err(full()); } let target = end.saturating_add(extra).min(16 * 1024 * 1024); if target > self.buf.len() { self.grow_to(target)?; }; let public = if id != busbar_plugin_sdk::slab::known_header::NONE { busbar_plugin_sdk::slab::known_header::is_public(id) } else { is_public_header(name) }; if public { self.write(|w| w.put_pair_plain(tag, name, value)) } else { self.sensitive = true; self.write(|w| w.put_pair(tag, name, value)) } }
        fn put_raw_plain(&mut self, raw: &[u8]) -> Result<(), String> { let end = self.len.checked_add(raw.len()).ok_or_else(full)?; if end > self.buf.len() { self.grow_to(end)?; } self.buf[self.len..end].copy_from_slice(raw); self.len = end; Ok(()) }
        fn grow_to(&mut self, need: usize) -> Result<(), String> { let cap = self.buf.len(); if need > 16 * 1024 * 1024 || cap >= 16 * 1024 * 1024 { return Err(full()); } let target = cap.saturating_mul(2).max(need).clamp(512, 16 * 1024 * 1024); let mut next = vec![0u8; target]; if self.sensitive { busbar_plugin_sdk::secure::copy_bytes(&mut next[..self.len], &self.buf[..self.len]); wipe_bytes(&mut self.buf[..self.len]); } else { next[..self.len].copy_from_slice(&self.buf[..self.len]); } self.buf = next; Ok(()) }
        fn write(&mut self, f: impl Fn(&mut Fixed<'_>) -> Result<(), busbar_plugin_sdk::records::Full>) -> Result<(), String> { loop { let mut w = Fixed::new(&mut self.buf[self.len..]); if f(&mut w).is_ok() { self.len += w.len(); return Ok(()); } self.grow_to(self.buf.len().saturating_add(1))?; } }
        fn adjust_content_length(&mut self, new_len: Option<usize>) -> Result<(), String> { let had_cl = Records::new(self.as_bytes()).flatten().any(|r| r.tag == g::PAIR && r.pair().is_ok_and(|(n, _)| n.eq_ignore_ascii_case("content-length"))); if !had_cl { return Ok(()); } let mut rebuilt = Self::take(); rebuilt.sensitive = self.sensitive; for rec in Records::new(self.as_bytes()).flatten() { if rec.tag == g::PAIR && rec.pair().is_ok_and(|(n, _)| n.eq_ignore_ascii_case("content-length")) { continue; } rebuilt.write(|w| w.put(rec.tag, rec.body))?; }
    if let Some(len) = new_len { let mut nb = [0u8; 20]; let mut cur = &mut nb[..]; let _ = std::io::Write::write_fmt(&mut cur, format_args!("{len}")); let n = 20 - cur.len(); rebuilt.put_pair(g::PAIR, "content-length", &nb[..n])?; } *self = rebuilt; Ok(()) }
    }
    impl Drop for HeadBuf { fn drop(&mut self) { if self.sensitive && self.len > 0 { wipe_bytes(&mut self.buf[..self.len]); }; if self.buf.len() >= 512 && self.buf.capacity() <= 4096 { let buf = std::mem::take(&mut self.buf); let _ = SPARE_HEAD.try_with(|s| { let mut a = s.borrow_mut(); if a[0].is_none() { a[0] = Some(buf); } else if a[1].is_none() { a[1] = Some(buf); } }); } } }
    /// A reused body buffer, its bytes from `start` on, wiped whenever it is let go.
    #[derive(Default)] struct BodyBuf { buf: Vec<u8>, start: usize }
    impl BodyBuf {
        fn spare() -> Self { Self { buf: SPARE_BODY.try_with(|s| { let mut a = s.borrow_mut(); a[0].take().or_else(|| a[1].take()) }).ok().flatten().unwrap_or_default(), start: 0 } }
        fn from_slice(bytes: &[u8]) -> Self { let mut b = Self::spare(); b.buf.extend_from_slice(bytes); b }
        /// `[head_len: u32 LE][head_records][body]`, starting at the body; only the head's room is zeroed. None: a head over 4 GiB.
        fn framed(head: Records<'_>, status: u32, body: &[u8]) -> Option<Self> { let mut b = Self::spare(); let room = head.rest().len().saturating_add(36); b.buf.reserve(room.saturating_add(body.len())); b.buf.resize(room, 0); let len = encode_upstream_head(head, status, &mut b.buf[4..]); let stated = u32::try_from(len).ok()?; b.buf[..4].copy_from_slice(&stated.to_le_bytes()); let start = 4 + len; b.buf[start..].fill(0); b.buf.truncate(start); b.buf.extend_from_slice(body); b.start = start; Some(b) }
        /// Direct `ValidatedSlab` counterpart of [`Self::framed`] (zero intermediate record round-trip).
        fn framed_slab(slab: busbar_plugin_sdk::slab::ValidatedSlab<'_>, status: u32, body: &[u8]) -> Option<Self> { let mut b = Self::spare(); let room = slab_upstream_head_bound(slab).saturating_add(4); b.buf.reserve(room.saturating_add(body.len())); b.buf.resize(room, 0); let len = encode_upstream_slab_head(slab, status, &mut b.buf[4..]); let stated = u32::try_from(len).ok()?; b.buf[..4].copy_from_slice(&stated.to_le_bytes()); let start = 4 + len; b.buf[start..].fill(0); b.buf.truncate(start); b.buf.extend_from_slice(body); b.start = start; Some(b) }
        fn as_slice(&self) -> &[u8] { self.buf.get(self.start..).unwrap_or_default() }
        fn wipe(&mut self) { wipe_bytes(&mut self.buf); }
    }
    impl Drop for BodyBuf { fn drop(&mut self) { if self.buf.capacity() == 0 { return; } self.wipe(); if self.buf.capacity() <= 16 * 1024 { self.buf.clear(); let v = std::mem::take(&mut self.buf); let _ = SPARE_BODY.try_with(|s| { let mut a = s.borrow_mut(); if a[0].is_none() { a[0] = Some(v); } else if a[1].is_none() { a[1] = Some(v); } }); } } }
    /// What one piece lends the plane, and the upstream body a `CL_BODY_UNCHANGED` in its answer stands for.
    enum Lent<'b> { Plain(&'b [u8], &'b [u8]), Framed(BodyBuf) }
    impl Lent<'_> {
        fn bytes(&self) -> &[u8] { match self { Self::Plain(bytes, _) => bytes, Self::Framed(b) => &b.buf } }
        /// The client's body is the upstream's own: a framed one is kept as the buffered chunk, not copied again.
        fn unchanged(&mut self, client: &mut ToClient<'_>) { match self { Self::Plain(_, body) => client.take(PlaneOut::Body(body)), Self::Framed(b) if !client.vetoed && client.error.is_none() && client.buffers(b.as_slice().len()) => { client.unit.body_bytes += b.as_slice().len() as u64; client.pending_body = Some(std::mem::take(b)); } Self::Framed(b) => client.take(PlaneOut::Body(b.as_slice())) } }
    }
    #[derive(Default)] struct StagedUsage { inline: [Option<(Cow<'static, str>, u64)>; 4], spill: UsageClasses }
    impl StagedUsage {
        fn stage(&mut self, thing: &str, total: u64) {
            if let Some((_, prev)) = self.inline.iter_mut().flatten().find(|(k, _)| k.as_ref() == thing) { *prev = total; return; }
            if let Some((_, prev)) = self.spill.iter_mut().find(|(k, _)| k.as_ref() == thing) { *prev = total; return; }
            let entry = (intern_class(thing), total);
            if let Some(empty) = self.inline.iter_mut().find(|s| s.is_none()) { *empty = Some(entry); } else { self.spill.push(entry); }
        }
        fn is_empty(&self) -> bool { self.inline.iter().all(Option::is_none) && self.spill.is_empty() }
        fn clear(&mut self) { self.inline = [const { None }; 4]; self.spill.clear(); }
        fn drain_into(&mut self, mut f: impl FnMut(Cow<'static, str>, u64)) { for slot in &mut self.inline { if let Some((k, v)) = slot.take() { f(k, v); } } for (k, v) in self.spill.drain(..) { f(k, v); } }
    }
    enum ExhaustRetry { Core(Cow<'static, [u8]>), Upstream { up_status: u32, raw_ra: Option<Vec<u8>>, synth_ra: Cow<'static, [u8]> } }
    enum RetryAction { None, Stamp(Cow<'static, [u8]>), Suppress }
    impl ExhaustRetry {
        fn resolve(self, status: u16) -> RetryAction { match self { Self::Core(ra) if status == 503 => RetryAction::Stamp(ra), Self::Core(_) => RetryAction::None, Self::Upstream { up_status, synth_ra, .. }
    if status == 503 && !matches!(up_status, 503 | 529) => RetryAction::Stamp(synth_ra), Self::Upstream { up_status, raw_ra, .. }
    if u32::from(status) == up_status || (status == 503 && up_status == 529) => match raw_ra { Some(ra) => RetryAction::Stamp(Cow::Owned(ra)), None => RetryAction::Suppress }, Self::Upstream { .. } => RetryAction::None } }
    }
}

/// Who an exchange is for.
#[derive(Clone, Copy, Default)]
struct Who<'o> {
    /// The verified subject, as its provider names it.
    subject: Option<&'o str>,
    /// The identity provider that verified it (none for a key's own id).
    provider: Option<&'o str>,
    /// Its own signal registration while it is not waiting on it yet (0: none): the signals it fires skip it.
    listener: u64,
}

impl<'o> Who<'o> {
    /// The id its records, runs, channels, signals and connections are kept under
    /// ([`crate::connections::caller_id`]): two identity providers may each name one subject.
    fn scope(self) -> Option<Cow<'o, str>> {
        let subject = self.subject?;
        Some(match self.provider.filter(|_| !subject.is_empty()) {
            Some(provider) => Cow::Owned(crate::connections::caller_id(Some(provider), subject)),
            None => Cow::Borrowed(subject),
        })
    }
}

struct AuthSettle {
    auth: Arc<busbar_host::kinds::Auth>,
    subject: String,
    context: Vec<u8>,
    method: String,
}

#[derive(Default)]
struct ToClientCold {
    output_gate_buf: Option<SecureVec>,
    output_gate_held: usize,
    /// The output held states an ask the caller must answer (`F_ASK_PENDING`): the next drain screens and sends all of it.
    ask_pending: bool,
    output_gate_msgs: Vec<(u32, SecureVec)>,
    output_gate_tail: SecureVec,
    output_gate_ended: bool,
    output_gate_msg_bytes: usize,
    response_content_type: Option<String>,
    request_path: Option<String>,
    trailers: Option<Reply>,
    stamp: Option<(&'static str, Cow<'static, [u8]>)>,
    exhaust_retry: Option<ExhaustRetry>,
    handle: Option<Result<[u8; 32], ()>>,
    staged_run: Option<String>,
    detached: Option<(u64, Vec<Vec<u8>>)>,
    /// The session's signal registration, made before what states its `DETACH` is committed, so no signal after that is missed.
    listen: Option<crate::channel::SignalGuard>,
    /// Post-response settlement callback (`FB_SETTLE`), invoked once right before the client head flushes.
    auth_settle: Option<AuthSettle>,
    /// Streaming body chunks buffered while `auth_settle` is pending before `head` emits.
    settle_body: Vec<Vec<u8>>,
}

struct ToClient<'o> {
    out: crate::pipeline::DynOut<'o>,
    head: Option<HeadBuf>,
    head_has_request_id: bool,
    /// Admin-plane / operator exchange (`Meter.operator`): engine-minted `x-request-id` is authoritative.
    operator: bool,
    /// First body chunk buffered alongside `head` so a whole response coalesces into one `E_HEAD | E_BODY | E_END` emit.
    pending_body: Option<BodyBuf>,
    /// Cold output-gate, trailers, stamp, exhaust-retry, anonymous handle, staged-run, and detach state (boxed off hot path).
    cold: Option<Box<ToClientCold>>,
    /// When `true`, any `Retry-After` header emitted by the plane on the head is dropped (headerless upstream).
    suppress_retry_after: bool,
    /// The plane instance's records its STORE and DELETE intents write (none for a probe), under the verified
    /// subject, and the keys of those it could not write.
    records: Option<&'o crate::records::Records>,
    who: Who<'o>,
    keys: Option<&'o crate::authn::Keys>,
    push: Option<(&'o crate::push::PushHub, Option<&'o crate::Node>)>,
    grants: Option<&'o Grants>,
    failed: Vec<Vec<u8>>,
    /// The STOREs, DELETEs and COMMITs stated, applied in order at the next answer.
    writes: Vec<Write>,
    /// The COMMITTED answers (check, outcome, failed, status) owed at the next answer.
    committed: Vec<(u32, u32, u32, u32)>,
    began: bool,
    ended: bool,
    pending_end: bool,
    /// The body being taken is the upstream's last: it may be held for the `END` that follows it in the same answer.
    tail: bool,
    defer_end: bool,
    session_closed: bool,
    saw_hsts: bool,
    saw_nosniff: bool,
    error: Option<String>,
    /// The unit as it goes: its status, the body bytes made for the caller, the usage the plane's LEDGER rows state.
    unit: Unit,
    /// True when a trace exporter needs `FK_LABEL` facts on `unit.labels`.
    record_labels: bool,
    /// Answer-scoped usage staging and FIFO queue of deferred `(run_ref, run_classes)` batches.
    staged_usage: StagedUsage,
    pending_runs: Vec<(String, UsageClasses)>,
    /// Set when billing durability became unavailable while accepting monetary `RUN_USAGE`.
    billing_unavailable: bool,
    /// Route id to emit as `x-busbar-route-policy` beside `x-busbar-route-target` when opted in and routed.
    route_headers: Option<u32>,
    /// Out-of-band line emitter for `--stdio` sessions (`PlaneOut::Emit`).
    line_emit: Option<&'o LineEmitFn>,
    /// Queued out-of-band `--stdio` lines (`PlaneOut::Emit`), flushed only after `settle()` commits `writes`.
    pending_emits: Vec<(u64, SecureVec)>,
    /// Signals emitted by terminal `exhausted` / `end_upgraded` answers (delivered after settlement).
    pending_signals: Vec<(u32, Vec<u8>)>,
    /// Whether global and section route gates already ran pre-entitle on this request.
    section_route_screened: bool,
    /// Whether the request-stage taps were shown this request.
    request_noted: bool,
    /// The unit's hook child calls, made at the first walk that may ask one.
    child_slots: Option<Arc<crate::hooks::ChildSlots>>,
    /// [`Meter::cap`].
    cap: Option<&'o crate::hooks::ChildCap>,
    /// What the answer stands on, when it was admitted on a key: it is cut once that no longer stands.
    standing: Option<crate::standing::Standing<'o>>,
    /// A passthrough walk's upstream credential, sent on `authorization`: the caller's own key, read once from its
    /// carrier (after `Bearer ` when that is a bearer one, else bare as it came), wiped when the exchange ends;
    /// never handed to the plane, logged or audited.
    byok: Option<SecureVec>,
    /// The walked member set's `failover.hedge` policy, when configured.
    hedge: Option<Arc<busbar_config::Hedge>>,
    /// The walked member set's circuit-breaker parameters for settling extra hedged legs.
    hedge_breaker: busbar_config::Breaker,
    /// True when the active lane lease is the single half-open probe (never hedged).
    hedge_probe: bool,
    /// Upstream response head budget (`limits.upstream_request_timeout_secs`).
    head_timeout: Duration,
    /// Latched once a hook refused the response ([`reject_hook`]): no later output or record write leaves the exchange.
    vetoed: bool,
    /// The status that refusal states.
    veto_status: Option<u32>,
    /// Extra plane-audit row reservations beyond `Hold`'s initial slot.
    extra_plane_slots: ExtraPlaneSlots<'o>,
    /// The fallback set the walk is on, when it left the one the unit was admitted under.
    walked_set: Option<Arc<str>>,
    /// The members the forward in hand may walk.
    only: Only,
    /// Core routed the request (its walk was granted), and the member it is on answered it.
    routed: bool,
    member_answered: bool,
    /// The attempt failed on what the member sent or would not take, not on the gateway's own side.
    upstream_fault: bool,
    /// Counts the answers that moved the unit's usage: its budget is priced again only when this does.
    usage_moves: u64,
    /// Whether this caller may mint new resource tickets (`Meter::issues_as_itself`).
    issues_self: bool,
}

impl<'a> ToClient<'a> {
    impl_one! {
        #[inline] fn new(out: crate::pipeline::DynOut<'a>) -> Self { Self { out, head: None, head_has_request_id: false, operator: false, pending_body: None, cold: None, suppress_retry_after: false, records: None, who: Who::default(), keys: None, push: None, grants: None, failed: Vec::new(), writes: Vec::new(), committed: Vec::new(), began: false, ended: false, pending_end: false, tail: false, defer_end: false, session_closed: false, saw_hsts: false, saw_nosniff: false, error: None, unit: Unit::default(), record_labels: false, staged_usage: StagedUsage::default(), pending_runs: Vec::new(), billing_unavailable: false, route_headers: None, byok: None, hedge: None, hedge_breaker: busbar_config::BREAKER, hedge_probe: false, line_emit: None, pending_emits: Vec::new(), pending_signals: Vec::new(), section_route_screened: false, head_timeout: Duration::from_secs(300), cap: None, child_slots: None, request_noted: false, standing: None, vetoed: false, veto_status: None, extra_plane_slots: ExtraPlaneSlots(None, 0, 0), walked_set: None, only: Only::default(), routed: false, member_answered: false, upstream_fault: false, usage_moves: 0, issues_self: false } }
        fn cold_mut(&mut self) -> &mut ToClientCold { self.cold.get_or_insert_with(Default::default) }
        fn has_output_gate(&self) -> bool { self.cold.as_deref().is_some_and(|c| c.output_gate_buf.is_some()) }
        fn has_auth_settle(&self) -> bool { self.cold.as_deref().is_some_and(|c| c.auth_settle.is_some()) }
        fn output_gate_held(&self) -> usize { self.cold.as_deref().map_or(0, |c| c.output_gate_held) }
        /// Marks the output held as an ask the caller must answer when the fact says so.
        fn note_ask(&mut self, key: u32, n: u64) { if key == p::F_ASK_PENDING && n == 1 { if let Some(cold) = self.cold.as_deref_mut() { cold.ask_pending = true; } } }
        fn has_trailers(&self) -> bool { self.cold.as_deref().is_some_and(|c| c.trailers.is_some()) }
        fn has_detached(&self) -> bool { self.cold.as_deref().is_some_and(|c| c.detached.is_some()) }
        /// Registers its session under `keys` too, on the one receiver it has; the signals it fires itself skip it until it waits.
        fn listen(&mut self, hub: &Arc<crate::channel::SignalHub>, keys: Vec<Vec<u8>>) { let scope = self.who.scope(); let cold = self.cold.get_or_insert_with(Default::default); match cold.listen.as_mut() { Some(held) => held.add(keys), None => cold.listen = Some(hub.register_all(keys, scope.as_deref())) } self.who.listener = cold.listen.as_ref().map_or(0, crate::channel::SignalGuard::id); }
        fn listen_detached(&mut self, hub: &Arc<crate::channel::SignalHub>) { if let Some(keys) = self.cold.as_deref().and_then(|c| c.detached.as_ref()).map(|(_, keys)| keys.clone()) { self.listen(hub, keys); } }
        fn request_path(&self) -> Option<&str> { self.cold.as_deref().and_then(|c| c.request_path.as_deref()) }
        fn set_stamp(&mut self, name: &'static str, val: Cow<'static, [u8]>) { self.cold_mut().stamp = Some((name, val)); }
        fn push_plane_audit(&mut self, verdict: u32, action: String, resource: String) -> Result<(), String> { const MAX_PLANE_AUDITS_PER_REQUEST: usize = 64; let had = self.unit.plane_audits.len(); if had > MAX_PLANE_AUDITS_PER_REQUEST { return Ok(()); }; /* The row past the most says that it and any later one are missing. */ let row = if had == MAX_PLANE_AUDITS_PER_REQUEST { (p::AUDIT_DEGRADED, "plane-audits-truncated".to_owned(), String::new()) } else { (verdict, action, resource) }; if let Some(ledger) = self.extra_plane_slots.0 { if self.extra_plane_slots.1 > 0 { self.extra_plane_slots.1 -= 1; self.extra_plane_slots.2 += 1; } else { match ledger.try_reserve_plane_row() { Ok(true) => self.extra_plane_slots.2 += 1, Ok(false) => {} Err(()) => { self.billing_unavailable = true; return Err("plane audit evidence queue is at capacity; durability unavailable".to_owned()); } } } } self.unit.plane_audits.push(row); Ok(()) }
    }
}

impl ToClient<'_> {
    /// Writes what was framed to the caller: a write that fails is the caller gone, never the member's fault.
    async fn flush(&mut self) -> Result<(), String> {
        if self.has_auth_settle() && self.head.is_some() && !self.began {
            self.run_auth_settle().await;
            if self.error.is_none() && !self.began {
                self.record_flush();
            }
        }
        let sent = self.out.flush().await;
        if sent.is_err() {
            self.unit.end = End::CallerGone;
        }
        sent
    }

    impl_one! {
        /// Runs the `FB_SETTLE` post-response settlement callback right before emitting the client response head.
        async fn run_auth_settle(&mut self) { let Some(settle) = self.cold.as_deref_mut().and_then(|c| c.auth_settle.take()) else { return }; if self.began || self.unit.status == 101 { return; } let Some(head_bytes) = self.head.as_ref().map(|h| h.as_bytes().to_vec()) else { return }; let owned_hdrs: Vec<(String, Vec<u8>)> = Records::new(&head_bytes).flatten().filter(|r| r.tag == g::PAIR).filter_map(|r| r.pair().ok()).map(|(n, v)| (n.to_owned(), v.to_vec())).collect(); let pairs: Vec<Pair<'_>> = owned_hdrs.iter().map(|(n, v)| Pair { name: Str::new(n), value: Bytes::new(v) }).collect(); match settle.auth.settle_bound(self.unit.status, &pairs, &settle.subject, &settle.context, Instant::now() + Duration::from_secs(30)).await { busbar_host::kinds::SettleOutcome::Fields(fields) => { if let Some(head) = self.head.as_mut() { for (n, v) in &fields { let _ = head.put_pair(g::PAIR, n, v); } } let buffered = self.cold.as_deref_mut().map(|c| std::mem::take(&mut c.settle_body)).unwrap_or_default(); if !buffered.is_empty() { if let Err(why) = self.flush_pending() { self.error.get_or_insert(why); return; } for chunk in buffered { if let Err(why) = self.emit(t::E_BODY, &[&chunk]) { self.error.get_or_insert(why); return; } } } } busbar_host::kinds::SettleOutcome::Challenge(ch) => { self.clear_pending_response(); crate::pipeline::answer_challenge(&mut self.out, &settle.method, &ch); self.unit.status = ch.status; self.unit.end = End::Refused("auth_settle_refused"); (self.began, self.ended) = (true, true); } busbar_host::kinds::SettleOutcome::Unavailable(why) => { warn(&format!("auth settlement failed closed: {why}")); self.clear_pending_response(); let body = r#"{"error":{"code":"settlement_failed","message":"payment settlement failed"}}"#; answer_core(&mut self.out, 502, body, &[]); self.unit.status = 502; self.unit.body_bytes = body.len() as u64; self.unit.end = End::Refused("auth_settle_failed"); (self.began, self.ended) = (true, true); } } }
    }

    impl_one! {
        /// The caller its upstream connections are kept for ([`crate::connections::caller_id`]).
        fn conn_caller(&self) -> Option<String> { self.who.scope().map(Cow::into_owned) }
    }

    impl_one! {
        fn clear_writes(&mut self) { self.writes.clear(); self.pending_emits.clear(); self.pending_signals.clear(); }
        /// Whether any output-gate buffer, message, end marker, or out-of-band emit requires `drain_output_gate`.
        fn needs_output_gate(&self) -> bool { self.cold.as_deref().is_some_and(|c| c.output_gate_buf.as_ref().is_some_and(|b| b.len() > c.output_gate_held) || !c.output_gate_msgs.is_empty() || c.output_gate_ended) || !self.pending_emits.is_empty() }
        /// Whether a body chunk of `len` bytes is held beside the head, to go out with it in one emit.
        fn buffers(&self, len: usize) -> bool { !self.has_output_gate() && (self.head.is_some() || self.tail) && self.pending_body.is_none() && !self.has_trailers() && len <= 64 * 1024 }
        /// Whether `item` is dropped: after an error, and after a veto unless it is audit evidence.
        fn mutes(&self, item: &PlaneOut<'_>) -> bool { self.error.is_some() || (self.vetoed && !matches!(item, PlaneOut::Audit { .. } | PlaneOut::LedgerUnread { .. })) }
    }

    /// Applies queued STOREs/DELETEs/COMMITs in order, then flushes queued out-of-band `--stdio` `PlaneOut::Emit` lines.
    async fn settle(&mut self) {
        if self.error.is_some() || self.vetoed {
            self.clear_writes();
            return;
        }
        let mut kept = true;
        if !self.writes.is_empty() {
            let (records, caller) = (self.records, self.caller());
            let caller = caller.as_ref();
            for write in std::mem::take(&mut self.writes) {
                let (key, applied) = match (records, write) {
                    (Some(r), Write::Store(f, ttl, k, v)) => {
                        let ok = r.put(f, ttl, &k, &v, caller).await;
                        (k, ok)
                    }
                    (Some(r), Write::Delete(f, k)) => {
                        let ok = r.remove(f, &k, caller).await;
                        (k, ok)
                    }
                    (records, Write::Commit(check, raw)) => {
                        let (o, f, s) = match records {
                            Some(r) => r.commit(&raw, caller).await,
                            None => (0, 0, busbar_plugin_sdk::fail::refused::R_UNSUPPORTED),
                        };
                        kept &= o == busbar_plugin_sdk::records::commit::APPLIED;
                        self.committed.push((check, o, f, s));
                        continue;
                    }
                    (None, Write::Store(_, _, k, _) | Write::Delete(_, k)) => (k, false),
                };
                if !applied {
                    kept = false;
                    warn("a plane record write was not kept");
                    self.failed.push(key);
                }
            }
        }
        // A line is not sent on the strength of a write that was not kept.
        if let Some(emit) = self.line_emit.filter(|_| kept) {
            for (carrier, bytes) in std::mem::take(&mut self.pending_emits) {
                // A full output queue is waited on; a line it still refuses is said, never dropped in silence.
                let mut tries = 0;
                while !emit(carrier, &bytes) {
                    tries += 1;
                    if tries > EMIT_TRIES {
                        warn(
                            "an out-of-band stdio line was refused by the session's output and is lost",
                        );
                        break;
                    }
                    tokio::time::sleep(EMIT_RETRY).await;
                }
            }
        } else {
            self.pending_emits.clear();
        }
    }

    impl_one! {
        fn caller(&self) -> Option<[u8; 32]> { match (self.who.scope(), self.cold.as_deref().and_then(|c| c.handle)) { (Some(scope), _) => Some(crate::store::subject_scope(&scope)), (None, Some(Ok(scope))) => Some(scope), (None, _) => None, } }
    }

    fn take(&mut self, item: PlaneOut<'_>) {
        match item {
            PlaneOut::RunUsage(ru) => {
                self.cold_mut().staged_run = Some(ru.run.to_owned());
                return;
            }
            PlaneOut::Ledger {
                thing,
                total_micros,
            } => {
                self.staged_usage.stage(thing, total_micros);
                return;
            }
            _ if self.mutes(&item) => return,
            _ => {}
        }
        if let Err(why) = self.apply_output(item) {
            self.error = Some(why);
        }
    }

    fn apply_output(&mut self, item: PlaneOut<'_>) -> Result<(), String> {
        match item {
            PlaneOut::Respond { status } => self.flush_pending().and_then(|()| {
                self.unit.status = status;
                self.start_head(status)
            })?,
            // A field core stamps on the head replaces the plane's own; a suppressed Retry-After is dropped.
            PlaneOut::Header(..) | PlaneOut::KnownHeader(..) => item
                .header()
                .map_or(Ok(()), |field| self.take_header(field))?,
            PlaneOut::Body(bytes) => {
                self.unit.body_bytes += bytes.len() as u64;
                if let Some(c) = self
                    .cold
                    .as_deref_mut()
                    .filter(|c| c.output_gate_buf.is_some())
                {
                    if let Some(gate_buf) = &mut c.output_gate_buf {
                        let held = gate_buf
                            .len()
                            .saturating_add(c.output_gate_msg_bytes)
                            .saturating_add(bytes.len());
                        if held > MAX_OUTPUT_GATE_BYTES {
                            return Err("output gate buffer exceeded limit".to_owned());
                        }
                        gate_buf.extend_from_slice(bytes);
                    }
                } else if self.buffers(bytes.len()) {
                    self.pending_body = Some(BodyBuf::from_slice(bytes));
                } else if self.has_auth_settle() && self.head.is_some() {
                    self.cold_mut().settle_body.push(bytes.to_vec());
                } else {
                    self.flush_pending()
                        .and_then(|()| self.emit(t::E_BODY, &[bytes]))?;
                }
            }
            PlaneOut::Msg { flags, bytes } => {
                if let Some(c) = self
                    .cold
                    .as_deref_mut()
                    .filter(|c| c.output_gate_buf.is_some())
                {
                    let buf_len = c.output_gate_buf.as_ref().map_or(0, SecureVec::len);
                    let held = buf_len
                        .saturating_add(c.output_gate_msg_bytes)
                        .saturating_add(bytes.len());
                    if held > MAX_OUTPUT_GATE_BYTES {
                        return Err("output gate buffer exceeded limit".to_owned());
                    }
                    c.output_gate_msg_bytes = c.output_gate_msg_bytes.saturating_add(bytes.len());
                    c.output_gate_msgs
                        .push((flags & MSG_MASK, SecureVec::from(bytes)));
                } else {
                    self.flush_pending()
                        .and_then(|()| self.send(t::E_BODY, flags & MSG_MASK, &[bytes]))?;
                }
            }
            PlaneOut::Trailers => {
                if !self.has_output_gate() {
                    self.flush_pending()?;
                }
                self.cold_mut().trailers = Some(Reply::new());
            }
            PlaneOut::End => {
                if self.has_output_gate() {
                    self.cold_mut().output_gate_ended = true;
                } else {
                    self.ended = true;
                    self.pending_end |= !self.defer_end;
                }
            }
            PlaneOut::Store {
                flags,
                ttl_s,
                key,
                value,
            } => {
                self.writes
                    .push(Write::Store(flags, ttl_s, key.to_vec(), value.into()));
            }
            PlaneOut::Delete { flags, key } => self.writes.push(Write::Delete(flags, key.to_vec())),
            // Conflicting second HANDLE strips anonymous caller scope for the session.
            PlaneOut::Handle(handle) => {
                if self.who.subject.is_none() {
                    let scope = crate::store::handle_scope(handle.as_bytes());
                    let c = self.cold_mut();
                    c.handle = match c.handle {
                        None => Some(Ok(scope)),
                        Some(Ok(held)) if held == scope => Some(Ok(held)),
                        _ => {
                            warn(
                                "an anonymous session stated a second handle: it keeps no caller scope",
                            );
                            Some(Err(()))
                        }
                    };
                }
            }
            PlaneOut::Commit { check, ops } => {
                self.writes.push(Write::Commit(check, ops.rest().into()));
            }
            PlaneOut::LedgerUnread { reason } => {
                let res = if reason == busbar_plugin_sdk::records::ledger::LU_TRUNCATED {
                    "unread:truncated"
                } else {
                    "unread:unreadable"
                };
                self.push_plane_audit(p::AUDIT_DEGRADED, "plane-usage-unread".into(), res.into())?;
            }
            PlaneOut::Audit {
                verdict,
                action,
                resource,
            } => self.push_plane_audit(verdict, action.into(), resource.into())?,
            PlaneOut::Emit { carrier, bytes } => {
                if self.line_emit.is_some() {
                    self.pending_emits.push((carrier, bytes.into()));
                }
            }
            PlaneOut::Signal { flags, key } => self.pending_signals.push((flags, key.to_vec())),
            PlaneOut::Detach { ttl_s, key, .. } => {
                let (ttl, keys) = self
                    .cold_mut()
                    .detached
                    .get_or_insert_with(|| (0, Vec::new()));
                *ttl = (*ttl).max(ttl_s);
                keys.push(key.to_vec());
            }
            PlaneOut::FinishClosed => self.session_closed = true,
            _ => {}
        }
        Ok(())
    }

    impl_one! {
        /// Emits `STAGE_OUTPUT`-screened framed message payloads (deferring `E_END` until post-admission completion).
        fn emit_gated_msgs(&mut self, msgs: &[(u32, SecureVec)], is_final: bool) -> Result<(), String> { self.flush_pending()?; for (flags, bytes) in msgs { self.send(t::E_BODY, *flags, &[bytes.as_slice()])?; }
    if is_final { (self.ended, self.pending_end) = (true, true); } Ok(()) }
        /// Emits a `STAGE_OUTPUT`-screened chunk while deferring `E_END` until atomic RunUsage admission succeeds.
        fn emit_gated(&mut self, body: &[u8], is_final: bool) -> Result<(), String> { if is_final && self.head.is_some() && self.pending_body.is_none() && !self.has_trailers() && body.len() <= 64 * 1024 { if !body.is_empty() { self.pending_body = Some(BodyBuf::from_slice(body)); } (self.ended, self.pending_end) = (true, true); return Ok(()); } match (self.take_head()?, !body.is_empty()) { (Some(h), true) => self.emit(t::E_HEAD | t::E_BODY, &[h.as_bytes(), body])?, (Some(h), false) => self.emit(t::E_HEAD, &[h.as_bytes()])?, (None, true) => self.emit(t::E_BODY, &[body])?, (None, false) => {} }
    if is_final { (self.ended, self.pending_end) = (true, true); } Ok(()) }
        fn fallback_extra(&self) -> usize { usize::from(self.unit.request_id != 0 && !self.head_has_request_id) * FALLBACK_RID_BYTES }
        fn start_head(&mut self, status: u16) -> Result<(), String> { (self.saw_hsts, self.saw_nosniff, self.head_has_request_id, self.suppress_retry_after) = (false, false, false, false); if let Some(ex) = self.cold.as_deref_mut().and_then(|c| c.exhaust_retry.take()) { match ex.resolve(status) { RetryAction::Stamp(ra) => self.set_stamp("retry-after", ra), RetryAction::Suppress => self.suppress_retry_after = true, RetryAction::None => {} } } let mut head = HeadBuf::take(); head.put_pod(g::H_STATUS, &U32Rec { value: u32::from(status), _r: 0 })?; if self.operator && self.unit.request_id != 0 { head.put_rid(self.unit.request_id)?; self.head_has_request_id = true; } let extra = self.fallback_extra(); if let Some((name, value)) = self.cold.as_deref().and_then(|c| c.stamp.as_ref()) { self.saw_hsts |= name.eq_ignore_ascii_case("strict-transport-security"); self.saw_nosniff |= name.eq_ignore_ascii_case("x-content-type-options"); head.put_pair_extra(g::PAIR, name, value, extra)?; }; if let Some(route_id) = self.route_headers.filter(|_| self.routed) { let mut pbuf = [0u8; 10]; let cur_len = { let mut cur = &mut pbuf[..]; let _ = std::io::Write::write_fmt(&mut cur, format_args!("{route_id}")); 10 - cur.len() }; head.put_pair_extra(g::PAIR, "x-busbar-route-policy", &pbuf[..cur_len], extra)?; if let Some(member) = self.unit.member.as_deref().filter(|_| self.member_answered) { head.put_pair_extra(g::PAIR, "x-busbar-route-target", member.as_bytes(), extra)?; } } self.head = Some(head); Ok(()) }
        fn take_header(&mut self, (id, name, value): (u16, &str, &[u8])) -> Result<(), String> { use busbar_plugin_sdk::slab::known_header as kh; if self.replaces_header(id, name) { return Ok(()); }; if let Some(c) = self.cold.as_deref_mut() { if c.trailers.is_none() && c.output_gate_buf.is_some() && id == kh::CONTENT_TYPE { c.response_content_type = std::str::from_utf8(value).ok().map(str::to_owned); }; if let Some(w) = c.trailers.as_mut() { return w.put_pair(g::PAIR, name, value).map_err(|_| full()); } }; if self.head.is_some() { self.saw_hsts |= id == kh::STRICT_TRANSPORT_SECURITY; self.saw_nosniff |= id == kh::X_CONTENT_TYPE_OPTIONS; if id == kh::X_REQUEST_ID { self.head_has_request_id = true; } let extra = self.fallback_extra(); self.head.as_mut().map_or(Ok(()), |w| w.put_pair_known(g::PAIR, id, name, value, extra)) } else { Ok(()) } }
        fn replaces_header(&self, id: u16, name: &str) -> bool { use busbar_plugin_sdk::slab::known_header as kh; !self.has_trailers() && ((self.operator && self.unit.request_id != 0 && id == kh::X_REQUEST_ID) || (self.suppress_retry_after && id == kh::RETRY_AFTER) || self.cold.as_deref().and_then(|c| c.stamp.as_ref()).is_some_and(|(s, _)| s.eq_ignore_ascii_case(name))) }
        /// Takes the buffered head, stamping `x-request-id: r_<hex>` if neither core nor the plane set one.
        fn take_head(&mut self) -> Result<Option<HeadBuf>, String> { let Some(mut head) = self.head.take() else { return Ok(None); }; if self.unit.request_id != 0 && !self.head_has_request_id { head.put_rid(self.unit.request_id)?; self.head_has_request_id = true; } Ok(Some(head)) }
        /// Whether a complete buffered response can skip mid-exchange flushing so `run()` coalesces
        /// `E_HEAD | [E_BODY |] E_END` into one `Session::emit` + one `write()` after settlement.
        fn can_defer_final_flush(&self) -> bool { self.pending_end && !self.began && self.error.is_none() && !self.has_trailers() && self.unit.status != 101 }
    }

    impl_one! {
        /// Appends configured `Strict-Transport-Security` / `X-Content-Type-Options: nosniff` directly
        /// into `head` when absent (skipping 101 Switching Protocols) so `carriers.rs` skips `with_stamped_head`.
        fn stamp_security_head(&mut self, head: &mut HeadBuf) -> Result<(), String> { if self.unit.status == 101 { return Ok(()); } let (mut err, saw_hsts, saw_nosniff) = (None, self.saw_hsts, self.saw_nosniff); self.out.with_security_policy(&mut |hsts, nosniff| { if !saw_hsts { if let Some(v) = hsts { if let Err(e) = head.put_pair(g::PAIR, "strict-transport-security", v.as_bytes()) { err = Some(e); return; } } }; if nosniff && !saw_nosniff { if let Err(e) = head.put_raw_plain(&NOSNIFF_PAIR_REC) { err = Some(e); } } }); err.map_or(Ok(()), Err) }
        /// Sends any buffered head and/or first body chunk (coalescing `E_HEAD | E_BODY` when both are present).
        fn flush_pending(&mut self) -> Result<(), String> { if ((self.output_gate_held() > 0 && !self.ended) || self.has_auth_settle()) && self.head.is_some() && self.unit.status != 101 { return Ok(()); } let body = self.pending_body.take(); match (self.take_head()?, body) { (Some(mut head), Some(body)) => { self.stamp_security_head(&mut head)?; self.send_stamped(t::E_HEAD | t::E_BODY, 0, &[head.as_bytes(), body.as_slice()], true) } (Some(mut head), None) => { self.stamp_security_head(&mut head)?; self.send_stamped(t::E_HEAD, 0, &[head.as_bytes()], true) } (None, Some(body)) => self.emit(t::E_BODY, &[body.as_slice()]), (None, None) => Ok(()) } }
    }

    impl_one! {
        /// How long a response body may stay silent once its head arrived.
        fn body_idle(&self) -> Duration { self.head_timeout.max(BODY_IDLE) }
        fn finish_answer(&mut self, ok: bool) { let run = self.cold.as_deref_mut().and_then(|c| c.staged_run.take()); if !ok { self.staged_usage.clear(); return; } self.usage_moves += u64::from(!self.staged_usage.is_empty()); let (staged, unit, no_err) = (&mut self.staged_usage, &mut self.unit, self.error.is_none());
            if let Some(run_ref) = run { let mut rc = Vec::new(); staged.drain_into(|c, m| { if matches!(c.as_ref(), "per_request" | "per_session") { unit.ledger_cow(c, m); } else if m > 0 { rc.push((c, m)); } }); if no_err { if self.extra_plane_slots.0.is_some_and(crate::audit::Ledger::money_unavailable) { self.billing_unavailable = true; self.error = Some("money billing durability unavailable".to_owned()); } else { self.pending_runs.push((run_ref, rc)); } } } else { staged.drain_into(|c, m| { if no_err || matches!(c.as_ref(), "per_request" | "per_session") { unit.ledger_cow(c, m); } }); }
            if let (Some(cap), Some(ledger)) = (self.cap.filter(|cap| !cap.over.get()), self.extra_plane_slots.0) { if ledger.spent_past(&self.unit, cap.nanos) { cap.over.set(true); self.error.get_or_insert_with(|| "the child call spent its grant".to_owned()); } } }
        /// The unit's child-call slots, made at the first ask.
        fn child_slots(&mut self) -> Arc<crate::hooks::ChildSlots> { Arc::clone(self.child_slots.get_or_insert_with(Arc::default)) }
        /// The caller's key, read only when a hook of `attached` may be shown it (`user: ro`).
        fn caller_key(&self, hooks: &crate::hooks::HookRuntime, attached: &[&str]) -> Option<crate::authn::Key> { if !hooks.wants_user(attached) { return None; } self.keys?.entry(self.unit.key.as_deref()?).map(|e| e.key.clone()) }
        fn has_response(&self) -> bool { self.began || self.head.is_some() || self.pending_end || self.cold.as_deref().is_some_and(|c| c.output_gate_ended) }
        /// Drops what was made for the caller and not sent; the unit counts only the bytes that were.
        fn clear_pending_response(&mut self) { let gate_len = self.cold.as_deref().and_then(|c| c.output_gate_buf.as_ref()).map_or(0, SecureVec::len); let held = self.pending_body.as_ref().map_or(0, |b| b.as_slice().len()) + gate_len; self.unit.body_bytes = if self.began { self.unit.body_bytes.saturating_sub(held as u64) } else { 0 }; self.head = None; self.head_has_request_id = false; self.pending_body = None; self.suppress_retry_after = false; self.pending_end = false; if let Some(c) = self.cold.as_deref_mut() { c.output_gate_msg_bytes = 0; c.trailers = None; c.exhaust_retry = None; c.output_gate_buf = None; c.output_gate_held = 0; c.output_gate_msgs.clear(); c.output_gate_ended = false; c.settle_body.clear(); } (self.saw_hsts, self.saw_nosniff) = (false, false); }
        /// Whether the answer may not end: a hook refused it, or its key no longer stands (the late end says which and cuts it).
        fn barred(&self) -> bool { self.vetoed || self.standing.as_ref().is_some_and(|st| st.now_lost().is_some()) }
        /// Takes back an `END` the plane stated before its upstream's answer `failed`: a truncated answer never ends cleanly.
        fn void_end(&mut self, relay: &Relay<'_>, failed: bool) { if failed && relay.headed && !relay.ended { if self.pending_end { (self.pending_end, self.ended) = (false, false); }; if let Some(c) = self.cold.as_deref_mut() { c.output_gate_ended = false; } } }
        /// Sends the held last body, with `END` when nothing is left that can still refuse the answer, before anything is awaited.
        fn finish_tail(&mut self, clean: bool) { if !std::mem::take(&mut self.tail) { return; }; if clean && self.pending_end && self.pending_body.is_some() && self.session_closed && self.error.is_none() && self.pending_runs.is_empty() && !self.has_trailers() && !self.has_auth_settle() && !self.barred() { if let Err(why) = self.emit_pending_end() { self.error.get_or_insert(why); } } else { self.record_flush(); } }
        fn emit_pending_end(&mut self) -> Result<(), String> { if !std::mem::take(&mut self.pending_end) { return Ok(()); } let body = self.pending_body.take(); let trailers = self.cold.as_deref_mut().and_then(|c| c.trailers.take()); match (self.take_head()?, body, trailers) { (Some(mut head), Some(body), None) => { self.stamp_security_head(&mut head)?; self.send_stamped(t::E_HEAD | t::E_BODY | t::E_END, 0, &[head.as_bytes(), body.as_slice(), &[]], true) } (Some(mut head), None, None) => { self.stamp_security_head(&mut head)?; self.send_stamped(t::E_HEAD | t::E_END, 0, &[head.as_bytes(), &[]], true) } (None, Some(body), None) => self.emit(t::E_BODY | t::E_END, &[body.as_slice(), &[]]), (None, None, Some(trailers)) => self.emit(t::E_TRAILERS | t::E_END, &[trailers.as_bytes(), &[]]), (None, None, None) => self.emit(t::E_END, &[&[]]), (head, body, trailers) => { self.head = head; self.pending_body = body; self.flush_pending().and_then(|()| match trailers { Some(trailers) => self.emit(t::E_TRAILERS | t::E_END, &[trailers.as_bytes(), &[]]), None => self.emit(t::E_END, &[&[]]) }) } } }
        fn record_flush(&mut self) { if let Err(why) = self.flush_pending() { self.error.get_or_insert(why); } }
        fn emit(&mut self, pieces: u32, parts: &[&[u8]]) -> Result<(), String> { self.send(pieces, 0, parts) }
        fn send(&mut self, pieces: u32, flags: u32, parts: &[&[u8]]) -> Result<(), String> { self.send_stamped(pieces, flags, parts, false) }
        fn send_stamped(&mut self, pieces: u32, flags: u32, parts: &[&[u8]], head_stamped: bool) -> Result<(), String> { self.began = true; self.out.emit_stamped(pieces, flags, parts, head_stamped).inspect_err(|_| self.unit.end = End::CallerGone) }
    }
}

// The credential lines a request-signing style signs `ex` with (none for any other member): the plugin is lent the
// exchange's method, its full URL, its head's lines and the transport's defaults, and its body.
impl_one! {
    type SignedOut = (Vec<(Box<str>, SecureVec)>, Vec<(Box<str>, SecureVec)>, Option<SecureVec>, Option<Arc<busbar_host::mint::Minter>>);
    /// What an upstream's credential is resolved from: a plane's snapshot and its members' minters, by member index.
    pub(crate) trait Mints: Sync { fn mints(&self) -> (&crate::snapshot::Snapshot, &[Option<Arc<busbar_host::mint::Minter>>]); }
    impl Mints for Serving { fn mints(&self) -> (&crate::snapshot::Snapshot, &[Option<Arc<busbar_host::mint::Minter>>]) { (&self.snapshot, self.minters.as_slice()) } }
    /// The head of a plain HTTP exchange a held call opens, as a request's would be; or the status and reason it is not dialled.
    #[cfg(feature = "dtls")] pub(crate) async fn held_head(serving: &impl Mints, member: &Member, ex: &UpEx, dialled: &busbar_host::kinds::Transport) -> Result<HeadBuf, (u16, &'static str)> { let gone = (503u16, "upstream credential unavailable"); let minted = if ex.outbound == p::OUTBOUND_NONE { Vec::new() } else if member_minter(serving, member).is_some_and(|m| m.caller() && !m.challenge()) { return Err(gone); } else { minted_lines(serving, member, ex.scope.as_deref()).await.map_err(|_| gone)? }; let (lines, query) = probe_lines(serving, member, (ex, dialled), &minted).await.map_err(|_| gone)?; let carriers = &serving.mints().0.caller_carriers; let head = head_of(|| dialled.defaults(), carriers, member, ex, &lines, &query).map_err(|_| (502u16, "the upstream head does not fit"))?; let in_clear = !lines.is_empty() || !query.is_empty() || Records::new(head.as_bytes()).flatten().filter(|r| r.tag == g::PAIR).any(|r| r.pair().is_ok_and(|(n, v)| !v.is_empty() && is_withheld(n, carriers))); if let Some(refused) = member.plaintext_refusal(in_clear) { return Err(refused); } Ok(head) }
    fn member_minter<'a>(serving: &'a impl Mints, member: &Member) -> Option<&'a Arc<busbar_host::mint::Minter>> { let (snapshot, minters) = serving.mints(); snapshot.members.iter().position(|m| std::ptr::eq(m, member)).and_then(|at| minters.get(at)).and_then(Option::as_ref) }
    async fn signed(serving: &impl Mints, member: &Member, (ex, dialled): (&UpEx, &busbar_host::kinds::Transport)) -> Result<SignedOut, u32> { let Some(minter) = member_minter(serving, member).filter(|m| m.per_request()) else { return Ok((Vec::new(), Vec::new(), None, None)); }; let path = ex.path.as_deref().unwrap_or("/"); let joined = join_prefix(&member.prefix, path, ex.origin); let url = format!("{}://{}{joined}", member.scheme, member.authority); let method = ex.method.as_deref().unwrap_or("POST"); let mut lines: Vec<(&str, &[u8])> = ex.headers.iter().map(|(name, value)| (name.as_str(), value.as_slice())).collect(); for (name, value) in dialled.defaults() { if !lines.iter().any(|(held, _)| held.eq_ignore_ascii_case(name)) { lines.push((name, value)); } } let source = (serving.mints().0.term.as_str(), member.name.as_str(), member.upstream.as_str()); let framed = ex.open_body && minter.framed(); let (headers, query, seed) = minter.sign_for((method, &url), &lines, &ex.body, ex.scope.as_deref(), framed, source).await?; Ok((headers, query, seed, framed.then(|| Arc::clone(minter)))) }
}

impl_one! {
    async fn wait_lost(standing: Option<&crate::standing::Standing<'_>>) -> &'static str { match standing { Some(st) => st.lost().await, None => std::future::pending().await } }
    /// Polls `io` first, so `lost` is armed only while `io` is pending; `Err` is the revocation reason.
    async fn or_lost<T>(io: Pin<&mut impl std::future::Future<Output = T>>, lost: Pin<&mut impl std::future::Future<Output = &'static str>>) -> Result<T, &'static str> { tokio::select! { biased; done = io => Ok(done), why = lost => Err(why) } }
    fn cut_lost(standing: Option<&crate::standing::Standing<'_>>, why: &'static str, client: &mut ToClient<'_>, status: u32) -> Tried { standing.map_or(Tried::served(status), |st| revoked(st, why, client, status)) }
    /// Resolves once the caller has left while nothing is being written to it.
    async fn wait_gone(out: &crate::pipeline::DynOut<'_>, at: &mut tokio::time::Instant) { loop { tokio::time::sleep_until(*at).await; *at = tokio::time::Instant::now() + CALLER_POLL; if out.is_gone() { return; } } }
    async fn wait_line_stop(stop: &mut Option<tokio::sync::watch::Receiver<bool>>) { match stop.as_mut() { Some(rx) => { let _ = rx.wait_for(|&v| v).await; } None => std::future::pending().await } }
    async fn wait_wake(wake_at: Option<u64>) { match wake_at { Some(at) => { let mono = busbar_plugin_sdk::host_side::refresh_mono_ns(); tokio::time::sleep(Duration::from_nanos(at.saturating_sub(mono))).await; busbar_plugin_sdk::host_side::refresh_mono_ns(); } None => std::future::pending().await } }
    pub(crate) const fn msg_to_piece(flags: u32) -> u32 { (if flags & t::MSG_TEXT != 0 { p::P_TEXT } else { 0 }) | (if flags & t::MSG_BINARY != 0 { p::P_BINARY } else { 0 }) | (if flags & t::MSG_FIN != 0 { p::P_FIN } else { 0 }) }
}

async fn send_up_chunk(
    up: &mut Upstream,
    minter: Option<&busbar_host::mint::Minter>,
    chain: &mut Option<SecureVec>,
    is_ws: bool,
    (flags, bytes): (u32, &[u8]),
) -> Result<(), String> {
    if let (Some(m), Some(ch)) = (minter, chain.as_mut()) {
        let fr = m
            .frame(ch.as_slice(), bytes, false)
            .await
            .map_err(|c| format!("frame refused ({c})"))?;
        *ch = fr.chain_next;
        return up.send_body(0, &fr.out).await;
    }
    let arg = if is_ws { flags & MSG_MASK } else { 0 };
    up.send_body(arg, bytes).await
}

async fn drain_upstream(
    relay: &mut Relay<'_>,
    up: &mut Upstream,
    minter: Option<&busbar_host::mint::Minter>,
    chain: &mut Option<SecureVec>,
    is_msg: bool,
) -> bool {
    // A failed write is the upstream's failure: the reply is left unended, so the plane is told P_ERROR and the
    // member is charged with it.
    let mut failed = None;
    for (mf, mb) in relay.up_chunks.drain(..) {
        if let Err(why) = send_up_chunk(up, minter, chain, is_msg, (mf.unwrap_or(0), &mb)).await {
            failed = Some(why);
            break;
        }
    }
    if let Some(why) = failed {
        warn(&format!("upstream {}: {why}", relay.upstream));
        (relay.up_end, relay.up_cut, relay.reset) = (false, false, true);
        up.cut().await;
        return true;
    }
    if relay.up_cut {
        (relay.up_cut, relay.up_end) = (false, false);
        up.cut().await;
        return true;
    }
    if relay.up_end {
        relay.up_end = false;
        let fin_ok = if let (Some(m), Some(ch)) = (minter, chain.as_mut()) {
            match m.frame(ch.as_slice(), &[], true).await {
                Ok(fr) => {
                    *ch = fr.chain_next;
                    up.send_body(0, &fr.out).await.is_ok()
                }
                Err(_) => false,
            }
        } else {
            true
        };
        if !fin_ok || up.end_stream().await.is_err() {
            warn(&format!(
                "upstream {}: its request could not be ended",
                relay.upstream
            ));
            up.cut().await;
            relay.reset = true;
            return true;
        }
    }
    false
}

impl_one! {
    async fn end_upgraded( (serving, session, buf): (&Serving, &mut SessionHandle, &mut HostOut), (client, up): (&mut ToClient<'_>, &mut Upstream), (end_reason, close_reason): (u32, u32), unit_end: End, ) { let plane = &serving.plane; if !client.session_closed && plane.describe().flatten().any(|r| r.tag == p::tag::D_ENDING) { let mut raw = [0u8; 16]; raw[..4].copy_from_slice(&end_reason.to_le_bytes()); if end_reason == p::END_DRAINING { raw[8..16].copy_from_slice(&5_000u64.to_le_bytes()); } client.defer_end = true; if let Ok(ans) = Plane::piece(session, buf, p::FROM_CORE, p::P_ENDING, &raw) { let r = walk(plane, Call::Piece(p::FROM_CORE), &ans, &mut |item| { client.take(item); }); client.finish_answer(r.is_ok()); if r.is_ok() && client.session_closed { session.mark_retired(); } } let _ = drain_output_gate(serving, serving.snapshot.term.as_str(), client).await; client.pending_end = false; client.settle().await; fire_signals(serving, &mut client.pending_signals, client.who); let _ = client.flush_pending(); let _ = client.flush().await; }; if client.unit.end != End::CallerGone && !client.vetoed { client.unit.end = unit_end; } client.out.close(close_reason); let _ = client.flush().await; up.close(close_reason).await; }
}

enum CallerGrant {
    /// The lines an attempt carries and the stored grant they present (`None`: none).
    Lines(Vec<(Box<str>, SecureVec)>, Option<Presented>),
    Bare,
    Connect(Option<String>),
    Failed(u32),
}

impl_one! {
    fn is_withheld_known(id: u16, name: &str, carriers: &[String], admitted: &[String]) -> bool { use busbar_plugin_sdk::slab::known_header as kh; let fixed = if id != kh::NONE { matches!(id, kh::AUTHORIZATION | kh::COOKIE) } else { WITHHELD.iter().any(|w| w.eq_ignore_ascii_case(name)) }; fixed || carriers.iter().chain(admitted.iter()).any(|c| c.eq_ignore_ascii_case(name)) }
    fn is_withheld_with(name: &str, carriers: &[String], admitted: &[String]) -> bool { is_withheld_known(busbar_plugin_sdk::slab::known_header::NONE, name, carriers, admitted) }
    /// Whether `name` is withheld from a plane: a fixed credential field, one of `carriers`, or any admitted auth instance's
    /// declared carrier ([`crate::authn::with_carriers`]).
    pub(crate) fn is_withheld(name: &str, carriers: &[String]) -> bool { crate::authn::with_carriers(|admitted| is_withheld_with(name, carriers, admitted)) }
}

async fn check_grant_op<F: FnMut() -> Fut, Fut: std::future::Future<Output = bool>>(
    (inst, member, action, reason): (&str, &str, &str, &str),
    retry: bool,
    mut op: F,
) -> bool {
    if op().await || (retry && op().await) {
        return true;
    }
    warn(&format!(
        "caller grant {action} failed for instance `{inst}` member `{member}`"
    ));
    let labels = [("outcome", "denied"), ("reason", reason)];
    crate::metrics::count("busbar_credential_issues_total", &labels, 1);
    false
}

enum Settled {
    Connect(Option<String>),
    Stands,
    Denied,
}

type Presented = ([u8; 32], String, String);

type Challenge = (String, u16, Option<Presented>);

// Settles a member's FC_AUTH / FC_CHALLENGE refusal for a STYLE_CALLER binding without benching the member.
async fn settle_challenge(
    serving: &Serving,
    member: &Member,
    subject: Option<&str>,
    challenge: Option<Challenge>,
) -> Option<Settled> {
    let challenge = challenge?;
    let minter = member_minter(serving, member).filter(|m| m.caller())?;
    let settled = settle_caller(serving, member, (minter, subject), challenge).await;
    Some(settled.unwrap_or(Settled::Stands))
}

async fn settle_caller(
    serving: &Serving,
    member: &Member,
    (minter, subject): (&Arc<busbar_host::mint::Minter>, Option<&str>),
    (text, ch_status, presented): Challenge,
) -> Option<Settled> {
    minter.handles_caller_challenge(ch_status).then_some(())?;
    let unauthorized = ch_status == 401;
    let (c, sub) = serving.connections.as_ref().zip(subject)?;
    let (plugin, inst) = (serving.plugin_name(), serving.instance_name());
    let ids = (plugin, inst, sub, &*member.name);
    // A 401 always triggers grant drop/refresh rather than step-up regardless of `error` param.
    let drop = if ch_status == 401 || ch_status == 403 {
        crate::connections::challenged(&text, presented.is_some())?
            || (unauthorized && presented.is_some())
    } else {
        false
    };
    let challenged = (!text.is_empty()).then_some(text.as_str());
    if challenged.is_some() && c.challenges_spent(ids, &text, false).await? {
        return Some(Settled::Denied);
    }
    if let Some((digest, method, url)) = presented.filter(|_| drop) {
        // Act only on the grant that was actually refused; concurrent refreshes or callbacks stand.
        let grant = c.read_grant(plugin, inst, sub, ids.3).await??;
        if busbar_crypto::sha256(&grant) != digest {
            return None;
        }
        // A 401 on a presented grant refreshes it once (forced, claimed so no two replicas spend one refresh token,
        // for the request it was refused); a 401 again on the grant that refresh completed with drops it (any other
        // challenge on it stands). A marker for another grant (one a callback installed meanwhile) is dropped so its
        // own refresh comes next.
        let marker = match c.refresh_claim(ids).await? {
            Err(marker) if unauthorized && marker.strip_prefix(b"d") == Some(&digest[..]) => marker,
            Err(marker) => {
                let stale = marker.strip_prefix(b"d").is_some_and(|d| *d != digest);
                if stale {
                    let _ = c.refresh_swap(ids, &marker, None).await;
                }
                return None;
            }
            Ok(token) => match present_and_keep(
                (c, minter),
                ids,
                (method.as_str(), url.as_str()),
                (&grant, None, true),
            )
            .await
            {
                Ok((answer, kept)) => {
                    let now = match answer.grant_update {
                        Some(updated) => kept.then(|| busbar_crypto::sha256(&updated)),
                        None => Some(digest),
                    };
                    let _ = c.refresh_swap(ids, &token, now.as_ref()).await;
                    return None;
                }
                Err(code) if code == refused::R_CONNECT_REQUIRED => token,
                Err(_) => {
                    let _ = c.refresh_swap(ids, &token, None).await;
                    return None;
                }
            },
        };
        c.swap_grant(ids, &grant, &[]).await.then_some(())?;
        let _ = c.refresh_swap(ids, &marker, None).await;
    }
    let url =
        c.mint_connect_url_with_status((plugin, inst), sub, ids.3, challenged, Some(ch_status));
    Some(Settled::Connect(url.await))
}

// Presents a stored grant and, when that rotated it, keeps the new one; returns the answer and whether the store holds a
// grant that still stands. It is one task of its own: an attempt cut short never cancels it between the two, for the old
// grant is spent by then.
impl_one! {
    async fn present_and_keep((c, minter): (&Arc<crate::connections::Connections>, &Arc<busbar_host::mint::Minter>), (plugin, inst, sub, member): crate::connections::Ids<'_>, (method, url): (&str, &str), (grant, scope, forced): (&SecureVec, Option<&str>, bool)) -> Result<(busbar_plugin_sdk::host_side::codec::auth::OutboundAnswer, bool), u32> { let (c, minter, grant, scope) = (Arc::clone(c), Arc::clone(minter), grant.clone(), scope.map(str::to_owned)); let owned = [plugin, inst, sub, member, method, url].map(str::to_owned); let task = tokio::task::spawn_local(async move { let [plugin, inst, sub, member, method, url] = owned.each_ref().map(String::as_str); let ids = (plugin, inst, sub, member); let answer = minter.present_grant_scoped((method, url), &grant, scope.as_deref(), forced).await?; let Some(updated) = answer.grant_update.as_deref() else { return Ok::<_, u32>((answer, true)); }; let kept = || async { c.swap_grant(ids, &grant, updated).await || c.read_grant(plugin, inst, sub, member).await.flatten().is_some_and(|g| *g != *grant) }; let m = (inst, member, "update (after retry)", "grant_persist_failed"); let kept = check_grant_op(m, true, kept).await; Ok((answer, kept)) }); task.await.unwrap_or(Err(failed::F_UNAVAILABLE)) }
    async fn resolve_caller_grant(serving: &Serving, member: &Member, ex: &UpEx, subject: Option<&str>) -> CallerGrant { if ex.outbound == p::OUTBOUND_NONE { return CallerGrant::Lines(Vec::new(), None); } let Some(minter) = member_minter(serving, member).filter(|m| m.caller()) else { return CallerGrant::Lines(Vec::new(), None); }; let (plugin, inst) = (serving.plugin_name(), serving.instance_name()); if let Some((c, sub)) = serving.connections.as_ref().zip(subject) { let ids = (plugin, inst, sub, member.name.as_str()); let stored = || c.read_grant(plugin, inst, sub, ids.3); let mut read = stored().await; let (mut unread, mut again) = (read.is_none(), true); while let Some(Some(grant)) = read.take() { let joined = join_prefix(&member.prefix, ex.path.as_deref().unwrap_or("/"), ex.origin); let url = format!("{}://{}{joined}", member.scheme, member.authority); let method = ex.method.as_deref().unwrap_or("POST"); let fail = CallerGrant::Failed(busbar_plugin_sdk::fail::failed::F_UNAVAILABLE); match present_and_keep((c, minter), ids, (method, &url), (&grant, ex.scope.as_deref(), false)).await { Ok((_, false)) => return fail, Ok((ans, true)) => { let used = ans.grant_update.as_deref().unwrap_or(&grant); let presented = (busbar_crypto::sha256(used), method.to_owned(), url.clone()); return CallerGrant::Lines(ans.headers, Some(presented)); } Err(code) if code == refused::R_CONNECT_REQUIRED => { let m = (inst, member.name.as_str(), "delete", "grant_delete_failed"); let gone = || async { c.swap_grant(ids, &grant, &[]).await || stored().await.is_some_and(|g| g.as_deref() != Some(&*grant)) }; if !check_grant_op(m, false, gone).await { return fail; }; if std::mem::take(&mut again) { read = stored().await; unread = read.is_none(); } } Err(code) => return CallerGrant::Failed(code) } } if unread { return CallerGrant::Failed(busbar_plugin_sdk::fail::failed::F_UNAVAILABLE); }; if minter.challenge() { return CallerGrant::Bare; } let url = c.mint_connect_url((plugin, inst), sub, &member.name, None); return CallerGrant::Connect(url.await); } CallerGrant::Connect(None) }
}

// The credential lines `member`'s minting binding issues for an attempt (none for a member that mints nothing);
// `Err` with the refusal's code when it issues none, R_DENIED for a minting member with no binding (fail closed).
impl_one! {
    async fn minted_lines(serving: &impl Mints, member: &Member, scope: Option<&str>) -> Result<Vec<(Box<str>, SecureVec)>, u32> { if member.mints.is_none() { return Ok(Vec::new()); } let Some(minter) = member_minter(serving, member) else { return Err(refused::R_DENIED); }; let url = format!("{}://{}{}", member.scheme, member.authority, member.prefix); let target = ("POST", url.as_str()); let (plane, upstream) = (serving.mints().0.term.as_str(), member.upstream.as_str()); minter.lines_scoped(target, scope, plane, &member.name, upstream).await }
}

/// The answer is cut, as revoked, because the key it was admitted on no longer stands: the engine says so, the
/// connection ends, and nothing is retried. A unit whose answer had begun settles as a cut answer; one cut before its
/// head is a refusal, never core's 502.
fn revoked(
    standing: &crate::standing::Standing<'_>,
    why: &'static str,
    client: &mut ToClient<'_>,
    status: u32,
) -> Tried {
    standing.say(why);
    client.unit.end = if client.began {
        End::Failed
    } else {
        End::Refused("revoked")
    };
    client.clear_pending_response();
    client.out.cut();
    Tried::served(status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_faults_do_not_include_upstream_timeouts_or_shared_limits() {
        for status in [400, 404, 409, 422] {
            assert!(callers_fault(status, false));
        }
        for status in [401, 403, 429] {
            assert!(callers_fault(status, true));
            assert!(!callers_fault(status, false));
        }
        assert!(!callers_fault(408, true));
        assert!(!callers_fault(502, false));
    }

    #[test]
    fn a_failed_client_flush_records_caller_gone() {
        struct Gone;
        impl Respond for Gone {
            fn emit(&mut self, _: u32, _: u32, _: &[&[u8]]) -> Result<(), String> {
                Ok(())
            }
            async fn flush(&mut self) -> Result<(), String> {
                Err("closed".into())
            }
            fn cut(&mut self) {}
        }
        let mut sink = Gone;
        let cell = std::cell::RefCell::new(crate::pipeline::Wrapped::new(&mut sink, None));
        let state = Cell::new(crate::pipeline::AsyncState::Idle);
        let mut client = ToClient::new(crate::pipeline::DynOut::new(&cell, &state));
        let mut res = Ok(());
        {
            let inner = std::pin::pin!(async {
                res = client.flush().await;
            });
            busbar_host::rt::current_thread()
                .expect("runtime")
                .block_on(crate::pipeline::drive_loop(&cell, &state, inner));
        }
        assert!(res.is_err());
        assert_eq!(client.unit.end, End::CallerGone);
    }

    #[test]
    fn failed_client_flush_still_admits_staged_pending_runs() {
        struct Gone;
        impl Respond for Gone {
            fn emit(&mut self, _: u32, _: u32, _: &[&[u8]]) -> Result<(), String> {
                Ok(())
            }
            async fn flush(&mut self) -> Result<(), String> {
                Err("closed".into())
            }
            fn cut(&mut self) {}
        }
        let ledger = crate::audit::Ledger::default();
        ledger.declare(vec![("llm".into(), "input".into())]);
        let mut sink = Gone;
        let cell = std::cell::RefCell::new(crate::pipeline::Wrapped::new(&mut sink, None));
        let state = Cell::new(crate::pipeline::AsyncState::Idle);
        let mut client = ToClient::new(crate::pipeline::DynOut::new(&cell, &state));
        client.unit.instance = "llm".into();
        client.unit.member = Some("gpt-4".into());
        client.unit.key = Some("vk_1".into());
        client.unit.money = true;
        client.unit.arrived_ms = crate::trust::now_ms();
        client.extra_plane_slots = ExtraPlaneSlots(Some(&ledger), 0, 0);
        client.cold_mut().staged_run = Some("run-gone-1".to_owned());
        client.staged_usage.stage("input", 2_000_000);
        client.finish_answer(true);
        assert_eq!(client.pending_runs.len(), 1);
        let mut flush_res: Result<(), String> = Ok(());
        {
            let inner = std::pin::pin!(async {
                flush_res = client.flush().await;
            });
            busbar_host::rt::current_thread()
                .expect("runtime")
                .block_on(crate::pipeline::drive_loop(&cell, &state, inner));
        }
        assert!(flush_res.is_err());
        assert_eq!(client.unit.end, End::CallerGone);
        finish_client_runs(&crate::pipeline::WorkBook::default(), false, &mut client);
        assert!(client.pending_runs.is_empty());
        let usage = ledger.usage(&|_| None);
        assert!(
            usage.contains(r#""input":{"count":2,"cost":0}"#),
            "staged RunUsage must be metered: {usage}"
        );
        assert!(
            usage.contains(r#""id":"vk_1""#),
            "staged RunUsage must stay attributed to vk_1: {usage}"
        );
    }

    #[test]
    fn synchronous_client_emit_error_preserves_previously_staged_pending_runs() {
        struct FailEmit;
        impl Respond for FailEmit {
            fn emit(&mut self, _: u32, _: u32, _: &[&[u8]]) -> Result<(), String> {
                Err("sync emit closed".into())
            }
            async fn flush(&mut self) -> Result<(), String> {
                Ok(())
            }
            fn cut(&mut self) {}
        }
        let ledger = crate::audit::Ledger::default();
        ledger.declare(vec![("llm".into(), "input".into())]);
        let mut sink = FailEmit;
        let cell = std::cell::RefCell::new(crate::pipeline::Wrapped::new(&mut sink, None));
        let state = Cell::new(crate::pipeline::AsyncState::Idle);
        let mut client = ToClient::new(crate::pipeline::DynOut::new(&cell, &state));
        client.unit.instance = "llm".into();
        client.unit.member = Some("gpt-4".into());
        client.unit.key = Some("vk_2".into());
        client.unit.money = true;
        client.unit.arrived_ms = crate::trust::now_ms();
        client.extra_plane_slots = ExtraPlaneSlots(Some(&ledger), 0, 0);
        // Answer 1 succeeded and staged billable usage into pending_runs.
        client.cold_mut().staged_run = Some("run-prior-1".to_owned());
        client.staged_usage.stage("input", 3_000_000);
        client.finish_answer(true);
        assert_eq!(client.pending_runs.len(), 1);
        // Answer 2 hits a synchronous client emission error while staging a second run.
        client.cold_mut().staged_run = Some("run-failed-2".to_owned());
        client.staged_usage.stage("input", 5_000_000);
        client.take(PlaneOut::Body(b"hello"));
        assert!(client.error.is_some());
        client.finish_answer(true);
        // Prior staged run must remain in pending_runs (and failed run must not be pushed).
        assert_eq!(client.pending_runs.len(), 1);
        assert_eq!(client.pending_runs[0].0, "run-prior-1");
        finish_client_runs(&crate::pipeline::WorkBook::default(), false, &mut client);
        assert!(client.pending_runs.is_empty());
        let usage = ledger.usage(&|_| None);
        assert!(
            usage.contains(r#""input":{"count":3,"cost":0}"#),
            "prior staged RunUsage must still be metered after sync emit failure: {usage}"
        );
    }

    #[test]
    fn the_failover_budget_stops_a_stalled_dial_but_spares_an_answering_stream() {
        busbar_host::rt::current_thread()
            .expect("runtime")
            .block_on(async {
                let answered = Cell::new(false);
                let sent = Cell::new(false);
                let left = Duration::from_millis(5);
                let stalled = before_head(left, &answered, &sent, std::future::pending()).await;
                assert!(matches!(
                    stalled,
                    Ok(Tried::Failed {
                        status: 503,
                        unpenalized: true,
                        indeterminate: false,
                        ..
                    })
                ));
                let sent_stall = Cell::new(true);
                let post_write =
                    before_head(left, &answered, &sent_stall, std::future::pending()).await;
                assert!(matches!(
                    post_write,
                    Ok(Tried::Failed {
                        status: 504,
                        unpenalized: false,
                        indeterminate: true,
                        ..
                    })
                ));
                let stream = async {
                    answered.set(true);
                    tokio::time::sleep(left * 2).await;
                    Ok(Tried::served(200))
                };
                let live = before_head(left, &answered, &sent, stream).await;
                assert!(matches!(live, Ok(Tried::Served { status: 200, .. })));
            });
    }

    fn head(pairs: &[(&str, &str)]) -> Reply {
        let mut head = Reply::new();
        head.put_pod(g::H_STATUS, &U32Rec { value: 200, _r: 0 })
            .expect("fits");
        for (name, value) in pairs {
            head.put_pair(g::PAIR, name, value.as_bytes())
                .expect("fits");
        }
        head
    }

    #[test]
    fn the_upstream_head_loses_its_hop_by_hop_fields() {
        let given = head(&[
            ("content-type", "application/json"),
            ("Connection", "keep-alive, x-trace"),
            ("transfer-encoding", "chunked"),
            ("x-trace", "1"),
            ("x-request-id", "abc"),
        ]);
        let piece = upstream_head(Records::new(given.as_bytes()));
        let names: Vec<&str> = Records::new(piece.as_bytes())
            .flatten()
            .filter_map(|rec| rec.pair().ok().map(|(n, _)| n))
            .collect();
        assert_eq!(names, ["content-type", "x-request-id"]);
        let status = Records::new(piece.as_bytes())
            .flatten()
            .find(|rec| rec.tag == g::H_STATUS)
            .and_then(|rec| rec.pod::<U32Rec>().ok())
            .map(|s| s.value);
        assert_eq!(status, Some(200));
    }

    #[test]
    fn the_request_head_carries_the_dialled_transports_defaults() {
        let member = Member {
            scheme: "https".into(),
            authority: "upstream.test".into(),
            ..Member::default()
        };
        let ex = UpEx {
            method: Some("POST".into()),
            path: Some("/v1/call".into()),
            headers: vec![(
                "content-type".into(),
                b"application/custom-proto".to_vec().into(),
            )],
            ..UpEx::default()
        };
        // The dialled (custom-proto) transport's defaults; a field the exchange states is never doubled.
        let dialled = [
            ("x-proto-default", b"1".as_slice()),
            ("content-type", b"application/default".as_slice()),
        ];
        let head = head_of(|| dialled.iter().copied(), &[], &member, &ex, &[], &[]).expect("fits");
        let pairs: Vec<(&str, &[u8])> = Records::new(head.as_bytes())
            .flatten()
            .filter_map(|rec| rec.pair().ok())
            .collect();
        assert!(pairs.contains(&("x-proto-default", b"1".as_slice())));
        let types: Vec<_> = pairs.iter().filter(|(n, _)| *n == "content-type").collect();
        assert_eq!(
            types,
            [&("content-type", b"application/custom-proto".as_slice())]
        );
        // An uncredentialed exchange withholds a default named as a caller carrier.
        let bare = UpEx {
            outbound: p::OUTBOUND_NONE,
            ..UpEx::default()
        };
        let carriers = ["x-proto-default".to_owned()];
        let head = head_of(
            || dialled.iter().copied(),
            &carriers,
            &member,
            &bare,
            &[],
            &[],
        )
        .expect("fits");
        assert!(!has_field(head.as_bytes(), "x-proto-default"));
        assert!(has_field(head.as_bytes(), "content-type"));
    }

    #[test]
    fn a_head_states_a_field_whatever_its_case() {
        let given = head(&[("Accept", "*/*")]);
        assert!(has_field(given.as_bytes(), "accept"));
        assert!(!has_field(given.as_bytes(), "authorization"));
    }

    #[test]
    fn declared_caller_carriers_are_withheld_from_plane_headers() {
        let carriers = ["api-key".to_owned(), "custom-token".to_owned()];
        assert!(is_withheld("Authorization", &carriers));
        assert!(is_withheld("API-Key", &carriers));
        assert!(is_withheld("custom-token", &carriers));
        assert!(!is_withheld("content-type", &carriers));
    }

    #[test]
    fn every_admitted_auth_carrier_is_withheld_from_plane_headers() {
        crate::authn::register_carriers(&["x-audit84-session-token"]);
        assert!(is_withheld("X-Audit84-Session-Token", &[]));
        assert!(!is_withheld("x-audit84-other", &[]));
    }

    #[tokio::test]
    async fn persist_and_delete_grant_record_failures() {
        let fail_metric = |reason: &str| {
            crate::metrics::registry()
                .default_families()
                .into_iter()
                .find(|f| f.name == "busbar_credential_issues_total")
                .and_then(|f| {
                    f.samples.into_iter().find(|s| {
                        s.labels
                            .iter()
                            .any(|(k, v)| k == "outcome" && v == "denied")
                            && s.labels.iter().any(|(k, v)| k == "reason" && v == reason)
                    })
                })
                .map_or(0.0, |s| s.value)
        };

        // First attempt fails, retry succeeds: no failure metric increment.
        let before = fail_metric("grant_persist_failed");
        let mut tries = 0u32;
        let ok = check_grant_op(
            ("tools", "m1", "update", "grant_persist_failed"),
            true,
            || {
                tries += 1;
                let succeed = tries == 2;
                async move { succeed }
            },
        )
        .await;
        assert!(ok);
        assert_eq!(tries, 2);
        assert!((fail_metric("grant_persist_failed") - before).abs() < f64::EPSILON);

        // Both attempts fail: returns false, warns, and increments failure counter.
        let mut tries = 0u32;
        let ok = check_grant_op(
            ("tools", "m1", "update", "grant_persist_failed"),
            true,
            || {
                tries += 1;
                async { false }
            },
        )
        .await;
        assert!(!ok);
        assert_eq!(tries, 2);
        assert!((fail_metric("grant_persist_failed") - (before + 1.0)).abs() < f64::EPSILON);

        // Delete grant failure also records metric and returns false.
        let del_before = fail_metric("grant_delete_failed");
        assert!(
            check_grant_op(
                ("tools", "m1", "delete", "grant_delete_failed"),
                false,
                || async { true }
            )
            .await
        );
        assert!((fail_metric("grant_delete_failed") - del_before).abs() < f64::EPSILON);
        assert!(
            !check_grant_op(
                ("tools", "m1", "delete", "grant_delete_failed"),
                false,
                || async { false }
            )
            .await
        );
        assert!((fail_metric("grant_delete_failed") - (del_before + 1.0)).abs() < f64::EPSILON);
    }

    #[test]
    fn run_usage_only_strips_classes_on_already_claimed_and_bills_caller_otherwise() {
        let book = crate::pipeline::WorkBook::default();
        let run_ref = book
            .open(Some("alice"), Some("k_orig"), Some("g_orig"), "t1")
            .expect("open");
        let make_unit = |money: bool| Unit {
            key: Some("k_poll".into()),
            group: Some("g_poll".into()),
            money,
            ..Unit::default()
        };
        let classes = || vec![(Cow::Borrowed("input"), 5_000_000)];
        // First claim bills original opener key/group via meter_run.
        let u1 = make_unit(false);
        let (ru, rc) = apply_run_usage_classes(&book, Some("alice"), &run_ref, classes(), &u1)
            .expect("claimed");
        assert_eq!(ru.key.as_deref(), Some("k_orig"));
        assert_eq!(ru.group.as_deref(), Some("g_orig"));
        assert!(ru.money);
        assert_eq!(rc, classes());

        // Second claim (AlreadyClaimed) emits no meter_run (prevents double billing).
        let u2 = make_unit(true);
        assert!(apply_run_usage_classes(&book, Some("alice"), &run_ref, classes(), &u2).is_none());

        // Missing run on money or non-money routes bills caller's own key/group via meter_run (no unbilled leak).
        let u3 = make_unit(true);
        let (ru3, rc3) =
            apply_run_usage_classes(&book, Some("alice"), "restarted-run", classes(), &u3)
                .expect("fallback money");
        assert_eq!(ru3.key.as_deref(), Some("k_poll"));
        assert_eq!(ru3.group.as_deref(), Some("g_poll"));
        assert!(ru3.money);
        assert_eq!(rc3, classes());

        // Once for its reference, however often it is stated.
        assert!(
            apply_run_usage_classes(&book, Some("alice"), "restarted-run", classes(), &u3)
                .is_none()
        );

        let u4 = make_unit(false);
        let (ru4, rc4) =
            apply_run_usage_classes(&book, Some("alice"), "restarted-run-2", classes(), &u4)
                .expect("fallback non-money");
        assert_eq!(ru4.key.as_deref(), Some("k_poll"));
        assert_eq!(ru4.group.as_deref(), Some("g_poll"));
        assert!(ru4.money);
        assert_eq!(rc4, classes());
    }

    #[test]
    fn rv_accept_refuses_anonymous_and_unverified_callers() {
        let grants = Grants::stated([("allowed_streams", vec!["realtime".to_owned()])]);
        let key = crate::authn::Principal::Key {
            id: "k1".into(),
            admin: None,
            held: crate::authn::Held {
                g: "1".into(),
                exp: 0,
            },
        };
        assert!(!rv_accept_allowed(
            None,
            None,
            &grants,
            "streams",
            Some("realtime")
        ));
        assert!(!rv_accept_allowed(
            None,
            Some(&crate::authn::Principal::Anonymous),
            &grants,
            "streams",
            Some("realtime")
        ));
        assert!(!rv_accept_allowed(
            Some("anon"),
            Some(&crate::authn::Principal::Anonymous),
            &grants,
            "streams",
            Some("realtime")
        ));
        assert!(!rv_accept_allowed(
            Some("alice"),
            None,
            &grants,
            "streams",
            Some("realtime")
        ));
        assert!(rv_accept_allowed(
            Some("alice"),
            Some(&key),
            &grants,
            "streams",
            Some("realtime")
        ));
        assert!(!rv_accept_allowed(
            Some("alice"),
            Some(&key),
            &grants,
            "streams",
            Some("other")
        ));
    }

    #[test]
    fn chan_loop_is_not_idle_while_channels_or_exchanges_are_pending() {
        let mut ctx = ChanLoop::from_ups(Ups::default());
        assert!(ctx.is_idle());
        ctx.pending_chans.push_back(ChannelAsk {
            exchange: 1,
            carrier: 0,
            flags: 0,
            framing: 0,
            key: String::new(),
            head: SecureVec::new(),
        });
        assert!(!ctx.is_idle());
        ctx.pending_chans.clear();
        ctx.extra.push_back(UpEx::default());
        assert!(!ctx.is_idle());
        ctx.extra.clear();
        ctx.finished = true;
        assert!(!ctx.is_idle());
    }

    #[test]
    fn over_refusal_maps_unpriced_to_409_unpriced_class() {
        let over = crate::audit::Refused {
            metric: busbar_config::Metric::Budget,
            text: "cannot establish monetary budget spend".into(),
            retry_s: None,
            disabled: false,
            stalled: false,
            unit_budget: false,
            unpriced: true,
        };
        assert_eq!(
            over_refusal(&over),
            (409, refused::R_CONFLICT, "unpriced_class")
        );
    }

    #[test]
    fn non_streaming_response_coalesces_head_body_end_into_one_emit_and_streaming_does_not_delay() {
        #[derive(Default)]
        struct Capture {
            emits: std::cell::RefCell<Vec<(u32, Vec<Vec<u8>>)>>,
        }
        impl crate::pipeline::SyncRespond for Capture {
            fn emit(&self, pieces: u32, _arg: u32, parts: &[&[u8]]) -> Result<(), String> {
                self.emits
                    .borrow_mut()
                    .push((pieces, parts.iter().map(|p| p.to_vec()).collect()));
                Ok(())
            }
            fn cut(&self) {}
            fn waited(&self, _upstream: Duration) {}
            fn upgrade(&self) -> bool {
                false
            }
            fn has_pending(&self) -> bool {
                true
            }
            fn close(&self, _reason: u32) {}
        }

        // Complete non-streaming response defers mid-exchange flush and coalesces into one emit.
        let cap = Capture::default();
        let state = Cell::new(crate::pipeline::AsyncState::Idle);
        let mut client = ToClient::new(crate::pipeline::DynOut::new(&cap, &state));
        client.take(PlaneOut::Respond { status: 200 });
        client.take(PlaneOut::Header("content-type", b"application/json"));
        client.take(PlaneOut::Body(b"{\"ok\":true}"));
        client.take(PlaneOut::End);
        assert!(client.can_defer_final_flush());
        assert!(!client.began);
        assert!(cap.emits.borrow().is_empty());
        client.emit_pending_end().expect("coalesced emit");
        assert_eq!(cap.emits.borrow().len(), 1);
        assert_eq!(cap.emits.borrow()[0].0, t::E_HEAD | t::E_BODY | t::E_END);
        assert_eq!(cap.emits.borrow()[0].1[1], b"{\"ok\":true}");

        // Head-only response (204) coalesces E_HEAD | E_END into one emit.
        let cap2 = Capture::default();
        let mut c2 = ToClient::new(crate::pipeline::DynOut::new(&cap2, &state));
        c2.take(PlaneOut::Respond { status: 204 });
        c2.take(PlaneOut::End);
        assert!(c2.can_defer_final_flush());
        c2.emit_pending_end().expect("head+end emit");
        assert_eq!(cap2.emits.borrow().len(), 1);
        assert_eq!(cap2.emits.borrow()[0].0, t::E_HEAD | t::E_END);

        // Streaming first chunk (no End) is never deferred.
        let cap3 = Capture::default();
        let mut c3 = ToClient::new(crate::pipeline::DynOut::new(&cap3, &state));
        c3.take(PlaneOut::Respond { status: 200 });
        c3.take(PlaneOut::Body(b"data: 1\n\n"));
        assert!(!c3.can_defer_final_flush());
        c3.record_flush();
        assert_eq!(cap3.emits.borrow().len(), 1);
        assert_eq!(cap3.emits.borrow()[0].0, t::E_HEAD | t::E_BODY);

        // Trailers flush head+body before trailers and emit E_TRAILERS | E_END cleanly.
        let cap4 = Capture::default();
        let mut c4 = ToClient::new(crate::pipeline::DynOut::new(&cap4, &state));
        c4.take(PlaneOut::Respond { status: 200 });
        c4.take(PlaneOut::Body(b"hi"));
        c4.take(PlaneOut::Trailers);
        c4.take(PlaneOut::Header("x-trailer", b"1"));
        c4.take(PlaneOut::End);
        assert!(!c4.can_defer_final_flush());
        c4.emit_pending_end().expect("trailers+end emit");
        assert_eq!(cap4.emits.borrow().len(), 2);
        assert_eq!(cap4.emits.borrow()[0].0, t::E_HEAD | t::E_BODY);
        assert_eq!(cap4.emits.borrow()[1].0, t::E_TRAILERS | t::E_END);

        // Late error before emit_pending_end clears buffered response with zero emitted bytes.
        let cap5 = Capture::default();
        let mut c5 = ToClient::new(crate::pipeline::DynOut::new(&cap5, &state));
        c5.take(PlaneOut::Respond { status: 200 });
        c5.take(PlaneOut::Body(b"secret"));
        c5.take(PlaneOut::End);
        assert!(c5.can_defer_final_flush());
        c5.clear_pending_response();
        c5.emit_pending_end().expect("nothing is held");
        c5.record_flush();
        assert!(!c5.began);
        assert!(cap5.emits.borrow().is_empty());
    }

    #[test]
    fn head_buf_grows_above_initial_capacity_and_upstream_head_fast_path_drops_keep_alive() {
        let mut hb = HeadBuf::take();
        hb.put_pod(g::H_STATUS, &U32Rec { value: 200, _r: 0 })
            .expect("status");
        let big = vec![b'x'; 700];
        hb.put_pair(g::PAIR, "x-big", &big).expect("grow");
        assert!(hb.as_bytes().len() > 700);
        assert!(has_field(hb.as_bytes(), "x-big"));
        drop(hb);

        let given = head(&[
            ("content-type", "application/json"),
            ("connection", "keep-alive"),
            ("x-ok", "1"),
        ]);
        let piece = upstream_head(Records::new(given.as_bytes()));
        let names: Vec<&str> = Records::new(piece.as_bytes())
            .flatten()
            .filter_map(|rec| rec.pair().ok().map(|(n, _)| n))
            .collect();
        assert_eq!(names, ["content-type", "x-ok"]);
    }

    #[test]
    fn plane_audit_queue_saturation_marks_billing_unavailable_instead_of_bad_gateway() {
        struct NoOut;
        impl crate::pipeline::SyncRespond for NoOut {
            fn emit(&self, _pieces: u32, _arg: u32, _parts: &[&[u8]]) -> Result<(), String> {
                Ok(())
            }
            fn cut(&self) {}
            fn waited(&self, _upstream: Duration) {}
            fn upgrade(&self) -> bool {
                false
            }
            fn has_pending(&self) -> bool {
                false
            }
            fn close(&self, _reason: u32) {}
        }

        let (store, _held) = crate::journal::fixture::store("plane-audit-503");
        let ledger = crate::audit::Ledger::new(Vec::new(), Vec::new());
        ledger.attach_journal_store(store).expect("attach");
        ledger.set_notary_live_for_test(true);
        while ledger.try_reserve_plane_row() == Ok(true) {}
        assert_eq!(ledger.try_reserve_plane_row(), Err(()));

        let state = Cell::new(crate::pipeline::AsyncState::Idle);
        let mut client = ToClient::new(crate::pipeline::DynOut::new(&NoOut, &state));
        client.extra_plane_slots = ExtraPlaneSlots(Some(&ledger), 0, 0);
        client.take(PlaneOut::Audit {
            verdict: p::AUDIT_REJECTED,
            action: "tools/call",
            resource: "echo",
        });
        assert!(
            client.error.is_some(),
            "saturated plane audit queue must fail closed"
        );
        assert!(
            client.billing_unavailable,
            "saturated plane audit queue must surface 503 durability_unavailable, not 502 bad_gateway"
        );
    }

    #[test]
    fn upstream_head_strips_all_multiple_connection_nominations() {
        let given = head(&[
            ("connection", "x-hop-a"),
            ("connection", "x-hop-b"),
            ("x-hop-a", "secret-a"),
            ("x-hop-b", "secret-b"),
            ("x-keep", "ok"),
        ]);
        let piece = upstream_head(Records::new(given.as_bytes()));
        let names: Vec<&str> = Records::new(piece.as_bytes())
            .flatten()
            .filter_map(|rec| rec.pair().ok().map(|(n, _)| n))
            .collect();
        assert_eq!(names, ["x-keep"]);
    }

    #[test]
    fn head_buf_strict_allowlist_marks_non_public_headers_sensitive_and_wipes() {
        let mut public_only = HeadBuf::take();
        public_only
            .put_pair(g::PAIR, "content-type", b"application/json")
            .expect("ct");
        public_only
            .put_pair(g::PAIR, "x-request-id", b"r_0123456789abcdef")
            .expect("rid");
        assert!(
            !public_only.sensitive,
            "strictly allowlisted public headers should not mark HeadBuf sensitive"
        );
        drop(public_only);

        for secret_header in [
            "authorization",
            "proxy-authorization",
            "cookie",
            "set-cookie",
            "x-custom-auth",
            "x-forwarded-client-cert",
            "x-api-key",
        ] {
            let mut hb = HeadBuf::take();
            hb.put_pair(g::PAIR, secret_header, b"super-secret-value")
                .expect("put");
            assert!(
                hb.sensitive,
                "{secret_header} MUST mark HeadBuf sensitive and use secure copy/wipe"
            );
            drop(hb);
            let spares = [HeadBuf::take(), HeadBuf::take()];
            let secret = &b"super-secret-value"[..];
            let holds = |hb: &HeadBuf| hb.buf.windows(secret.len()).any(|w| w == secret);
            assert!(
                !spares.iter().any(holds),
                "a recycled buffer holds nothing of {secret_header}"
            );
        }
    }

    #[test]
    fn wait_wake_refreshes_cached_mono_ns_after_sleep() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        rt.block_on(async {
            let start = busbar_plugin_sdk::host_side::refresh_mono_ns();
            let target = start.saturating_add(15_000_000);
            wait_wake(Some(target)).await;
            let after = busbar_plugin_sdk::host_side::host_vt::vt::mono();
            busbar_plugin_sdk::host_side::clear_mono_cache();
            assert!(
                after >= target,
                "wait_wake must refresh cached WORKER_MONO_NS so plane P_TIMER sees elapsed time (after={after}, target={target})"
            );
        });
    }

    mod fast_lane_transport {
        use busbar_plugin_sdk::fail::{failed, refused, Fail};
        use busbar_plugin_sdk::host::Host;
        use busbar_plugin_sdk::need::ChainBytes;
        use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
        use busbar_plugin_sdk::records::{tag as g, Out, Records, Reply, U32Rec, Writer};
        use busbar_plugin_sdk::transport::{self as tp, ConnInfo};
        use busbar_plugin_sdk::types::{Bytes, Slice};
        use busbar_plugin_sdk::Transport;

        pub struct Client;
        pub struct Sess {
            buf: Vec<u8>,
            ended: bool,
        }

        fn full<T>(_: T) -> Fail {
            Fail::failed(failed::F_LIMIT)
        }

        impl Open for Client {
            async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
                Ok(Client)
            }
            fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
                Ok(())
            }
            fn describe(d: &mut Describe<'_>) {
                d.methods(tp::M_BEGIN | tp::M_INGEST | tp::M_EMIT | tp::M_OFFER)
                    .facts(tp::FB_CLIENT)
                    .schema(r#"{"type":"object"}"#);
            }
        }

        impl Transport for Client {
            type Session = Sess;

            fn begin(
                &self,
                _h: &Host,
                conn: &ConnInfo<'_>,
                out: &mut Out<'_>,
            ) -> Result<Sess, Fail> {
                if conn.role != tp::ROLE_CLIENT {
                    return Err(Fail::refused(refused::R_UNSUPPORTED));
                }
                out.put_pod(
                    tp::tag::SESSION,
                    &tp::SessionRec {
                        flags: 0,
                        stream_window: 0,
                        conn_window: 0,
                        _r: 0,
                    },
                )
                .map_err(full)?;
                Ok(Sess {
                    buf: Vec::new(),
                    ended: false,
                })
            }

            fn ingest(
                &self,
                _h: &Host,
                s: &mut Sess,
                bytes: Bytes<'_>,
                out: &mut Out<'_>,
            ) -> Result<(), Fail> {
                let raw = bytes.get();
                let taken = u32::try_from(raw.len()).unwrap_or(u32::MAX);
                out.put_pod(
                    tp::tag::TAKEN,
                    &U32Rec {
                        value: taken,
                        _r: 0,
                    },
                )
                .map_err(full)?;
                if raw.is_empty() {
                    if !s.ended {
                        s.ended = true;
                        out.put_pod(tp::tag::STREAM_END, &tp::StreamFlow { stream: 1 })
                            .map_err(full)?;
                    }
                    return Ok(());
                }
                s.buf.extend_from_slice(raw);
                while let Some(pos) = s.buf.iter().position(|&b| b == b'\n') {
                    let line: Vec<u8> = s.buf.drain(..=pos).collect();
                    let line = line.strip_suffix(b"\n").unwrap_or(&line);
                    if line == b"101" {
                        let mut head = Reply::new();
                        head.put_pod(g::H_STATUS, &U32Rec { value: 101, _r: 0 })
                            .map_err(full)?;
                        let sh = tp::StreamHead {
                            stream: 1,
                            flags: 0,
                            _r: 0,
                        };
                        out.put_pod_tail(tp::tag::STREAM_HEAD, &sh, head.as_bytes())
                            .map_err(full)?;
                    } else if let Some((value, body)) =
                        [(200u32, &b"200:"[..]), (503, &b"503:"[..])]
                            .into_iter()
                            .find_map(|(value, mark)| {
                                line.strip_prefix(mark).map(|body| (value, body))
                            })
                    {
                        let mut head = Reply::new();
                        head.put_pod(g::H_STATUS, &U32Rec { value, _r: 0 })
                            .map_err(full)?;
                        let sh = tp::StreamHead {
                            stream: 1,
                            flags: 0,
                            _r: 0,
                        };
                        out.put_pod_tail(tp::tag::STREAM_HEAD, &sh, head.as_bytes())
                            .map_err(full)?;
                        let sb = tp::StreamBody {
                            stream: 1,
                            flags: 0,
                            _r: 0,
                        };
                        out.put_pod_tail(tp::tag::STREAM_BODY, &sb, body)
                            .map_err(full)?;
                        s.ended = true;
                        out.put_pod(tp::tag::STREAM_END, &tp::StreamFlow { stream: 1 })
                            .map_err(full)?;
                        if value == 200 {
                            let how = tp::CLOSE_GRACEFUL;
                            out.put_pod(tp::tag::CLOSE, &tp::CloseRec { how, _r: 0 })
                                .map_err(full)?;
                        }
                    }
                }
                Ok(())
            }

            fn emit(
                &self,
                _h: &Host,
                _s: &mut Sess,
                stream: u64,
                pieces: u32,
                _arg: u32,
                _credit: u64,
                parts: Slice<'_, Bytes<'_>>,
                out: &mut Out<'_>,
            ) -> Result<(), Fail> {
                if pieces & tp::E_CLOSE != 0 {
                    return Ok(());
                }
                if pieces & tp::E_HEAD != 0 && stream == 0 {
                    let path = parts
                        .get()
                        .first()
                        .and_then(|head| {
                            Records::new(head.get())
                                .flatten()
                                .find(|rec| rec.tag == g::H_PATH)
                                .and_then(|rec| rec.text().ok())
                        })
                        .unwrap_or("/");
                    out.put_pod(tp::tag::STREAM_OPENED, &tp::StreamFlow { stream: 1 })
                        .map_err(full)?;
                    let line = format!("{path}\n");
                    let part = tp::WirePart {
                        stream: 1,
                        class: tp::WIRE_CONTROL,
                        _r: 0,
                    };
                    out.put_pod_tail(tp::tag::WIRE_PART, &part, line.as_bytes())
                        .map_err(full)?;
                }
                if pieces & tp::E_END != 0 {
                    out.put_pod(
                        tp::tag::WIRE_END,
                        &tp::WireEnd {
                            stream: 1,
                            how: tp::END_FLUSH,
                            arg: tp::END_NO_BODY,
                        },
                    )
                    .map_err(full)?;
                }
                Ok(())
            }

            fn offer(&self, _h: &Host, role: u32, out: &mut Out<'_>) -> Result<(), Fail> {
                match role {
                    tp::ROLE_CLIENT => out.put_text(tp::tag::ALPN, "http/1.1").map_err(full),
                    tp::ROLE_SERVER => Ok(()),
                    _ => Err(Fail::refused(refused::R_UNSUPPORTED)),
                }
            }
        }

        busbar_plugin_sdk::plugin!(Transport, Client, name: "engine-fast-lane-transport");
    }

    mod fast_lane_plane {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use busbar_plugin_sdk::fail::Fail;
        use busbar_plugin_sdk::host::Host;
        use busbar_plugin_sdk::need::ChainBytes;
        use busbar_plugin_sdk::plane::{self as p, tag as pt, PlaneReq, Target};
        use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
        use busbar_plugin_sdk::records::{tag as g, Out, Writer};
        use busbar_plugin_sdk::types::Bytes;
        use busbar_plugin_sdk::Plane;

        pub static FOLLOWUPS_SEEN: AtomicUsize = AtomicUsize::new(0);
        pub static UPGRADE_MSGS_SEEN: AtomicUsize = AtomicUsize::new(0);
        pub static WAKES_ARMED: AtomicUsize = AtomicUsize::new(0);
        pub static TIMERS_SEEN: AtomicUsize = AtomicUsize::new(0);
        /// Entitlement asks answered before the caller's next message was read (UPGRADE_ENTITLE).
        pub static ASKS_ANSWERED_LIVE: AtomicUsize = AtomicUsize::new(0);
        /// Routes whose upstream end leaves the answer open and schedules a WAKE_AT (near, distant).
        pub const WAKE_NEAR: u32 = 3;
        pub const WAKE_DISTANT: u32 = 4;
        pub const PLAIN: u32 = 5;
        pub const UPGRADE_ENTITLE: u32 = 6;

        pub struct TestPlane;
        pub struct Sess {
            mode: u32,
            closed: bool,
        }

        impl Open for TestPlane {
            async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
                Ok(TestPlane)
            }
            fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
                Ok(())
            }
            fn describe(d: &mut Describe<'_>) {
                d.methods(p::M_REQUEST | p::M_UPSTREAM | p::M_PIECE | p::M_END)
                    .schema(r#"{"type":"object"}"#)
                    .item_text(pt::D_ROOT_TERM, "fastlane");
            }
        }

        impl Plane for TestPlane {
            type Session = Sess;

            fn request(
                &self,
                _h: &Host,
                req: &PlaneReq<'_>,
                _body: Bytes<'_>,
                _out: &mut Out<'_>,
            ) -> Result<Sess, Fail> {
                Ok(Sess {
                    mode: req.route,
                    closed: false,
                })
            }

            fn upstream(
                &self,
                _h: &Host,
                s: &mut Sess,
                _target: &Target<'_>,
                out: &mut Out<'_>,
            ) -> Result<(), Fail> {
                out.put_text(g::H_METHOD, "GET")?;
                out.put_text(
                    g::H_PATH,
                    match s.mode {
                        1 => "/step1",
                        PLAIN => "/plain",
                        _ => "/ws",
                    },
                )?;
                out.put(pt::UP_END, b"")?;
                Ok(())
            }

            fn piece(
                &self,
                _h: &Host,
                s: &mut Sess,
                from: u32,
                exchange: u32,
                flags: u32,
                _bytes: Bytes<'_>,
                out: &mut Out<'_>,
            ) -> Result<(), Fail> {
                if s.mode == 1 {
                    if from == p::FROM_UPSTREAM && exchange == 0 && (flags & p::P_HEAD != 0) {
                        out.put_pod_tail(pt::SIGNAL, &p::SignalRec { flags: 0, _r: 0 }, b"k")?;
                        out.put_pod(
                            pt::UP_NEW,
                            &p::UpNew {
                                exchange: 1,
                                carrier: p::CARRIER_DEFAULT,
                                outbound: p::OUTBOUND_NONE,
                                _r: 0,
                            },
                        )?;
                        out.put_text(g::H_METHOD, "GET")?;
                        out.put_text(g::H_PATH, "/followup")?;
                        out.put(pt::UP_END, b"")?;
                    } else if from == p::FROM_UPSTREAM && exchange == 1 && (flags & p::P_HEAD != 0)
                    {
                        FOLLOWUPS_SEEN.fetch_add(1, Ordering::SeqCst);
                        out.put_pod(
                            pt::RESPOND,
                            &p::Respond {
                                status: 200,
                                flags: 0,
                            },
                        )?;
                        out.put(pt::BODY, b"ok")?;
                        out.put(pt::END, b"")?;
                        out.put(pt::FINISH, b"")?;
                    }
                } else if s.mode == 2 {
                    if from == p::FROM_UPSTREAM && exchange == 0 && (flags & p::P_HEAD != 0) {
                        out.put_pod(
                            pt::RESPOND,
                            &p::Respond {
                                status: 101,
                                flags: 0,
                            },
                        )?;
                    } else if from == p::FROM_CLIENT && (flags & p::P_TEXT != 0) {
                        UPGRADE_MSGS_SEEN.fetch_add(1, Ordering::SeqCst);
                        out.put(pt::END, b"")?;
                        out.put(pt::FINISH, b"")?;
                    }
                } else if s.mode == WAKE_NEAR || s.mode == WAKE_DISTANT {
                    if from == p::FROM_UPSTREAM && exchange == 0 && (flags & p::P_END != 0) {
                        out.put_pod(
                            pt::RESPOND,
                            &p::Respond {
                                status: 200,
                                flags: 0,
                            },
                        )?;
                        out.put(pt::BODY, b"open")?;
                        let wait_ns: u64 = if s.mode == WAKE_NEAR {
                            200_000_000
                        } else {
                            60_000_000_000
                        };
                        let now = busbar_plugin_sdk::host_side::refresh_mono_ns();
                        let mono_ns = now.saturating_add(wait_ns);
                        out.put_pod(pt::WAKE_AT, &p::WakeAt { mono_ns })?;
                        WAKES_ARMED.fetch_add(1, Ordering::SeqCst);
                    } else if from == p::FROM_CORE && (flags & p::P_TIMER != 0) {
                        TIMERS_SEEN.fetch_add(1, Ordering::SeqCst);
                        out.put(pt::END, b"")?;
                    }
                } else if s.mode == 7 && from == p::FROM_UPSTREAM && (flags & p::P_HEAD != 0) {
                    out.put_pod(
                        pt::ATTEMPT,
                        &p::AttemptRec {
                            verdict: p::ATT_RETRY,
                            class: p::FC_OVERLOADED,
                            retry_after_s: 0,
                        },
                    )?;
                } else if s.mode == PLAIN && from == p::FROM_UPSTREAM && (flags & p::P_HEAD != 0) {
                    out.put_pod(
                        pt::RESPOND,
                        &p::Respond {
                            status: 200,
                            flags: 0,
                        },
                    )?;
                    out.put(pt::BODY, b"ok")?;
                    out.put(pt::END, b"")?;
                } else if s.mode == UPGRADE_ENTITLE {
                    if from == p::FROM_UPSTREAM && exchange == 0 && (flags & p::P_HEAD != 0) {
                        let switching = p::Respond {
                            status: 101,
                            flags: 0,
                        };
                        out.put_pod(pt::RESPOND, &switching)?;
                    } else if from == p::FROM_CLIENT && (flags & p::P_TEXT != 0) {
                        let ask = p::EntitleRec { check: 1, _r: 0 };
                        out.put_pod_tail(pt::ENTITLE, &ask, b"fastlane:read")?;
                    } else if from == p::FROM_CLIENT && (flags & p::P_END != 0) {
                        s.closed = true;
                    } else if from == p::FROM_CORE && flags == p::P_ENTITLE && !s.closed {
                        ASKS_ANSWERED_LIVE.fetch_add(1, Ordering::SeqCst);
                        out.put(pt::END, b"")?;
                        out.put(pt::FINISH, b"")?;
                    }
                }
                Ok(())
            }

            fn end(&self, _h: &Host, _s: Sess, _out: &mut Out<'_>) -> Result<(), Fail> {
                Ok(())
            }
        }

        busbar_plugin_sdk::plugin!(Plane, TestPlane, name: "engine-fast-lane-plane");
    }

    fn fast_lane(port: u16) -> (Serving, Member) {
        let tr_img = busbar_host::admit(
            busbar_host::Linked {
                alias: "engine-fast-lane-transport",
                plugin: &fast_lane_transport::PLUGIN,
            },
            0,
        )
        .expect("admit transport");
        let transport = Arc::new(
            busbar_host::kinds::Transport::open(&tr_img, "fast-lane-tr").expect("open transport"),
        );
        let pl_img = busbar_host::admit(
            busbar_host::Linked {
                alias: "engine-fast-lane-plane",
                plugin: &fast_lane_plane::PLUGIN,
            },
            0,
        )
        .expect("admit plane");
        let plane = busbar_host::kinds::Plane::open(
            &pl_img,
            "fast-lane-pl",
            b"{}",
            None,
            busbar_host::egress::Accept::default(),
        )
        .expect("open plane");
        let serving = Serving::new(crate::snapshot::Snapshot::default(), plane, transport);
        let member = Member {
            name: "m1".into(),
            provider: "p1".into(),
            protocol: "http".into(),
            upstream: "u1".into(),
            scheme: "http".into(),
            host: "127.0.0.1".into(),
            port,
            is_loopback: Some(true),
            authority: format!("127.0.0.1:{port}"),
            accepts_plaintext: true,
            private_reach: true,
            ..Member::default()
        };
        (serving, member)
    }

    #[derive(Default)]
    struct CutSink {
        cut: bool,
    }
    impl Respond for CutSink {
        fn emit(&mut self, _: u32, _: u32, _: &[&[u8]]) -> Result<(), String> {
            Ok(())
        }
        async fn flush(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn cut(&mut self) {
            self.cut = true;
        }
    }

    async fn keyed_exchange(
        (serving, member): (&Serving, &Member),
        standing: &crate::standing::Standing<'_>,
    ) -> (Result<Tried, String>, End, bool) {
        let ledger = Ledger::default();
        let req = PlaneReq {
            route: fast_lane_plane::PLAIN,
            flags: 0,
            auth: 0,
            _r: 0,
            method: Str::new("GET"),
            path: Str::new("/plain"),
            query: Str::EMPTY,
            headers: Slice::EMPTY,
            identity: Bytes::EMPTY,
            request_id: 3,
            carrier: 0,
            work: Str::EMPTY,
            ticket_record: Bytes::EMPTY,
        };
        let mut buf = Plane::buffer();
        let (session, _) = serving.plane.request(&mut buf, &req, &[]).expect("request");
        let mut session = session.expect("session");
        let answered = Cell::new(false);
        let headed = Cell::new(false);
        let sent = Cell::new(false);
        let meta = AttemptMeta {
            answered: &answered,
            headed: &headed,
            sent: &sent,
            walk_deadline: None,
            attempt_deadline: None,
            no: 1,
            flags: 0,
            rewrote: false,
            member_idx: 0,
            inline_up: None,
            req: &req,
            req_body: &[],
        };
        let mut sink = CutSink::default();
        let out = Cell::new(None);
        {
            let cell = RefCell::new(crate::pipeline::Wrapped::new(&mut sink, None));
            let state = Cell::new(crate::pipeline::AsyncState::Idle);
            let inner = pin!(async {
                let mut client = ToClient::new(crate::pipeline::DynOut::new(&cell, &state));
                let on = (member, &[][..], &ledger);
                let res = exchanges(
                    serving,
                    &mut session,
                    on,
                    meta,
                    &mut buf,
                    &mut client,
                    Some(standing),
                )
                .await;
                out.set(Some((res, client.unit.end)));
            });
            crate::pipeline::drive_loop(&cell, &state, inner).await;
        }
        let (res, end) = out.into_inner().expect("ran");
        (res, end, sink.cut)
    }

    #[test]
    fn keyed_requests_take_the_fast_lane_and_a_revocation_still_cuts_them() {
        use std::io::{BufRead, BufReader, Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let (serving, member) = fast_lane(listener.local_addr().expect("addr").port());
        let (arrived, heard) = std::sync::mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            for answers in [true, false] {
                let Ok((mut sock, _)) = listener.accept() else {
                    return;
                };
                let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
                let mut line = String::new();
                let _ = BufReader::new(sock.try_clone().expect("clone")).read_line(&mut line);
                if answers {
                    let _ = sock.write_all(b"200:one\n");
                    let _ = sock.shutdown(std::net::Shutdown::Write);
                } else {
                    // Silent: only the revocation can end this exchange's read.
                    let _ = arrived.send(());
                    let _ = sock.read(&mut [0u8; 1]);
                }
            }
        });
        let signer = crate::tokens::Signer::of_secret(&[7; 32]).ok();
        let keys = crate::authn::Keys::signed_by(signer);
        let (key, token) = keys.mint(crate::authn::Mint::default()).expect("mints");
        let (_, _, held) = keys.verified(&token).expect("verifies");
        let standing =
            crate::standing::Standing::admit(&keys, &key.id, &held, &[]).expect("admitted");
        let rt = busbar_host::rt::current_thread().expect("rt");
        let on = (&serving, &member);

        let (res, end, cut) = rt.block_on(keyed_exchange(on, &standing));
        assert!(matches!(res, Ok(Tried::Served { status: 200, .. })));
        assert_eq!((end, cut), (End::Completed, false));

        let (table, id) = (&keys, key.id.as_str());
        let (res, end, cut) = std::thread::scope(|s| {
            s.spawn(move || {
                heard
                    .recv_timeout(Duration::from_secs(5))
                    .expect("reached upstream");
                table.revoke(id).expect("revoke");
            });
            rt.block_on(async {
                let live = Box::pin(keyed_exchange(on, &standing));
                tokio::time::timeout(Duration::from_secs(3), live)
                    .await
                    .expect("a revocation must end a silent upstream read")
            })
        });
        assert!(matches!(res, Ok(Tried::Served { status: 0, .. })));
        assert_eq!((end, cut), (End::Refused("revoked"), true));

        // Close the mock listener so any dial attempt on the revoked key fails loudly.
        let _ = server.join();
        // Already revoked: refused before any dial.
        let (_, end, cut) = rt.block_on(keyed_exchange(on, &standing));
        assert_eq!((end, cut), (End::Refused("revoked"), true));
    }

    #[test]
    fn plain_http_fast_lane_preserves_midstream_followups_and_skips_upgrade_requests() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::sync::atomic::Ordering;

        #[derive(Default)]
        struct UpgradeSink {
            upgraded: bool,
            sent_msg: bool,
        }
        impl Respond for UpgradeSink {
            fn emit(&mut self, pieces: u32, _arg: u32, parts: &[&[u8]]) -> Result<(), String> {
                if pieces & t::E_HEAD != 0 {
                    if let Some(h) = parts.first() {
                        if Records::new(h).flatten().any(|r| {
                            r.tag == g::H_STATUS && r.pod::<U32Rec>().is_ok_and(|s| s.value == 101)
                        }) {
                            self.upgraded = true;
                        }
                    }
                }
                Ok(())
            }
            async fn flush(&mut self) -> Result<(), String> {
                Ok(())
            }
            fn cut(&mut self) {}
            fn upgrade(&mut self) -> bool {
                self.upgraded
            }
            async fn message(&mut self) -> Msg {
                if !std::mem::replace(&mut self.sent_msg, true) {
                    Msg::Message {
                        flags: t::MSG_TEXT | t::MSG_FIN,
                        bytes: SecureVec::from(b"ping".as_slice()),
                    }
                } else {
                    Msg::Closed
                }
            }
        }

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().expect("addr").port();
        let server = std::thread::spawn(move || {
            for _ in 0..5 {
                let Ok((mut sock, _)) = listener.accept() else {
                    break;
                };
                let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                let mut reader = BufReader::new(sock.try_clone().expect("clone"));
                let mut line = String::new();
                let _ = reader.read_line(&mut line);
                match line.trim() {
                    "/step1" => {
                        let _ = sock.write_all(b"200:one\n");
                        let _ = sock.shutdown(std::net::Shutdown::Write);
                    }
                    "/followup" => {
                        std::thread::sleep(Duration::from_millis(100));
                        let _ = sock.write_all(b"200:two\n");
                        let _ = sock.shutdown(std::net::Shutdown::Write);
                    }
                    "/ws" => {
                        let _ = sock.write_all(b"101\n");
                        let _ = sock.flush();
                        let mut sink = [0u8; 32];
                        let _ = sock.read(&mut sink);
                    }
                    _ => {}
                }
            }
        });

        let (serving, member) = fast_lane(port);
        let ledger = Ledger::default();

        let rt = busbar_host::rt::current_thread().expect("rt");
        rt.block_on(async {
            // Case 1: midstream settle creates a follow-up exchange (`UP_NEW`) during P_HEAD;
            // `plain_http_attempt` must preserve `extra_ch_ctx` across loop iterations and run it.
            let before_followups = fast_lane_plane::FOLLOWUPS_SEEN.load(Ordering::SeqCst);
            let req1 = PlaneReq {
                route: 1,
                flags: 0,
                auth: 0,
                _r: 0,
                method: Str::new("GET"),
                path: Str::new("/step1"),
                query: Str::EMPTY,
                headers: Slice::EMPTY,
                identity: Bytes::EMPTY,
                request_id: 1,
                carrier: 0,
                work: Str::EMPTY,
                ticket_record: Bytes::EMPTY,
            };
            let mut buf = Plane::buffer();
            let (sess1, _) = serving.plane.request(&mut buf, &req1, &[]).expect("req1");
            let mut sess1 = sess1.expect("sess1");
            let answered1 = Cell::new(false);
            let headed1 = Cell::new(false);
            let sent1 = Cell::new(false);
            let meta1 = AttemptMeta {
                answered: &answered1,
                headed: &headed1,
                sent: &sent1,
                walk_deadline: None,
                attempt_deadline: None,
                no: 1,
                flags: 0,
                rewrote: false,
                member_idx: 0,
                inline_up: None,
                req: &req1,
                req_body: &[],
            };
            let mut sink1 = UpgradeSink::default();
            let cell1 = RefCell::new(crate::pipeline::Wrapped::new(&mut sink1, None));
            let state1 = Cell::new(crate::pipeline::AsyncState::Idle);
            let out1 = Cell::new(None);
            {
                let inner = pin!(async {
                    let mut client = ToClient::new(crate::pipeline::DynOut::new(&cell1, &state1));
                    let res = exchanges(
                        &serving,
                        &mut sess1,
                        (&member, &[], &ledger),
                        meta1,
                        &mut buf,
                        &mut client,
                        None,
                    )
                    .await;
                    out1.set(Some(res));
                });
                crate::pipeline::drive_loop(&cell1, &state1, inner).await;
            }
            let _ = out1.into_inner().expect("ran1").expect("exchanges1 ok");
            assert_eq!(
                fast_lane_plane::FOLLOWUPS_SEEN.load(Ordering::SeqCst),
                before_followups + 1,
                "midstream UP_NEW follow-up exchange must not be dropped by plain_http_attempt"
            );

            // Case 2: inbound Upgrade header must bypass plain_http_attempt so the 101 bidirectional
            // loop delivers caller messages (`FROM_CLIENT`) to the plane.
            let before_msgs = fast_lane_plane::UPGRADE_MSGS_SEEN.load(Ordering::SeqCst);
            let upg_headers = [Pair {
                name: Str::new("Upgrade"),
                value: Bytes::new(b"websocket"),
            }];
            let req2 = PlaneReq {
                route: 2,
                flags: 0,
                auth: 0,
                _r: 0,
                method: Str::new("GET"),
                path: Str::new("/ws"),
                query: Str::EMPTY,
                headers: Slice::new(&upg_headers),
                identity: Bytes::EMPTY,
                request_id: 2,
                carrier: 0,
                work: Str::EMPTY,
                ticket_record: Bytes::EMPTY,
            };
            let (sess2, _) = serving.plane.request(&mut buf, &req2, &[]).expect("req2");
            let mut sess2 = sess2.expect("sess2");
            let answered2 = Cell::new(false);
            let headed2 = Cell::new(false);
            let sent2 = Cell::new(false);
            let meta2 = AttemptMeta {
                answered: &answered2,
                headed: &headed2,
                sent: &sent2,
                walk_deadline: None,
                attempt_deadline: None,
                no: 1,
                flags: 0,
                rewrote: false,
                member_idx: 0,
                inline_up: None,
                req: &req2,
                req_body: &[],
            };
            let mut sink2 = UpgradeSink::default();
            let cell2 = RefCell::new(crate::pipeline::Wrapped::new(&mut sink2, None));
            let state2 = Cell::new(crate::pipeline::AsyncState::Idle);
            let out2 = Cell::new(None);
            {
                let inner = pin!(async {
                    let mut client = ToClient::new(crate::pipeline::DynOut::new(&cell2, &state2));
                    let res = exchanges(
                        &serving,
                        &mut sess2,
                        (&member, &[], &ledger),
                        meta2,
                        &mut buf,
                        &mut client,
                        None,
                    )
                    .await;
                    out2.set(Some(res));
                });
                crate::pipeline::drive_loop(&cell2, &state2, inner).await;
            }
            let _ = out2.into_inner().expect("ran2").expect("exchanges2 ok");
            assert_eq!(
                fast_lane_plane::UPGRADE_MSGS_SEEN.load(Ordering::SeqCst),
                before_msgs + 1,
                "requests carrying an Upgrade header must enter the upgraded bidirectional loop"
            );

            // Case 3: follow-up exchange (`UP_NEW`) must not inherit an already-expired
            // `walk_deadline` or `attempt_deadline` from exchange 0 (P1-14).
            let before_followups_3 = fast_lane_plane::FOLLOWUPS_SEEN.load(Ordering::SeqCst);
            let req3 = PlaneReq {
                route: 1,
                flags: 0,
                auth: 0,
                _r: 0,
                method: Str::new("GET"),
                path: Str::new("/step1"),
                query: Str::EMPTY,
                headers: Slice::EMPTY,
                identity: Bytes::EMPTY,
                request_id: 3,
                carrier: 0,
                work: Str::EMPTY,
                ticket_record: Bytes::EMPTY,
            };
            let (sess3, _) = serving.plane.request(&mut buf, &req3, &[]).expect("req3");
            let mut sess3 = sess3.expect("sess3");
            let answered3 = Cell::new(false);
            let headed3 = Cell::new(false);
            let sent3 = Cell::new(false);
            let tight_dl = Some(tokio::time::Instant::now() + Duration::from_millis(40));
            let meta3 = AttemptMeta {
                answered: &answered3,
                headed: &headed3,
                sent: &sent3,
                walk_deadline: tight_dl,
                attempt_deadline: tight_dl,
                no: 1,
                flags: 0,
                rewrote: false,
                member_idx: 0,
                inline_up: None,
                req: &req3,
                req_body: &[],
            };
            let mut sink3 = UpgradeSink::default();
            let cell3 = RefCell::new(crate::pipeline::Wrapped::new(&mut sink3, None));
            let state3 = Cell::new(crate::pipeline::AsyncState::Idle);
            let out3 = Cell::new(None);
            {
                let inner = pin!(async {
                    let mut client = ToClient::new(crate::pipeline::DynOut::new(&cell3, &state3));
                    let res = exchanges(
                        &serving,
                        &mut sess3,
                        (&member, &[], &ledger),
                        meta3,
                        &mut buf,
                        &mut client,
                        None,
                    )
                    .await;
                    out3.set(Some(res));
                });
                crate::pipeline::drive_loop(&cell3, &state3, inner).await;
            }
            let _ = out3.into_inner().expect("ran3").expect("exchanges3 ok");
            assert_eq!(
                fast_lane_plane::FOLLOWUPS_SEEN.load(Ordering::SeqCst),
                before_followups_3 + 1,
                "follow-up exchange must not inherit an expired walk_deadline/attempt_deadline from exchange 0"
            );
        });
        let _ = server.join();
    }

    #[test]
    fn line_emit_waits_for_queued_store_writes_to_settle() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct NoOut;
        impl crate::pipeline::SyncRespond for NoOut {
            fn emit(&self, _pieces: u32, _arg: u32, _parts: &[&[u8]]) -> Result<(), String> {
                Ok(())
            }
            fn cut(&self) {}
            fn waited(&self, _upstream: Duration) {}
            fn upgrade(&self) -> bool {
                false
            }
            fn has_pending(&self) -> bool {
                false
            }
            fn close(&self, _reason: u32) {}
        }

        let (store, held) = crate::journal::fixture::store("emit-after-settle");
        let precs = Arc::new(crate::store::PluginRecords::new(store, None));
        let records = crate::records::Records::in_store(precs, "mcp", "mcp");
        let emitted_after_commit = Arc::new(AtomicBool::new(false));
        let emit_calls = Arc::new(AtomicUsize::new(0));
        let emit_fn: Arc<LineEmitFn> = {
            let held = Arc::clone(&held);
            let seen = Arc::clone(&emitted_after_commit);
            let calls = Arc::clone(&emit_calls);
            Arc::new(move |_carrier, _bytes| {
                calls.fetch_add(1, Ordering::Relaxed);
                let has_row = !crate::audit::lock(&held).rows.is_empty();
                seen.store(has_row, Ordering::Relaxed);
                true
            })
        };
        let state = Cell::new(crate::pipeline::AsyncState::Idle);
        let mut client = ToClient::new(crate::pipeline::DynOut::new(&NoOut, &state));
        client.records = Some(&records);
        client.who.subject = Some("tester");
        client.line_emit = Some(emit_fn.as_ref());

        client.take(PlaneOut::Store {
            flags: p::LK_CALLER,
            ttl_s: 300,
            key: b"ask/call-0",
            value: b"sealed-ask-state",
        });
        client.take(PlaneOut::Emit {
            carrier: 1,
            bytes: br#"{"jsonrpc":"2.0","id":"busbar:1","method":"elicitation/create"}"#,
        });
        assert_eq!(
            emit_calls.load(Ordering::Relaxed),
            0,
            "PlaneOut::Emit must not fire on stdout before queued Store writes settle"
        );
        crate::journal::fixture::run(client.settle());
        assert_eq!(
            emit_calls.load(Ordering::Relaxed),
            1,
            "PlaneOut::Emit must fire once client.settle() commits queued Store writes"
        );
        assert!(
            emitted_after_commit.load(Ordering::Relaxed),
            "Store row must already be committed when PlaneOut::Emit fires"
        );

        client.take(PlaneOut::Store {
            flags: p::LK_CALLER,
            ttl_s: 300,
            key: b"ask/call-aborted",
            value: b"aborted",
        });
        client.take(PlaneOut::Emit {
            carrier: 1,
            bytes: br#"{"jsonrpc":"2.0","id":"busbar:2","method":"elicitation/create"}"#,
        });
        client.error = Some("aborted".to_owned());
        crate::journal::fixture::run(client.settle());
        assert_eq!(
            emit_calls.load(Ordering::Relaxed),
            1,
            "aborted exchange must not emit queued out-of-band lines"
        );
    }

    mod single_ask_plane {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use busbar_plugin_sdk::fail::Fail;
        use busbar_plugin_sdk::host::Host;
        use busbar_plugin_sdk::need::ChainBytes;
        use busbar_plugin_sdk::plane::{self as p, tag as pt, PlaneReq, Target};
        use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
        use busbar_plugin_sdk::records::{Out, Writer};
        use busbar_plugin_sdk::types::Bytes;
        use busbar_plugin_sdk::Plane;

        pub static PIECE_CALLS: AtomicUsize = AtomicUsize::new(0);
        pub static END_CALLS: AtomicUsize = AtomicUsize::new(0);

        pub struct SingleAskTestPlane;
        pub struct Sess {
            mode: u32,
        }

        impl Open for SingleAskTestPlane {
            async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
                Ok(SingleAskTestPlane)
            }
            fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
                Ok(())
            }
            fn describe(d: &mut Describe<'_>) {
                d.methods(p::M_REQUEST | p::M_UPSTREAM | p::M_PIECE | p::M_END)
                    .schema(r#"{"type":"object"}"#)
                    .item_text(pt::D_ROOT_TERM, "singleask");
                p::single_ask(d);
            }
        }

        impl Plane for SingleAskTestPlane {
            type Session = Sess;

            fn request(
                &self,
                _h: &Host,
                req: &PlaneReq<'_>,
                _body: Bytes<'_>,
                out: &mut Out<'_>,
            ) -> Result<Sess, Fail> {
                if req.route == 3 {
                    // Tokenless FINISH_CLOSED local response carrying STORE + SIGNAL.
                    out.put_pod(
                        pt::RESPOND,
                        &p::Respond {
                            status: 200,
                            flags: 0,
                        },
                    )?;
                    out.put(pt::BODY, b"local-ok")?;
                    out.put(pt::END, b"")?;
                    out.put_pod_tail(
                        pt::STORE,
                        &p::StoreRec {
                            flags: p::LK_CALLER,
                            key_len: 7,
                            ttl_s: 60,
                        },
                        b"k/localv-local",
                    )?;
                    out.put_pod_tail(pt::SIGNAL, &p::SignalRec { flags: 0, _r: 0 }, b"sig-k")?;
                    out.put(pt::FINISH_CLOSED, b"")?;
                    out.mark_session_closed();
                }
                Ok(Sess { mode: req.route })
            }

            fn upstream(
                &self,
                _h: &Host,
                _s: &mut Sess,
                _target: &Target<'_>,
                _out: &mut Out<'_>,
            ) -> Result<(), Fail> {
                Ok(())
            }

            fn piece(
                &self,
                _h: &Host,
                s: &mut Sess,
                from: u32,
                _exchange: u32,
                flags: u32,
                _bytes: Bytes<'_>,
                out: &mut Out<'_>,
            ) -> Result<(), Fail> {
                PIECE_CALLS.fetch_add(1, Ordering::SeqCst);
                if s.mode == 1 && from == p::FROM_UPSTREAM {
                    if flags & p::P_HEAD != 0 {
                        out.put_pod(
                            pt::RESPOND,
                            &p::Respond {
                                status: 200,
                                flags: 0,
                            },
                        )?;
                    }
                    if flags & p::P_BODY != 0 {
                        out.put(pt::CL_BODY_UNCHANGED, b"")?;
                        if flags & p::P_END != 0 {
                            out.put(pt::END, b"")?;
                            // Best-effort STORE alongside FINISH_CLOSED to test failing-store settlement.
                            out.put_pod_tail(
                                pt::STORE,
                                &p::StoreRec {
                                    flags: p::LK_CALLER,
                                    key_len: 9,
                                    ttl_s: 60,
                                },
                                b"k/fail-okval",
                            )?;
                            out.put(pt::FINISH_CLOSED, b"")?;
                            out.mark_session_closed();
                        }
                    }
                } else if s.mode == 4 && from == p::FROM_UPSTREAM && flags & p::P_HEAD != 0 {
                    // Buggy plane emitting CL_BODY_UNCHANGED on P_HEAD | P_END (no P_BODY).
                    out.put_pod(
                        pt::RESPOND,
                        &p::Respond {
                            status: 200,
                            flags: 0,
                        },
                    )?;
                    out.put(pt::CL_BODY_UNCHANGED, b"")?;
                    out.put(pt::END, b"")?;
                }
                Ok(())
            }

            fn end(&self, _h: &Host, _s: Sess, _out: &mut Out<'_>) -> Result<(), Fail> {
                END_CALLS.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }

        busbar_plugin_sdk::plugin!(Plane, SingleAskTestPlane, name: "engine-single-ask-plane");
    }

    #[test]
    fn single_ask_deferred_cl_body_unchanged_and_finish_closed_lifecycle() {
        use std::sync::atomic::Ordering;

        #[derive(Default)]
        struct CaptureOut {
            body: RefCell<Vec<u8>>,
        }
        impl crate::pipeline::SyncRespond for CaptureOut {
            fn emit(&self, pieces: u32, _arg: u32, parts: &[&[u8]]) -> Result<(), String> {
                if pieces & t::E_BODY != 0 {
                    let body_idx = usize::from(pieces & t::E_HEAD != 0);
                    if let Some(chunk) = parts.get(body_idx) {
                        self.body.borrow_mut().extend_from_slice(chunk);
                    }
                }
                Ok(())
            }
            fn cut(&self) {}
            fn waited(&self, _upstream: Duration) {}
            fn upgrade(&self) -> bool {
                false
            }
            fn has_pending(&self) -> bool {
                false
            }
            fn close(&self, _reason: u32) {}
        }

        let tr_img = busbar_host::admit(
            busbar_host::Linked {
                alias: "engine-single-ask-transport",
                plugin: &fast_lane_transport::PLUGIN,
            },
            0,
        )
        .expect("admit transport");
        let transport = Arc::new(
            busbar_host::kinds::Transport::open(&tr_img, "sa-tr").expect("open transport"),
        );
        let pl_img = busbar_host::admit(
            busbar_host::Linked {
                alias: "engine-single-ask-plane",
                plugin: &single_ask_plane::PLUGIN,
            },
            0,
        )
        .expect("admit plane");
        let plane = busbar_host::kinds::Plane::open(
            &pl_img,
            "sa-pl",
            b"{}",
            None,
            busbar_host::egress::Accept::default(),
        )
        .expect("open plane");
        assert!(plane.single_ask());
        let serving = Serving::new(crate::snapshot::Snapshot::default(), plane, transport);
        let member = Member {
            name: "m1".into(),
            provider: "p1".into(),
            protocol: "http".into(),
            upstream: "u1".into(),
            scheme: "http".into(),
            ..Member::default()
        };

        let rt = busbar_host::rt::current_thread().expect("rt");
        rt.block_on(async {
            // Case 1 + Case 2: Deferred `UpEvent::Body + UpEvent::End` in `feed_up_events` must
            // forward `raw_body = &bytes` so `CL_BODY_UNCHANGED` delivers the real payload (not 0 bytes),
            // AND a failing best-effort `STORE` beside `FINISH_CLOSED` must NOT invoke `piece(P_STORE_FAILED)`
            // on the retired slot.
            let req1 = PlaneReq {
                route: 1,
                flags: 0,
                auth: 0,
                _r: 0,
                method: Str::new("GET"),
                path: Str::new("/deferred"),
                query: Str::EMPTY,
                headers: Slice::EMPTY,
                identity: Bytes::EMPTY,
                request_id: 10,
                carrier: 0,
                work: Str::EMPTY,
                ticket_record: Bytes::EMPTY,
            };
            let mut buf = Plane::buffer();
            let (sess1, _) = serving.plane.request(&mut buf, &req1, &[]).expect("req1");
            let mut sess1 = sess1.expect("sess1");
            let capture = CaptureOut::default();
            let state = Cell::new(crate::pipeline::AsyncState::Idle);
            let mut client = ToClient::new(crate::pipeline::DynOut::new(&capture, &state));
            // `client.records = None` forces the best-effort STORE to fail and record `client.failed`.
            let mut relay = Relay::new(0, None, (&serving, &member.upstream));
            let mut ch_ctx = ChanLoop::from_ups(Ups::default());
            let mut head_reply = Reply::new();
            head_reply
                .put_pod(g::H_STATUS, &U32Rec { value: 200, _r: 0 })
                .unwrap();
            let events = vec![
                UpEvent::Head {
                    end: false,
                    head: SecureVec::from(head_reply.as_bytes()),
                },
                UpEvent::Body {
                    flags: 0,
                    bytes: SecureVec::from(b"hello-deferred".as_slice()),
                },
                UpEvent::End,
            ];
            let pieces_before = single_ask_plane::PIECE_CALLS.load(Ordering::SeqCst);
            let answered = Cell::new(false);
            feed_up_events(
                &serving,
                (&mut sess1, &mut buf, &member),
                &mut client,
                &mut relay,
                &answered,
                events,
                &mut ch_ctx,
            )
            .await
            .expect("feed_up_events must succeed without faulting on retired slot");
            assert!(relay.error.is_none(), "unexpected relay error: {:?}", relay.error);
            assert!(client.session_closed);
            assert!(client.failed.is_empty(), "failed best-effort store cleared after close");
            assert_eq!(
                single_ask_plane::PIECE_CALLS.load(Ordering::SeqCst),
                pieces_before + 2,
                "only P_HEAD and coalesced P_BODY|P_END should run (no P_STORE_FAILED after FINISH_CLOSED)"
            );
            client.flush_pending().expect("flush_pending");
            assert_eq!(
                capture.body.borrow().as_slice(),
                b"hello-deferred",
                "CL_BODY_UNCHANGED on deferred P_BODY|P_END must emit full body bytes, never 0 bytes"
            );
            sess1.retire();

            // Case 3: Tokenless `FINISH_CLOSED` `request()` must settle STORE and fire SIGNAL.
            let (store, held) = crate::journal::fixture::store("tokenless-finish-closed");
            let precs = Arc::new(crate::store::PluginRecords::new(store, None));
            let records = crate::records::Records::in_store(precs, "singleask", "singleask");
            let mut sig_rx = serving.signals.register(b"sig-k".to_vec(), Some("alice"));
            let capture3 = CaptureOut::default();
            let state3 = Cell::new(crate::pipeline::AsyncState::Idle);
            let mut client3 = ToClient::new(crate::pipeline::DynOut::new(&capture3, &state3));
            client3.records = Some(&records);
            client3.who.subject = Some("alice");
            let route3 = Route {
                id: 3,
                ..Route::default()
            };
            let mut req_head = Reply::new();
            req_head.put_text(g::H_METHOD, "POST").unwrap();
            req_head.put_text(g::H_PATH, "/local").unwrap();
            let req3 = Request {
                head: req_head.as_bytes().to_vec(),
                ..Request::default()
            };
            let ledger = Ledger::default();
            let meter = Meter {
                ledger: &ledger,
                key: None,
                group: None,
                keys: None,
                held: None,
                operator: false,
                route_headers: false,
                minted_via: None,
                ticket_record: &[],
                ticketed: false,
                node: None,
                principal: None,
                line: None,
                head_timeout: Duration::from_secs(5),
                cap: None,
            };
            let mut hold_slot = None;
            let mut handed_off = false;
            let ends_before = single_ask_plane::END_CALLS.load(Ordering::SeqCst);
            Box::pin(exchange(
                &serving,
                &route3,
                &req3,
                30,
                (&Grants::default(), Some("alice"), &[]),
                meter,
                &mut client3,
                (&mut hold_slot, &mut handed_off, Instant::now()),
            ))
            .await
            .expect("tokenless FINISH_CLOSED exchange succeeds");
            assert_eq!(single_ask_plane::END_CALLS.load(Ordering::SeqCst), ends_before);
            assert!(
                !crate::audit::lock(&held).rows.is_empty(),
                "tokenless FINISH_CLOSED request must settle queued STORE writes"
            );
            let fired = tokio::time::timeout(Duration::from_millis(200), sig_rx.recv())
                .await
                .expect("signal delivered promptly")
                .expect("signal payload");
            assert_eq!(fired.0, p::P_SIGNAL);
            client3.flush_pending().expect("flush_pending");
            assert_eq!(capture3.body.borrow().as_slice(), b"local-ok");

            // Case 4: `CL_BODY_UNCHANGED` emitted on `P_HEAD | P_END` (no `P_BODY`) must fault.
            let req4 = PlaneReq {
                route: 4,
                ..req1
            };
            let (sess4, _) = serving.plane.request(&mut buf, &req4, &[]).expect("req4");
            let mut sess4 = sess4.expect("sess4");
            let capture4 = CaptureOut::default();
            let state4 = Cell::new(crate::pipeline::AsyncState::Idle);
            let mut client4 = ToClient::new(crate::pipeline::DynOut::new(&capture4, &state4));
            let mut relay4 = Relay::new(0, None, (&serving, &member.upstream));
            relay4.on_head_end(
                &serving.plane,
                &mut sess4,
                &mut buf,
                &mut client4,
                Records::new(head_reply.as_bytes()),
            );
            assert!(
                relay4.error.is_some(),
                "CL_BODY_UNCHANGED on P_HEAD|P_END without P_BODY must be refused"
            );
        });
    }

    #[test]
    fn a_key_revoked_during_an_idle_wake_wait_ends_the_attempt_before_its_timer() {
        use std::io::{BufRead, BufReader, Write};
        use std::sync::atomic::Ordering;

        struct Sink;
        impl Respond for Sink {
            fn emit(&mut self, _: u32, _: u32, _: &[&[u8]]) -> Result<(), String> {
                Ok(())
            }
            async fn flush(&mut self) -> Result<(), String> {
                Ok(())
            }
            fn cut(&mut self) {}
        }

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().expect("addr").port();
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let Ok((mut sock, _)) = listener.accept() else {
                    break;
                };
                let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                let mut reader = BufReader::new(sock.try_clone().expect("clone"));
                let mut line = String::new();
                let _ = reader.read_line(&mut line);
                let _ = sock.write_all(b"200:one\n");
                let _ = sock.shutdown(std::net::Shutdown::Write);
            }
        });

        let tr_img = busbar_host::admit(
            busbar_host::Linked {
                alias: "engine-fast-lane-transport",
                plugin: &fast_lane_transport::PLUGIN,
            },
            0,
        )
        .expect("admit transport");
        let transport = Arc::new(
            busbar_host::kinds::Transport::open(&tr_img, "wake-wait-tr").expect("open transport"),
        );
        let pl_img = busbar_host::admit(
            busbar_host::Linked {
                alias: "engine-fast-lane-plane",
                plugin: &fast_lane_plane::PLUGIN,
            },
            0,
        )
        .expect("admit plane");
        let plane = busbar_host::kinds::Plane::open(
            &pl_img,
            "wake-wait-pl",
            b"{}",
            None,
            busbar_host::egress::Accept::default(),
        )
        .expect("open plane");
        let member = Member {
            name: "m1".into(),
            provider: "p1".into(),
            protocol: "http".into(),
            upstream: "u1".into(),
            scheme: "http".into(),
            host: "127.0.0.1".into(),
            port,
            is_loopback: Some(true),
            authority: format!("127.0.0.1:{port}"),
            accepts_plaintext: true,
            private_reach: true,
            ..Member::default()
        };
        let snapshot = crate::snapshot::Snapshot {
            members: vec![member],
            ..Default::default()
        };
        let serving = Serving::new(snapshot, plane, transport);
        let ledger = Ledger::default();
        let keys = crate::authn::Keys::signed_by(crate::tokens::Signer::of_secret(&[7; 32]).ok());
        let (key, token) = keys.mint(crate::authn::Mint::default()).expect("mints");
        let (_, _, held) = keys.verified(&token).expect("verifies");

        // One key-backed member attempt on `route`; the key is revoked once the attempt idles on its WAKE_AT.
        let attempt = |route: u32, revoke: bool| {
            let req = PlaneReq {
                route,
                flags: 0,
                auth: 0,
                _r: 0,
                method: Str::new("GET"),
                path: Str::new("/wake"),
                query: Str::EMPTY,
                headers: Slice::EMPTY,
                identity: Bytes::EMPTY,
                request_id: 1,
                carrier: 0,
                work: Str::EMPTY,
                ticket_record: Bytes::EMPTY,
            };
            let armed = fast_lane_plane::WAKES_ARMED.load(Ordering::SeqCst);
            let mut buf = Plane::buffer();
            let (sess, _) = serving.plane.request(&mut buf, &req, &[]).expect("request");
            let mut sess = sess.expect("session");
            let mut sink = Sink;
            let cell = RefCell::new(crate::pipeline::Wrapped::new(&mut sink, None));
            let state = Cell::new(crate::pipeline::AsyncState::Idle);
            let out = Cell::new(None);
            let rt = busbar_host::rt::current_thread().expect("rt");
            let ran = rt.block_on(async {
                let inner = pin!(async {
                    let mut client = ToClient::new(crate::pipeline::DynOut::new(&cell, &state));
                    client.standing = crate::standing::Standing::admit(&keys, &key.id, &held, &[]);
                    assert!(client.standing.is_some(), "the key admits the request");
                    let input = WalkInput {
                        sticky: None,
                        req: &req,
                        req_body: &[],
                        inline_up: None,
                        projected: None,
                        project_facts: &[],
                        project_fields: &[],
                        child_ctx: None,
                        group: None,
                        money: false,
                    };
                    let res = Box::pin(walk_members(
                        &serving,
                        &mut sess,
                        (Walk::Member(0), false, &ledger, &mut None),
                        Vec::new(),
                        input,
                        &mut buf,
                        &mut client,
                    ))
                    .await;
                    out.set(Some(res));
                });
                let revoker = async {
                    while fast_lane_plane::WAKES_ARMED.load(Ordering::SeqCst) == armed {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                    // Nothing but the wake is pending on this thread now: let the attempt settle into its sleep.
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    if revoke {
                        keys.revoke(&key.id).expect("revokes").expect("known key");
                    }
                };
                tokio::time::timeout(Duration::from_secs(5), async {
                    tokio::join!(crate::pipeline::drive_loop(&cell, &state, inner), revoker)
                })
                .await
            });
            (ran.is_ok(), out.into_inner())
        };

        // Control: while the key stands, the plane gets its timer and ends the answer.
        let timers = fast_lane_plane::TIMERS_SEEN.load(Ordering::SeqCst);
        let (in_time, res) = attempt(fast_lane_plane::WAKE_NEAR, false);
        assert!(in_time, "the near wake must complete the attempt");
        assert_eq!(res, Some(Ok(())));
        assert_eq!(
            fast_lane_plane::TIMERS_SEEN.load(Ordering::SeqCst),
            timers + 1,
            "an unchanged key must receive its P_TIMER"
        );

        let (in_time, res) = attempt(fast_lane_plane::WAKE_DISTANT, true);
        assert!(
            in_time,
            "a key revoked during the WAKE_AT wait must end the attempt before the deadline"
        );
        assert!(
            matches!(&res, Some(Err(why)) if why.contains("standing ended")),
            "the attempt must end because its standing did: {res:?}"
        );
        assert_eq!(
            fast_lane_plane::TIMERS_SEEN.load(Ordering::SeqCst),
            timers + 1,
            "a revoked key must not receive a P_TIMER"
        );
        assert_eq!(
            serving.lanes[0].err.load(Ordering::Relaxed),
            0,
            "a key that no longer stands says nothing of the member's health"
        );
        let _ = server.join();
    }

    pub(super) mod inline_plane {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use busbar_plugin_sdk::fail::Fail;
        use busbar_plugin_sdk::host::Host;
        use busbar_plugin_sdk::need::ChainBytes;
        use busbar_plugin_sdk::plane::{self as p, tag as pt, PlaneReq, Target};
        use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
        use busbar_plugin_sdk::records::{tag as g, Out, Writer};
        use busbar_plugin_sdk::types::Bytes;
        use busbar_plugin_sdk::Plane;

        /// Forwards its request to the walk `pool`, inline when offered a candidate.
        pub const FORWARDS: u32 = 5;
        /// Answers its request itself.
        pub const LOCAL: u32 = 6;
        /// Records where the body lent to `piece` sits.
        pub const LENDS: u32 = 8;
        pub static UPSTREAM_CALLS: AtomicUsize = AtomicUsize::new(0);
        pub static LENT_AT: AtomicUsize = AtomicUsize::new(0);

        pub struct InlinePlane;
        pub struct Sess {
            route: u32,
        }

        fn respond(out: &mut Out<'_>) -> Result<(), Fail> {
            let ok = p::Respond {
                status: 200,
                flags: 0,
            };
            Ok(out.put_pod(pt::RESPOND, &ok)?)
        }

        fn upstream_head(out: &mut Out<'_>) -> Result<(), Fail> {
            out.put_text(g::H_METHOD, "GET")?;
            out.put_text(g::H_PATH, "/x")?;
            Ok(out.put(pt::UP_END, b"")?)
        }

        impl Open for InlinePlane {
            async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
                Ok(InlinePlane)
            }
            fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
                Ok(())
            }
            fn describe(d: &mut Describe<'_>) {
                d.methods(p::M_REQUEST | p::M_UPSTREAM | p::M_PIECE | p::M_END)
                    .schema(r#"{"type":"object"}"#)
                    .item_text(pt::D_ROOT_TERM, "inline");
                p::single_ask(d);
            }
        }

        impl Plane for InlinePlane {
            type Session = Sess;

            fn request(
                &self,
                _h: &Host,
                req: &PlaneReq<'_>,
                _body: Bytes<'_>,
                out: &mut Out<'_>,
            ) -> Result<Sess, Fail> {
                if req.route == FORWARDS {
                    out.put_pod(pt::FORWARD, &p::Forward { flags: 0, _r: 0 })?;
                    out.put_fact_text(p::W_MEMBER, "pool")?;
                    if req.flags & p::RQ_INLINE_TARGET != 0 {
                        upstream_head(out)?;
                    }
                } else if req.route == LOCAL {
                    respond(out)?;
                    out.put(pt::BODY, b"local")?;
                    out.put(pt::END, b"")?;
                }
                Ok(Sess { route: req.route })
            }

            fn upstream(
                &self,
                _h: &Host,
                s: &mut Sess,
                _target: &Target<'_>,
                out: &mut Out<'_>,
            ) -> Result<(), Fail> {
                if s.route == FORWARDS {
                    UPSTREAM_CALLS.fetch_add(1, Ordering::SeqCst);
                }
                upstream_head(out)
            }

            fn piece(
                &self,
                _h: &Host,
                s: &mut Sess,
                from: u32,
                _exchange: u32,
                flags: u32,
                bytes: Bytes<'_>,
                out: &mut Out<'_>,
            ) -> Result<(), Fail> {
                if from != p::FROM_UPSTREAM {
                    return Ok(());
                }
                if s.route == 7 && (flags & p::P_HEAD != 0) {
                    out.put_pod(
                        pt::ATTEMPT,
                        &p::AttemptRec {
                            verdict: p::ATT_RETRY,
                            class: p::FC_OVERLOADED,
                            retry_after_s: 0,
                        },
                    )?;
                    return Ok(());
                }
                if let Some((_, body)) = p::split_head_body(flags, bytes.get()) {
                    if s.route == LENDS {
                        LENT_AT.store(body.as_ptr() as usize, Ordering::SeqCst);
                    }
                    respond(out)?;
                }
                if flags & p::P_BODY != 0 {
                    out.put(pt::CL_BODY_UNCHANGED, b"")?;
                }
                if flags & p::P_END != 0 {
                    out.put(pt::END, b"")?;
                }
                Ok(())
            }

            fn end(&self, _h: &Host, _s: Sess, _out: &mut Out<'_>) -> Result<(), Fail> {
                Ok(())
            }
        }

        busbar_plugin_sdk::plugin!(Plane, InlinePlane, name: "engine-inline-plane");
    }

    const INLINE_PLANE: busbar_host::Linked = busbar_host::Linked {
        alias: "engine-inline-plane",
        plugin: &inline_plane::PLUGIN,
    };

    fn serving_on(snapshot: crate::snapshot::Snapshot, plane: busbar_host::Linked) -> Serving {
        let linked = busbar_host::Linked {
            alias: "engine-inline-transport",
            plugin: &fast_lane_transport::PLUGIN,
        };
        let image = busbar_host::admit(linked, 0).expect("admit transport");
        let transport =
            busbar_host::kinds::Transport::open(&image, "inline-tr").expect("open transport");
        let image = busbar_host::admit(plane, 0).expect("admit plane");
        let accept = busbar_host::egress::Accept::default();
        let plane = busbar_host::kinds::Plane::open(&image, "inline-pl", b"{}", None, accept)
            .expect("open plane");
        Serving::new(snapshot, plane, Arc::new(transport))
    }

    /// An upstream answering `line` once on each of `conns` connections, which it holds open until the sender drops.
    pub(super) fn upstream_answering(
        line: &'static [u8],
        conns: usize,
    ) -> (u16, std::sync::mpsc::Sender<()>) {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().expect("addr").port();
        let (hold, held) = std::sync::mpsc::channel::<()>();
        std::thread::spawn(move || {
            let mut open = Vec::new();
            for _ in 0..conns {
                let Ok((mut sock, _)) = listener.accept() else {
                    return;
                };
                let mut asked = String::new();
                let _ = BufReader::new(sock.try_clone().expect("clone")).read_line(&mut asked);
                let _ = sock.write_all(line);
                open.push(sock);
            }
            let _ = held.recv();
        });
        (port, hold)
    }

    fn loopback_member(name: &str, port: u16) -> Member {
        Member {
            name: name.into(),
            provider: name.into(),
            protocol: "http".into(),
            upstream: name.into(),
            scheme: "http".into(),
            host: "127.0.0.1".into(),
            port,
            is_loopback: Some(true),
            authority: format!("127.0.0.1:{port}"),
            accepts_plaintext: true,
            private_reach: true,
            ..Member::default()
        }
    }

    pub(super) fn bare_req(route: u32) -> PlaneReq<'static> {
        PlaneReq {
            route,
            flags: 0,
            auth: 0,
            _r: 0,
            method: Str::new("GET"),
            path: Str::new("/x"),
            query: Str::EMPTY,
            headers: Slice::EMPTY,
            identity: Bytes::EMPTY,
            request_id: 1,
            carrier: 0,
            work: Str::EMPTY,
            ticket_record: Bytes::EMPTY,
        }
    }

    /// The inline plane over the pool `pool` of members `m0` and `m1`, both at the loopback `port`.
    pub(super) fn inline_pool(port: u16) -> Serving {
        let set = Set {
            name: "pool".into(),
            members: vec![0, 1],
            weights: vec![1, 1],
            capacities: Vec::new(),
            labels: Vec::new(),
            strategy: None,
            fallback: None,
            explicit_weights: true,
            breaker: busbar_config::BREAKER,
            failover: (u64::MAX, u64::MAX),
            caller: None,
            hedge: None,
            hooks: Vec::new(),
        };
        let snapshot = crate::snapshot::Snapshot {
            term: "inline".into(),
            members: vec![loopback_member("m0", port), loopback_member("m1", port)],
            sets: vec![set],
            ..Default::default()
        };
        serving_on(snapshot, INLINE_PLANE)
    }

    /// EA-H03: the inline candidate is the member the walk picks, and a locally answered request moves no rotation.
    #[test]
    fn a_round_robin_pool_serves_every_turn_from_its_inline_upstream() {
        use std::sync::atomic::Ordering;

        let rt = busbar_host::rt::current_thread().expect("rt");
        for granted in [vec!["pool", "m0", "m1"], vec!["pool"]] {
            let (port, _hold) = upstream_answering(b"200:ok\n", 4);
            let set = Set {
                name: "pool".into(),
                members: vec![0, 1],
                weights: vec![1, 1],
                capacities: Vec::new(),
                labels: Vec::new(),
                strategy: None,
                fallback: None,
                explicit_weights: true,
                breaker: busbar_config::BREAKER,
                failover: (u64::MAX, u64::MAX),
                caller: None,
                hedge: None,
                hooks: Vec::new(),
            };
            let snapshot = crate::snapshot::Snapshot {
                term: "inline".into(),
                members: vec![loopback_member("m0", port), loopback_member("m1", port)],
                sets: vec![set],
                ..Default::default()
            };
            let serving = serving_on(snapshot, INLINE_PLANE);
            let names = granted.iter().map(|n| (*n).to_owned()).collect();
            let grants = Grants::stated([("allowed_inline", names)]);
            let ledger = Ledger::default();
            let meter = Meter {
                ledger: &ledger,
                key: None,
                group: None,
                keys: None,
                held: None,
                operator: false,
                route_headers: false,
                minted_via: None,
                ticket_record: &[],
                ticketed: false,
                node: None,
                principal: None,
                line: None,
                head_timeout: Duration::from_secs(5),
                cap: None,
            };
            let mut head = Reply::new();
            head.put_text(g::H_METHOD, "GET").unwrap();
            head.put_text(g::H_PATH, "/x").unwrap();
            let request = Request {
                head: head.as_bytes().to_vec(),
                ..Request::default()
            };
            let before = inline_plane::UPSTREAM_CALLS.load(Ordering::SeqCst);
            let mut served = Vec::new();
            rt.block_on(async {
                for _ in 0..4 {
                    for id in [inline_plane::LOCAL, inline_plane::FORWARDS] {
                        let route = Route {
                            id,
                            scope: p::SCOPE_WALK,
                            ..Route::default()
                        };
                        let state = Cell::new(crate::pipeline::AsyncState::Idle);
                        let out = crate::pipeline::DynOut::new(&Discard, &state);
                        let mut client = ToClient::new(out);
                        let (mut hold, mut handed_off) = (None, false);
                        Box::pin(exchange(
                            &serving,
                            &route,
                            &request,
                            1,
                            (&grants, None, &[]),
                            meter,
                            &mut client,
                            (&mut hold, &mut handed_off, Instant::now()),
                        ))
                        .await
                        .expect("exchange");
                        if id == inline_plane::FORWARDS {
                            assert_eq!(client.unit.status, 200);
                            served.push(client.unit.member.as_deref().unwrap_or("").to_owned());
                        }
                    }
                }
            });
            assert_eq!(
                served,
                ["m0", "m1", "m0", "m1"],
                "turns alternate for {granted:?}"
            );
            assert_eq!(
                inline_plane::UPSTREAM_CALLS.load(Ordering::SeqCst) - before,
                0,
                "every turn must use its inline upstream for {granted:?}"
            );
        }
    }

    /// EA-M01: the client's unchanged body is the very buffer the plane was lent.
    #[test]
    fn a_coalesced_unchanged_body_is_never_copied_again() {
        use std::sync::atomic::Ordering;

        let serving = serving_on(crate::snapshot::Snapshot::default(), INLINE_PLANE);
        let mut head = Reply::new();
        head.put_pod(g::H_STATUS, &U32Rec { value: 200, _r: 0 })
            .unwrap();
        for body in [vec![b'a'; 64], vec![b'b'; 20_000]] {
            let mut buf = Plane::buffer();
            let req = bare_req(inline_plane::LENDS);
            let (session, _) = serving.plane.request(&mut buf, &req, &[]).expect("request");
            let mut session = session.expect("session");
            let state = Cell::new(crate::pipeline::AsyncState::Idle);
            let mut client = ToClient::new(crate::pipeline::DynOut::new(&Discard, &state));
            let mut relay = Relay::new(0, None, (&serving, "u"));
            relay.on_whole(
                (&serving.plane, &mut session, &mut buf, &mut client),
                Records::new(head.as_bytes()),
                &body,
                true,
            );
            assert!(relay.error.is_none(), "{:?}", relay.error);
            assert_eq!(client.unit.body_bytes, body.len() as u64);
            let held = client.pending_body.as_ref().expect("buffered body");
            assert_eq!(held.as_slice(), &body[..]);
            assert_eq!(
                held.as_slice().as_ptr() as usize,
                inline_plane::LENT_AT.load(Ordering::SeqCst),
                "a {}-byte unchanged body was copied again",
                body.len()
            );
        }
    }

    /// EA-M22: a retryable answer read whole gives its connection back, coalesced or not.
    #[test]
    fn a_whole_retryable_answer_returns_its_connection_to_the_pool() {
        let plain = busbar_host::Linked {
            alias: "engine-fast-lane-plane",
            plugin: &fast_lane_plane::PLUGIN,
        };
        let rt = busbar_host::rt::current_thread().expect("rt");
        for (what, linked) in [("single-ask", INLINE_PLANE), ("two-call", plain)] {
            let (port, _hold) = upstream_answering(b"503:busy\n", 1);
            let member = loopback_member("m", port);
            let serving = serving_on(crate::snapshot::Snapshot::default(), linked);
            let ledger = Ledger::default();
            rt.block_on(async {
                let mut buf = Plane::buffer();
                let req = bare_req(7);
                let (session, _) = serving.plane.request(&mut buf, &req, &[]).expect("request");
                let mut session = session.expect("session");
                let answered = Cell::new(false);
                let headed = Cell::new(false);
                let sent = Cell::new(false);
                let meta = AttemptMeta {
                    answered: &answered,
                    headed: &headed,
                    sent: &sent,
                    walk_deadline: None,
                    attempt_deadline: None,
                    no: 1,
                    flags: 0,
                    rewrote: false,
                    member_idx: 0,
                    inline_up: None,
                    req: &req,
                    req_body: &[],
                };
                let state = Cell::new(crate::pipeline::AsyncState::Idle);
                let mut client = ToClient::new(crate::pipeline::DynOut::new(&Discard, &state));
                let on = (&member, &[][..], &ledger);
                let tried = exchanges(
                    &serving,
                    &mut session,
                    on,
                    meta,
                    &mut buf,
                    &mut client,
                    None,
                )
                .await;
                assert!(
                    matches!(tried, Ok(Tried::Failed { status: 503, .. })),
                    "{what}"
                );
                let reach = member.egress_reach();
                let next =
                    Upstream::checkout_judged(&serving.transport, &member.host, port, None, reach);
                let Ok((_up, reused)) = next.await else {
                    panic!("{what}: checkout");
                };
                assert!(reused, "{what}: the healthy connection was discarded");
            });
        }
    }

    /// A plane that takes a rewrite of `messages` unless the document says `refuse`, and renders its own refusals.
    mod rewrite_plane {
        use busbar_plugin_sdk::fail::{refused, Fail};
        use busbar_plugin_sdk::host::Host;
        use busbar_plugin_sdk::need::ChainBytes;
        use busbar_plugin_sdk::plane::{self as p, tag as pt, PlaneReq, Target};
        use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
        use busbar_plugin_sdk::records::{Out, Writer};
        use busbar_plugin_sdk::types::Bytes;
        use busbar_plugin_sdk::Plane;

        const METHODS: u64 = p::M_REQUEST | p::M_UPSTREAM | p::M_PIECE | p::M_END;

        pub struct Rewriting;

        impl Open for Rewriting {
            async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
                Ok(Rewriting)
            }
            fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
                Ok(())
            }
            fn describe(d: &mut Describe<'_>) {
                d.methods(METHODS | p::M_REWRITE | p::M_RENDER)
                    .schema(r#"{"type":"object"}"#)
                    .item_text(pt::D_ROOT_TERM, "rewriting")
                    .item_text(pt::D_REWRITE_KEY, "messages");
            }
        }

        impl Plane for Rewriting {
            type Session = u32;

            fn request(
                &self,
                _h: &Host,
                req: &PlaneReq<'_>,
                _body: Bytes<'_>,
                _out: &mut Out<'_>,
            ) -> Result<u32, Fail> {
                Ok(req.route)
            }

            fn upstream(
                &self,
                _h: &Host,
                _s: &mut u32,
                _target: &Target<'_>,
                _out: &mut Out<'_>,
            ) -> Result<(), Fail> {
                Ok(())
            }

            fn piece(
                &self,
                _h: &Host,
                _s: &mut u32,
                _from: u32,
                _exchange: u32,
                _flags: u32,
                _bytes: Bytes<'_>,
                _out: &mut Out<'_>,
            ) -> Result<(), Fail> {
                Ok(())
            }

            fn end(&self, _h: &Host, _s: u32, _out: &mut Out<'_>) -> Result<(), Fail> {
                Ok(())
            }

            fn rewrite(
                &self,
                _h: &Host,
                _s: &mut u32,
                document: Bytes<'_>,
                _out: &mut Out<'_>,
            ) -> Result<(), Fail> {
                if document.get().windows(6).any(|w| w == b"refuse") {
                    return Err(Fail::refused(refused::R_INVALID));
                }
                Ok(())
            }

            fn render(
                &self,
                _h: &Host,
                _req: &PlaneReq<'_>,
                _what: u32,
                _arg: Bytes<'_>,
                out: &mut Out<'_>,
            ) -> Result<(), Fail> {
                let refusal = p::Respond {
                    status: 403,
                    flags: 0,
                };
                out.put_pod(pt::RESPOND, &refusal)?;
                out.put(pt::BODY, b"blocked by policy")?;
                out.put(pt::END, b"")?;
                Ok(())
            }
        }

        busbar_plugin_sdk::plugin!(Plane, Rewriting, name: "engine-rewrite-plane");
    }

    /// A hook bound at `POINT_REWRITE` alone.
    mod rewrite_hook {
        use busbar_plugin_sdk::fail::Fail;
        use busbar_plugin_sdk::hook;
        use busbar_plugin_sdk::host::Host;
        use busbar_plugin_sdk::need::ChainBytes;
        use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
        use busbar_plugin_sdk::records::{Out, Writer};
        use busbar_plugin_sdk::types::Bytes;
        use busbar_plugin_sdk::Hook;

        pub struct Redactor;

        impl Open for Redactor {
            async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
                Ok(Redactor)
            }
            fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
                Ok(())
            }
            fn describe(d: &mut Describe<'_>) {
                let mut points = [0u8; 8];
                let mask = (1u32 << hook::POINT_ROUTE) | (1u32 << hook::POINT_REWRITE);
                points[..4].copy_from_slice(&mask.to_le_bytes());
                d.schema(r#"{"type":"object"}"#);
                d.methods(hook::M_ON);
                d.item(hook::tag::D_POINTS, &points);
            }
        }

        impl Hook for Redactor {
            fn on(
                &self,
                _h: &Host,
                _point: u32,
                _view: Bytes<'_>,
                out: &mut Out<'_>,
            ) -> Result<(), Fail> {
                let verdict = hook::Verdict {
                    verb: hook::VERB_ABSTAIN,
                    reject_status: 0,
                };
                out.put_pod(hook::tag::VERDICT, &verdict)?;
                Ok(())
            }
        }

        busbar_plugin_sdk::plugin!(Hook, Redactor, name: "engine-rewrite-hook");
    }

    /// A responder that keeps what was emitted and counts its cuts.
    #[derive(Default)]
    struct Sent {
        emits: RefCell<Vec<Vec<u8>>>,
        cuts: Cell<u32>,
    }

    impl crate::pipeline::SyncRespond for Sent {
        fn emit(&self, _pieces: u32, _arg: u32, parts: &[&[u8]]) -> Result<(), String> {
            self.emits.borrow_mut().push(parts.concat());
            Ok(())
        }
        fn cut(&self) {
            self.cuts.set(self.cuts.get() + 1);
        }
        fn waited(&self, _upstream: Duration) {}
        fn upgrade(&self) -> bool {
            false
        }
        fn has_pending(&self) -> bool {
            false
        }
        fn close(&self, _reason: u32) {}
    }

    fn output_veto() -> crate::hooks::HookReject {
        crate::hooks::HookReject {
            status: 403,
            message: "blocked by policy".into(),
            hook: Some("dlp".into()),
            headers: Vec::new(),
        }
    }

    /// Every output and record write a plane could still answer with once its response was refused.
    fn late_items() -> [PlaneOut<'static>; 10] {
        [
            PlaneOut::Respond { status: 200 },
            PlaneOut::Header("x-late", b"leak"),
            PlaneOut::Body(b"leak"),
            PlaneOut::Msg {
                flags: t::MSG_TEXT,
                bytes: b"leak",
            },
            PlaneOut::Trailers,
            PlaneOut::Emit {
                carrier: 1,
                bytes: b"leak",
            },
            PlaneOut::Store {
                flags: 0,
                ttl_s: 60,
                key: b"late",
                value: b"leak",
            },
            PlaneOut::Delete {
                flags: 0,
                key: b"late",
            },
            PlaneOut::Commit {
                check: 1,
                ops: Records::new(&[]),
            },
            PlaneOut::End,
        ]
    }

    fn plane_req<'a>(route: u32, headers: &'a [Pair<'a>]) -> PlaneReq<'a> {
        PlaneReq {
            route,
            flags: 0,
            auth: 0,
            _r: 0,
            method: Str::new("GET"),
            path: Str::new("/"),
            query: Str::EMPTY,
            headers: Slice::new(headers),
            identity: Bytes::EMPTY,
            request_id: 1,
            carrier: 0,
            work: Str::EMPTY,
            ticket_record: Bytes::EMPTY,
        }
    }

    fn rewriting_plane() -> Arc<Plane> {
        let linked = busbar_host::Linked {
            alias: "engine-rewrite-plane",
            plugin: &rewrite_plane::PLUGIN,
        };
        let img = busbar_host::admit(linked, 0).expect("admit plane");
        let accept = busbar_host::egress::Accept::default();
        Plane::open(&img, "rewriting", b"{}", None, accept).expect("open plane")
    }

    fn fast_lane_client() -> Arc<busbar_host::kinds::Transport> {
        let linked = busbar_host::Linked {
            alias: "engine-fast-lane-transport",
            plugin: &fast_lane_transport::PLUGIN,
        };
        let img = busbar_host::admit(linked, 0).expect("admit transport");
        let opened = busbar_host::kinds::Transport::open(&img, "fast-lane-tr");
        Arc::new(opened.expect("open transport"))
    }

    fn fast_lane_serving() -> Serving {
        let linked = busbar_host::Linked {
            alias: "engine-fast-lane-plane",
            plugin: &fast_lane_plane::PLUGIN,
        };
        let img = busbar_host::admit(linked, 0).expect("admit plane");
        let accept = busbar_host::egress::Accept::default();
        let plane = Plane::open(&img, "fast-lane-pl", b"{}", None, accept).expect("open plane");
        let snapshot = crate::snapshot::Snapshot::default();
        Serving::new(snapshot, plane, fast_lane_client())
    }

    /// One upgrade attempt on the fast-lane plane's `route`, to an upstream that sends its 101 head and nothing more.
    fn attempt_on_silent_upstream<R: Respond>(
        route: u32,
        sink: &mut R,
        head_timeout: Duration,
    ) -> Result<Tried, String> {
        use std::io::{BufRead, BufReader, Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().expect("addr").port();
        let server = std::thread::spawn(move || {
            let Ok((mut sock, _)) = listener.accept() else {
                return;
            };
            let _ = sock.set_read_timeout(Some(Duration::from_secs(30)));
            let mut reader = BufReader::new(sock.try_clone().expect("clone"));
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            let _ = sock.write_all(b"101\n");
            // Held open, silent, until the engine hangs up.
            let mut rest = Vec::new();
            let _ = reader.read_to_end(&mut rest);
        });
        let serving = fast_lane_serving();
        let ledger = Ledger::default();
        let member = Member {
            name: "m1".into(),
            provider: "p1".into(),
            protocol: "http".into(),
            upstream: "u1".into(),
            scheme: "http".into(),
            host: "127.0.0.1".into(),
            port,
            is_loopback: Some(true),
            authority: format!("127.0.0.1:{port}"),
            accepts_plaintext: true,
            private_reach: true,
            ..Member::default()
        };
        let headers = [Pair {
            name: Str::new("Upgrade"),
            value: Bytes::new(b"websocket"),
        }];
        let req = plane_req(route, &headers);
        let rt = busbar_host::rt::current_thread().expect("rt");
        let tried = rt.block_on(async {
            let mut buf = Plane::buffer();
            let (sess, _) = serving.plane.request(&mut buf, &req, &[]).expect("req");
            let mut sess = sess.expect("session");
            let answered = Cell::new(false);
            let headed = Cell::new(false);
            let sent = Cell::new(false);
            let meta = AttemptMeta {
                answered: &answered,
                headed: &headed,
                sent: &sent,
                walk_deadline: None,
                attempt_deadline: None,
                no: 1,
                flags: 0,
                rewrote: false,
                member_idx: 0,
                inline_up: None,
                req: &req,
                req_body: &[],
            };
            let cell = RefCell::new(crate::pipeline::Wrapped::new(sink, None));
            let state = Cell::new(crate::pipeline::AsyncState::Idle);
            let out = Cell::new(None);
            {
                let inner = pin!(async {
                    let mut client = ToClient::new(crate::pipeline::DynOut::new(&cell, &state));
                    client.head_timeout = head_timeout;
                    let res = exchanges(
                        &serving,
                        &mut sess,
                        (&member, &[], &ledger),
                        meta,
                        &mut buf,
                        &mut client,
                        None,
                    )
                    .await;
                    out.set(Some(res));
                });
                let driven = crate::pipeline::drive_loop(&cell, &state, inner);
                tokio::time::timeout(Duration::from_secs(20), driven)
                    .await
                    .expect("the attempt ends on its own");
            }
            out.into_inner().expect("ran")
        });
        let _ = server.join();
        tried
    }

    #[test]
    fn a_midstream_output_veto_latches_so_nothing_later_is_emitted_or_written() {
        let sent = Sent::default();
        let state = Cell::new(crate::pipeline::AsyncState::Idle);
        let line = |_: u64, _: &[u8]| true;
        let mut client = ToClient::new(crate::pipeline::DynOut::new(&sent, &state));
        client.cold_mut().output_gate_buf = Some(SecureVec::new());
        client.line_emit = Some(&line);
        client.began = true;
        client.writes.push(Write::Delete(0, b"queued".to_vec()));
        client.pending_emits.push((1, b"queued".as_slice().into()));

        reject_hook(None, &mut client, &output_veto());
        assert!(client.vetoed && client.ended);
        assert_eq!(client.veto_status, Some(403));
        assert_eq!(sent.cuts.get(), 1);

        for item in late_items() {
            client.take(item);
        }
        assert!(client.writes.is_empty(), "no write is queued");
        assert!(client.pending_emits.is_empty(), "no line is queued");
        assert!(client
            .cold
            .as_deref()
            .is_none_or(|c| c.output_gate_msgs.is_empty()));
        client.record_flush();
        client.emit_pending_end().expect("nothing to end");
        crate::journal::fixture::run(client.settle());
        assert!(client.failed.is_empty() && client.committed.is_empty());
        assert!(client.error.is_none());
        assert!(sent.emits.borrow().is_empty(), "no byte leaves");

        // Audit evidence is still kept.
        client.take(PlaneOut::Audit {
            verdict: p::AUDIT_REJECTED,
            action: "tools/call",
            resource: "echo",
        });
        assert_eq!(client.unit.plane_audits.len(), 1);
    }

    #[test]
    fn a_veto_before_the_head_renders_its_refusal_then_drops_every_later_item() {
        let plane = rewriting_plane();
        let req = plane_req(1, &[]);
        let body: &[u8] = b"";
        // Core's own refusal, then the plane's.
        for render in [None, Some((&*plane, &req, body))] {
            let sent = Sent::default();
            let state = Cell::new(crate::pipeline::AsyncState::Idle);
            let mut client = ToClient::new(crate::pipeline::DynOut::new(&sent, &state));
            client.cold_mut().output_gate_buf = Some(SecureVec::new());
            reject_hook(render, &mut client, &output_veto());
            assert!(client.vetoed && client.has_response());
            assert_eq!(client.unit.status, 403);
            for item in late_items() {
                client.take(item);
            }
            client.record_flush();
            client.emit_pending_end().expect("the refusal ends");
            let out = sent.emits.borrow().concat();
            let text = String::from_utf8_lossy(&out);
            assert!(text.contains("blocked by policy"), "{text}");
            assert!(!text.contains("leak"), "{text}");
            assert_eq!(sent.cuts.get(), 0);
        }
    }

    #[test]
    fn a_rewrite_the_plane_does_not_apply_refuses_the_request() {
        let plane = rewriting_plane();
        let req = plane_req(1, &[]);
        let sent = Sent::default();
        let state = Cell::new(crate::pipeline::AsyncState::Idle);
        let mut client = ToClient::new(crate::pipeline::DynOut::new(&sent, &state));
        let mut buf = Plane::buffer();
        let (sess, _) = plane.request(&mut buf, &req, &[]).expect("request");
        let mut sess = sess.expect("session");
        let good: &[u8] = br#"{"messages":[]}"#;
        assert!(apply_rewrite((&plane, &mut sess, &mut buf, &mut client), good).is_ok());

        let undeclared: &[u8] = br#"{"messages":[],"model":"other"}"#;
        let not_an_object: &[u8] = b"[]";
        let refused: &[u8] = br#"{"messages":["refuse"]}"#;
        for doc in [undeclared, not_an_object, refused] {
            let applied = apply_rewrite((&plane, &mut sess, &mut buf, &mut client), doc);
            let reject = applied.expect_err("a rewrite not applied is refused");
            assert_eq!(reject.status, 503);
        }

        // An error on the client refuses as well, and is taken so the 503 can be rendered.
        client.error = Some("the answer failed".to_owned());
        let applied = apply_rewrite((&plane, &mut sess, &mut buf, &mut client), good);
        let reject = applied.expect_err("a client in error is refused");
        assert!(client.error.is_none());
        reject_hook(None, &mut client, &reject);
        assert_eq!(client.unit.status, 503);
        let out = sent.emits.borrow().concat();
        assert!(String::from_utf8_lossy(&out).contains("request rewrite failed"));
    }

    #[test]
    fn only_a_fail_closed_rewrite_hook_in_scope_refuses_an_unrewritable_request() {
        let linked = busbar_host::Linked {
            alias: "engine-rewrite-hook",
            plugin: &rewrite_hook::PLUGIN,
        };
        let img = busbar_host::admit(linked, 1).expect("admit hook");
        let yaml = "\
config_version: 1
auth:
  chain: [anonymous]
hooks:
  strict:
    module: engine-rewrite-hook
    kind: gate
    grant: rw
    stages: [route]
  lenient:
    module: engine-rewrite-hook
    kind: gate
    grant: rw
    stages: [route]
    on_error: fail_open
  reader:
    module: engine-rewrite-hook
    kind: gate
    grant: ro
    stages: [route]
    on_error: fail_closed
";
        let settled = busbar_config::load::read(yaml).expect("config");
        let outbound = Arc::new(settled.outbound.clone());
        let opening = busbar_host::needs::Opening::new(fast_lane_client(), outbound, None);
        let hooks = crate::hooks::HookRuntime::open(&[img], &settled, &opening, None);
        let hooks = hooks.expect("hooks open");
        assert!(hooks.unrewritable((&[], None)).is_ok());
        assert!(hooks.unrewritable((&["lenient", "reader"], None)).is_ok());
        let refused = hooks.unrewritable((&["lenient", "strict"], None));
        let reject = refused.expect_err("a required rewrite is refused");
        assert_eq!(reject.status, 503);
        assert_eq!(reject.hook.as_deref(), Some("strict"));
    }

    #[test]
    fn a_queued_line_alone_needs_a_midstream_settle() {
        let serving = fast_lane_serving();
        let relay = Relay::new(0, None, (&serving, "u1"));
        let sent = Sent::default();
        let state = Cell::new(crate::pipeline::AsyncState::Idle);
        let mut client = ToClient::new(crate::pipeline::DynOut::new(&sent, &state));
        assert!(!needs_midstream_settle(&client, &relay));
        client.pending_emits.push((1, b"line".as_slice().into()));
        assert!(needs_midstream_settle(&client, &relay));
        client.vetoed = true;
        assert!(!needs_midstream_settle(&client, &relay));
    }

    #[test]
    fn fix1_messages_held_for_the_output_gate_are_bounded() {
        let sent = Sent::default();
        let state = Cell::new(crate::pipeline::AsyncState::Idle);
        let mut client = ToClient::new(crate::pipeline::DynOut::new(&sent, &state));
        client.cold_mut().output_gate_buf = Some(SecureVec::new());
        let bytes = vec![b'x'; 1 << 20];
        for _ in 0..16 {
            client.take(PlaneOut::Msg {
                flags: t::MSG_TEXT,
                bytes: &bytes,
            });
        }
        assert!(client.error.is_none(), "16 MiB is within the bound");
        client.take(PlaneOut::Msg {
            flags: t::MSG_TEXT,
            bytes: &bytes,
        });
        assert!(client.error.is_some(), "17 MiB is held");
        assert!(sent.emits.borrow().is_empty(), "no byte leaves");
    }

    #[test]
    fn an_upstream_silent_after_its_head_ends_as_truncated() {
        /// Never upgraded, so the attempt stays on the body read loop.
        struct Plain;
        impl Respond for Plain {
            fn emit(&mut self, _: u32, _: u32, _: &[&[u8]]) -> Result<(), String> {
                Ok(())
            }
            async fn flush(&mut self) -> Result<(), String> {
                Ok(())
            }
            fn cut(&mut self) {}
        }
        let tried = attempt_on_silent_upstream(2, &mut Plain, Duration::from_millis(500));
        assert!(matches!(tried, Ok(Tried::Truncated { .. })));
    }

    #[test]
    fn an_upgraded_callers_message_settles_before_the_next_is_read() {
        use std::sync::atomic::Ordering;

        /// Upgrades on its head, sends one message, then closes.
        #[derive(Default)]
        struct OneMessage {
            upgraded: bool,
            said: bool,
        }
        impl Respond for OneMessage {
            fn emit(&mut self, pieces: u32, _: u32, _: &[&[u8]]) -> Result<(), String> {
                self.upgraded |= pieces & t::E_HEAD != 0;
                Ok(())
            }
            async fn flush(&mut self) -> Result<(), String> {
                Ok(())
            }
            fn cut(&mut self) {}
            fn upgrade(&mut self) -> bool {
                self.upgraded
            }
            async fn message(&mut self) -> Msg {
                if std::mem::replace(&mut self.said, true) {
                    return Msg::Closed;
                }
                Msg::Message {
                    flags: t::MSG_TEXT | t::MSG_FIN,
                    bytes: SecureVec::from(b"ping".as_slice()),
                }
            }
        }
        let before = fast_lane_plane::ASKS_ANSWERED_LIVE.load(Ordering::SeqCst);
        let mut sink = OneMessage::default();
        let tried = attempt_on_silent_upstream(
            fast_lane_plane::UPGRADE_ENTITLE,
            &mut sink,
            Duration::from_secs(10),
        );
        assert!(tried.is_ok());
        assert_eq!(
            fast_lane_plane::ASKS_ANSWERED_LIVE.load(Ordering::SeqCst),
            before + 1,
            "the ask a caller's message raised is answered before its close is read"
        );
    }

    #[test]
    fn is_public_header_matches_legacy_classification_lengths_0_to_40() {
        fn legacy(name: &str) -> bool {
            // Since the SDK's own fix, every `x-ratelimit-*` name, whatever other header shares its length.
            if name.len() >= 16 && name.as_bytes()[..12].eq_ignore_ascii_case(b"x-ratelimit-") {
                return true;
            }
            match name.len() {
                4 => {
                    name.eq_ignore_ascii_case("date")
                        || name.eq_ignore_ascii_case("vary")
                        || name.eq_ignore_ascii_case("host")
                }
                6 => name.eq_ignore_ascii_case("server") || name.eq_ignore_ascii_case("accept"),
                10 => name.eq_ignore_ascii_case("connection"),
                11 => name.eq_ignore_ascii_case("retry-after"),
                12 => {
                    name.eq_ignore_ascii_case("content-type")
                        || name.eq_ignore_ascii_case("x-request-id")
                }
                13 => name.eq_ignore_ascii_case("cache-control"),
                14 => name.eq_ignore_ascii_case("content-length"),
                15 => name.eq_ignore_ascii_case("accept-encoding"),
                17 => name.eq_ignore_ascii_case("transfer-encoding"),
                21 => {
                    name.eq_ignore_ascii_case("x-busbar-route-policy")
                        || name.eq_ignore_ascii_case("x-busbar-route-target")
                }
                22 => name.eq_ignore_ascii_case("x-content-type-options"),
                25 => name.eq_ignore_ascii_case("strict-transport-security"),
                _ => false,
            }
        }
        for len in 0..=40usize {
            let generic = "a".repeat(len);
            assert_eq!(
                is_public_header(&generic),
                legacy(&generic),
                "generic len={len}"
            );
            if len >= 12 {
                let rl = format!("x-ratelimit-{}", "r".repeat(len - 12));
                let rl_up = rl.to_ascii_uppercase();
                assert_eq!(is_public_header(&rl), legacy(&rl), "ratelimit len={len}");
                assert_eq!(
                    is_public_header(&rl_up),
                    legacy(&rl_up),
                    "RATELIMIT len={len}"
                );
            }
        }
        for sample in [
            "",
            "date",
            "Date",
            "vary",
            "host",
            "server",
            "accept",
            "connection",
            "retry-after",
            "content-type",
            "x-request-id",
            "cache-control",
            "content-length",
            "accept-encoding",
            "transfer-encoding",
            "x-busbar-route-policy",
            "x-busbar-route-target",
            "x-content-type-options",
            "strict-transport-security",
            "x-ratelimit-",
            "x-ratelimit-a",
            "x-ratelimit-limit",
            "x-ratelimit-remaining",
            "x-ratelimit-reset-requests",
            "authorization",
            "cookie",
            "set-cookie",
            "x-api-key",
        ] {
            assert_eq!(is_public_header(sample), legacy(sample), "sample={sample}");
        }
    }
}

#[cfg(test)]
#[path = "request_id_tests.rs"]
mod request_id_tests;

#[cfg(test)]
#[path = "exchange_audit_tests.rs"]
mod audit_w1_tests;
