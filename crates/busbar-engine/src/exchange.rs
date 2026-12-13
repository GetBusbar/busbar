// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! One exchange on a plane route (RC3-DESIGN §1.6 steps 5 to 9): Approve's kind half (a caller holding no grant
//! of the plane, or naming none of its walks, is refused 403 before the plane is asked anything), a member listing
//! (`render(RENDER_CATALOG)` over the names the caller is granted), Verify (the plane session's `request`, its
//! answer decoded by the SDK's `codec::plane` walk, its ENTITLE asks answered by the same grant), Approve's item
//! half (the walk the plane's W_MEMBER names), Route (the walk's members in turn, each within its lifetime budget:
//! the plane's `upstream` exchange 0, the dial and the client transport session) and the response (every upstream
//! piece through the plane, its client records out through the listener's transport as they come). Admit holds a
//! walked unit to its key's group limits before any dial; every exchange ends sealed (Audit, [`crate::audit`]): its
//! status, delivery and the usage the plane's LEDGER rows state.

use std::borrow::Cow;

use busbar_host::carriers::{DialError, Request, Respond, Upstream};
use busbar_host::kinds::{method_and_target, Event, Plane};
use busbar_plugin_sdk::fail::refused;
use busbar_plugin_sdk::ffi::Status;
use busbar_plugin_sdk::host_side::answer::Answer;
use busbar_plugin_sdk::host_side::codec::plane::answer::{decode_answer, Call, Silent};
use busbar_plugin_sdk::host_side::codec::plane::out::{FactRef, PlaneOut};
use busbar_plugin_sdk::host_side::codec::plane::usage::Declaration;
use busbar_plugin_sdk::host_side::codec::plane::{
    core_carrier, encode_catalog, encode_committed, encode_entitle_answers, encode_lookup_hits,
    encode_refusal, encode_set_answers, encode_work_answers, MemberSetAnswer, WorkAnswer,
};
use busbar_plugin_sdk::host_side::HostOut;
use busbar_plugin_sdk::plane::{self as p, PlaneReq, SessionHandle, Target};
use busbar_plugin_sdk::records::{tag as g, Fixed, Records, Reply, U32Rec, U64Rec, Writer as _};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::transport as t;
use busbar_plugin_sdk::types::{Bytes, Pair, Slice, Str};

use crate::audit::{instance_of, End, Ledger, Unit};
use crate::grants::Grants;
use crate::pipeline::{answer_core, warn, Serving, BAD_GATEWAY};
use crate::snapshot::{Member, Route, Set, Walk};

/// The header fields a plane never sees (rc1 withholds them from every plane request): the credential carriers the
/// chain reads a key from, the retired admin header, and the cookie.
const WITHHELD: [&str; 6] = [
    "authorization",
    "proxy-authorization",
    "cookie",
    crate::frozen_customer_text::HEADER_API_KEY,
    crate::frozen_customer_text::HEADER_GOOG_API_KEY,
    crate::frozen_customer_text::HEADER_RETIRED_ADMIN,
];
/// The hop-by-hop fields core drops from an upstream head before the plane reads it (rc1's `HOP_BY_HOP`).
const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "proxy-authenticate",
    "proxy-authorization",
];
/// rc1's refusal of a walk the caller is not granted (admission row 10), its challenge (RFC 6750 §3.1, owner
/// rule 42), and core's own answer when the plane cannot render it.
const DENIED: &str = "Your API key does not have permission to access this resource.";
const CHALLENGE_SCOPE: &[u8] = b"Bearer error=\"insufficient_scope\"";
const DENIED_BODY: &str = r#"{"error":{"code":"forbidden","message":"Your API key does not have permission to access this resource."}}"#;
/// rc1's refusal of a walk no member of which may serve (R_NO_ROUTE's row), with its Retry-After.
const NO_UPSTREAM: &str = "no upstream is available for this request";
const RETRY_AFTER: &[u8] = b"1";
/// The most rounds of asks one request's answers may chain before core stops answering them.
const ASK_ROUNDS: usize = 16;

/// Out-of-band line emitter callback for `--stdio` sessions (`carrier_id, line_bytes -> emitted`).
pub(crate) type LineEmitFn = dyn Fn(u64, &[u8]) -> bool + Send + Sync;

/// Line-carrier context for `--stdio` sessions: carrier id, out-of-band EMIT sink, and stop signal.
pub(crate) struct LineContext {
    pub(crate) carrier: u64,
    pub(crate) emit: std::sync::Arc<LineEmitFn>,
    pub(crate) stop: tokio::sync::watch::Receiver<bool>,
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
    /// Owning node and verified caller principal (for plane-scoped `CREDENTIAL` delegation intents).
    pub(crate) node: Option<&'m crate::pipeline::Node>,
    pub(crate) principal: Option<&'m crate::authn::Principal>,
    /// Line-carrier session state (`--stdio`), `None` for HTTP/network exchanges.
    pub(crate) line: Option<&'m LineContext>,
    /// Upstream response head budget (`limits.upstream_request_timeout_secs`, default 300 s).
    pub(crate) head_timeout: std::time::Duration,
}

/// Serves `request` on the plane route `route` matched, for a caller holding `grants`; `id` is its request id. The
/// unit is sealed under `meter` when it ends, however it ended.
pub(crate) async fn run<R: Respond>(
    serving: &Serving,
    route: &Route,
    request: &Request,
    id: u64,
    (grants, subject, extra_catalog): (&Grants, Option<&str>, &[&str]),
    meter: Meter<'_>,
    out: &mut R,
) {
    let since = std::time::Instant::now();
    let arrived_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let unit = Unit {
        request_id: id,
        arrived_ms,
        instance: instance_of(&serving.snapshot.term).to_owned(),
        key: meter.key.map(str::to_owned),
        group: meter.group.map(str::to_owned),
        minted_via: meter
            .minted_via
            .map(|(issuer, client)| (issuer.to_owned(), client.to_owned())),
        money: route.money,
        counted: route.charges.as_ref().is_some_and(Vec::is_empty),
        entry_span: serving
            .snapshot
            .entry_span(route, Records::new(&request.head))
            .map(str::to_owned),
        ..Unit::default()
    };
    let mut client = ToClient {
        out,
        head: None,
        pending_body: None,
        output_gate_buf: serving.has_output_hooks.then(Vec::new),
        output_gate_tail: Vec::new(),
        output_gate_ended: false,
        trailers: None,
        stamp: None,
        records: Some(&serving.records),
        subject,
        keys: meter.keys,
        push: serving.push.as_deref(),
        grants: Some(grants),
        failed: Vec::new(),
        writes: Vec::new(),
        handle: None,
        committed: Vec::new(),
        began: false,
        ended: false,
        defer_end: false,
        error: None,
        unit,
        run_usage: None,
        route_headers: meter.route_headers.then_some(route.id),
        byok: None,
        line_emit: meter.line.map(|l| l.emit.as_ref()),
        section_route_screened: false,
        head_timeout: meter.head_timeout,
        standing: meter.keys.zip(meter.key).zip(meter.held).and_then(
            |((keys, id), (held, ids))| crate::standing::Standing::admit(keys, id, held, ids),
        ),
    };
    let mut hold = None;
    let mut handed_off = false;
    let served = exchange(
        serving,
        route,
        request,
        id,
        (grants, subject, extra_catalog),
        meter,
        &mut client,
        (&mut hold, &mut handed_off, since),
    )
    .await;
    if handed_off {
        return;
    }
    // The STOREs and DELETEs the plane stated after its last FROM_CORE answer are applied too.
    if let Err(why) = client.flush_pending() {
        client.error.get_or_insert(why);
    }
    client.settle().await;
    let failed = served.err().or(client.error.take());
    let core_failed = |client: &mut ToClient<'_, R>| {
        answer_core(client.out, 502, BAD_GATEWAY, &[]);
        client.unit.status = 502;
        client.unit.body_bytes = BAD_GATEWAY.len() as u64;
        client.unit.end = End::Failed;
    };
    if let Some(why) = failed {
        warn(&format!("exchange failed: {why}"));
        if client.began {
            client.out.cut();
            if client.unit.end == End::Completed {
                client.unit.end = End::CallerGone;
            }
        } else {
            core_failed(&mut client);
        }
    } else if !client.ended && !client.began && client.unit.end != End::Refused("revoked") {
        core_failed(&mut client);
    } else if !client.ended {
        client.out.cut();
        if client.unit.end == End::Completed {
            client.unit.end = End::Failed;
        }
    }
    let mut unit = std::mem::take(&mut client.unit);
    let mut run_to_meter: Option<(Unit, Vec<(String, u64)>)> = None;
    if let Some(run_ref) = client.run_usage.take() {
        let mut run_classes = Vec::new();
        unit.classes.retain(|(class, micros)| {
            if matches!(class.as_str(), "per_request" | "per_session") {
                true
            } else {
                run_classes.push((class.clone(), *micros));
                false
            }
        });
        if let Some(entry) = serving.works.claim_run_usage(&run_ref, subject) {
            if !run_classes.is_empty() {
                let mut run_unit = unit.clone();
                run_unit.request_fees = Some(0);
                run_unit.money = true;
                if entry.key.is_some() {
                    run_unit.key = entry.key;
                }
                if entry.group.is_some() {
                    run_unit.group = entry.group;
                }
                run_to_meter = Some((run_unit, run_classes));
            }
        }
    }
    if let Some(allowed) = &route.charges {
        unit.classes
            .retain(|(class, _)| allowed.iter().any(|name| name == class));
    }
    if let Some((run_unit, run_classes)) = run_to_meter {
        meter.ledger.meter_run(&run_unit, &run_classes);
    }
    unit.total_us = u64::try_from(since.elapsed().as_micros()).unwrap_or(u64::MAX);
    if let Some(hooks) = &serving.hooks {
        let active_set = unit
            .named
            .as_deref()
            .and_then(|n| serving.snapshot.sets.iter().find(|s| s.name == n));
        let notify_attached = section_and_entry_hooks(
            serving,
            active_set.map(Walk::Set),
            unit.member
                .as_deref()
                .and_then(|n| serving.snapshot.members.iter().find(|m| m.name == n)),
        );
        if hooks.has_notify_work(&notify_attached) {
            let outcome = match unit.end {
                End::Completed => "completed",
                End::Refused(why) => why,
                End::Failed => "failed",
                End::CallerGone => "caller_gone",
            };
            hooks.notify_exchange(
                &notify_attached,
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
    meter.ledger.seal(unit);
    drop(hold);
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

/// What one plane answer asked of core: a forward, the member its walk names, its LOOKUP and its ENTITLE asks.
#[derive(Default)]
struct Asks {
    forward: bool,
    member: Option<String>,
    lookups: Vec<(u32, u32, Vec<u8>)>,
    entitles: Vec<(u32, String)>,
    issues: Vec<IssueAsk>,
    creds: Vec<CredAsk>,
    works: Vec<WorkAsk>,
    /// Projected content/conversation document emitted under `RQ_PROJECT`: `(bytes, content_type)`.
    content: Option<(Vec<u8>, Option<String>)>,
    /// Projected facts emitted under `RQ_PROJECT` (`PJ_MEMBER..=PJ_TEXT_COMPLETE`).
    project_facts: Vec<(u32, crate::hooks::ProjectFact)>,
    /// Projected named fields emitted under `RQ_PROJECT` (`PROJECT_FIELD`).
    project_fields: Vec<(String, String)>,
    pushes: Vec<crate::push::PushAsk>,
    judges: Vec<crate::push::JudgeAsk>,
    /// `MEMBER_SET_HEALTH` asks `(check, set_name)` answered via `P_SET`.
    set_healths: Vec<(u32, String)>,
    /// Capacity needs stated with `FORWARD` (`W_NEEDS`, e.g. `axles=3`).
    needs: Vec<(String, u64)>,
    /// Sticky affinity key stated with `FORWARD` (`W_STICKY`).
    sticky: Option<String>,
    /// The configured upstream the forward is pinned to (W_UPSTREAM), and whether it is a sighting (W_SIGHT).
    upstream: Option<String>,
    sight: bool,
    /// Its SIGHT and TRUST intents.
    trust: crate::trust::Asked,
    /// `CHANNEL` intents opened from `request` / `piece(FROM_CORE)`.
    channels: Vec<crate::channel::ChannelAsk>,
    /// `CH_READY` signals from `piece(FROM_CORE)`.
    ch_ready: Vec<(u32, Vec<u8>)>,
    /// `EX_MSG` writes toward session-level channels.
    ex_msgs: Vec<crate::channel::ExMsgAsk>,
    /// `SIGNAL` notifications `(flags, key)` fired after `settle()`.
    signals: Vec<(u32, Vec<u8>)>,
    /// `DETACH` `(ttl_s, flags, key)`: keep session alive after response/for listen stream.
    detach: Option<(u64, u32, Vec<u8>)>,
    /// `WAKE_AT` monotonic deadline (ns) for `P_TIMER`.
    wake_at: Option<u64>,
    /// `FINISH`: the plane ended its detached session.
    finish: bool,
    /// `RENDEZVOUS(RV_ACCEPT)`: `(exchange, offer_desc)` from a media session door.
    rv_accept: Option<(u32, String)>,
}

async fn exchange<'m, R: Respond>(
    serving: &Serving,
    route: &Route,
    request: &Request,
    id: u64,
    (grants, subject, extra_catalog): (&Grants, Option<&str>, &[&str]),
    meter: Meter<'m>,
    client: &mut ToClient<'_, R>,
    handoff: (
        &mut Option<crate::audit::Hold<'m>>,
        &mut bool,
        std::time::Instant,
    ),
) -> Result<(), String> {
    let (hold_slot, handed_off, since) = handoff;
    let head = Records::new(&request.head);
    let (method, target) = method_and_target(head);
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut headers = Vec::with_capacity(12);
    for rec in head.flatten().filter(|rec| rec.tag == g::PAIR) {
        if let Ok((name, value)) = rec.pair() {
            let withheld = match name.as_bytes().first().map(u8::to_ascii_lowercase) {
                Some(b'a' | b'p' | b'c' | b'x') => {
                    WITHHELD.iter().any(|w| w.eq_ignore_ascii_case(name))
                }
                _ => false,
            };
            if !withheld {
                headers.push(Pair {
                    name: Str::new(name),
                    value: Bytes::new(value),
                });
            }
        }
    }
    // Authenticate (step 4) ran in the pipeline on the head; the plane is told the caller class of the route that
    // admitted the request (a holder where the describe states none) and the verified ID_SUBJECT record when present.
    let identity_buf = subject.filter(|s| !s.is_empty()).map(|sub| {
        let mut buf = Reply::new();
        let _ = buf.put_text(g::ID_SUBJECT, sub);
        buf
    });
    let identity_bytes = identity_buf.as_ref().map_or(&[][..], Reply::as_bytes);
    let project_flags = if serving.has_project_hooks {
        p::RQ_PROJECT
    } else {
        0
    };
    let req = PlaneReq {
        route: route.id,
        flags: project_flags,
        auth: if route.caller == 0 {
            p::CALLER_HOLDER
        } else {
            route.caller
        },
        _r: 0,
        method: Str::new(method),
        path: Str::new(path),
        query: Str::new(query),
        headers: Slice::new(&headers),
        identity: Bytes::new(identity_bytes),
        request_id: id,
        carrier: meter.line.map_or(0, |l| l.carrier),
        work: Str::EMPTY,
        ticket_record: Bytes::new(meter.ticket_record),
    };
    let (plane, snapshot) = (&serving.plane, &serving.snapshot);
    let term = snapshot.term.as_str();
    let is_line = route.flags & p::ROUTE_LINE != 0;
    let catalog = route.flags & p::ROUTE_CATALOG != 0;
    let walked = route.scope & p::SCOPE_WALK != 0;
    // Approve's kind half, before the plane is asked anything (rc1's `holds_scope`, one rule for every route,
    // listings included): a caller holding no grant of the plane is refused; on a walked route, so is one whose
    // list names nothing the plane's walks hold. On a line route, session admission already verified the caller's
    // binding and each call is judged per-call through ENTITLE so discovery/listing and JSON-RPC error envelopes work.
    // A caller holding only the caller-credential grant reaches the plane's passthrough sets alone (rc1's own kind).
    let route_kind = snapshot.kind(route.id).unwrap_or(term);
    let byok =
        grants.holds(crate::grants::CALLER) && snapshot.sets.iter().any(|set| set.caller.is_some());
    if !is_line
        && (catalog || walked || route.scope & p::SCOPE_SELECTED != 0)
        && ((!grants.holds(term) && !grants.holds(route_kind) && !byok)
            || (walked && !catalog && !grants.reaches_any(term, |n| snapshot.walk(n).is_some())))
    {
        return deny(serving, &req, &request.body, client);
    }
    // A route whose units issue a credential is refused to the anonymous caller before the plane is asked (core
    // issues no credential to a caller with no identity of its own).
    if route.issues && subject.is_none() {
        return deny(serving, &req, &request.body, client);
    }
    if is_line && hold_slot.is_none() && meter.group.is_some() {
        match meter.ledger.admit(meter.group, route.money) {
            Ok(hold) => *hold_slot = Some(hold),
            Err(over) => return refuse_limit(serving, &req, &request.body, client, &over),
        }
    }
    let mut buf = Plane::buffer();
    if catalog {
        let mut names: Vec<&str> = snapshot
            .names()
            .into_iter()
            .filter(|name| grants.permits(term, name))
            .collect();
        for &extra in extra_catalog {
            if !names.contains(&extra) {
                names.push(extra);
            }
        }
        let mut listed = Reply::new();
        encode_catalog(&mut listed, &names).map_err(|_| "the listing does not fit".to_owned())?;
        let answer = plane.render(&mut buf, &req, p::RENDER_CATALOG, listed.as_bytes())?;
        return walk(plane, Call::Render, &answer, &mut |item| client.take(item));
    }
    let (session, answer) = plane.request(&mut buf, &req, &request.body)?;
    let mut asks = Asks::default();
    absorb(plane, Call::Request, &answer, &mut asks, client)?;
    let Some(mut session) = session else {
        return Ok(());
    };
    // Routes that check ENTITLE/ISSUE before forwarding (e.g. ephemeral-secret mints) evaluate
    // section route gates first so a gate's refusal answers and audits before any entitlement
    // denial, provider dial, or ticket mint.
    if !asks.forward && (!asks.entitles.is_empty() || !asks.issues.is_empty()) {
        if let Some(hooks) = serving.hooks.as_ref() {
            let section_hooks = section_and_entry_hooks(serving, None, None);
            if hooks.has_route_work(None, &section_hooks) {
                let mut eligible = Vec::new();
                let route_content = asks
                    .content
                    .as_ref()
                    .map(|(b, ct)| (b.as_slice(), ct.as_deref()))
                    .or_else(|| {
                        (!request.body.is_empty()).then_some((request.body.as_slice(), None))
                    });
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
                    }),
                    skip_gates: None,
                };
                if let Err(reject) = hooks
                    .rank_route(
                        (None, &section_hooks),
                        &serving.snapshot.members,
                        &rv,
                        &mut eligible,
                    )
                    .await
                {
                    reject_hook(Some((plane, &req, &request.body)), client, &reject);
                    drop(session);
                    return Ok(());
                }
                client.section_route_screened = true;
            }
        }
    }
    // What the plane asked of core, answered in rc1's order (a STORE or DELETE not applied, the LOOKUP hits, the
    // ENTITLE answers by the one grant judgement), each answer's asks in turn, until it asks no more.
    // The STOREs and DELETEs already stated are applied first: one not applied is an ask of its own.
    let mut session_chans: Vec<crate::channel::Attachment> = Vec::new();
    drain_asks(
        (serving, route, grants, meter),
        (&mut session, &mut buf),
        (&mut asks, &mut session_chans, hold_slot),
        client,
    )
    .await?;
    if let Some((rv_ex, offer)) = asks.rv_accept.take() {
        let admitted_member = asks.member.clone();
        if let Some(name) = admitted_member.as_deref() {
            if !grants.permits(term, name) {
                drop(session);
                return deny(serving, &req, &request.body, client);
            }
        }
        if hold_slot.is_none() {
            match meter.ledger.admit(meter.group, route.money) {
                Ok(hold) => *hold_slot = Some(hold),
                Err(over) => {
                    let (status, code, reason) = match over.metric {
                        _ if over.stalled => (
                            503,
                            busbar_plugin_sdk::fail::failed::F_UNAVAILABLE,
                            "durability_unavailable",
                        ),
                        _ if over.disabled => (403, refused::R_DENIED, "denied"),
                        busbar_config::Metric::Budget if over.unit_budget => {
                            (402, refused::R_BUDGET, "budget")
                        }
                        busbar_config::Metric::Budget => (429, refused::R_BUDGET, "budget"),
                        _ => (429, refused::R_RATE_LIMITED, "rate_limited"),
                    };
                    client.unit.end = End::Refused(reason);
                    let _ = exhausted(
                        plane,
                        &mut session,
                        &mut buf,
                        client,
                        status,
                        code,
                        &over.text,
                    );
                    drop(session);
                    return Ok(());
                }
            }
        }
        let listen = route
            .media_listen
            .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        let Some(datagram) = serving.datagram.as_ref() else {
            return Err("no datagram transport available for media rendezvous".into());
        };
        let (caller_leg, local_desc) =
            crate::rendezvous::DatagramLeg::accept(datagram, rv_ex, listen, &offer).await?;
        let answer = Plane::piece_on(
            &mut session,
            &mut buf,
            p::FROM_CORE,
            rv_ex,
            p::P_RENDEZVOUS,
            local_desc.as_bytes(),
        )?;
        absorb(plane, Call::Piece(p::FROM_CORE), &answer, &mut asks, client)?;
        drain_asks(
            (serving, route, grants, meter),
            (&mut session, &mut buf),
            (&mut asks, &mut session_chans, hold_slot),
            client,
        )
        .await?;
        if drain_output_gate(serving, serving.snapshot.term.as_str(), client)
            .await
            .is_some()
        {
            return Ok(());
        }
        if let Err(why) = client.flush_pending() {
            client.error.get_or_insert(why);
        }
        client.settle().await;
        let _ = client.out.flush().await;
        if let Some(node) = meter.node {
            let ledger_arc = node.ledger_arc();
            let owned_hold = hold_slot
                .take()
                .map(|h| h.into_owned(std::sync::Arc::clone(&ledger_arc)));
            let unit = std::mem::take(&mut client.unit);
            crate::rendezvous::spawn_held_call(crate::rendezvous::HeldCall {
                serving: crate::rendezvous::HeldServing {
                    snapshot: serving.snapshot.clone(),
                    plane: std::sync::Arc::clone(&serving.plane),
                    transport: std::sync::Arc::clone(&serving.transport),
                    datagram: std::sync::Arc::clone(datagram),
                    records: serving.records.clone(),
                    signals: std::sync::Arc::clone(&serving.signals),
                },
                route: route.clone(),
                grants: grants.clone(),
                ledger: ledger_arc,
                group: meter.group.map(str::to_owned),
                subject: subject.map(str::to_owned),
                unit,
                hold: owned_hold,
                since,
                session,
                caller_leg,
                admitted_member,
                wake_at: asks.wake_at.take(),
                forward_pending: asks.forward,
                forward_member: asks.member.take(),
                finish: asks.finish,
            });
            *handed_off = true;
            return Ok(());
        }
    }
    if asks.forward {
        asks.forward = false;
        let denied = run_forward(
            (serving, route, grants, meter),
            (&req, &request.head, &request.body),
            (&mut session, &mut buf),
            (&mut asks, client, hold_slot),
        )
        .await?;
        if denied {
            drop(session);
            return deny(serving, &req, &request.body, client);
        }
        drain_asks(
            (serving, route, grants, meter),
            (&mut session, &mut buf),
            (&mut asks, &mut session_chans, hold_slot),
            client,
        )
        .await?;
    }
    if let Some((ttl_s, _flags, key)) = asks.detach.take().filter(|_| !asks.finish) {
        let response_open = !client.ended;
        if drain_output_gate(serving, serving.snapshot.term.as_str(), client)
            .await
            .is_some()
        {
            return Ok(());
        }
        if let Err(why) = client.flush_pending() {
            client.error.get_or_insert(why);
        }
        let _ = client.out.flush().await;
        let mut sig_guard = serving.signals.register(key, client.subject);
        let deadline =
            std::time::Instant::now() + std::time::Duration::from_secs(ttl_s.clamp(1, 3600));
        let mut standing = client.standing.take();
        let mut line_stop = meter.line.map(|l| l.stop.clone());
        loop {
            if asks.finish || (response_open && client.ended) {
                break;
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                break;
            }
            let ttl_rem = deadline.saturating_duration_since(now);
            let step = tokio::select! {
                sig = sig_guard.recv() => sig,
                () = wait_wake(asks.wake_at) => {
                    asks.wake_at = None;
                    Some((p::P_TIMER, Vec::new()))
                }
                () = tokio::time::sleep(ttl_rem) => None,
                () = wait_line_stop(&mut line_stop) => None,
                _ = wait_lost(&mut standing) => {
                    client.out.cut();
                    None
                }
            };
            let Some((pflags, pbytes)) = step else {
                break;
            };
            let answer = Plane::piece(&mut session, &mut buf, p::FROM_CORE, pflags, &pbytes)?;
            absorb(plane, Call::Piece(p::FROM_CORE), &answer, &mut asks, client)?;
            drain_asks(
                (serving, route, grants, meter),
                (&mut session, &mut buf),
                (&mut asks, &mut session_chans, hold_slot),
                client,
            )
            .await?;
            if asks.forward {
                asks.forward = false;
                client.standing = standing.take();
                let denied = run_forward(
                    (serving, route, grants, meter),
                    (&req, &request.head, &request.body),
                    (&mut session, &mut buf),
                    (&mut asks, client, hold_slot),
                )
                .await?;
                standing = client.standing.take();
                if denied {
                    break;
                }
                drain_asks(
                    (serving, route, grants, meter),
                    (&mut session, &mut buf),
                    (&mut asks, &mut session_chans, hold_slot),
                    client,
                )
                .await?;
            }
            if response_open {
                let _ = drain_output_gate(serving, serving.snapshot.term.as_str(), client).await;
                let flush_res = match client.flush_pending() {
                    Ok(()) => client.out.flush().await,
                    Err(e) => Err(e),
                };
                if flush_res.is_err() {
                    if let Ok(ans) =
                        Plane::piece(&mut session, &mut buf, p::FROM_CORE, p::P_CLIENT_GONE, &[])
                    {
                        let _ = absorb(plane, Call::Piece(p::FROM_CORE), &ans, &mut asks, client);
                        client.settle().await;
                        fire_signals(serving, &mut asks.signals, client.subject);
                    }
                    break;
                }
            }
        }
        client.standing = standing;
    }
    drop(session_chans);
    let answer = Plane::end(session, &mut buf)?;
    walk(plane, Call::End, &answer, &mut |item| {
        if let PlaneOut::Signal { flags, key } = item {
            asks.signals.push((flags, key.to_vec()));
        } else {
            client.take(item);
        }
    })?;
    client.settle().await;
    fire_signals(serving, &mut asks.signals, client.subject);
    let _ = drain_output_gate(serving, serving.snapshot.term.as_str(), client).await;
    Ok(())
}

/// Drains buffered `STAGE_OUTPUT` hook chunks for any response path (upstream HTTP, channels, SSE, stdio, DETACH,
/// and plane-direct responses). Returns `Some(status)` if an output hook rejected the response.
async fn drain_output_gate<R: Respond>(
    serving: &Serving,
    protocol: &str,
    client: &mut ToClient<'_, R>,
) -> Option<u32> {
    let has_data = client
        .output_gate_buf
        .as_ref()
        .is_some_and(|b| !b.is_empty());
    if !has_data && !client.output_gate_ended {
        return None;
    }
    let active_set = client
        .unit
        .named
        .as_deref()
        .and_then(|n| serving.snapshot.sets.iter().find(|s| s.name == n));
    let attached = section_and_entry_hooks(
        serving,
        active_set.map(Walk::Set),
        client
            .unit
            .member
            .as_deref()
            .and_then(|n| serving.snapshot.members.iter().find(|m| m.name == n)),
    );
    let mut chunk = client
        .output_gate_buf
        .as_mut()
        .map(std::mem::take)
        .unwrap_or_default();
    let is_final = std::mem::take(&mut client.output_gate_ended);
    let Some(hooks) = serving
        .hooks
        .as_ref()
        .filter(|h| h.has_output_work(&attached))
    else {
        if let Err(why) = client.emit_gated(&chunk, is_final) {
            client.error.get_or_insert(why);
        }
        return None;
    };
    let overlap = hooks.max_output_overlap(&attached);
    match hooks
        .gate_output(
            &attached,
            protocol,
            &client.output_gate_tail,
            &mut chunk,
            is_final,
        )
        .await
    {
        Ok(()) => {
            if overlap > 0 && !chunk.is_empty() {
                client.output_gate_tail.extend_from_slice(&chunk);
                if client.output_gate_tail.len() > overlap {
                    let drop_n = client.output_gate_tail.len() - overlap;
                    client.output_gate_tail.drain(..drop_n);
                }
            }
            if let Err(why) = client.emit_gated(&chunk, is_final) {
                client.error.get_or_insert(why);
            }
            None
        }
        Err(reject) => {
            if !client.began {
                reject_hook(None, client, &reject);
            } else {
                client.out.cut();
                client.unit.end = if client.unit.attempts > 0 {
                    End::Failed
                } else {
                    End::Refused("hook_veto")
                };
                client.unit.hook.clone_from(&reject.hook);
                client.ended = true;
            }
            Some(u32::from(reject.status))
        }
    }
}

/// Fires queued `SIGNAL` notifications after `client.settle()` has committed records.
fn fire_signals(serving: &Serving, signals: &mut Vec<(u32, Vec<u8>)>, subject: Option<&str>) {
    for (flags, key) in signals.drain(..) {
        serving.signals.signal(flags, &key, subject);
    }
}

/// Resolves and answers queued `FROM_CORE` asks (including `CHANNEL` / `CH_READY` / `EX_MSG` / `SIGNAL`).
async fn drain_asks<'m, R: Respond>(
    ctx: (&Serving, &Route, &Grants, Meter<'m>),
    state: (&mut SessionHandle, &mut HostOut),
    work: (
        &mut Asks,
        &mut Vec<crate::channel::Attachment>,
        &mut Option<crate::audit::Hold<'m>>,
    ),
    client: &mut ToClient<'_, R>,
) -> Result<(), String> {
    let (serving, route, grants, meter) = ctx;
    let (session, buf) = state;
    let (asks, session_chans, hold_slot) = work;
    let plane = &serving.plane;
    client.settle().await;
    fire_signals(serving, &mut asks.signals, client.subject);
    for (ex, tail) in asks.ch_ready.drain(..) {
        if let Some(att) = session_chans.iter().find(|a| a.exchange() == ex) {
            att.mark_ready(&tail);
        }
    }
    for msg in asks.ex_msgs.drain(..) {
        if let Some(att) = session_chans
            .iter_mut()
            .find(|a| a.exchange() == msg.exchange)
        {
            att.send(msg.flags, &msg.bytes).await?;
        }
    }
    let mut rounds = 0;
    while (asks.pending(client) || !asks.channels.is_empty()) && rounds < ASK_ROUNDS {
        rounds += 1;
        for ch in std::mem::take(&mut asks.channels) {
            let target_name = crate::channel::watch_upstream(&ch.head)
                .or_else(|| asks.upstream.clone())
                .or_else(|| asks.member.clone());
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
                    let term = serving.snapshot.term.as_str();
                    let granted = grants.permits(term, &m.name)
                        || grants.permits(term, &m.upstream)
                        || serving.snapshot.sets.iter().any(|s| {
                            s.members.iter().any(|&i| {
                                serving
                                    .snapshot
                                    .members
                                    .get(i)
                                    .is_some_and(|sm| sm.name == m.name)
                            }) && grants.permits(term, &s.name)
                        });
                    if !granted {
                        Err("caller is not granted access to channel member".to_owned())
                    } else if hold_slot.is_none() {
                        match meter.ledger.admit(meter.group, route.money) {
                            Ok(hold) => {
                                *hold_slot = Some(hold);
                                serving
                                    .channels
                                    .attach(
                                        (
                                            std::sync::Arc::clone(&serving.plane),
                                            std::sync::Arc::clone(&serving.transport),
                                            std::sync::Arc::clone(&serving.signals),
                                        ),
                                        m,
                                        &[],
                                        client.subject,
                                        &ch,
                                    )
                                    .await
                            }
                            Err(over) => Err(over.text),
                        }
                    } else {
                        serving
                            .channels
                            .attach(
                                (
                                    std::sync::Arc::clone(&serving.plane),
                                    std::sync::Arc::clone(&serving.transport),
                                    std::sync::Arc::clone(&serving.signals),
                                ),
                                m,
                                &[],
                                client.subject,
                                &ch,
                            )
                            .await
                    }
                }
                None => Err("channel target member not found".to_owned()),
            };
            match attached {
                Ok(att) => {
                    let bytes = att.attach_bytes()?;
                    let ex = att.exchange();
                    session_chans.push(att);
                    let answer =
                        Plane::piece_on(session, buf, p::FROM_CORE, ex, p::P_CHANNEL, &bytes)?;
                    absorb(plane, Call::Piece(p::FROM_CORE), &answer, asks, client)?;
                }
                Err(why) => {
                    let mut refusal = Reply::new();
                    encode_refusal(&mut refusal, 502, refused::R_NO_ROUTE, &why)
                        .map_err(|_| "the refusal does not fit".to_owned())?;
                    let answer = Plane::piece_on(
                        session,
                        buf,
                        p::FROM_CORE,
                        ch.exchange,
                        p::P_ERROR,
                        refusal.as_bytes(),
                    )?;
                    absorb(plane, Call::Piece(p::FROM_CORE), &answer, asks, client)?;
                }
            }
        }
        if asks.pending(client) {
            for (flags, bytes) in answers(serving, route, grants, asks, client, meter).await? {
                let answer = Plane::piece(session, buf, p::FROM_CORE, flags, &bytes)?;
                absorb(plane, Call::Piece(p::FROM_CORE), &answer, asks, client)?;
            }
        }
        client.settle().await;
        fire_signals(serving, &mut asks.signals, client.subject);
        for (ex, tail) in asks.ch_ready.drain(..) {
            if let Some(att) = session_chans.iter().find(|a| a.exchange() == ex) {
                att.mark_ready(&tail);
            }
        }
        for msg in asks.ex_msgs.drain(..) {
            if let Some(att) = session_chans
                .iter_mut()
                .find(|a| a.exchange() == msg.exchange)
            {
                att.send(msg.flags, &msg.bytes).await?;
            }
        }
    }
    Ok(())
}

/// Runs one `FORWARD` walk; returns `Ok(true)` when the caller must be answered with `deny(...)`.
async fn run_forward<'m, R: Respond>(
    ctx: (&Serving, &Route, &Grants, Meter<'m>),
    incoming: (&PlaneReq<'_>, &[u8], &[u8]),
    state: (&mut SessionHandle, &mut HostOut),
    out: (
        &mut Asks,
        &mut ToClient<'_, R>,
        &mut Option<crate::audit::Hold<'m>>,
    ),
) -> Result<bool, String> {
    let (serving, route, grants, meter) = ctx;
    let (req, req_head, req_body) = incoming;
    let (session, buf) = state;
    let (asks, client, hold_slot) = out;
    let (plane, snapshot) = (&serving.plane, &serving.snapshot);
    let term = snapshot.term.as_str();
    let pinned = asks
        .upstream
        .as_deref()
        .and_then(|upstream| snapshot.members.iter().position(|m| m.upstream == upstream));
    let sighted = crate::trust::sighting(meter.operator, asks.sight, pinned);
    let name_of = |at: usize| snapshot.members.get(at).map(|m| m.name.clone());
    let named = match sighted {
        Err(()) => None,
        Ok(Some(at)) => name_of(at),
        Ok(None) => asks
            .member
            .take()
            .or_else(|| pinned.and_then(name_of))
            .or_else(|| match (&snapshot.members[..], &snapshot.sets[..]) {
                ([only], []) => Some(only.name.clone()),
                _ => None,
            }),
    };
    let resolved = named
        .as_deref()
        .and_then(|name| snapshot.walk(name).map(|walk| (name, walk)));
    if let (Some((name, _)), Some(standing)) = (resolved.as_ref(), client.standing.as_mut()) {
        standing.walked = Some((term.to_owned(), (*name).to_owned()));
    }
    match resolved {
        None if sighted.is_err() => {
            warn("a sighting fetch was stated outside an operator egress, or pins no member; no member is reached");
            client.unit.end = End::Refused("not_trusted");
            exhausted(
                plane,
                session,
                buf,
                client,
                403,
                refused::R_NOT_TRUSTED,
                "the counterparty is not trusted",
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
                let text = format!("{}{name}'", crate::frozen_customer_text::NO_RATE_PREFIX);
                exhausted(plane, session, buf, client, 400, refused::R_INVALID, &text)?;
            } else {
                client.unit.end = End::Refused("not_found");
                exhausted(
                    plane,
                    session,
                    buf,
                    client,
                    404,
                    refused::R_NOT_FOUND,
                    "the requested resource was not found",
                )?;
            }
        }
        Some((name, walk))
            if !match walk {
                Walk::Set(set) if set.caller.is_some() => {
                    grants.permits(crate::grants::CALLER, name)
                }
                _ => grants.permits(term, name),
            } =>
        {
            return Ok(true);
        }
        Some((name, walk)) => {
            if let Walk::Set(_) = walk {
                client.unit.named = Some(name.to_owned());
            }
            let mut refused_key = false;
            if let Walk::Set(Set {
                caller: Some(caller),
                ..
            }) = walk
            {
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
                        let text = crate::byok::absent(caller);
                        let code = refused::R_AUTH_REQUIRED;
                        exhausted(plane, session, buf, client, 401, code, &text)?;
                        refused_key = true;
                    }
                }
            }
            let admitted = if refused_key {
                None
            } else if hold_slot.is_some() {
                Some(Ok(None))
            } else {
                Some(meter.ledger.admit(meter.group, route.money).map(Some))
            };
            match admitted {
                None => {}
                Some(Ok(hold)) => {
                    if let Some(hold) = hold {
                        *hold_slot = Some(hold);
                    }
                    let initial_needs = std::mem::take(&mut asks.needs);
                    let projected = asks
                        .content
                        .as_ref()
                        .map(|(b, ct)| (b.as_slice(), ct.as_deref()));
                    let child_ctx = meter.node.map(|node| crate::hooks::ChildContext {
                        node,
                        key: meter.key,
                        group: meter.group,
                        subject: client.subject,
                    });
                    let walk_in = WalkInput {
                        sticky: asks.sticky.as_deref(),
                        req,
                        req_body,
                        projected,
                        project_facts: &asks.project_facts,
                        project_fields: &asks.project_fields,
                        child_ctx: child_ctx.as_ref(),
                    };
                    walk_members(
                        serving,
                        session,
                        (walk, asks.sight, meter.ledger),
                        initial_needs,
                        walk_in,
                        buf,
                        client,
                    )
                    .await?;
                }
                Some(Err(over)) => {
                    let (status, code, reason) = match over.metric {
                        _ if over.stalled => (
                            503,
                            busbar_plugin_sdk::fail::failed::F_UNAVAILABLE,
                            "durability_unavailable",
                        ),
                        _ if over.disabled => (403, refused::R_DENIED, "denied"),
                        busbar_config::Metric::Budget if over.unit_budget => {
                            (402, refused::R_BUDGET, "budget")
                        }
                        busbar_config::Metric::Budget => (429, refused::R_BUDGET, "budget"),
                        _ => (429, refused::R_RATE_LIMITED, "rate_limited"),
                    };
                    client.unit.end = End::Refused(reason);
                    if let Some(secs) = over.retry_s {
                        let secs = secs.to_string().into_bytes();
                        client.stamp = Some(("retry-after", Cow::Owned(secs)));
                    }
                    let rendered = exhausted(plane, session, buf, client, status, code, &over.text);
                    if rendered.is_err() || !client.began {
                        client.head = None;
                        client.pending_body = None;
                        client.output_gate_buf = None;
                        let body = format!(
                            r#"{{"error":{{"code":"{reason}","message":{}}}}}"#,
                            busbar_errors::quote(&over.text)
                        );
                        let retry_bytes = over.retry_s.map(|s| s.to_string().into_bytes());
                        let mut extra: Vec<(&str, &[u8])> = Vec::new();
                        if let Some(bytes) = retry_bytes.as_deref() {
                            extra.push(("retry-after", bytes));
                        }
                        answer_core(client.out, status, &body, &extra);
                        client.unit.status = status;
                        client.unit.body_bytes = body.len() as u64;
                        client.began = true;
                        client.ended = true;
                    }
                }
            }
        }
    }
    Ok(false)
}

impl Asks {
    /// Whether core owes the plane an answer.
    fn pending<R: Respond>(&self, client: &ToClient<'_, R>) -> bool {
        !self.lookups.is_empty()
            || !self.entitles.is_empty()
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

/// The FROM_CORE pieces that answer `asks` (and the records `client` could not write), in rc1's order: one
/// P_STORE_FAILED per key, then one P_LOOKUP with every LOOKUP's hits, then one P_ENTITLE.
async fn answers<R: Respond>(
    serving: &Serving,
    route: &Route,
    grants: &Grants,
    asks: &mut Asks,
    client: &mut ToClient<'_, R>,
    meter: Meter<'_>,
) -> Result<Vec<(u32, Vec<u8>)>, String> {
    client.settle().await;
    let caller = client.caller();
    let mut pieces: Vec<(u32, Vec<u8>)> = client
        .failed
        .drain(..)
        .map(|key| (p::P_STORE_FAILED, key))
        .collect();
    if !asks.lookups.is_empty() {
        let mut hits = Reply::new();
        for (at, (flags, limit, key)) in asks.lookups.drain(..).enumerate() {
            let at = u32::try_from(at).unwrap_or(u32::MAX);
            for (key, value) in serving
                .records
                .find(flags, limit, &key, caller.as_ref())
                .await
            {
                encode_lookup_hits(&mut hits, &[(at, key.as_slice(), value.as_slice())])
                    .map_err(|_| "the lookup hits do not fit".to_owned())?;
            }
        }
        pieces.push((p::P_LOOKUP, hits.as_bytes().to_vec()));
    }
    if !client.committed.is_empty() {
        let mut committed = Reply::new();
        encode_committed(&mut committed, &client.committed)
            .map_err(|_| "the commit answers do not fit".to_owned())?;
        client.committed.clear();
        pieces.push((p::P_COMMITTED, committed.as_bytes().to_vec()));
    }
    if !asks.entitles.is_empty() {
        let term = serving.snapshot.term.as_str();
        let granted: Vec<(u32, bool)> = asks
            .entitles
            .drain(..)
            .map(|(check, grant)| {
                let (kind, name) = grant.split_once(':').unwrap_or((term, grant.as_str()));
                let ok = grants.permits(kind, name) || (kind != term && grants.permits(term, name));
                (check, ok)
            })
            .collect();
        let mut arg = Reply::new();
        encode_entitle_answers(&mut arg, &granted)
            .map_err(|_| "the entitle answers do not fit".to_owned())?;
        pieces.push((p::P_ENTITLE, arg.as_bytes().to_vec()));
    }
    if let Some(bytes) = crate::push::answer_judges(&mut asks.judges).await? {
        pieces.push((p::P_JUDGED, bytes));
    }
    if let Some(bytes) = issue_tickets(client, &mut asks.issues)? {
        pieces.push((p::P_ISSUED, bytes));
    }
    if let Some(bytes) = answer_credentials(serving, route, meter, &mut asks.creds)? {
        pieces.push((p::P_CREDENTIAL, bytes));
    }
    if let Some(bytes) = answer_works(serving, client, &mut asks.works)? {
        pieces.push((p::P_WORK, bytes));
    }
    if let Some(bytes) = answer_pushes(client, &mut asks.pushes)? {
        pieces.push((p::P_PUSH, bytes));
    }
    if !asks.set_healths.is_empty() {
        let mut out = Vec::with_capacity(asks.set_healths.len());
        for (check, name) in asks.set_healths.drain(..) {
            match serving.snapshot.sets.iter().find(|s| s.name == name) {
                Some(set) => {
                    let mut usable = false;
                    let mut inflight = 0u64;
                    let mut trip_count = 0u64;
                    for &idx in &set.members {
                        if serving.within_budget(idx)
                            && serving.lane_usable(idx)
                            && serving.lane_open(idx)
                        {
                            usable = true;
                        }
                        if let Some(lane) = serving.lanes.get(idx) {
                            inflight = inflight.saturating_add(
                                u64::try_from(
                                    lane.inflight.load(std::sync::atomic::Ordering::Relaxed),
                                )
                                .unwrap_or(u64::MAX),
                            );
                            trip_count = trip_count.saturating_add(
                                lane.trips.load(std::sync::atomic::Ordering::Relaxed),
                            );
                        }
                    }
                    out.push(MemberSetAnswer {
                        check,
                        status: 0,
                        usable,
                        inflight,
                        trip_count,
                    });
                }
                None => out.push(MemberSetAnswer {
                    check,
                    status: refused::R_NOT_FOUND,
                    usable: false,
                    inflight: 0,
                    trip_count: 0,
                }),
            }
        }
        let mut arg = Reply::new();
        encode_set_answers(&mut arg, &out)
            .map_err(|_| "the member-set health answers do not fit".to_owned())?;
        pieces.push((p::P_SET, arg.as_bytes().to_vec()));
    }
    // The sightings applied, the trust asks answered by the instance's trust book.
    // No member is in hand yet: a sighting stated here is not recorded.
    if let Some(bytes) = asks.trust.answer(&serving.trust, None)? {
        pieces.push((p::P_TRUST, bytes));
    }
    Ok(pieces)
}

/// Answers any `I_ISSUE_FOR_RESOURCE` asks in `issues` into a `P_ISSUED` payload (`I_ISSUED` records).
fn issue_tickets<R: Respond>(
    client: &ToClient<'_, R>,
    issues: &mut Vec<IssueAsk>,
) -> Result<Option<Vec<u8>>, String> {
    if issues.is_empty() {
        return Ok(None);
    }
    let mut arg = Reply::new();
    for ask in issues.drain(..) {
        let once = ask.flags & p::ISSUE_ONCE != 0;
        let issued = match (client.keys, client.subject) {
            (Some(keys), Some(subject)) => keys.issue_ticket(crate::authn::TicketSpec {
                subject: subject.to_owned(),
                grants: client.grants.cloned().unwrap_or_default(),
                group: client.unit.group.clone(),
                key: client.unit.key.clone(),
                resource: ask.resource,
                record: ask.record,
                once,
                ttl_s: ask.ttl_s,
            }),
            _ => None,
        };
        let wrote = match issued {
            Some((token, expires_at_s)) => arg.put_pod_tail(
                p::tag::I_ISSUED,
                &p::IssuedRec {
                    check: ask.check,
                    status: 0,
                    expires_at_s,
                },
                token.as_bytes(),
            ),
            None => arg.put_pod(
                p::tag::I_ISSUED,
                &p::IssuedRec {
                    check: ask.check,
                    status: refused::R_DENIED,
                    expires_at_s: 0,
                },
            ),
        };
        if wrote.is_err() {
            return Err("the issued credential does not fit".to_owned());
        }
    }
    Ok(Some(arg.as_bytes().to_vec()))
}

/// Answers queued `CREDENTIAL` intents (`MINT` / `REVOKE`) into a `P_CREDENTIAL` payload.
fn answer_credentials(
    serving: &Serving,
    route: &Route,
    meter: Meter<'_>,
    creds: &mut Vec<CredAsk>,
) -> Result<Option<Vec<u8>>, String> {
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
        let Some((node, principal)) = meter.node.zip(meter.principal).filter(|_| holder_route)
        else {
            credential_answer(&mut arg, ask.check, need_status::DENIED, 0, None)
                .map_err(|_| "credential refusal does not fit".to_owned())?;
            continue;
        };
        let verified_holder = matches!(
            principal,
            crate::authn::Principal::Key { .. } | crate::authn::Principal::Delegate { .. }
        );
        if !verified_holder || !crate::token_exchange::plane_delegation_allowed(node, instance) {
            credential_answer(&mut arg, ask.check, need_status::DENIED, 0, None)
                .map_err(|_| "credential refusal does not fit".to_owned())?;
            continue;
        }
        match ask.flags {
            credential::MINT => match crate::token_exchange::delegate_for_plane(
                node,
                principal,
                instance,
                &allowed_kinds,
                &ask.argument,
            ) {
                Some((id, token, exp)) => credential_answer(
                    &mut arg,
                    ask.check,
                    need_status::OK,
                    exp,
                    Some((&id, &token)),
                )
                .map_err(|_| "credential answer does not fit".to_owned())?,
                None => credential_answer(&mut arg, ask.check, need_status::DENIED, 0, None)
                    .map_err(|_| "credential refusal does not fit".to_owned())?,
            },
            credential::REVOKE => {
                let status = match std::str::from_utf8(&ask.argument) {
                    Ok(id) if node.keys().revoke_delegate(principal, id) => need_status::OK,
                    Ok(_) => need_status::ABSENT,
                    Err(_) => need_status::INVALID,
                };
                credential_answer(&mut arg, ask.check, status, 0, None)
                    .map_err(|_| "credential revoke answer does not fit".to_owned())?;
            }
            _ => credential_answer(&mut arg, ask.check, need_status::INVALID, 0, None)
                .map_err(|_| "credential refusal does not fit".to_owned())?,
        }
    }
    Ok(Some(arg.as_bytes().to_vec()))
}

/// Answers queued `WORK` (`WORK_OPEN`, `WORK_FIND`, `WORK_SETTLE`) asks into a `P_WORK` payload.
fn answer_works<R: Respond>(
    serving: &Serving,
    client: &ToClient<'_, R>,
    works: &mut Vec<WorkAsk>,
) -> Result<Option<Vec<u8>>, String> {
    if works.is_empty() {
        return Ok(None);
    }
    let mut owned: Vec<(u32, u32, u32, String, String)> = Vec::with_capacity(works.len());
    for ask in works.drain(..) {
        match ask.op {
            p::WORK_OPEN => {
                if client.subject.is_none() {
                    owned.push((
                        ask.check,
                        refused::R_AUTH_REQUIRED,
                        0,
                        String::new(),
                        String::new(),
                    ));
                } else {
                    let target = ask.target.as_deref().unwrap_or("");
                    let reference = serving.works.open(
                        client.subject,
                        client.unit.key.as_deref(),
                        client.unit.group.as_deref(),
                        target,
                    );
                    owned.push((ask.check, 0, p::WORK_LIVE, reference, String::new()));
                }
            }
            p::WORK_FIND => {
                let reference = ask.reference.as_deref().unwrap_or("");
                match serving.works.find(reference, client.subject) {
                    Some((state, target)) => {
                        owned.push((ask.check, 0, state, reference.to_owned(), target));
                    }
                    None => owned.push((
                        ask.check,
                        refused::R_NOT_FOUND,
                        0,
                        String::new(),
                        String::new(),
                    )),
                }
            }
            p::WORK_SETTLE => {
                let reference = ask.reference.as_deref().unwrap_or("");
                if serving.works.settle(reference, client.subject) {
                    owned.push((ask.check, 0, p::WORK_SETTLED, String::new(), String::new()));
                } else {
                    owned.push((
                        ask.check,
                        refused::R_NOT_FOUND,
                        0,
                        String::new(),
                        String::new(),
                    ));
                }
            }
            _ => owned.push((
                ask.check,
                refused::R_INVALID,
                0,
                String::new(),
                String::new(),
            )),
        }
    }
    let views: Vec<WorkAnswer<'_>> = owned
        .iter()
        .map(|(check, status, state, reference, target)| WorkAnswer {
            check: *check,
            status: *status,
            state: *state,
            reference: reference.as_str(),
            target: target.as_str(),
        })
        .collect();
    let mut arg = Reply::new();
    encode_work_answers(&mut arg, &views).map_err(|_| "the work answers do not fit".to_owned())?;
    Ok(Some(arg.as_bytes().to_vec()))
}

/// Collects `PushTarget`, `PushHeld`, and `Push` intents into `out`.
fn take_push(item: &PlaneOut<'_>, out: &mut Vec<crate::push::PushAsk>) -> bool {
    match item {
        PlaneOut::PushTarget {
            check,
            flags,
            ttl_s,
            recs,
        } => {
            if *flags & p::PT_DELETE != 0 {
                out.push(crate::push::PushAsk::DeleteTarget {
                    check: *check,
                    raw: recs.rest().to_vec(),
                });
            } else {
                out.push(crate::push::PushAsk::SetTarget {
                    check: *check,
                    ttl_s: *ttl_s,
                    raw: recs.rest().to_vec(),
                });
            }
            true
        }
        PlaneOut::PushHeld { ttl_s, recs } => {
            out.push(crate::push::PushAsk::Held {
                ttl_s: *ttl_s,
                raw: recs.rest().to_vec(),
            });
            true
        }
        PlaneOut::Push { ttl_s, recs } => {
            out.push(crate::push::PushAsk::Addressed {
                ttl_s: *ttl_s,
                raw: recs.rest().to_vec(),
            });
            true
        }
        _ => false,
    }
}

/// Answers queued push intents via `client.push` into a `P_PUSH` payload.
fn answer_pushes<R: Respond>(
    client: &ToClient<'_, R>,
    pushes: &mut Vec<crate::push::PushAsk>,
) -> Result<Option<Vec<u8>>, String> {
    if pushes.is_empty() {
        return Ok(None);
    }
    if let Some(hub) = client.push {
        return hub.answer_asks(&client.unit.instance, client.subject, pushes);
    }
    let mut out = Reply::new();
    let mut answered = false;
    for ask in pushes.drain(..) {
        match ask {
            crate::push::PushAsk::SetTarget { check, .. }
            | crate::push::PushAsk::DeleteTarget { check, .. } => {
                answered = true;
                out.put_pod(
                    p::tag::PUSH_TARGET,
                    &p::PushAns {
                        check,
                        status: refused::R_UNSUPPORTED,
                    },
                )
                .map_err(|_| "push refusal does not fit".to_owned())?;
            }
            crate::push::PushAsk::Held { .. } => {
                answered = true;
                out.put_pod(
                    p::tag::PUSH,
                    &p::PushAns {
                        check: 0,
                        status: refused::R_UNSUPPORTED,
                    },
                )
                .map_err(|_| "push refusal does not fit".to_owned())?;
            }
            crate::push::PushAsk::Addressed { .. } => {}
        }
    }
    Ok(answered.then(|| out.as_bytes().to_vec()))
}

/// One plane answer: what it asks of core into `asks`, its client records out.
fn absorb<R: Respond>(
    plane: &Plane,
    call: Call,
    answer: &Answer<'_>,
    asks: &mut Asks,
    client: &mut ToClient<'_, R>,
) -> Result<(), String> {
    walk(plane, call, answer, &mut |item| {
        if take_push(&item, &mut asks.pushes) {
            return;
        }
        match item {
            PlaneOut::Forward { .. } => asks.forward = true,
            PlaneOut::Want(p::W_MEMBER, FactRef::Text(name))
            | PlaneOut::Fact(p::W_MEMBER, FactRef::Text(name)) => {
                asks.member = Some(name.to_owned());
            }
            PlaneOut::Lookup { flags, limit, key } => {
                asks.lookups.push((flags, limit, key.to_vec()))
            }
            PlaneOut::Entitle { check, grant } => asks.entitles.push((check, grant.to_owned())),
            PlaneOut::MemberSetHealth { check, set } => {
                asks.set_healths.push((check, set.to_owned()))
            }
            PlaneOut::Judge {
                check, flags, dest, ..
            } => asks.judges.push(crate::push::JudgeAsk {
                check,
                flags,
                dest: dest.to_owned(),
            }),
            PlaneOut::Want(p::W_NEEDS, FactRef::Text(text))
            | PlaneOut::Fact(p::W_NEEDS, FactRef::Text(text)) => {
                if let Some((k, v)) = text.split_once('=') {
                    if let Ok(n) = v.parse::<u64>() {
                        asks.needs.push((k.to_owned(), n));
                    }
                }
            }
            PlaneOut::Want(p::W_STICKY, FactRef::Text(key))
            | PlaneOut::Fact(p::W_STICKY, FactRef::Text(key)) => {
                if !key.is_empty() {
                    asks.sticky = Some(key.to_owned());
                }
            }
            PlaneOut::IssueForResource {
                check,
                flags,
                ttl_s,
                resource,
                record,
            } => asks.issues.push(IssueAsk {
                check,
                flags,
                ttl_s,
                resource: resource.to_owned(),
                record: record.map_or_else(Vec::new, <[u8]>::to_vec),
            }),
            PlaneOut::Credential {
                check,
                flags,
                argument,
            } => asks.creds.push(CredAsk {
                check,
                flags,
                argument: argument.to_vec(),
            }),
            PlaneOut::Work {
                check,
                op,
                target,
                reference,
                ..
            } => asks.works.push(WorkAsk {
                check,
                op,
                target: target.map(str::to_owned),
                reference: reference.map(str::to_owned),
            }),
            PlaneOut::Conversation(bytes) => {
                asks.content = Some((bytes.to_vec(), None));
            }
            PlaneOut::Content {
                content_type,
                bytes,
            } => {
                asks.content = Some((bytes.to_vec(), Some(content_type.to_owned())));
            }
            // An operator verb pins its forward to one configured upstream (W_UPSTREAM), as a sighting fetch (W_SIGHT).
            PlaneOut::Want(p::W_UPSTREAM, FactRef::Text(name)) => {
                asks.upstream = Some(name.to_owned())
            }
            PlaneOut::ProjectField(name, val) => {
                asks.project_fields.push((name.to_owned(), val.to_owned()));
            }
            PlaneOut::Fact(key, FactRef::Text(val)) => {
                if (busbar_plugin_sdk::fail::fact::PJ_MEMBER
                    ..=busbar_plugin_sdk::fail::fact::PJ_TEXT_COMPLETE)
                    .contains(&key)
                {
                    asks.project_facts
                        .push((key, crate::hooks::ProjectFact::Text(val.to_owned())));
                }
                record_label_fact(plane, &mut client.unit, key, val);
            }
            PlaneOut::Fact(key, FactRef::U(n)) => {
                if (busbar_plugin_sdk::fail::fact::PJ_MEMBER
                    ..=busbar_plugin_sdk::fail::fact::PJ_TEXT_COMPLETE)
                    .contains(&key)
                {
                    asks.project_facts
                        .push((key, crate::hooks::ProjectFact::U(n)));
                }
                record_label_fact(plane, &mut client.unit, key, &n.to_string());
            }
            PlaneOut::Want(p::W_SIGHT, FactRef::U(1)) => asks.sight = true,
            PlaneOut::Channel {
                exchange,
                carrier,
                flags,
                framing,
                key,
                head,
            } => asks.channels.push(crate::channel::ChannelAsk {
                exchange,
                carrier,
                flags,
                framing,
                key: key.to_owned(),
                head: head.rest().to_vec(),
            }),
            PlaneOut::ChReady { exchange, tail } => asks.ch_ready.push((exchange, tail.to_vec())),
            PlaneOut::ExMsg {
                exchange,
                flags,
                bytes,
                ..
            } => asks.ex_msgs.push(crate::channel::ExMsgAsk {
                exchange,
                flags,
                bytes: bytes.to_vec(),
            }),
            PlaneOut::Signal { flags, key } => asks.signals.push((flags, key.to_vec())),
            PlaneOut::Detach { ttl_s, flags, key } => {
                asks.detach = Some((ttl_s, flags, key.to_vec()));
            }
            PlaneOut::WakeAt(at) => asks.wake_at = Some(at),
            PlaneOut::Finish => asks.finish = true,
            PlaneOut::Rendezvous {
                exchange,
                flags,
                description,
            } if flags & p::RV_ACCEPT != 0 => {
                asks.rv_accept = Some((exchange, description.to_owned()));
            }
            other => {
                if let Some(other) = asks.trust.take(other) {
                    client.take(other);
                }
            }
        }
    })
}

/// The walk is refused for want of a grant (403, rc1's admission row 10): the plane renders it in its own protocol
/// (`render(RENDER_REFUSAL)`, the request body lent after the REFUSAL), with core's `insufficient_scope` challenge;
/// core's own answer when the plane renders nothing.
fn deny<R: Respond>(
    serving: &Serving,
    req: &PlaneReq<'_>,
    body: &[u8],
    client: &mut ToClient<'_, R>,
) -> Result<(), String> {
    client.stamp = Some(("www-authenticate", Cow::Borrowed(CHALLENGE_SCOPE)));
    client.unit.end = End::Refused("denied");
    let mut arg = Reply::new();
    encode_refusal(&mut arg, 403, refused::R_DENIED, DENIED)
        .map_err(|_| "the refusal does not fit".to_owned())?;
    if !body.is_empty() {
        // A body too large to lend is not lent: the REFUSAL alone is rendered.
        let _ = arg.put(p::tag::BODY, body);
    }
    let mut buf = Plane::buffer();
    let rendered = serving
        .plane
        .render(&mut buf, req, p::RENDER_REFUSAL, arg.as_bytes())
        .and_then(|answer| {
            walk(&serving.plane, Call::Render, &answer, &mut |item| {
                client.take(item)
            })
        });
    if let Err(why) = rendered {
        warn(&format!(
            "a plane could not render a refusal; core's answer is used: {why}"
        ));
    }
    if !client.began && client.error.is_none() {
        client.head = None;
        answer_core(
            client.out,
            403,
            DENIED_BODY,
            &[("www-authenticate", CHALLENGE_SCOPE)],
        );
        client.unit.status = 403;
        client.unit.body_bytes = DENIED_BODY.len() as u64;
        client.began = true;
        client.ended = true;
    }
    Ok(())
}

/// Renders a pre-dispatch group/budget/rate-limit refusal in the plane's own wire envelope (`render(RENDER_REFUSAL)`
/// with the request body lent so JSON-RPC errors echo the caller's request id).
fn refuse_limit<R: Respond>(
    serving: &Serving,
    req: &PlaneReq<'_>,
    body: &[u8],
    client: &mut ToClient<'_, R>,
    over: &crate::audit::Refused,
) -> Result<(), String> {
    let (status, code, reason) = match over.metric {
        _ if over.stalled => (
            503,
            busbar_plugin_sdk::fail::failed::F_UNAVAILABLE,
            "durability_unavailable",
        ),
        _ if over.disabled => (403, refused::R_DENIED, "denied"),
        busbar_config::Metric::Budget if over.unit_budget => (402, refused::R_BUDGET, "budget"),
        busbar_config::Metric::Budget => (429, refused::R_BUDGET, "budget"),
        _ => (429, refused::R_RATE_LIMITED, "rate_limited"),
    };
    client.unit.end = End::Refused(reason);
    if let Some(secs) = over.retry_s {
        client.stamp = Some(("retry-after", Cow::Owned(secs.to_string().into_bytes())));
    }
    let mut arg = Reply::new();
    encode_refusal(&mut arg, status, code, &over.text)
        .map_err(|_| "the refusal does not fit".to_owned())?;
    if !body.is_empty() {
        let _ = arg.put(p::tag::BODY, body);
    }
    let mut buf = Plane::buffer();
    let rendered = serving
        .plane
        .render(&mut buf, req, p::RENDER_REFUSAL, arg.as_bytes())
        .and_then(|answer| {
            walk(&serving.plane, Call::Render, &answer, &mut |item| {
                client.take(item)
            })
        });
    if let Err(why) = rendered {
        warn(&format!(
            "a plane could not render a limit refusal; core's answer is used: {why}"
        ));
    }
    if !client.began && client.error.is_none() {
        client.head = None;
        let text = format!(
            r#"{{"error":{{"code":"{reason}","message":{}}}}}"#,
            busbar_errors::quote(&over.text)
        );
        let retry_bytes = over.retry_s.map(|s| s.to_string().into_bytes());
        let mut extra: Vec<(&str, &[u8])> = Vec::new();
        if let Some(bytes) = retry_bytes.as_deref() {
            extra.push(("retry-after", bytes));
        }
        answer_core(client.out, status, &text, &extra);
        client.unit.status = status;
        client.unit.body_bytes = text.len() as u64;
        client.began = true;
        client.ended = true;
    }
    Ok(())
}

fn reject_hook<R: Respond>(
    render: Option<(&Plane, &PlaneReq<'_>, &[u8])>,
    client: &mut ToClient<'_, R>,
    reject: &crate::hooks::HookReject,
) {
    client.head = None;
    client.pending_body = None;
    client.output_gate_buf = None;
    client.unit.end = if client.unit.attempts > 0 {
        End::Failed
    } else {
        End::Refused("hook_veto")
    };
    client.unit.hook.clone_from(&reject.hook);
    if client.began {
        client.out.cut();
        client.ended = true;
        return;
    }
    if let Some((plane, req, _body)) = render {
        let mut arg = Reply::new();
        if encode_refusal(&mut arg, reject.status, refused::R_POLICY, &reject.message).is_ok() {
            let mut rbuf = Plane::buffer();
            if let Ok(answer) = plane.render(&mut rbuf, req, p::RENDER_REFUSAL, arg.as_bytes()) {
                if walk(plane, Call::Render, &answer, &mut |item| client.take(item)).is_ok() {
                    let _ = client.flush_pending();
                }
            }
        }
    }
    if !client.began {
        let body = format!(
            r#"{{"error":{{"code":"hook_rejected","message":{}}}}}"#,
            busbar_errors::quote(&reject.message)
        );
        let rid =
            (client.unit.request_id != 0).then(|| format!("r_{:016x}", client.unit.request_id));
        let hdrs: Vec<(&str, &[u8])> = rid
            .as_deref()
            .map(|r| vec![("x-request-id", r.as_bytes())])
            .unwrap_or_default();
        answer_core(client.out, reject.status, &body, &hdrs);
        client.unit.status = reject.status;
        client.unit.body_bytes = body.len() as u64;
        client.began = true;
        client.ended = true;
    }
}

/// Request context carried into `walk_members`.
struct WalkInput<'a> {
    sticky: Option<&'a str>,
    req: &'a PlaneReq<'a>,
    req_body: &'a [u8],
    projected: Option<(&'a [u8], Option<&'a str>)>,
    project_facts: &'a [(u32, crate::hooks::ProjectFact)],
    project_fields: &'a [(String, String)],
    child_ctx: Option<&'a crate::hooks::ChildContext<'a>>,
}

/// Attempt metadata carried into `attempt` / `exchanges`.
struct AttemptMeta<'a> {
    no: u32,
    flags: u32,
    repeatable: bool,
    req: &'a PlaneReq<'a>,
    req_body: &'a [u8],
}

/// The members of `walk` in turn (a set's from its next turn), each within its lifetime budget, until one serves;
/// when none may, or none did, the plane is told the walk is exhausted.
async fn walk_members<R: Respond>(
    serving: &Serving,
    session: &mut SessionHandle,
    (start_walk, sight, ledger): (Walk<'_>, bool, &Ledger),
    initial_needs: Vec<(String, u64)>,
    input: WalkInput<'_>,
    buf: &mut HostOut,
    client: &mut ToClient<'_, R>,
) -> Result<(), String> {
    let WalkInput {
        sticky,
        req,
        req_body,
        projected,
        project_facts,
        project_fields,
        child_ctx,
    } = input;
    let plane = &serving.plane;
    let mut last = (
        502u16,
        refused::R_NO_ROUTE,
        "the upstream failed",
        None::<u32>,
    );
    let mut needs: Vec<(String, u64)> = initial_needs;
    let mut any_eligible = false;
    let mut n = 0usize;
    let mut current_walk = start_walk;
    let mut visited_sets: Vec<&str> = Vec::new();
    let mut rewrote = false;
    for _depth in 0..5usize {
        if let Walk::Set(set) = current_walk {
            visited_sets.push(set.name.as_str());
        }
        let repeatable = match current_walk {
            Walk::Set(set) => set.repeatable,
            Walk::Member(_) => serving.snapshot.legacy,
        };
        let strategy = match current_walk {
            Walk::Set(set) => set.strategy.as_deref(),
            Walk::Member(_) => None,
        };
        let walk_attached = if serving.hooks.is_some() && !sight {
            section_and_entry_hooks(serving, Some(current_walk), None)
        } else {
            Vec::new()
        };
        let order = if let Some(hooks) = serving
            .hooks
            .as_ref()
            .filter(|h| !sight && h.has_route_work(strategy, &walk_attached))
        {
            use busbar_plugin_sdk::hook as h;
            use busbar_plugin_sdk::host_side::codec::hook as hcodec;
            let mut eligible: Vec<usize> = serving
                .order_sticky(current_walk, sticky)
                .filter(|&at| serving.within_budget(at))
                .collect();
            let cap_slices: Vec<Vec<(&str, u64)>> = eligible
                .iter()
                .map(|&at| match current_walk {
                    Walk::Set(set) => set
                        .members
                        .iter()
                        .position(|&m| m == at)
                        .and_then(|pos| set.capacities.get(pos))
                        .map(|caps| caps.iter().map(|(k, v)| (k.as_str(), *v)).collect())
                        .unwrap_or_default(),
                    Walk::Member(_) => Vec::new(),
                })
                .collect();
            let candidates: Vec<hcodec::CandidateIn<'_>> = eligible
                .iter()
                .enumerate()
                .filter_map(|(pos, &at)| {
                    let m = serving.snapshot.members.get(at)?;
                    let lane = serving.lanes.get(at);
                    let weight = match current_walk {
                        Walk::Set(set) => set
                            .members
                            .iter()
                            .position(|&idx| idx == at)
                            .and_then(|p| set.weights.get(p))
                            .and_then(|&w| u32::try_from(w).ok())
                            .unwrap_or(1),
                        Walk::Member(_) => 1,
                    };
                    let unhealthy = lane
                        .is_some_and(|l| l.unhealthy.load(std::sync::atomic::Ordering::Relaxed));
                    Some(hcodec::CandidateIn {
                        rec: h::CandidateRec {
                            index: u32::try_from(pos).unwrap_or(0),
                            flags: h::C_HAS_BREAKER,
                            latency_ms: 0,
                            budget_remaining_micros: 0,
                            error_rate_ppm: 0,
                            breaker: if unhealthy {
                                h::BREAKER_OPEN
                            } else {
                                h::BREAKER_CLOSED
                            },
                            rate_headroom_ppm: 0,
                            latency_p95_ms: 0,
                            weight,
                            available_concurrency: u32::MAX,
                        },
                        member: &m.name,
                        provider: &m.provider,
                        tier: None,
                        tags: &[],
                        capacity: cap_slices.get(pos).map_or(&[], Vec::as_slice),
                        cost_terms: &[],
                    })
                })
                .collect();
            let mut sigs = Vec::new();
            if let Walk::Set(set) = current_walk {
                sigs.push((h::S_SET, hcodec::ViewFact::Text(&set.name)));
            }
            let route_content =
                projected.or_else(|| (!req_body.is_empty()).then_some((req_body, None)));
            let skip_section: Vec<&str> = if client.section_route_screened {
                serving
                    .snapshot
                    .section_hooks
                    .iter()
                    .map(String::as_str)
                    .collect()
            } else {
                Vec::new()
            };
            let rv = crate::hooks::RouteView {
                candidates: &candidates,
                signals: &sigs,
                content: route_content,
                project_facts,
                project_fields,
                child: child_ctx.copied(),
                skip_gates: client
                    .section_route_screened
                    .then_some(skip_section.as_slice()),
            };
            if let Err(reject) = hooks
                .rank_route(
                    (strategy, &walk_attached),
                    &serving.snapshot.members,
                    &rv,
                    &mut eligible,
                )
                .await
            {
                reject_hook(Some((plane, req, req_body)), client, &reject);
                return Ok(());
            }
            if !rewrote && !eligible.is_empty() && plane.methods() & p::M_REWRITE != 0 {
                if let Some((doc, ct)) = projected {
                    rewrote = true;
                    match hooks.rewrite_request(&walk_attached, &sigs, doc, ct).await {
                        Ok(Some(rewritten)) => {
                            let declared_keys: Vec<&str> = plane
                                .describe()
                                .flatten()
                                .filter(|r| r.tag == p::tag::D_REWRITE_KEY)
                                .filter_map(|r| r.text().ok())
                                .collect();
                            let keys_ok = if declared_keys.is_empty() {
                                true
                            } else {
                                let mut all = true;
                                busbar_plugin_sdk::spans::scan(&rewritten, 0, |m| {
                                    all = all && declared_keys.iter().any(|k| m.is(k));
                                })
                                .is_some()
                                    && all
                            };
                            if keys_ok {
                                if let Ok(answer) = Plane::rewrite(session, buf, &rewritten) {
                                    let _ = walk(plane, Call::Rewrite, &answer, &mut |item| {
                                        client.take(item)
                                    });
                                }
                            }
                        }
                        Ok(None) => {}
                        Err(reject) => {
                            reject_hook(Some((plane, req, req_body)), client, &reject);
                            return Ok(());
                        }
                    }
                }
            }
            crate::pipeline::Ordered::Many(eligible.into_iter())
        } else {
            serving.order_sticky(current_walk, sticky)
        };
        let breaker = match current_walk {
            Walk::Set(set) => set.breaker,
            Walk::Member(_) => None,
        };
        let mut dispatched_stop = false;
        for at in order {
            if !serving.within_budget(at) || !serving.lane_open(at) {
                continue;
            }
            let Some(member) = serving.snapshot.members.get(at) else {
                continue;
            };
            let caps: &[(String, u64)] = match current_walk {
                Walk::Set(set) => set
                    .members
                    .iter()
                    .position(|&m| m == at)
                    .and_then(|pos| set.capacities.get(pos))
                    .map_or(&[][..], Vec::as_slice),
                Walk::Member(_) => &[][..],
            };
            if needs.iter().any(|(key, min)| {
                caps.iter()
                    .find(|(k, _)| k == key)
                    .is_none_or(|(_, have)| *have < *min)
            }) {
                continue;
            }
            any_eligible = true;
            let cur = n;
            n += 1;
            let attempt_no = u32::try_from(cur + 1).unwrap_or(u32::MAX);
            client.unit.member = Some(member.name.clone());
            client.unit.provider = Some(member.provider.clone());
            client.unit.attempts = attempt_no;
            // Verify (rc1's `verify_step`): a counterparty of the trust book is dialled only once the operator approved
            // routing to it, but for the operator's own sighting fetch (W_SIGHT), which fetches only what is approved from.
            let held = serving.trust.holds(&member.upstream);
            let verdict = serving.trust.destination(&member.upstream);
            if held && !sight && verdict != p::DISTRUST_NONE {
                warn(&format!("destination_unverified: {}", member.upstream));
                // rc1's durable row (`unverified_row`), one per (plane, destination, why) per window.
                let plane = instance_of(&serving.snapshot.term);
                if let Some(resource) =
                    serving
                        .trust
                        .unverified(plane, &member.upstream, distrust_word(verdict))
                {
                    ledger.admin_typed(&crate::audit::AdminRow {
                        action: "destination_unverified",
                        resource: &resource,
                        outcome: "rejected",
                        actor: "kernel",
                        ..crate::audit::AdminRow::default()
                    });
                }
                last = (
                    403,
                    refused::R_NOT_TRUSTED,
                    "the counterparty is not trusted",
                    None,
                );
                continue;
            }
            let target = (attempt_no, if sight { p::TGT_SIGHT } else { 0 });
            serving.enter_lane(at);
            let meta = AttemptMeta {
                no: target.0,
                flags: target.1,
                repeatable,
                req,
                req_body,
            };
            let outcome =
                attempt(serving, session, (member, caps, ledger), meta, buf, client).await;
            match outcome {
                Ok(Tried::Served { status }) => {
                    serving.leave_lane_with(at, (200..500).contains(&status), breaker);
                    if (200..300).contains(&status) {
                        serving.spend(at);
                    }
                    return Ok(());
                }
                Ok(Tried::Failed {
                    status,
                    code,
                    text,
                    unpenalized,
                    dispatched,
                    needs: raised,
                    retry_after_s,
                }) => {
                    serving.leave_lane_with(at, unpenalized, breaker);
                    for (key, min) in raised {
                        if let Some((_, existing)) = needs.iter_mut().find(|(k, _)| *k == key) {
                            *existing = (*existing).max(min);
                        } else {
                            needs.push((key, min));
                        }
                    }
                    if dispatched && !repeatable {
                        last = (503, refused::R_NO_ROUTE, NO_UPSTREAM, retry_after_s);
                        dispatched_stop = true;
                        break;
                    }
                    last = (status, code, text, retry_after_s);
                }
                Err(err) => {
                    serving.leave_lane_with(at, false, breaker);
                    return Err(err);
                }
            }
        }
        if dispatched_stop {
            break;
        }
        let next_set = match current_walk {
            Walk::Set(set) => set
                .fallback
                .as_deref()
                .filter(|name| !visited_sets.contains(name))
                .and_then(|name| serving.snapshot.sets.iter().find(|s| s.name == name)),
            Walk::Member(_) => None,
        };
        match next_set {
            Some(fb) => current_walk = Walk::Set(fb),
            None => break,
        }
    }
    if !any_eligible {
        client.stamp = Some(("retry-after", Cow::Borrowed(RETRY_AFTER)));
        client.unit.end = End::Refused("no_route");
        let code = refused::R_NO_ROUTE;
        return exhausted(plane, session, buf, client, 503, code, NO_UPSTREAM);
    }
    let (status, code, text, retry_after_s) = last;
    if status == 503 {
        let secs = retry_after_s.unwrap_or(1).clamp(1, 300);
        client.stamp = Some(("retry-after", Cow::Owned(secs.to_string().into_bytes())));
    }
    exhausted(plane, session, buf, client, status, code, text)
}

/// The word a DISTRUST_* verdict is audited under (rc1's `Unverified::word`).
fn distrust_word(verdict: u32) -> &'static str {
    match verdict {
        p::DISTRUST_UNSIGHTED => "unsighted",
        p::DISTRUST_QUARANTINED => "quarantined",
        p::DISTRUST_NOT_APPROVED => "not_approved",
        p::DISTRUST_CHANGED => "changed",
        p::DISTRUST_UNKNOWN_ITEM => "unknown_item",
        _ => "unknown",
    }
}

/// What one attempt came to.
enum Tried {
    /// The member answered (its head reached the plane): the client has its answer, whatever its status.
    Served { status: u32 },
    /// Nothing reached the client: the walk may try the next member; the refusal if none serves.
    Failed {
        status: u16,
        code: u32,
        text: &'static str,
        /// `true` when the failure was a capacity/context-length mismatch (never penalized on the breaker).
        unpenalized: bool,
        /// `true` when the request was sent to an upstream that answered (non-repeatable walks stop here).
        dispatched: bool,
        /// Capacity needs raised by the plane (`W_NEEDS`, e.g. `context_max=8001`).
        needs: Vec<(String, u64)>,
        /// Optional `Retry-After` delta-seconds observed on a transient upstream refusal.
        retry_after_s: Option<u32>,
    },
}

impl Tried {
    fn fail(status: u16, code: u32, text: &'static str) -> Self {
        Self::Failed {
            status,
            code,
            text,
            unpenalized: false,
            dispatched: false,
            needs: Vec::new(),
            retry_after_s: None,
        }
    }
}

/// One attempt on `member`: the plane's exchange 0, then every exchange its answers open (UP_NEW), each dialled in
/// turn, its request sent and every piece of its answer fed through the plane on its own exchange, the client's
/// records out as they come. An exchange 0 that fails lets the walk try the next member, as does a later one the
/// plane classes a failure before the client has anything; any other later exchange that fails is the plane's to
/// render (P_ERROR on that exchange).
async fn attempt<R: Respond>(
    serving: &Serving,
    session: &mut SessionHandle,
    (member, caps, ledger): (&Member, &[(String, u64)], &Ledger),
    meta: AttemptMeta<'_>,
    buf: &mut HostOut,
    client: &mut ToClient<'_, R>,
) -> Result<Tried, String> {
    // What the answer stands on is held aside while the client is lent to the reads, and handed back however the
    // attempt ends, so a next member's attempt stands on it too.
    let mut standing = client.standing.take();
    let tried = exchanges(
        serving,
        session,
        (member, caps, ledger),
        meta,
        buf,
        client,
        &mut standing,
    )
    .await;
    client.standing = standing;
    tried
}

/// [`attempt`]'s exchanges. A live answer admitted on a key is cut, as revoked, once the key no longer stands, on
/// whichever exchange it is reading: never retried elsewhere.
async fn exchanges<R: Respond>(
    serving: &Serving,
    session: &mut SessionHandle,
    (member, caps, ledger): (&Member, &[(String, u64)], &Ledger),
    meta: AttemptMeta<'_>,
    buf: &mut HostOut,
    client: &mut ToClient<'_, R>,
    standing: &mut Option<crate::standing::Standing<'_>>,
) -> Result<Tried, String> {
    let AttemptMeta {
        no: attempt_no,
        flags,
        repeatable,
        req,
        req_body,
    } = meta;
    let plane = &serving.plane;
    // A credential minted at a token endpoint is minted (or the held one taken) before anything is dialled; with
    // none, no request and no credential reach the upstream (rc1's 503 and its BUSBAR-8026 line, said by the binding).
    let minted = match minted(serving, member).await {
        Ok(lines) => lines,
        Err(code) => {
            let text = "native outbound credential unavailable";
            return Ok(Tried::fail(503, code, text));
        }
    };
    let mut cap_values: Vec<String> = Vec::new();
    let mut param_pairs: Vec<Pair<'_>> = Vec::new();
    if !caps.is_empty() || !member.params.is_empty() {
        cap_values.extend(caps.iter().map(|(_, v)| v.to_string()));
        param_pairs.reserve(member.params.len() + caps.len());
        for (k, v) in &member.params {
            if !caps.iter().any(|(ck, _)| ck == k) {
                param_pairs.push(Pair {
                    name: Str::new(k),
                    value: Bytes::new(v.as_bytes()),
                });
            }
        }
        for ((k, _), v) in caps.iter().zip(cap_values.iter()) {
            param_pairs.push(Pair {
                name: Str::new(k),
                value: Bytes::new(v.as_bytes()),
            });
        }
    }
    let mut target = target_of(member);
    target.attempt = attempt_no;
    target.flags = flags;
    target.params = Slice::new(&param_pairs);
    let ups = if member.command.is_some() && (plane.methods() & p::M_CHANNEL != 0) {
        let answer = Plane::channel(session, buf, &target)?;
        requests(plane, Call::Channel, &answer)?
    } else {
        let answer = Plane::upstream(session, buf, &target)?;
        requests(plane, Call::Upstream, &answer)?
    };
    if ups.declined {
        let text = "the plane declined the only member";
        return Ok(Tried::fail(502, refused::R_NO_ROUTE, text));
    }
    let since = std::time::Instant::now();
    let tls = member.tls.as_ref();
    let mut extra = std::collections::VecDeque::from(ups.out);
    let mut pending_chans = std::collections::VecDeque::from(ups.channels);
    let mut attachments: Vec<crate::channel::Attachment> = Vec::new();
    let mut finished = ups.finish;
    let stop_on_client_end = !client.ended;
    let (mut status, mut dialled) = (0, 0);
    let mut cut = None;
    loop {
        if !pending_chans.is_empty() {
            let mut ch_ctx = ChanLoop {
                extra: &mut extra,
                pending_chans: &mut pending_chans,
                attachments: &mut attachments,
                finished: &mut finished,
            };
            drain_channels(
                (serving, member, &minted),
                (session, buf, client),
                &mut ch_ctx,
            )
            .await?;
            if let Err(why) = client.flush_pending() {
                client.error.get_or_insert(why);
            }
            client.out.flush().await?;
        }
        if finished || (stop_on_client_end && client.ended) {
            break;
        }
        let Some(mut ex) = extra.pop_front() else {
            let Some((att_idx, att)) = attachments
                .iter_mut()
                .enumerate()
                .find(|(_, a)| !a.is_watch())
            else {
                break;
            };
            let att_ex = att.exchange();
            let timeout = std::time::Duration::from_secs(30);
            let msg_opt = tokio::select! {
                res = tokio::time::timeout(timeout, att.recv()) => res.ok().flatten(),
                why = wait_lost(standing) => {
                    cut = Some(why);
                    None
                }
            };
            if let (Some(why), Some(st)) = (cut, standing.as_ref()) {
                return Ok(revoked(st, why, client, status));
            }
            let mut relay = Relay::new(att_ex, None, (serving, &member.upstream));
            match msg_opt {
                Some(crate::channel::ChannelMsg::Message { bytes, .. }) => {
                    relay.feed_from(
                        plane,
                        session,
                        buf,
                        client,
                        (p::FROM_UPSTREAM, p::P_TEXT | p::P_FIN),
                        &bytes,
                    )?;
                }
                Some(crate::channel::ChannelMsg::Died(why)) => {
                    attachments.remove(att_idx);
                    relay.fail(plane, session, buf, client, &why)?;
                }
                None => {
                    attachments.remove(att_idx);
                    relay.fail(
                        plane,
                        session,
                        buf,
                        client,
                        "channel timed out waiting for upstream message",
                    )?;
                }
            }
            serving.trust.flush().await;
            let mut ch_ctx = ChanLoop {
                extra: &mut extra,
                pending_chans: &mut pending_chans,
                attachments: &mut attachments,
                finished: &mut finished,
            };
            apply_ups(
                serving,
                (session, buf, member),
                client,
                &mut relay.ups,
                &mut ch_ctx,
            )
            .await?;
            if let Err(why) = client.flush_pending() {
                client.error.get_or_insert(why);
            }
            client.out.flush().await?;
            continue;
        };
        dialled += 1;
        if dialled > MAX_EXCHANGES {
            return Err("the plane opened more upstream exchanges than one attempt may".into());
        }
        let first = ex.id == 0;
        // Standing is judged before every dial and send, the first and each retry's.
        if let Some((why, standing)) = standing
            .as_ref()
            .and_then(|standing| standing.now_lost().map(|why| (why, standing)))
        {
            return Ok(revoked(standing, why, client, status));
        }
        // A request-signing style signs each exchange as it is sent (rc1's native binding, STYLE_PER_REQUEST); with no
        // signature nothing reaches the upstream.
        let (signed, mut chain_state, frame_minter) = match signed(serving, member, &ex).await {
            Ok(out) => out,
            Err(code) if first => {
                return Ok(Tried::fail(
                    503,
                    code,
                    "native outbound credential unavailable",
                ));
            }
            Err(_) => return Err("a later upstream exchange could not be signed".into()),
        };
        let lease_header = if let Some(lease) = &member.bearer_lease {
            match lease.resolve(&member.name) {
                crate::snapshot::Lease::Value(val) => Some((
                    Box::<str>::from("authorization"),
                    SecureVec::from(val.as_bytes()),
                )),
                crate::snapshot::Lease::Absent => None,
                crate::snapshot::Lease::Revoked if first => {
                    return Ok(Tried::fail(
                        503,
                        busbar_plugin_sdk::fail::failed::F_UNAVAILABLE,
                        "upstream credential unavailable",
                    ));
                }
                crate::snapshot::Lease::Revoked => {
                    return Err("upstream credential unavailable".into());
                }
            }
        } else {
            None
        };
        // A caller-connection binding (`STYLE_CALLER`) presents the verified caller's stored grant, or fails the
        // exchange with `R_CONNECT_REQUIRED` + `RF_CONNECT_URL` without dialling the upstream.
        let caller_grant = match resolve_caller_grant(serving, member, &ex, client.subject).await {
            CallerGrant::Lines(lines) => lines,
            CallerGrant::Connect(url) => {
                let mut relay =
                    Relay::new(ex.id, first.then_some(since), (serving, &member.upstream))
                        .repeatable(repeatable);
                relay.fail_connect(plane, session, buf, client, url.as_deref())?;
                serving.trust.flush().await;
                let mut ch_ctx = ChanLoop {
                    extra: &mut extra,
                    pending_chans: &mut pending_chans,
                    attachments: &mut attachments,
                    finished: &mut finished,
                };
                apply_ups(
                    serving,
                    (session, buf, member),
                    client,
                    &mut relay.ups,
                    &mut ch_ctx,
                )
                .await?;
                if let Err(why) = client.flush_pending() {
                    client.error.get_or_insert(why);
                }
                client.out.flush().await?;
                if finished || (stop_on_client_end && client.ended) {
                    break;
                }
                continue;
            }
            CallerGrant::Failed(code) if first => {
                return Ok(Tried::fail(
                    503,
                    code,
                    "native outbound credential unavailable",
                ));
            }
            CallerGrant::Failed(_) => {
                return Err("a later upstream exchange could not present caller grant".into());
            }
        };
        // A passthrough walk sends the caller's own key, in place of the provider entry's (rc1's Caller source).
        let caller = client
            .byok
            .as_ref()
            .map(|key| (Box::<str>::from("authorization"), key.clone()));
        let lines: Vec<(Box<str>, SecureVec)> = if minted.is_empty()
            && signed.is_empty()
            && lease_header.is_none()
            && caller_grant.is_empty()
            && caller.is_none()
        {
            Vec::new()
        } else {
            minted
                .iter()
                .cloned()
                .chain(signed)
                .chain(lease_header)
                .chain(caller_grant)
                .chain(caller)
                .collect()
        };
        if let Some(hooks) = serving.hooks.as_ref() {
            let active_set = client
                .unit
                .named
                .as_deref()
                .and_then(|n| serving.snapshot.sets.iter().find(|s| s.name == n));
            let send_attached =
                section_and_entry_hooks(serving, active_set.map(Walk::Set), Some(member));
            if hooks.has_send_work(&send_attached) {
                let method = ex.method.as_deref().unwrap_or("POST");
                let path = ex.path.as_deref().unwrap_or("/");
                if let Err(reject) = hooks
                    .gate_send(
                        &send_attached,
                        method,
                        path,
                        &member.protocol,
                        &mut ex.body,
                        attempt_no > 1,
                    )
                    .await
                {
                    reject_hook(Some((plane, req, req_body)), client, &reject);
                    return Ok(Tried::Served {
                        status: u32::from(reject.status),
                    });
                }
            }
        }
        let head = head_of(serving, member, &ex, &lines)?;
        let mut relay = Relay::new(ex.id, first.then_some(since), (serving, &member.upstream))
            .repeatable(repeatable);
        // A sighting fetch is plain HTTP request and reply (rc1's `sighting_fetch`): a later exchange the plane frames or
        // carries messages on is refused, never dialled.
        if flags & p::TGT_SIGHT != 0 && !first && ex.framed {
            relay.fail(
                plane,
                session,
                buf,
                client,
                "a sighting fetch is one plain HTTP request and reply",
            )?;
            extra.extend(relay.ups.out.drain(..));
            continue;
        }
        // Plaintext egress with a credential in the clear is permitted ONLY on loopback with explicit acceptance
        // (BUSBAR-3146: never sent in clear over http:// or ws:// to a non-loopback host, whatever the acceptance says).
        let in_clear = member.credential.is_some() || !lines.is_empty();
        if (matches!(member.scheme.as_str(), "http" | "ws") || member.tls.is_none()) && in_clear {
            let loopback = busbar_plugin_sdk::net::host_is_loopback(&member.host);
            if !member.accepts_plaintext || !loopback {
                let resource = format!("provider:{}", member.provider);
                ledger.admin_typed(&crate::audit::AdminRow {
                    action: "egress.insecure_transport_refused",
                    resource: &resource,
                    outcome: "rejected",
                    actor: "kernel",
                    ..crate::audit::AdminRow::default()
                });
                let status = if loopback { 502 } else { 503 };
                let text = "plaintext upstream with credential refused";
                return Ok(Tried::fail(status, refused::R_NO_ROUTE, text));
            }
            if !serving.mark_plaintext_audited(member) {
                let resource = format!("provider:{}", member.provider);
                ledger.admin_typed(&crate::audit::AdminRow {
                    action: "egress.credential_in_clear_admitted",
                    resource: &resource,
                    outcome: "applied",
                    actor: "kernel",
                    ..crate::audit::AdminRow::default()
                });
            }
        }
        let reach = member.egress_reach();
        let (up_transport, mut up_alpn) = match ex.protocol.as_deref() {
            Some(word) => serving.transport_for(Some(word)),
            None => serving.transport_for_scheme(&member.scheme),
        };
        let is_msg = up_transport.messages();
        if ex.open_body && !is_msg && up_alpn.is_none() {
            up_alpn = Some("h2");
        }
        let open_stream = is_msg || ex.open_body;
        let mut fresh_only = ex.protocol.is_some() || open_stream;
        let mut init_chunks = std::mem::take(&mut ex.chunks);
        let up_conn = loop {
            let reached = if fresh_only {
                match Upstream::dial_judged(
                    up_transport,
                    &member.host,
                    member.port,
                    tls,
                    reach,
                    up_alpn,
                )
                .await
                {
                    Ok(mut up) if open_stream => {
                        if ex.open_body && (is_msg || !up.is_multiplex()) {
                            Err(
                                "open-body stream requires a multiplexed byte-stream transport"
                                    .to_owned(),
                            )
                        } else {
                            let opened = up.open(head.as_bytes()).await;
                            let sent = if opened.is_ok() && ex.open_body {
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
                                    }
                                }
                                r
                            } else {
                                opened
                            };
                            sent.map(|()| (up, false))
                        }
                    }
                    Ok(mut up) => up
                        .send(head.as_bytes(), &ex.body)
                        .await
                        .map(|()| (up, false)),
                    Err(DialError::Untrusted(why)) if first => {
                        // rc1's Verify refusal: the far end is not the one the operator configured, and no request byte went.
                        warn(&format!("member {} was not trusted: {why}", member.name));
                        let text = "the counterparty is not trusted";
                        return Ok(Tried::fail(403, refused::R_NOT_TRUSTED, text));
                    }
                    Err(why) => Err(format!("was not dialled: {why}")),
                }
            } else {
                match Upstream::checkout_judged(
                    &serving.transport,
                    &member.host,
                    member.port,
                    tls,
                    reach,
                )
                .await
                {
                    Ok((mut up, reused)) => match up.send(head.as_bytes(), &ex.body).await {
                        Ok(()) => Ok((up, reused)),
                        Err(_) if reused => {
                            fresh_only = true;
                            continue;
                        }
                        Err(why) => Err(why),
                    },
                    Err(DialError::Untrusted(why)) if first => {
                        // rc1's Verify refusal: the far end is not the one the operator configured, and no request byte went.
                        warn(&format!("member {} was not trusted: {why}", member.name));
                        let text = "the counterparty is not trusted";
                        return Ok(Tried::fail(403, refused::R_NOT_TRUSTED, text));
                    }
                    Err(why) => Err(format!("was not dialled: {why}")),
                }
            };
            let (mut up, reused) = match reached {
                Ok(pair) => pair,
                Err(why) => {
                    warn(&format!("member {}: {why}", member.name));
                    let egress_refused = why.starts_with("was not dialled: egress to ");
                    let (fail_status, text) = if egress_refused {
                        (503, NO_UPSTREAM)
                    } else {
                        (502, "the upstream could not be reached")
                    };
                    if first {
                        return Ok(Tried::fail(fail_status, refused::R_NO_ROUTE, text));
                    }
                    relay.fail(plane, session, buf, client, text)?;
                    extra.extend(relay.ups.out.drain(..));
                    break None;
                }
            };
            if is_msg {
                relay.up_chunks.append(&mut init_chunks);
            }
            let (mut client_upgraded, mut client_closed) = (false, false);
            let poll_budget = client.unit.money && client.unit.group.is_some();
            let head_deadline = tokio::time::Instant::now() + client.head_timeout;
            let mut head_timed_out = false;
            loop {
                if (!is_msg || relay.headed)
                    && drain_upstream(
                        &mut relay,
                        &mut up,
                        frame_minter.as_deref(),
                        &mut chain_state,
                        is_msg,
                    )
                    .await
                {
                    break;
                }
                if client_upgraded {
                    if client.ended {
                        up.close(t::CR_NORMAL).await;
                        break;
                    }
                    if ledger.budget_dried(client.unit.group.as_deref(), &client.unit) {
                        end_upgraded(
                            (plane, session, buf),
                            (client, &mut up),
                            (p::END_BUDGET_EXHAUSTED, t::CR_REVOKED),
                            End::Refused("budget"),
                        )
                        .await;
                        return Ok(Tried::Served {
                            status: if relay.headed { relay.status } else { status },
                        });
                    }
                    let wake_at = relay.wake_at.or(relay.ups.wake_at);
                    enum Step {
                        Up(Result<(bool, Vec<busbar_host::carriers::UpEvent>), String>),
                        Client(busbar_host::carriers::Msg),
                        Lost(&'static str),
                        Timer,
                        BudgetTick,
                    }
                    let step = tokio::select! {
                        biased;
                        why = wait_lost(standing) => Step::Lost(why),
                        () = wait_wake(wake_at) => Step::Timer,
                        () = tokio::time::sleep(std::time::Duration::from_millis(200)), if poll_budget => Step::BudgetTick,
                        msg = client.out.message(), if !client_closed => Step::Client(msg),
                        more = up.read_events(), if !relay.ended => Step::Up(more),
                    };
                    match step {
                        Step::BudgetTick => continue,
                        Step::Lost(why) => {
                            end_upgraded(
                                (plane, session, buf),
                                (client, &mut up),
                                (p::END_REVOKED, t::CR_REVOKED),
                                End::Failed,
                            )
                            .await;
                            if let Some(st) = standing.as_ref() {
                                let status = if relay.headed { relay.status } else { status };
                                return Ok(revoked(st, why, client, status));
                            }
                            return Ok(Tried::Served {
                                status: if relay.headed { relay.status } else { status },
                            });
                        }
                        Step::Timer => {
                            relay.wake_at = None;
                            relay.ups.wake_at = None;
                            let _ = relay.feed_from(
                                plane,
                                session,
                                buf,
                                client,
                                (p::FROM_CORE, p::P_TIMER),
                                &[],
                            )?;
                        }
                        Step::Client(busbar_host::carriers::Msg::Message { flags, bytes }) => {
                            let _ = relay.feed_from(
                                plane,
                                session,
                                buf,
                                client,
                                (p::FROM_CLIENT, msg_to_piece(flags)),
                                &bytes,
                            )?;
                        }
                        Step::Client(busbar_host::carriers::Msg::Closed) => {
                            client_closed = true;
                            let _ = relay.feed_from(
                                plane,
                                session,
                                buf,
                                client,
                                (p::FROM_CLIENT, p::P_END),
                                &[],
                            )?;
                        }
                        Step::Client(busbar_host::carriers::Msg::Gone) => {
                            client.unit.end = End::CallerGone;
                            let _ = relay.feed_from(
                                plane,
                                session,
                                buf,
                                client,
                                (p::FROM_CLIENT, p::P_CLIENT_GONE),
                                &[],
                            );
                            let _ = drain_upstream(
                                &mut relay,
                                &mut up,
                                frame_minter.as_deref(),
                                &mut chain_state,
                                is_msg,
                            )
                            .await;
                            up.close(t::CR_NORMAL).await;
                            return Ok(Tried::Served {
                                status: if relay.headed { relay.status } else { status },
                            });
                        }
                        Step::Client(busbar_host::carriers::Msg::Draining) => {
                            end_upgraded(
                                (plane, session, buf),
                                (client, &mut up),
                                (p::END_DRAINING, t::CR_DRAIN),
                                End::Failed,
                            )
                            .await;
                            return Ok(Tried::Served {
                                status: if relay.headed { relay.status } else { status },
                            });
                        }
                        Step::Up(Ok((more, events))) => {
                            let mut ch_ctx = ChanLoop {
                                extra: &mut extra,
                                pending_chans: &mut pending_chans,
                                attachments: &mut attachments,
                                finished: &mut finished,
                            };
                            feed_up_events(
                                serving,
                                (session, buf, member),
                                client,
                                &mut relay,
                                events,
                                &mut ch_ctx,
                            )
                            .await?;
                            if !more && !relay.ended && relay.error.is_none() && !relay.retry {
                                relay.ended = true;
                                let _ = relay.feed(plane, session, buf, client, p::P_END, &[]);
                                settle_midstream(
                                    serving,
                                    (session, buf, member),
                                    client,
                                    &mut relay,
                                    &mut ch_ctx,
                                )
                                .await?;
                            }
                        }
                        Step::Up(Err(_)) => {
                            if !relay.ended {
                                relay.ended = true;
                                let _ = relay.feed(plane, session, buf, client, p::P_END, &[]);
                            }
                        }
                    }
                    if let Err(why) = client.flush_pending() {
                        client.error.get_or_insert(why);
                    }
                    let _ = client.out.flush().await;
                    if let Some(why) = relay.error.take() {
                        return Err(why);
                    }
                    if (!is_msg || relay.headed)
                        && drain_upstream(
                            &mut relay,
                            &mut up,
                            frame_minter.as_deref(),
                            &mut chain_state,
                            is_msg,
                        )
                        .await
                    {
                        break;
                    }
                    if client.ended {
                        up.close(t::CR_NORMAL).await;
                        break;
                    }
                    if relay.ended && (client_closed || is_msg) {
                        if !client.ended && !client_closed {
                            client.out.close(t::CR_NORMAL);
                            let _ = client.out.flush().await;
                        }
                        break;
                    }
                    continue;
                }
                let read = tokio::select! {
                    read = up.read_events() => read,
                    () = tokio::time::sleep_until(head_deadline), if !relay.headed => {
                        head_timed_out = true;
                        Ok((false, Vec::new()))
                    }
                    why = wait_lost(standing) => {
                        cut = Some(why);
                        Ok((false, Vec::new()))
                    }
                };
                if head_timed_out {
                    warn(&format!(
                        "member {}: response head timed out after {:?}",
                        member.name, client.head_timeout
                    ));
                    break;
                }
                if let (Some(why), Some(standing)) = (cut, standing.as_ref()) {
                    let status = if relay.headed { relay.status } else { status };
                    return Ok(revoked(standing, why, client, status));
                }
                let more = match read {
                    Ok((more, events)) => {
                        let mut ch_ctx = ChanLoop {
                            extra: &mut extra,
                            pending_chans: &mut pending_chans,
                            attachments: &mut attachments,
                            finished: &mut finished,
                        };
                        feed_up_events(
                            serving,
                            (session, buf, member),
                            client,
                            &mut relay,
                            events,
                            &mut ch_ctx,
                        )
                        .await?;
                        Ok(more)
                    }
                    Err(why) => Err(why),
                };
                if let Some(status) = drain_output_gate(serving, &member.protocol, client).await {
                    return Ok(Tried::Served { status });
                }
                if let Err(why) = client.flush_pending() {
                    client.error.get_or_insert(why);
                }
                if client.out.has_pending() {
                    let flushed = if standing.is_some() {
                        tokio::select! {
                            flushed = client.out.flush() => flushed,
                            why = wait_lost(standing) => { cut = Some(why); Ok(()) }
                        }
                    } else {
                        client.out.flush().await
                    };
                    if let (Some(why), Some(standing)) = (cut, standing.as_ref()) {
                        let status = if relay.headed { relay.status } else { status };
                        return Ok(revoked(standing, why, client, status));
                    }
                    flushed?;
                } else if let Some(standing) = standing.as_ref() {
                    if let Some(why) = standing.now_lost() {
                        let status = if relay.headed { relay.status } else { status };
                        return Ok(revoked(standing, why, client, status));
                    }
                }
                client_upgraded |= client.out.upgrade();
                if let Some(why) = relay.error.take() {
                    return Err(why);
                }
                if client_upgraded {
                    if client.ended {
                        up.close(t::CR_NORMAL).await;
                        break;
                    }
                    continue;
                }
                match more {
                    Ok(true) if !relay.ended && !relay.retry => continue,
                    Ok(_) => break,
                    Err(why) => {
                        if !(reused && !relay.headed) {
                            warn(&format!("member {}: {why}", member.name));
                        }
                        break;
                    }
                }
            }
            if reused && !relay.headed && !head_timed_out {
                fresh_only = true;
                relay = Relay::new(ex.id, first.then_some(since), (serving, &member.upstream))
                    .repeatable(repeatable);
                continue;
            }
            break Some(up);
        };
        let Some(up) = up_conn else {
            continue;
        };
        if relay.ended && !relay.reset && up.reusable() && ex.protocol.is_none() && !open_stream {
            up.release_judged(&serving.transport, &member.host, member.port, tls, reach);
        }
        // What the exchange's sightings quarantined or demoted is kept in the store before the walk goes on.
        serving.trust.flush().await;
        {
            let mut ch_ctx = ChanLoop {
                extra: &mut extra,
                pending_chans: &mut pending_chans,
                attachments: &mut attachments,
                finished: &mut finished,
            };
            apply_ups(
                serving,
                (session, buf, member),
                client,
                &mut relay.ups,
                &mut ch_ctx,
            )
            .await?;
        }
        if (first && !relay.headed) || (relay.retry && !client.began) {
            let (fail_status, fail_text, retry_after_s) = if relay.transient {
                (503, NO_UPSTREAM, Some(relay.retry_after_s.unwrap_or(1)))
            } else {
                (502, "the upstream failed", relay.retry_after_s)
            };
            return Ok(Tried::Failed {
                status: fail_status,
                code: refused::R_NO_ROUTE,
                text: fail_text,
                unpenalized: relay.unpenalized,
                dispatched: relay.headed,
                needs: relay.needs,
                retry_after_s,
            });
        }
        if relay.headed {
            status = if relay.reset { 502 } else { relay.status };
        }
        if !relay.ended && !relay.retry {
            relay.fail(
                plane,
                session,
                buf,
                client,
                "the upstream failed before its reply ended",
            )?;
            let mut ch_ctx = ChanLoop {
                extra: &mut extra,
                pending_chans: &mut pending_chans,
                attachments: &mut attachments,
                finished: &mut finished,
            };
            apply_ups(
                serving,
                (session, buf, member),
                client,
                &mut relay.ups,
                &mut ch_ctx,
            )
            .await?;
        }
    }
    let final_status = if status == 0 {
        u32::from(client.unit.status)
    } else {
        status
    };
    Ok(Tried::Served {
        status: final_status,
    })
}

/// Mutable state shared across one attempt's (or probe's) channel and HTTP exchange loop.
struct ChanLoop<'a> {
    extra: &'a mut std::collections::VecDeque<UpEx>,
    pending_chans: &'a mut std::collections::VecDeque<crate::channel::ChannelAsk>,
    attachments: &'a mut Vec<crate::channel::Attachment>,
    finished: &'a mut bool,
}

/// Settles pending plane store/commit/lookup/entitle asks raised mid-stream before the next upstream piece arrives.
async fn settle_midstream<R: Respond>(
    serving: &Serving,
    state: (&mut SessionHandle, &mut HostOut, &Member),
    client: &mut ToClient<'_, R>,
    relay: &mut Relay<'_>,
    ctx: &mut ChanLoop<'_>,
) -> Result<(), String> {
    if relay.error.is_some()
        || relay.retry
        || (client.writes.is_empty()
            && relay.ups.lookups.is_empty()
            && relay.ups.entitles.is_empty())
    {
        return Ok(());
    }
    apply_ups(serving, state, client, &mut relay.ups, ctx).await
}

/// Feeds owned upstream transport events to the plane in order, settling mid-stream core asks between events so
/// multi-step store publications (e.g. LOOKUP -> COMMIT) complete before the next `FROM_UPSTREAM` piece arrives.
async fn feed_up_events<R: Respond>(
    serving: &Serving,
    state: (&mut SessionHandle, &mut HostOut, &Member),
    client: &mut ToClient<'_, R>,
    relay: &mut Relay<'_>,
    events: Vec<busbar_host::carriers::UpEvent>,
    ctx: &mut ChanLoop<'_>,
) -> Result<(), String> {
    let (session, buf, member) = state;
    let plane = &serving.plane;
    let mut iter = events.into_iter().peekable();
    while let Some(ev) = iter.next() {
        if relay.error.is_some() || relay.retry {
            break;
        }
        match ev {
            busbar_host::carriers::UpEvent::Head { end, head } => {
                relay.on(
                    plane,
                    session,
                    buf,
                    client,
                    Event::Head {
                        stream: 0,
                        end: false,
                        head: Records::new(&head),
                    },
                );
                settle_midstream(serving, (session, buf, member), client, relay, ctx).await?;
                if end && relay.error.is_none() && !relay.retry {
                    relay.on(plane, session, buf, client, Event::End(0));
                    settle_midstream(serving, (session, buf, member), client, relay, ctx).await?;
                }
            }
            busbar_host::carriers::UpEvent::Body { flags, bytes } => {
                if flags == 0
                    && !bytes.is_empty()
                    && !relay.ended
                    && matches!(iter.peek(), Some(busbar_host::carriers::UpEvent::End))
                {
                    iter.next();
                    relay.ended = true;
                    match relay.feed(plane, session, buf, client, p::P_BODY | p::P_END, &bytes) {
                        Ok(retry) => relay.retry |= retry,
                        Err(why) => relay.error = Some(why),
                    }
                } else {
                    relay.on(
                        plane,
                        session,
                        buf,
                        client,
                        Event::Body {
                            stream: 0,
                            flags,
                            bytes: &bytes,
                        },
                    );
                }
                settle_midstream(serving, (session, buf, member), client, relay, ctx).await?;
            }
            busbar_host::carriers::UpEvent::Trailers(pairs) => {
                relay.on(
                    plane,
                    session,
                    buf,
                    client,
                    Event::Trailers {
                        stream: 0,
                        pairs: Records::new(&pairs),
                    },
                );
                settle_midstream(serving, (session, buf, member), client, relay, ctx).await?;
            }
            busbar_host::carriers::UpEvent::End => {
                relay.on(plane, session, buf, client, Event::End(0));
                settle_midstream(serving, (session, buf, member), client, relay, ctx).await?;
            }
            busbar_host::carriers::UpEvent::Reset => {
                relay.on(plane, session, buf, client, Event::Reset(0));
                settle_midstream(serving, (session, buf, member), client, relay, ctx).await?;
            }
        }
    }
    Ok(())
}

/// Applies channel/signal/HTTP outputs produced by one plane piece answer in strict contract order:
/// `ChReady` -> `settle()` -> `Signal` -> `FROM_CORE` (`P_STORE_FAILED` / `P_LOOKUP` / `P_COMMITTED` / `P_ENTITLE`)
/// -> `ExMsg` -> `UpNew` / `Channel` / `Finish`.
async fn apply_ups<R: Respond>(
    serving: &Serving,
    state: (&mut SessionHandle, &mut HostOut, &Member),
    client: &mut ToClient<'_, R>,
    ups: &mut Ups,
    ctx: &mut ChanLoop<'_>,
) -> Result<(), String> {
    let (session, buf, member) = state;
    let plane = &serving.plane;
    for _ in 0..ASK_ROUNDS {
        for (ex, tail) in ups.ch_ready.drain(..) {
            if let Some(att) = ctx.attachments.iter().find(|a| a.exchange() == ex) {
                att.mark_ready(&tail);
            }
        }
        client.settle().await;
        fire_signals(serving, &mut ups.signals, client.subject);
        for msg in ups.ex_msgs.drain(..) {
            if let Some(att) = ctx
                .attachments
                .iter_mut()
                .find(|a| a.exchange() == msg.exchange)
            {
                att.send(msg.flags, &msg.bytes).await?;
            }
        }
        if !ups.out.is_empty() {
            ctx.extra.extend(ups.out.drain(..));
        }
        if !ups.channels.is_empty() {
            ctx.pending_chans.extend(ups.channels.drain(..));
        }
        *ctx.finished |= ups.finish;
        let wake_now = ups
            .wake_at
            .is_some_and(|at| at <= busbar_plugin_sdk::host_side::host_vt::vt::mono());
        let has_core_asks = !client.failed.is_empty()
            || !client.committed.is_empty()
            || !ups.lookups.is_empty()
            || !ups.entitles.is_empty()
            || wake_now;
        if !has_core_asks {
            break;
        }
        let caller = client.caller();
        let mut pieces: Vec<(u32, Vec<u8>)> = client
            .failed
            .drain(..)
            .map(|key| (p::P_STORE_FAILED, key))
            .collect();
        if !ups.lookups.is_empty() {
            let mut hits = Reply::new();
            for (at, (flags, limit, key)) in ups.lookups.drain(..).enumerate() {
                let at = u32::try_from(at).unwrap_or(u32::MAX);
                for (k, v) in serving
                    .records
                    .find(flags, limit, &key, caller.as_ref())
                    .await
                {
                    encode_lookup_hits(&mut hits, &[(at, k.as_slice(), v.as_slice())])
                        .map_err(|_| "the lookup hits do not fit".to_owned())?;
                }
            }
            pieces.push((p::P_LOOKUP, hits.as_bytes().to_vec()));
        }
        if !client.committed.is_empty() {
            let mut committed = Reply::new();
            encode_committed(&mut committed, &client.committed)
                .map_err(|_| "the commit answers do not fit".to_owned())?;
            client.committed.clear();
            pieces.push((p::P_COMMITTED, committed.as_bytes().to_vec()));
        }
        if !ups.entitles.is_empty() {
            let term = serving.snapshot.term.as_str();
            let granted: Vec<(u32, bool)> = ups
                .entitles
                .drain(..)
                .map(|(check, grant)| {
                    let ok = client.grants.is_some_and(|grants| {
                        let (kind, name) = grant.split_once(':').unwrap_or((term, grant.as_str()));
                        grants.permits(kind, name) || (kind != term && grants.permits(term, name))
                    });
                    (check, ok)
                })
                .collect();
            let mut arg = Reply::new();
            encode_entitle_answers(&mut arg, &granted)
                .map_err(|_| "the entitle answers do not fit".to_owned())?;
            pieces.push((p::P_ENTITLE, arg.as_bytes().to_vec()));
        }
        if wake_now {
            ups.wake_at = None;
            pieces.push((p::P_TIMER, Vec::new()));
        }
        for (pflags, pbytes) in pieces {
            let mut relay = Relay::new(0, None, (serving, &member.upstream));
            relay.feed_from(plane, session, buf, client, (p::FROM_CORE, pflags), &pbytes)?;
            serving.trust.flush().await;
            ups.extend(relay.ups);
        }
        let _ = drain_output_gate(serving, &member.protocol, client).await;
    }
    let _ = drain_output_gate(serving, &member.protocol, client).await;
    Ok(())
}

/// Attaches every queued `CHANNEL` ask on `member`, delivers `P_CHANNEL` (or `P_ERROR`), and applies its outputs.
async fn drain_channels<R: Respond>(
    target: (&Serving, &Member, &[(Box<str>, SecureVec)]),
    state: (&mut SessionHandle, &mut HostOut, &mut ToClient<'_, R>),
    ctx: &mut ChanLoop<'_>,
) -> Result<(), String> {
    let (serving, member, minted) = target;
    let (session, buf, client) = state;
    let plane = &serving.plane;
    let mut rounds = 0usize;
    while let Some(ch) = ctx.pending_chans.pop_front() {
        rounds += 1;
        if rounds > MAX_EXCHANGES {
            return Err("the plane opened more channels than one attempt may".into());
        }
        let attached = serving
            .channels
            .attach(
                (
                    std::sync::Arc::clone(&serving.plane),
                    std::sync::Arc::clone(&serving.transport),
                    std::sync::Arc::clone(&serving.signals),
                ),
                member,
                minted,
                client.subject,
                &ch,
            )
            .await;
        let mut relay = Relay::new(ch.exchange, None, (serving, &member.upstream));
        match attached {
            Ok(att) => {
                let attach_bytes = att.attach_bytes()?;
                ctx.attachments.push(att);
                relay.feed_from(
                    plane,
                    session,
                    buf,
                    client,
                    (p::FROM_CORE, p::P_CHANNEL),
                    &attach_bytes,
                )?;
            }
            Err(why) => {
                relay.fail(plane, session, buf, client, &why)?;
            }
        }
        serving.trust.flush().await;
        apply_ups(serving, (session, buf, member), client, &mut relay.ups, ctx).await?;
    }
    Ok(())
}

/// The target of one attempt (or probe) on `member`.
pub(crate) fn target_of(member: &Member) -> Target<'_> {
    Target {
        attempt: 1,
        flags: 0,
        protocol: Str::new(&member.protocol),
        member: Str::new(member.upstream_name.as_deref().unwrap_or(&member.name)),
        base_path: Str::EMPTY,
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
struct UpEx {
    id: u32,
    method: Option<String>,
    path: Option<String>,
    /// UP_ORIGIN_PATH: the path is the member's origin's, never under its url's path.
    origin: bool,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
    /// The exchange is not one plain HTTP request and reply: another carrier or protocol, or messages.
    framed: bool,
    /// UP_OPEN: exchange 0's request body stays open until UP_END / UP_CUT.
    open_body: bool,
    /// Ordered initial UP_BODY / UP_MSG chunks queued before the dial completes.
    chunks: Vec<(Option<u32>, Vec<u8>)>,
    /// Explicit wire protocol stated by the plane (`UP_PROTOCOL`, e.g. `h2c` / `h2`).
    protocol: Option<String>,
    /// Outbound credential mode (`OUTBOUND_DEFAULT` / `OUTBOUND_NONE`).
    outbound: u32,
}

/// The upstream exchanges one plane answer states, in order, and whether it declined the member.
#[derive(Default)]
struct Ups {
    out: Vec<UpEx>,
    channels: Vec<crate::channel::ChannelAsk>,
    ch_ready: Vec<(u32, Vec<u8>)>,
    ex_msgs: Vec<crate::channel::ExMsgAsk>,
    signals: Vec<(u32, Vec<u8>)>,
    lookups: Vec<(u32, u32, Vec<u8>)>,
    entitles: Vec<(u32, String)>,
    wake_at: Option<u64>,
    finish: bool,
    declined: bool,
    /// Whether the items go to the last exchange now (from its opener until a record of the client's).
    open: bool,
}

impl Ups {
    fn extend(&mut self, other: Self) {
        self.out.extend(other.out);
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
        self.declined |= other.declined;
    }

    /// One item of a plane answer: true when it is an upstream exchange's (taken here), false when it is not.
    fn take(&mut self, item: &PlaneOut<'_>) -> bool {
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
            PlaneOut::Channel {
                exchange,
                carrier,
                flags,
                framing,
                key,
                head,
            } => {
                self.channels.push(crate::channel::ChannelAsk {
                    exchange: *exchange,
                    carrier: *carrier,
                    flags: *flags,
                    framing: *framing,
                    key: (*key).to_owned(),
                    head: head.rest().to_vec(),
                });
                return true;
            }
            PlaneOut::ChReady { exchange, tail } => {
                self.ch_ready.push((*exchange, tail.to_vec()));
                return true;
            }
            PlaneOut::ExMsg {
                exchange,
                flags,
                bytes,
                ..
            } => {
                self.ex_msgs.push(crate::channel::ExMsgAsk {
                    exchange: *exchange,
                    flags: *flags,
                    bytes: bytes.to_vec(),
                });
                return true;
            }
            PlaneOut::Signal { flags, key } => {
                self.signals.push((*flags, key.to_vec()));
                return true;
            }
            PlaneOut::Lookup { flags, limit, key } => {
                self.lookups.push((*flags, *limit, key.to_vec()));
                return true;
            }
            PlaneOut::Entitle { check, grant } => {
                self.entitles.push((*check, (*grant).to_owned()));
                return true;
            }
            PlaneOut::WakeAt(at) => {
                self.wake_at = Some(*at);
                return true;
            }
            PlaneOut::Finish => {
                self.finish = true;
                return true;
            }
            PlaneOut::Fact(p::F_PROBE_OK, _) => {
                self.finish = true;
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
            PlaneOut::Header(name, value) => ex.headers.push(((*name).to_owned(), value.to_vec())),
            PlaneOut::UpBody(bytes) => {
                if ex.open_body {
                    ex.chunks.push((None, bytes.to_vec()));
                } else {
                    ex.body.extend_from_slice(bytes);
                }
            }
            PlaneOut::UpEnd | PlaneOut::UpScope(_) => {}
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
                ex.chunks.push((Some(*flags), bytes.to_vec()));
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

/// Whether `carrier` is plain HTTP request and reply (the default carrier, or core's HTTP one).
fn plain(carrier: u32) -> bool {
    carrier == p::CARRIER_DEFAULT || carrier == core_carrier::HTTP
}

/// The upstream exchanges a plane's `upstream`, `channel` or `probe` answer states: exchange 0, and each one its UP_NEW opens.
fn requests(plane: &Plane, call: Call, answer: &Answer<'_>) -> Result<Ups, String> {
    let mut ups = Ups {
        out: vec![UpEx::default()],
        open: true,
        ..Ups::default()
    };
    walk(plane, call, answer, &mut |item| {
        ups.take(&item);
        // The answer holds no record of the client's: every field is an exchange's.
        ups.open = true;
    })?;
    ups.out
        .retain(|ex| ex.method.is_some() || ex.path.is_some());
    Ok(ups)
}

/// Joins a member's URL path prefix with an exchange path (preserving origin-relative paths and
/// avoiding a spurious trailing `/` when `prefix` is non-empty and `path` is `"/"` or starts with `"?"`).
pub(crate) fn join_prefix<'a>(prefix: &'a str, path: &'a str, origin: bool) -> Cow<'a, str> {
    if origin || prefix.is_empty() {
        return Cow::Borrowed(path);
    }
    if path == "/" {
        return Cow::Borrowed(prefix);
    }
    if let Some(rest) = path.strip_prefix("/?") {
        return Cow::Owned(format!("{prefix}?{rest}"));
    }
    let left = prefix.trim_end_matches('/');
    if path.starts_with('/') || path.starts_with('?') {
        Cow::Owned(format!("{left}{path}"))
    } else {
        Cow::Owned(format!("{left}/{path}"))
    }
}

/// Exchange `ex`'s request head to `member`: the plane's method and path (under the member's url path unless it
/// is origin-relative) with the member's authority and scheme, the plane's fields, the member's credential, the
/// transport's default lines and the body's length.
fn head_of(
    serving: &Serving,
    member: &Member,
    ex: &UpEx,
    minted: &[(Box<str>, SecureVec)],
) -> Result<Reply, String> {
    let mut head = Reply::with_capacity(512);
    let mut full = false;
    let mut seen_defaults: u64 = 0;
    let mut mark_default = |name: &str| {
        for (i, (d, _)) in serving.transport.defaults().enumerate().take(64) {
            if d.eq_ignore_ascii_case(name) {
                seen_defaults |= 1u64 << i;
            }
        }
    };
    if let Some(method) = &ex.method {
        full |= head.put_text(g::H_METHOD, method).is_err();
    }
    if let Some(path) = &ex.path {
        let joined = join_prefix(&member.prefix, path, ex.origin);
        full |= head.put_text(g::H_PATH, &joined).is_err();
        full |= head.put_text(g::H_AUTHORITY, &member.authority).is_err();
        full |= head.put_text(g::H_SCHEME, &member.scheme).is_err();
    }
    let core_owned = |name: &str| {
        name.eq_ignore_ascii_case("accept-encoding")
            || name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
    };
    if minted.is_empty() {
        for (name, value) in &ex.headers {
            if !core_owned(name) {
                mark_default(name);
                full |= head.put_pair(g::PAIR, name, value).is_err();
            }
        }
    } else {
        let replaced = |name: &str| {
            core_owned(name) || minted.iter().any(|(n, _)| n.eq_ignore_ascii_case(name))
        };
        for (name, value) in ex.headers.iter().filter(|(name, _)| !replaced(name)) {
            mark_default(name);
            full |= head.put_pair(g::PAIR, name, value).is_err();
        }
        for (name, value) in minted {
            mark_default(name);
            full |= head.put_pair(g::PAIR, name, value).is_err();
        }
    }
    mark_default("accept-encoding");
    full |= head
        .put_pair(g::PAIR, "accept-encoding", b"identity")
        .is_err();
    if let Some(credential) = member
        .credential
        .as_ref()
        .filter(|_| minted.is_empty() && ex.outbound != p::OUTBOUND_NONE)
    {
        mark_default("authorization");
        full |= head
            .put_pair(g::PAIR, "authorization", credential.0.as_bytes())
            .is_err();
    }
    for (i, (name, value)) in serving.transport.defaults().enumerate() {
        let present = if i < 64 {
            seen_defaults & (1u64 << i) != 0
        } else {
            has_field(head.as_bytes(), name)
        };
        if !present {
            full |= head.put_pair(g::PAIR, name, value).is_err();
        }
    }
    if !ex.body.is_empty() && !ex.open_body {
        let value = u64::try_from(ex.body.len()).unwrap_or(u64::MAX);
        full |= head.put_pod(g::H_BODY_LEN, &U64Rec { value }).is_err();
    }
    if full {
        return Err("the upstream head does not fit".into());
    }
    Ok(head)
}

/// One health probe of `member` (rc1's `probe_member`): the plane's `probe`, the request(s) or channel it states,
/// every piece of the reply fed back to the plane, then `end`. A probe has no client: what the plane renders
/// is dropped. A probe the plane declines, or whose dial or send fails, ends there.
pub(crate) async fn probe(serving: &Serving, member: &Member) -> Result<bool, String> {
    let plane = &serving.plane;
    // A minting member is probed with its credential, or not at all: never dialled without it.
    let minted = minted(serving, member)
        .await
        .map_err(|code| format!("the member's credential was not minted (error_kind={code})"))?;
    let mut buf = Plane::buffer();
    // A counterparty of the trust book is probed as a sighting (TGT_SIGHT), which Verify lets through (rc1's
    // `verify_step`): the probe fetches only what the operator approves from.
    let mut target = target_of(member);
    if serving.trust.holds(&member.upstream) {
        target.flags = p::TGT_SIGHT;
    }
    let (session, answer) = plane.probe(&mut buf, &target)?;
    let ups = requests(plane, Call::Probe, &answer)?;
    let Some(mut session) = session else {
        return Ok(true);
    };
    if ups.declined {
        return Ok(false);
    }
    let mut out = Discard;
    let mut client = ToClient {
        out: &mut out,
        head: None,
        pending_body: None,
        output_gate_buf: None,
        output_gate_tail: Vec::new(),
        output_gate_ended: false,
        trailers: None,
        stamp: None,
        records: None,
        subject: None,
        keys: None,
        push: None,
        grants: None,
        failed: Vec::new(),
        writes: Vec::new(),
        handle: None,
        committed: Vec::new(),
        began: false,
        ended: false,
        defer_end: false,
        error: None,
        unit: Unit::default(),
        run_usage: None,
        route_headers: None,
        byok: None,
        line_emit: None,
        section_route_screened: false,
        head_timeout: std::time::Duration::from_secs(300),
        standing: None,
    };
    let mut read = false;
    let mut up_status = 0u32;
    let mut extra: std::collections::VecDeque<UpEx> = ups.out.into_iter().collect();
    let mut pending_chans: std::collections::VecDeque<crate::channel::ChannelAsk> =
        ups.channels.into_iter().collect();
    let mut attachments: Vec<crate::channel::Attachment> = Vec::new();
    let mut finished = ups.finish;
    let mut steps = 0usize;
    while !finished && !client.ended && steps < MAX_EXCHANGES {
        steps += 1;
        if !pending_chans.is_empty() {
            let mut ch_ctx = ChanLoop {
                extra: &mut extra,
                pending_chans: &mut pending_chans,
                attachments: &mut attachments,
                finished: &mut finished,
            };
            let _ = drain_channels(
                (serving, member, &minted),
                (&mut session, &mut buf, &mut client),
                &mut ch_ctx,
            )
            .await;
            continue;
        }
        if let Some(ex) = extra.pop_front() {
            let in_clear = member.credential.is_some() || !minted.is_empty();
            if (matches!(member.scheme.as_str(), "http" | "ws") || member.tls.is_none()) && in_clear
            {
                let loopback = busbar_plugin_sdk::net::host_is_loopback(&member.host);
                if !member.accepts_plaintext || !loopback {
                    break;
                }
            }
            let Ok(head) = head_of(serving, member, &ex, &minted) else {
                break;
            };
            let tls = member.tls.as_ref();
            let reach = if member.private_reach {
                busbar_host::egress::Reach::Private
            } else {
                busbar_host::egress::Reach::Public
            };
            let (up_transport, up_alpn) = serving.transport_for(ex.protocol.as_deref());
            if let Ok(mut up) =
                Upstream::dial_judged(up_transport, &member.host, member.port, tls, reach, up_alpn)
                    .await
            {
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
                    let mut ch_ctx = ChanLoop {
                        extra: &mut extra,
                        pending_chans: &mut pending_chans,
                        attachments: &mut attachments,
                        finished: &mut finished,
                    };
                    let _ = apply_ups(
                        serving,
                        (&mut session, &mut buf, member),
                        &mut client,
                        &mut relay.ups,
                        &mut ch_ctx,
                    )
                    .await;
                }
            }
            continue;
        }
        let Some((att_idx, att)) = attachments
            .iter_mut()
            .enumerate()
            .find(|(_, a)| !a.is_watch())
        else {
            break;
        };
        let att_ex = att.exchange();
        let msg_opt = tokio::time::timeout(std::time::Duration::from_secs(10), att.recv())
            .await
            .ok()
            .flatten();
        let mut relay = Relay::new(att_ex, None, (serving, &member.upstream));
        match msg_opt {
            Some(crate::channel::ChannelMsg::Message { bytes, .. }) => {
                read = true;
                if up_status == 0 {
                    up_status = 200;
                }
                if relay
                    .feed_from(
                        plane,
                        &mut session,
                        &mut buf,
                        &mut client,
                        (p::FROM_UPSTREAM, p::P_TEXT | p::P_FIN),
                        &bytes,
                    )
                    .is_err()
                {
                    break;
                }
            }
            Some(crate::channel::ChannelMsg::Died(why)) => {
                attachments.remove(att_idx);
                let _ = relay.fail(plane, &mut session, &mut buf, &mut client, &why);
                break;
            }
            None => {
                attachments.remove(att_idx);
                break;
            }
        }
        let mut ch_ctx = ChanLoop {
            extra: &mut extra,
            pending_chans: &mut pending_chans,
            attachments: &mut attachments,
            finished: &mut finished,
        };
        if apply_ups(
            serving,
            (&mut session, &mut buf, member),
            &mut client,
            &mut relay.ups,
            &mut ch_ctx,
        )
        .await
        .is_err()
        {
            break;
        }
    }
    drop(attachments);
    let answer = Plane::end(session, &mut buf)?;
    // A sighting is stated at the `end` (rc1's `sight_member`), and kept in the store before the probe is done.
    let mut asked = crate::trust::Asked::default();
    let mut probe_ok: Option<bool> = None;
    walk(plane, Call::End, &answer, &mut |item| {
        if let PlaneOut::Fact(p::F_PROBE_OK, FactRef::U(v)) = item {
            probe_ok = Some(v != 0);
        } else {
            let _ = asked.take(item);
        }
    })?;
    asked.ended(&serving.trust, &member.upstream, read)?;
    serving.trust.flush().await;
    Ok(probe_ok.unwrap_or(read && up_status > 0 && up_status < 500))
}

/// A probe's client: nothing a plane renders for it goes anywhere.
struct Discard;

impl Respond for Discard {
    fn emit(&mut self, _pieces: u32, _arg: u32, _parts: &[&[u8]]) -> Result<(), String> {
        Ok(())
    }

    fn flush(&mut self) -> impl std::future::Future<Output = Result<(), String>> {
        std::future::ready(Ok(()))
    }

    fn cut(&mut self) {}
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
    ended: bool,
    reset: bool,
    retry: bool,
    /// `true` when this exchange runs on a repeatable walk (`3xx | 408 | 429 | 5xx` fail over before the plane).
    repeatable: bool,
    /// `true` when the attempt short-circuited on a transient upstream status (`3xx | 408 | 429 | 5xx`).
    transient: bool,
    /// Optional `Retry-After` delta-seconds parsed from a transient upstream head.
    retry_after_s: Option<u32>,
    /// `true` when the attempt failed with `FC_CONTEXT_LENGTH` (never bench the lane).
    unpenalized: bool,
    /// Capacity needs raised by the plane during this attempt (`W_NEEDS`).
    needs: Vec<(String, u64)>,
    /// The status the upstream answered.
    status: u32,
    error: Option<String>,
    /// When the dial began, until the upstream's head arrives: the round trip `Server-Timing` leaves out.
    since: Option<std::time::Instant>,
    /// Live upstream outputs from mid-session `piece` calls on exchange 0, in exact order.
    up_chunks: Vec<(Option<u32>, Vec<u8>)>,
    up_end: bool,
    up_cut: bool,
    wake_at: Option<u64>,
    head_buf: Vec<u8>,
}

impl<'a> Relay<'a> {
    fn new(
        exchange: u32,
        since: Option<std::time::Instant>,
        (serving, upstream): (&'a Serving, &'a str),
    ) -> Self {
        Self {
            exchange,
            ups: Ups::default(),
            asked: crate::trust::Asked::default(),
            serving,
            upstream,
            headed: false,
            ended: false,
            reset: false,
            retry: false,
            repeatable: false,
            transient: false,
            retry_after_s: None,
            unpenalized: false,
            needs: Vec::new(),
            status: 0,
            error: None,
            since,
            up_chunks: Vec::new(),
            up_end: false,
            up_cut: false,
            wake_at: None,
            head_buf: Vec::new(),
        }
    }

    fn repeatable(mut self, yes: bool) -> Self {
        self.repeatable = yes;
        self
    }

    /// One event of the upstream's client session, fed to the plane as its FROM_UPSTREAM piece.
    fn on<R: Respond>(
        &mut self,
        plane: &Plane,
        session: &mut SessionHandle,
        buf: &mut HostOut,
        client: &mut ToClient<'_, R>,
        event: Event<'_>,
    ) {
        if self.error.is_some() || self.retry || self.ended {
            return;
        }
        let fed = match event {
            Event::Head { end, head, .. } => {
                self.headed = true;
                if let Some(since) = self.since.take() {
                    client.out.waited(since.elapsed());
                }
                self.status = head
                    .flatten()
                    .find(|rec| rec.tag == g::H_STATUS)
                    .and_then(|rec| rec.pod::<U32Rec>().ok())
                    .map_or(0, |status| status.value);
                // Upstream redirects (3xx) are never followed and never relayed as an answer (C31);
                // transient upstream faults (408, 429, 5xx) on repeatable walks fail over before the plane
                // (rc1 native_dial.rs / far_end.rs).
                let is_redirect = (300..400).contains(&self.status);
                let is_transient = self.exchange == 0
                    && !client.began
                    && self.repeatable
                    && matches!(self.status, 408 | 429 | 500..=599);
                if is_redirect || is_transient {
                    self.retry_after_s = head.flatten().find_map(|rec| {
                        if rec.tag != g::PAIR {
                            return None;
                        }
                        let (name, value) = rec.pair().ok()?;
                        if !name.eq_ignore_ascii_case("retry-after") {
                            return None;
                        }
                        std::str::from_utf8(value)
                            .ok()?
                            .trim()
                            .parse::<u32>()
                            .ok()
                            .filter(|&s| s > 0)
                            .map(|s| s.min(300))
                    });
                    self.retry = true;
                    self.transient = true;
                    return;
                }
                let mut piece = std::mem::take(&mut self.head_buf);
                let len = upstream_head_into(head, self.status, &mut piece);
                let fed = self.feed(plane, session, buf, client, p::P_HEAD, &piece[..len]);
                if piece.capacity() > 4096 {
                    piece = Vec::new();
                }
                self.head_buf = piece;
                if end {
                    self.ended = true;
                    fed.and_then(|retry| {
                        self.feed(plane, session, buf, client, p::P_END, &[])
                            .map(|r| r || retry)
                    })
                } else {
                    fed
                }
            }
            Event::Body { flags, bytes, .. } if flags != 0 => {
                self.feed(plane, session, buf, client, msg_to_piece(flags), bytes)
            }
            Event::Body { bytes, .. } if !bytes.is_empty() => {
                self.feed(plane, session, buf, client, p::P_BODY, bytes)
            }
            Event::Trailers { pairs, .. } => {
                self.feed(plane, session, buf, client, p::P_TRAILERS, pairs.rest())
            }
            Event::End(_) => {
                self.ended = true;
                self.feed(plane, session, buf, client, p::P_END, &[])
            }
            Event::Reset(_) => {
                self.reset = true;
                self.ended = true;
                if self.headed {
                    self.fail(plane, session, buf, client, "the upstream reset the stream")
                        .map(|()| false)
                } else {
                    Ok(false)
                }
            }
            Event::Body { .. } | Event::Opened(_) | Event::Upgrade(_) | Event::Leftover(_) => {
                Ok(false)
            }
        };
        match fed {
            Ok(retry) => self.retry |= retry,
            Err(why) => self.error = Some(why),
        }
    }

    /// `piece(FROM_UPSTREAM, exchange, flags, bytes)`: the exchanges its answer opens are kept, its client records
    /// go out. True when the plane classed the attempt a failure (ATTEMPT RETRY or HARD): core decides.
    fn feed<R: Respond>(
        &mut self,
        plane: &Plane,
        session: &mut SessionHandle,
        buf: &mut HostOut,
        client: &mut ToClient<'_, R>,
        flags: u32,
        bytes: &[u8],
    ) -> Result<bool, String> {
        self.feed_from(
            plane,
            session,
            buf,
            client,
            (p::FROM_UPSTREAM, flags),
            bytes,
        )
    }

    /// `piece(from, exchange, flags, bytes)` with follow-up `FROM_CORE` intent resolution.
    fn feed_from<R: Respond>(
        &mut self,
        plane: &Plane,
        session: &mut SessionHandle,
        buf: &mut HostOut,
        client: &mut ToClient<'_, R>,
        first: (u32, u32),
        bytes: &[u8],
    ) -> Result<bool, String> {
        let (mut from, mut flags, mut bytes) = (first.0, first.1, Cow::Borrowed(bytes));
        let mut ex = if from == p::FROM_CORE && flags != p::P_CHANNEL {
            0
        } else {
            self.exchange
        };
        let mut retry = false;
        let mut unpenalized = false;
        let mut raised = Vec::new();
        // Each answer's trust, ticket-issue, push and durable-work intents are answered at once.
        let mut issues: Vec<IssueAsk> = Vec::new();
        let mut pushes: Vec<crate::push::PushAsk> = Vec::new();
        let mut works: Vec<WorkAsk> = Vec::new();
        for _ in 0..ASK_ROUNDS {
            let answer = Plane::piece_on(session, buf, from, ex, flags, &bytes)?;
            let (ups, asked) = (&mut self.ups, &mut self.asked);
            let (up_chunks, up_end, up_cut, wake_at) = (
                &mut self.up_chunks,
                &mut self.up_end,
                &mut self.up_cut,
                &mut self.wake_at,
            );
            walk(plane, Call::Piece(from), &answer, &mut |item| {
                if ups.take(&item) || take_push(&item, &mut pushes) {
                    return;
                }
                match item {
                    PlaneOut::UpBody(b) => up_chunks.push((None, b.to_vec())),
                    PlaneOut::UpMsg { flags, bytes } => {
                        up_chunks.push((Some(flags), bytes.to_vec()));
                    }
                    PlaneOut::UpEnd => *up_end = true,
                    PlaneOut::UpCut => *up_cut = true,
                    PlaneOut::WakeAt(at) => *wake_at = Some(at),
                    PlaneOut::Attempt { verdict, class, .. }
                        if verdict == p::ATT_RETRY || verdict == p::ATT_HARD =>
                    {
                        retry = true;
                        if class == p::FC_CONTEXT_LENGTH || class == p::FC_RETRY_ELSEWHERE {
                            unpenalized = true;
                        }
                    }
                    PlaneOut::Want(p::W_NEEDS, FactRef::Text(text))
                    | PlaneOut::Fact(p::W_NEEDS, FactRef::Text(text)) => {
                        if let Some((k, v)) = text.split_once('=') {
                            if let Ok(n) = v.parse::<u64>() {
                                raised.push((k.to_owned(), n));
                            }
                        }
                    }
                    PlaneOut::Fact(key, FactRef::Text(val)) => {
                        record_label_fact(plane, &mut client.unit, key, val);
                    }
                    PlaneOut::Fact(key, FactRef::U(n)) => {
                        record_label_fact(plane, &mut client.unit, key, &n.to_string());
                    }
                    PlaneOut::IssueForResource {
                        check,
                        flags,
                        ttl_s,
                        resource,
                        record,
                    } => issues.push(IssueAsk {
                        check,
                        flags,
                        ttl_s,
                        resource: resource.to_owned(),
                        record: record.map_or_else(Vec::new, <[u8]>::to_vec),
                    }),
                    PlaneOut::Work {
                        check,
                        op,
                        target,
                        reference,
                        ..
                    } => works.push(WorkAsk {
                        check,
                        op,
                        target: target.map(str::to_owned),
                        reference: reference.map(str::to_owned),
                    }),
                    other => {
                        if let Some(other) = asked.take(other) {
                            client.take(other);
                        }
                    }
                }
            })?;
            ex = 0;
            if let Some(worked) = answer_works(self.serving, client, &mut works)? {
                (from, flags, bytes) = (p::FROM_CORE, p::P_WORK, Cow::Owned(worked));
                continue;
            }
            if let Some(issued) = issue_tickets(client, &mut issues)? {
                (from, flags, bytes) = (p::FROM_CORE, p::P_ISSUED, Cow::Owned(issued));
                continue;
            }
            if let Some(pushed) = answer_pushes(client, &mut pushes)? {
                (from, flags, bytes) = (p::FROM_CORE, p::P_PUSH, Cow::Owned(pushed));
                continue;
            }
            match self
                .asked
                .answer(self.serving.trust.as_ref(), Some(self.upstream))?
            {
                Some(answers) => {
                    (from, flags, bytes) = (p::FROM_CORE, p::P_TRUST, Cow::Owned(answers));
                }
                None => break,
            }
        }
        self.unpenalized |= unpenalized;
        self.needs.extend(raised);
        Ok(retry)
    }

    /// The exchange failed with no answer to feed: the plane is told (P_ERROR, core's REFUSAL) on its exchange.
    fn fail<R: Respond>(
        &mut self,
        plane: &Plane,
        session: &mut SessionHandle,
        buf: &mut HostOut,
        client: &mut ToClient<'_, R>,
        text: &str,
    ) -> Result<(), String> {
        let mut refusal = Reply::new();
        encode_refusal(&mut refusal, 502, refused::R_NO_ROUTE, text)
            .map_err(|_| "the refusal does not fit".to_owned())?;
        self.feed(plane, session, buf, client, p::P_ERROR, refusal.as_bytes())
            .map(|_| ())
    }

    /// The exchange requires a caller-level upstream connection: the plane is told (`P_ERROR`,
    /// `REFUSAL R_CONNECT_REQUIRED`, plus optional `RF_CONNECT_URL`) on its exchange.
    fn fail_connect<R: Respond>(
        &mut self,
        plane: &Plane,
        session: &mut SessionHandle,
        buf: &mut HostOut,
        client: &mut ToClient<'_, R>,
        url: Option<&str>,
    ) -> Result<(), String> {
        let mut refusal = Reply::new();
        encode_refusal(
            &mut refusal,
            403,
            refused::R_CONNECT_REQUIRED,
            "upstream connection required",
        )
        .map_err(|_| "the refusal does not fit".to_owned())?;
        if let Some(url) =
            url.filter(|u| !u.is_empty() && u.len() <= crate::connections::CONNECT_URL_MAX)
        {
            refusal
                .put_text(p::tag::RF_CONNECT_URL, url)
                .map_err(|_| "the connect URL does not fit".to_owned())?;
        }
        self.feed(plane, session, buf, client, p::P_ERROR, refusal.as_bytes())
            .map(|_| ())
    }
}

/// The walk is over with no member served: `piece(FROM_CORE, 0, P_EXHAUSTED, REFUSAL)`, which the plane renders
/// in the caller's own protocol.
fn exhausted<R: Respond>(
    plane: &Plane,
    session: &mut SessionHandle,
    buf: &mut HostOut,
    client: &mut ToClient<'_, R>,
    status: u16,
    code: u32,
    text: &str,
) -> Result<(), String> {
    let mut refusal = Reply::new();
    encode_refusal(&mut refusal, status, code, text)
        .map_err(|_| "the refusal does not fit".to_owned())?;
    let answer = Plane::piece(
        session,
        buf,
        p::FROM_CORE,
        p::P_EXHAUSTED,
        refusal.as_bytes(),
    )?;
    walk(plane, Call::Piece(p::FROM_CORE), &answer, &mut |item| {
        client.take(item);
    })
}

fn upstream_head_into(head: Records<'_>, status: u32, buf: &mut Vec<u8>) -> usize {
    let need = head.rest().len().saturating_add(32);
    if buf.len() < need {
        buf.resize(need, 0);
    }
    let mut connection: &[u8] = &[];
    for rec in head.flatten().filter(|r| r.tag == g::PAIR) {
        if let Ok((name, value)) = rec.pair() {
            if name.len() == 10 && name.eq_ignore_ascii_case("connection") {
                connection = value;
            }
        }
    }
    let mut piece = Fixed::new(buf.as_mut_slice());
    let _ = piece.put_pod(
        g::H_STATUS,
        &U32Rec {
            value: status,
            _r: 0,
        },
    );
    for rec in head.flatten().filter(|rec| rec.tag == g::PAIR) {
        let Ok((name, value)) = rec.pair() else {
            continue;
        };
        let hop = (matches!(
            name.as_bytes().first().map(u8::to_ascii_lowercase),
            Some(b'c' | b'k' | b'p' | b't' | b'u')
        ) && HOP_BY_HOP.iter().any(|h| h.eq_ignore_ascii_case(name)))
            || (!connection.is_empty()
                && connection
                    .split(|b| *b == b',')
                    .any(|named| named.trim_ascii().eq_ignore_ascii_case(name.as_bytes())));
        if !hop && !name.is_empty() {
            let _ = piece.put_pair(g::PAIR, name, value);
        }
    }
    piece.len()
}

/// FROM_UPSTREAM P_HEAD bytes: H_STATUS, then every field but the hop-by-hop ones (and those `connection` names).
#[cfg(test)]
fn upstream_head(head: Records<'_>) -> Reply {
    let status = head
        .flatten()
        .find(|r| r.tag == g::H_STATUS)
        .and_then(|r| r.pod::<U32Rec>().ok())
        .map_or(0, |s| s.value);
    let mut buf = Vec::new();
    let len = upstream_head_into(head, status, &mut buf);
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

/// Whether the head records state a field named `name`.
pub(crate) fn has_field(head: &[u8], name: &str) -> bool {
    Records::new(head)
        .flatten()
        .filter(|rec| rec.tag == g::PAIR)
        .any(|rec| rec.pair().is_ok_and(|(n, _)| n.eq_ignore_ascii_case(name)))
}

/// Records one plane-declared `FK_LABEL` fact onto `unit.labels` (first value stands per declared name).
fn record_label_fact(plane: &Plane, unit: &mut Unit, key: u32, val: &str) {
    if val.is_empty() {
        return;
    }
    let Some((_, name)) = plane.label_facts().iter().find(|(k, _)| *k == key) else {
        return;
    };
    if !unit.labels.iter().any(|(k, _)| k == name.as_ref()) {
        unit.labels.push((name.to_string(), val.to_owned()));
    }
}

/// One plane answer, judged whole by the SDK's walk under the image's declaration, item by item into `sink`.
pub(crate) fn walk(
    plane: &Plane,
    call: Call,
    answer: &Answer<'_>,
    sink: &mut dyn FnMut(PlaneOut<'_>),
) -> Result<(), String> {
    if answer.status != Status::OK {
        return Err(format!("the plane answered status {}", answer.status.0));
    }
    let declaration = Declaration::legacy()
        .with_additions(plane.additions())
        .with_wants(plane.want_keys())
        .with_projection(plane.project_keys(), plane.content_type())
        .with_output(plane.output_content_type());
    decode_answer(
        call,
        plane.methods() & p::M_DEMUX != 0,
        declaration,
        answer.records(),
        sink,
        &mut Silent,
    )
    .map_err(|fault| format!("the plane's answer is refused: {fault:?}"))
}

/// One record write a plane stated (STORE flags, ttl, key, value; DELETE flags, key; COMMIT check, its nested
/// records), applied in order at the next answer.
enum Write {
    Store(u32, u64, Vec<u8>, Vec<u8>),
    Delete(u32, Vec<u8>),
    Commit(u32, Vec<u8>),
}

/// The client side of an exchange: the plane's client records (RESPOND, PAIR*, BODY*, TRAILERS, END) out through
/// the listener's transport session, a head held until its first body or end, as rc1 sends them.
struct ToClient<'o, R: Respond> {
    out: &'o mut R,
    head: Option<Reply>,
    /// First body chunk buffered alongside `head` so a whole response coalesces into one `E_HEAD | E_BODY | E_END` emit.
    pending_body: Option<Vec<u8>>,
    /// When `Some`, response body chunks are held here until `STAGE_OUTPUT` hooks approve/rewrite them.
    output_gate_buf: Option<Vec<u8>>,
    /// Rolling overlap window kept across `STAGE_OUTPUT` gate chunks.
    output_gate_tail: Vec<u8>,
    /// Set when `PlaneOut::End` arrived while `output_gate_buf` is active.
    output_gate_ended: bool,
    trailers: Option<Reply>,
    /// A field core states on the head in place of any the plane states (a challenge, a Retry-After).
    stamp: Option<(&'static str, Cow<'static, [u8]>)>,
    /// The plane instance's records its STORE and DELETE intents write (none for a probe), under the verified
    /// subject, and the keys of those it could not write.
    records: Option<&'o crate::records::Records>,
    subject: Option<&'o str>,
    keys: Option<&'o crate::authn::Keys>,
    push: Option<&'o crate::push::PushHub>,
    grants: Option<&'o Grants>,
    failed: Vec<Vec<u8>>,
    /// The STOREs, DELETEs and COMMITs stated, applied in order at the next answer.
    writes: Vec<Write>,
    /// The anonymous caller's scope its session's HANDLE bound: `Some(Err(()))` once a second handle conflicted.
    handle: Option<Result<[u8; 32], ()>>,
    /// The COMMITTED answers (check, outcome, failed, status) owed at the next answer.
    committed: Vec<(u32, u32, u32, u32)>,
    began: bool,
    ended: bool,
    defer_end: bool,
    error: Option<String>,
    /// The unit as it goes: its status, the body bytes made for the caller, the usage the plane's LEDGER rows state.
    unit: Unit,
    /// Work reference named by `RUN_USAGE` in this exchange, if any.
    run_usage: Option<String>,
    /// Route id to emit as `x-busbar-route-policy` beside `x-busbar-route-target` when opted in and routed.
    route_headers: Option<u32>,
    /// Out-of-band line emitter for `--stdio` sessions (`PlaneOut::Emit`).
    line_emit: Option<&'o LineEmitFn>,
    /// Whether global and section route gates already ran pre-entitle on this request.
    section_route_screened: bool,
    /// What the answer stands on, when it was admitted on a key: it is cut once that no longer stands.
    standing: Option<crate::standing::Standing<'o>>,
    /// A passthrough walk's upstream credential: `Bearer ` and the caller's own key, read once from its carrier,
    /// wiped when the exchange ends; never handed to the plane, logged or audited.
    byok: Option<SecureVec>,
    /// Upstream response head budget (`limits.upstream_request_timeout_secs`).
    head_timeout: std::time::Duration,
}

impl<R: Respond> ToClient<'_, R> {
    /// Applies the queued STOREs and DELETEs in order (through the store when one is open); the keys of those not
    /// applied are told to the plane at its next answer (P_STORE_FAILED).
    async fn settle(&mut self) {
        let (records, caller) = (self.records, self.caller());
        let caller = caller.as_ref();
        for write in std::mem::take(&mut self.writes) {
            let (key, applied) = match (records, write) {
                (Some(r), Write::Store(flags, ttl_s, key, value)) => {
                    let applied = r.put(flags, ttl_s, &key, &value, caller).await;
                    (key, applied)
                }
                (Some(r), Write::Delete(flags, key)) => {
                    let applied = r.remove(flags, &key, caller).await;
                    (key, applied)
                }
                (records, Write::Commit(check, raw)) => {
                    let (outcome, failed, status) = match records {
                        Some(r) => r.commit(&raw, caller).await,
                        None => (0, 0, busbar_plugin_sdk::fail::refused::R_UNSUPPORTED),
                    };
                    self.committed.push((check, outcome, failed, status));
                    continue;
                }
                (None, Write::Store(_, _, key, _) | Write::Delete(_, key)) => (key, false),
            };
            if !applied {
                self.failed.push(key);
            }
        }
    }

    /// The caller scope the session's records are kept under (rc1 `Resolver::subject`): a verified caller's
    /// subject scope, or the anonymous caller's HANDLE-bound one.
    fn caller(&self) -> Option<[u8; 32]> {
        match (self.subject, self.handle) {
            (Some(subject), _) => Some(crate::store::subject_scope(subject)),
            (None, Some(Ok(scope))) => Some(scope),
            (None, _) => None,
        }
    }

    fn take(&mut self, item: PlaneOut<'_>) {
        if self.error.is_some() {
            return;
        }
        let done = match item {
            PlaneOut::Respond { status } => self.flush_head().and_then(|()| {
                self.unit.status = status;
                let mut head = Reply::with_capacity(512);
                let status = U32Rec {
                    value: u32::from(status),
                    _r: 0,
                };
                head.put_pod(g::H_STATUS, &status).map_err(|_| full())?;
                if self.unit.request_id != 0 {
                    let mut rid = [0u8; 18];
                    let _ = std::io::Write::write_fmt(
                        &mut &mut rid[..],
                        format_args!("r_{:016x}", self.unit.request_id),
                    );
                    head.put_pair(g::PAIR, "x-request-id", &rid)
                        .map_err(|_| full())?;
                }
                if let Some((name, value)) = &self.stamp {
                    head.put_pair(g::PAIR, name, value).map_err(|_| full())?;
                }
                if let (Some(route_id), Some(member)) =
                    (self.route_headers, self.unit.member.as_deref())
                {
                    let mut pbuf = [0u8; 10];
                    let mut cur = &mut pbuf[..];
                    let _ = std::io::Write::write_fmt(&mut cur, format_args!("{route_id}"));
                    let plen = 10 - cur.len();
                    head.put_pair(g::PAIR, "x-busbar-route-policy", &pbuf[..plen])
                        .map_err(|_| full())?;
                    head.put_pair(g::PAIR, "x-busbar-route-target", member.as_bytes())
                        .map_err(|_| full())?;
                }
                self.head = Some(head);
                Ok(())
            }),
            // A field core stamps on the head replaces the plane's own.
            PlaneOut::Header(name, _)
                if self.trailers.is_none()
                    && ((self.unit.request_id != 0
                        && name.eq_ignore_ascii_case("x-request-id"))
                        || self
                            .stamp
                            .as_ref()
                            .is_some_and(|(stamped, _)| stamped.eq_ignore_ascii_case(name))) =>
            {
                Ok(())
            }
            PlaneOut::Header(name, value) => match self.trailers.as_mut().or(self.head.as_mut()) {
                Some(w) => w.put_pair(g::PAIR, name, value).map_err(|_| full()),
                None => Ok(()),
            },
            PlaneOut::Body(bytes) => {
                const MAX_OUTPUT_GATE_BYTES: usize = 16 * 1024 * 1024;
                self.unit.body_bytes += bytes.len() as u64;
                if let Some(gate_buf) = &mut self.output_gate_buf {
                    if gate_buf.len().saturating_add(bytes.len()) > MAX_OUTPUT_GATE_BYTES {
                        Err("output gate buffer exceeded limit".to_owned())
                    } else {
                        gate_buf.extend_from_slice(bytes);
                        Ok(())
                    }
                } else if self.head.is_some()
                    && self.pending_body.is_none()
                    && self.trailers.is_none()
                    && bytes.len() <= 64 * 1024
                {
                    self.pending_body = Some(bytes.to_vec());
                    Ok(())
                } else {
                    self.flush_pending()
                        .and_then(|()| self.emit(t::E_BODY, &[bytes]))
                }
            }
            PlaneOut::Msg { flags, bytes } => self.flush_pending().and_then(|()| {
                self.began = true;
                self.out.emit(
                    t::E_BODY,
                    flags & (t::MSG_TEXT | t::MSG_BINARY | t::MSG_FIN),
                    &[bytes],
                )
            }),
            PlaneOut::Trailers => self
                .flush_pending()
                .map(|()| self.trailers = Some(Reply::new())),
            PlaneOut::End => {
                if self.output_gate_buf.is_some() {
                    self.output_gate_ended = true;
                    Ok(())
                } else if self.defer_end {
                    self.ended = true;
                    Ok(())
                } else {
                    let sent = match (
                        self.head.take(),
                        self.pending_body.take(),
                        self.trailers.take(),
                    ) {
                        (Some(head), Some(body), None) => self.emit(
                            t::E_HEAD | t::E_BODY | t::E_END,
                            &[head.as_bytes(), &body, &[]],
                        ),
                        (Some(head), None, None) => {
                            self.emit(t::E_HEAD | t::E_END, &[head.as_bytes(), &[]])
                        }
                        (None, Some(body), None) => self.emit(t::E_BODY | t::E_END, &[&body, &[]]),
                        (None, None, Some(trailers)) => {
                            self.emit(t::E_TRAILERS | t::E_END, &[trailers.as_bytes(), &[]])
                        }
                        (None, None, None) => self.emit(t::E_END, &[&[]]),
                        (head, body, trailers) => {
                            self.head = head;
                            self.pending_body = body;
                            self.flush_pending().and_then(|()| match trailers {
                                Some(trailers) => {
                                    self.emit(t::E_TRAILERS | t::E_END, &[trailers.as_bytes(), &[]])
                                }
                                None => self.emit(t::E_END, &[&[]]),
                            })
                        }
                    };
                    sent.map(|()| self.ended = true)
                }
            }
            PlaneOut::Store {
                flags,
                ttl_s,
                key,
                value,
            } => {
                self.writes
                    .push(Write::Store(flags, ttl_s, key.to_vec(), value.to_vec()));
                Ok(())
            }
            PlaneOut::Delete { flags, key } => {
                self.writes.push(Write::Delete(flags, key.to_vec()));
                Ok(())
            }
            // HANDLE: the anonymous caller's scope; a second, different one leaves the session with none (rc1).
            PlaneOut::Handle(handle) => {
                if self.subject.is_none() {
                    let scope = crate::store::handle_scope(handle.as_bytes());
                    self.handle = match self.handle {
                        None => Some(Ok(scope)),
                        Some(Ok(held)) if held == scope => Some(Ok(held)),
                        _ => {
                            warn("an anonymous session stated a second handle: it keeps no caller scope");
                            Some(Err(()))
                        }
                    };
                }
                Ok(())
            }
            PlaneOut::Commit { check, ops } => {
                self.writes.push(Write::Commit(check, ops.rest().to_vec()));
                Ok(())
            }
            // The latest LEDGER row of a class stands.
            PlaneOut::Ledger {
                thing,
                total_micros,
            } => {
                self.unit.ledger(thing, total_micros);
                Ok(())
            }
            PlaneOut::RunUsage(ru) => {
                self.run_usage = Some(ru.run.to_owned());
                Ok(())
            }
            PlaneOut::LedgerUnread { reason } => {
                let res = if reason == busbar_plugin_sdk::records::ledger::LU_TRUNCATED {
                    "unread:truncated"
                } else {
                    "unread:unreadable"
                };
                self.unit.plane_audits.push((
                    p::AUDIT_DEGRADED,
                    "plane-usage-unread".to_owned(),
                    res.to_owned(),
                ));
                Ok(())
            }
            PlaneOut::Audit {
                verdict,
                action,
                resource,
            } => {
                self.unit
                    .plane_audits
                    .push((verdict, action.to_owned(), resource.to_owned()));
                Ok(())
            }
            PlaneOut::Emit { carrier, bytes } => {
                if let Some(emit) = self.line_emit {
                    let _ = emit(carrier, bytes);
                }
                Ok(())
            }
            _ => Ok(()),
        };
        if let Err(why) = done {
            self.error = Some(why);
        }
    }

    /// Emits a `STAGE_OUTPUT`-screened chunk (coalescing held `head` and optional `E_END`).
    fn emit_gated(&mut self, body: &[u8], is_final: bool) -> Result<(), String> {
        let head = self.head.take();
        let res = match (head, !body.is_empty(), is_final) {
            (Some(h), true, true) => {
                self.emit(t::E_HEAD | t::E_BODY | t::E_END, &[h.as_bytes(), body, &[]])
            }
            (Some(h), true, false) => self.emit(t::E_HEAD | t::E_BODY, &[h.as_bytes(), body]),
            (Some(h), false, true) => self.emit(t::E_HEAD | t::E_END, &[h.as_bytes(), &[]]),
            (Some(h), false, false) => self.emit(t::E_HEAD, &[h.as_bytes()]),
            (None, true, true) => self.emit(t::E_BODY | t::E_END, &[body, &[]]),
            (None, true, false) => self.emit(t::E_BODY, &[body]),
            (None, false, true) => self.emit(t::E_END, &[&[]]),
            (None, false, false) => Ok(()),
        };
        if is_final && res.is_ok() {
            self.ended = true;
        }
        res
    }

    /// Sends any buffered head and/or first body chunk (coalescing `E_HEAD | E_BODY` when both are present).
    fn flush_pending(&mut self) -> Result<(), String> {
        match (self.head.take(), self.pending_body.take()) {
            (Some(head), Some(body)) => self.emit(t::E_HEAD | t::E_BODY, &[head.as_bytes(), &body]),
            (Some(head), None) => self.emit(t::E_HEAD, &[head.as_bytes()]),
            (None, Some(body)) => self.emit(t::E_BODY, &[&body]),
            (None, None) => Ok(()),
        }
    }

    /// Sends the held head, if any.
    fn flush_head(&mut self) -> Result<(), String> {
        self.flush_pending()
    }

    fn emit(&mut self, pieces: u32, parts: &[&[u8]]) -> Result<(), String> {
        self.began = true;
        self.out.emit(pieces, 0, parts)
    }
}

fn full() -> String {
    "a client head does not fit".into()
}

/// The credential lines `member`'s minting binding issues for an attempt (none for a member that mints nothing);
/// `Err` with the refusal's code when it issues none, R_DENIED for a minting member with no binding (fail closed).
/// The credential lines a request-signing style signs `ex` with (none for any other member): the plugin is lent the
/// exchange's method, its full URL, its head's lines and the transport's defaults, and its body.
type SignedOut = (
    Vec<(Box<str>, SecureVec)>,
    Option<SecureVec>,
    Option<std::sync::Arc<busbar_host::mint::Minter>>,
);

async fn signed(serving: &Serving, member: &Member, ex: &UpEx) -> Result<SignedOut, u32> {
    let minter = serving
        .snapshot
        .members
        .iter()
        .position(|m| std::ptr::eq(m, member))
        .and_then(|at| serving.minters.get(at))
        .and_then(Option::as_ref)
        .filter(|minter| minter.per_request());
    let Some(minter) = minter else {
        return Ok((Vec::new(), None, None));
    };
    let path = ex.path.as_deref().unwrap_or("/");
    let joined = join_prefix(&member.prefix, path, ex.origin);
    let url = format!("{}://{}{joined}", member.scheme, member.authority);
    let method = ex.method.as_deref().unwrap_or("POST");
    let mut lines: Vec<(&str, &[u8])> = ex
        .headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_slice()))
        .collect();
    for (name, value) in serving.transport.defaults() {
        if !lines
            .iter()
            .any(|(held, _)| held.eq_ignore_ascii_case(name))
        {
            lines.push((name, value));
        }
    }
    let source = (
        serving.snapshot.term.as_str(),
        member.name.as_str(),
        member.upstream.as_str(),
    );
    let framed = ex.open_body && minter.framed();
    let (headers, seed) = minter
        .sign_for((method, &url), &lines, &ex.body, framed, source)
        .await?;
    Ok((headers, seed, framed.then(|| std::sync::Arc::clone(minter))))
}

async fn wait_lost(standing: &mut Option<crate::standing::Standing<'_>>) -> &'static str {
    match standing.as_mut() {
        Some(st) => st.lost().await,
        None => std::future::pending().await,
    }
}

async fn wait_line_stop(stop: &mut Option<tokio::sync::watch::Receiver<bool>>) {
    match stop.as_mut() {
        Some(rx) => {
            if *rx.borrow() {
                return;
            }
            while rx.changed().await.is_ok() {
                if *rx.borrow() {
                    return;
                }
            }
        }
        None => std::future::pending().await,
    }
}

async fn wait_wake(wake_at: Option<u64>) {
    match wake_at {
        Some(at) => {
            let mono = busbar_plugin_sdk::host_side::host_vt::vt::mono();
            tokio::time::sleep(std::time::Duration::from_nanos(at.saturating_sub(mono))).await;
        }
        None => std::future::pending().await,
    }
}

const fn msg_to_piece(flags: u32) -> u32 {
    let mut out = 0;
    if flags & t::MSG_TEXT != 0 {
        out |= p::P_TEXT;
    }
    if flags & t::MSG_BINARY != 0 {
        out |= p::P_BINARY;
    }
    if flags & t::MSG_FIN != 0 {
        out |= p::P_FIN;
    }
    out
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
    let arg = if is_ws {
        flags & (t::MSG_TEXT | t::MSG_BINARY | t::MSG_FIN)
    } else {
        0
    };
    up.send_body(arg, bytes).await
}

async fn drain_upstream(
    relay: &mut Relay<'_>,
    up: &mut Upstream,
    minter: Option<&busbar_host::mint::Minter>,
    chain: &mut Option<SecureVec>,
    is_msg: bool,
) -> bool {
    let mut failed = false;
    for (mf, mb) in relay.up_chunks.drain(..) {
        if send_up_chunk(up, minter, chain, is_msg, (mf.unwrap_or(0), &mb))
            .await
            .is_err()
        {
            failed = true;
            break;
        }
    }
    if failed {
        relay.up_end = false;
        relay.up_cut = false;
        up.cut().await;
        relay.ended = true;
        return true;
    }
    if relay.up_cut {
        relay.up_cut = false;
        relay.up_end = false;
        up.cut().await;
        return true;
    }
    if relay.up_end {
        relay.up_end = false;
        if let (Some(m), Some(ch)) = (minter, chain.as_mut()) {
            let Ok(fr) = m.frame(ch.as_slice(), &[], true).await else {
                up.cut().await;
                relay.ended = true;
                return true;
            };
            *ch = fr.chain_next;
            if up.send_body(0, &fr.out).await.is_err() {
                up.cut().await;
                relay.ended = true;
                return true;
            }
        }
        if up.end_stream().await.is_err() {
            up.cut().await;
            relay.ended = true;
            return true;
        }
    }
    false
}

async fn end_upgraded<R: Respond>(
    (plane, session, buf): (&Plane, &mut SessionHandle, &mut HostOut),
    (client, up): (&mut ToClient<'_, R>, &mut Upstream),
    (end_reason, close_reason): (u32, u32),
    unit_end: End,
) {
    let has_ending = plane
        .describe()
        .flatten()
        .any(|r| r.tag == p::tag::D_ENDING);
    if has_ending {
        let mut raw = [0u8; 16];
        raw[..4].copy_from_slice(&end_reason.to_le_bytes());
        if end_reason == p::END_DRAINING {
            raw[8..16].copy_from_slice(&5_000u64.to_le_bytes());
        }
        client.defer_end = true;
        if let Ok(ans) = Plane::piece(session, buf, p::FROM_CORE, p::P_ENDING, &raw) {
            let _ = walk(plane, Call::Piece(p::FROM_CORE), &ans, &mut |item| {
                client.take(item);
            });
        }
        let _ = client.flush_pending();
        let _ = client.out.flush().await;
    }
    client.unit.end = unit_end;
    client.out.close(close_reason);
    let _ = client.out.flush().await;
    up.close(close_reason).await;
}

enum CallerGrant {
    Lines(Vec<(Box<str>, SecureVec)>),
    Connect(Option<String>),
    Failed(u32),
}

async fn resolve_caller_grant(
    serving: &Serving,
    member: &Member,
    ex: &UpEx,
    subject: Option<&str>,
) -> CallerGrant {
    if ex.outbound == p::OUTBOUND_NONE {
        return CallerGrant::Lines(Vec::new());
    }
    let minter = serving
        .snapshot
        .members
        .iter()
        .position(|m| std::ptr::eq(m, member))
        .and_then(|at| serving.minters.get(at))
        .and_then(Option::as_ref)
        .filter(|m| m.caller());
    let Some(minter) = minter else {
        return CallerGrant::Lines(Vec::new());
    };
    let (plugin, inst) = (serving.plugin_name(), serving.instance_name());
    let conns = serving.connections.as_ref();
    let grant = match (conns, subject) {
        (Some(c), Some(sub)) => c.read_grant(plugin, inst, sub, &member.name).await,
        _ => None,
    };
    if let Some(grant) = grant {
        let joined = join_prefix(&member.prefix, ex.path.as_deref().unwrap_or("/"), ex.origin);
        let url = format!("{}://{}{joined}", member.scheme, member.authority);
        let method = ex.method.as_deref().unwrap_or("POST");
        match minter.present_grant((method, &url), &grant).await {
            Ok(ans) => {
                if let (Some(updated), Some(c), Some(sub)) = (ans.grant_update, conns, subject) {
                    let _ = c.put_grant(plugin, inst, sub, &member.name, &updated).await;
                }
                return CallerGrant::Lines(ans.headers);
            }
            Err(code) if code == refused::R_CONNECT_REQUIRED => {
                if let (Some(c), Some(sub)) = (conns, subject) {
                    let _ = c.delete_grant(plugin, inst, sub, &member.name).await;
                }
            }
            Err(code) => return CallerGrant::Failed(code),
        }
    }
    let url = match (conns, subject) {
        (Some(c), Some(sub)) => c.mint_connect_url(plugin, inst, sub, &member.name).await,
        _ => None,
    };
    CallerGrant::Connect(url)
}

async fn minted(serving: &Serving, member: &Member) -> Result<Vec<(Box<str>, SecureVec)>, u32> {
    if member.mints.is_none() {
        return Ok(Vec::new());
    }
    let at = serving
        .snapshot
        .members
        .iter()
        .position(|m| std::ptr::eq(m, member));
    let minter = at
        .and_then(|at| serving.minters.get(at))
        .and_then(Option::as_ref);
    let Some(minter) = minter else {
        return Err(refused::R_DENIED);
    };
    let url = format!("{}://{}{}", member.scheme, member.authority, member.prefix);
    let target = ("POST", url.as_str());
    let (plane, upstream) = (serving.snapshot.term.as_str(), member.upstream.as_str());
    minter.lines(target, plane, &member.name, upstream).await
}

/// The answer is cut, as revoked, because the key it was admitted on no longer stands: the engine says so, the
/// connection ends, and nothing is retried. A unit whose answer had begun settles as a cut answer; one cut before its
/// head is a refusal, never core's 502.
fn revoked<R: Respond>(
    standing: &crate::standing::Standing<'_>,
    why: &'static str,
    client: &mut ToClient<'_, R>,
    status: u32,
) -> Tried {
    standing.say(why);
    client.unit.end = if client.began {
        End::Failed
    } else {
        End::Refused("revoked")
    };
    client.out.cut();
    Tried::Served { status }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn a_head_states_a_field_whatever_its_case() {
        let given = head(&[("Accept", "*/*")]);
        assert!(has_field(given.as_bytes(), "accept"));
        assert!(!has_field(given.as_bytes(), "authorization"));
    }
}
