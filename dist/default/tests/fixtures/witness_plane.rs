// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE WITNESS PLANE (GENERIC-MEMBERS section 5): a non-LLM fixture plane that states its own words for core's
//! member sets and names none of the llm plane's. It is the behavioural proof that one plane's declaration is all
//! core needs to give it weighted order, failover, the breaker, affinity, exhaustion, capacity, group limits,
//! grants, hook targets, metric labels and diagnostics: no core line names `fleet`, `truck`, `convoy` or `axles`.
//!
//! - Root term `fleet`: the operator's block is `fleet:`, and the instance name is the same word (its alias, the
//!   image's one former name). Members (one registration each) sit at `/trucks/*`, member
//!   sets at `/convoys/*`. The scope kind a group limit names is `convoy`; a caller is granted convoys under
//!   `allowed_fleet` (the route's walk kind is the root term).
//! - Its words on core's surfaces (`D_METRIC_LABEL`): `member_set_label=convoy`, `member_label=truck`, and the noun
//!   slots `noun.member_set=convoy`, `noun.member_sets=convoys`, `noun.member=truck`, `noun.members=trucks`.
//! - The capacity a request may need (`D_WANT_KEY`): `axles`. The one member key it owns (its member schema,
//!   `D_PROVIDER_SCHEMA`): `cargo`.
//! - One route, `POST /fleet`: caller HOLDER, money UNIT, scope WALK of kind `fleet`. The convoy is named by the
//!   `x-witness-convoy` header (W_MEMBER, a walk); `x-witness-truck` pins one truck (W_UPSTREAM);
//!   `x-witness-sticky` is the sticky-routing key (W_STICKY, at most 256 bytes), stated whenever the request
//!   carries one, as the llm plane states one from a request body: core never reads an affinity header itself.
//! - Each attempt is `POST /deliver` on the truck. The truck's status is the verdict: 200 serves (the client gets
//!   200 and the serving truck's name as the body), 503 is ATT_RETRY, 500 is ATT_HARD, any other status is handed
//!   to the client as it came. A reply carrying `x-witness-axles: <n>` is ATT_RETRY with the raised need
//!   `W_NEEDS axles=<n>`, whatever its status. A request carrying `x-witness-axles: <n>` states that need with
//!   its FORWARD (W_NEEDS), so the capacity walk is made before anything is sent.
//! - It states FB_TRIP_ONLY, so a failure below the trip threshold never benches a truck and the breaker alone
//!   decides when one is skipped.
//!
//! Never a row of dist/default; built from this tree by `busbar-ci-checks test-libs` (BUSBAR_TEST_WITNESS_PLANE_CDYLIB).

#![forbid(unsafe_code)]

use busbar_plugin_sdk::codes::route::METHOD_POST;
use busbar_plugin_sdk::fail::{refused::R_INVALID, Fail};
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::need::ChainBytes;
use busbar_plugin_sdk::plane::{self as p, tag as t, PlaneReq, Target};
use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
use busbar_plugin_sdk::records::{tag as head, Out, Records, Reply, U32Rec, Writer};
use busbar_plugin_sdk::types::Bytes;
use busbar_plugin_sdk::vocab::route1::{self, Has};
use busbar_plugin_sdk::Plane;

/// The root config key this plane owns.
pub const ROOT_TERM: &str = "fleet";
/// Where its members (registrations) sit.
const MEMBER_PATH: &str = "/trucks/*";
/// Where its member sets sit.
const SET_PATH: &str = "/convoys/*";
/// The scope kind a group limit names.
const SCOPE_KIND: &str = "convoy";
/// The capacity a request may need.
const WANT_KEY: &str = "axles";
/// The member schema: the one member key this plane owns.
const MEMBER_SCHEMA: &str =
    r#"{"type":"object","properties":{"cargo":{"type":"string"}},"additionalProperties":false}"#;
/// Its words on core's series and surfaces, `(slot, word)`.
pub const WORDS: &[(&str, &str)] = &[
    ("member_set_label", "convoy"),
    ("member_label", "truck"),
    ("noun.member_set", "convoy"),
    ("noun.member_sets", "convoys"),
    ("noun.member", "truck"),
    ("noun.members", "trucks"),
];
/// The one route's id and path.
pub const ROUTE: u32 = 1;
pub const PATH: &str = "/fleet";
/// The request header naming the convoy (the walk).
pub const CONVOY_HEADER: &str = "x-witness-convoy";
/// The request header pinning one truck.
const TRUCK_HEADER: &str = "x-witness-truck";
/// The request header carrying the sticky-routing key (W_STICKY).
pub const STICKY_HEADER: &str = "x-witness-sticky";
/// The longest sticky-routing key core takes (W_STICKY).
const STICKY_MAX: usize = 256;
/// The truck reply header that raises the need for later trucks.
pub const AXLES_HEADER: &str = "x-witness-axles";
/// The exchange each attempt opens on a truck.
pub const DELIVER: &str = "/deliver";

/// The witness plane.
pub struct WitnessPlane;

/// One request: the truck of the current attempt and the status it answered when it served.
#[derive(Default)]
pub struct Haul {
    truck: String,
    served: Option<u32>,
    answered: bool,
}

impl Open for WitnessPlane {
    async fn open(_: &'static Host, _: ChainBytes) -> Result<Self, Fail> {
        Ok(Self)
    }

    fn check(_: &Host, _: &[u8], _: &mut Endpoints<'_>) -> Result<(), Fail> {
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        use busbar_plugin_sdk::plane::DescribeExt as _;
        d.schema(r#"{"type":"object"}"#)
            .facts(p::FB_TRIP_ONLY)
            .item_text(t::D_ROOT_TERM, ROOT_TERM)
            .upstream_path(MEMBER_PATH)
            .item_text(t::D_GROUP_PATH, SET_PATH)
            .item_text(t::D_CHECKED_KIND, SCOPE_KIND)
            .item_text(t::D_WANT_KEY, WANT_KEY)
            .item_text(t::D_PROVIDER_SCHEMA, MEMBER_SCHEMA);
        for (slot, word) in WORDS {
            d.item_nested(t::D_METRIC_LABEL, |n| {
                n.put_text(t::ML_SLOT, slot)?;
                n.put_text(t::ML_WORD, word)
            });
        }
        let mut route = Reply::new();
        route1::write_route(
            &mut route,
            &p::RouteRec {
                route: ROUTE,
                methods: METHOD_POST,
                flags: 0,
                auth: 0,
            },
            PATH,
            &p::RouteAdmissionRec {
                route: ROUTE,
                scope: p::SCOPE_WALK,
                money: p::MONEY_UNIT,
                callers: p::CALLERS_SHARED,
            },
            ROOT_TERM,
            p::CALLER_HOLDER,
            Has {
                upstream: true,
                ..Has::default()
            },
        )
        .expect("the fixture declares one walked route");
        for rec in Records::new(route.as_bytes()) {
            let rec = rec.expect("encoded route record");
            d.item(rec.tag, rec.body);
        }
    }
}

/// The client's answer: RESPOND `status`, the body, END.
fn respond(out: &mut Out<'_>, status: u32, body: &[u8]) -> Result<(), Fail> {
    out.put_pod(t::RESPOND, &p::Respond { status, flags: 0 })?;
    out.put_pair(head::PAIR, "content-type", b"text/plain")?;
    if !body.is_empty() {
        out.put(t::BODY, body)?;
    }
    out.put(t::END, b"")?;
    Ok(())
}

/// The status of core's REFUSAL record, if `bytes` starts with one.
fn refusal_status(bytes: &[u8]) -> Option<u32> {
    let rec = Records::new(bytes).next()?.ok()?;
    if rec.tag != t::REFUSAL {
        return None;
    }
    rec.pod_tail::<p::RefusalRec>()
        .ok()
        .map(|(refusal, _)| refusal.status)
}

/// One request header's value, by name.
fn header<'a>(req: &PlaneReq<'a>, name: &str) -> Option<&'a str> {
    req.headers
        .get()
        .iter()
        .find(|pair| pair.name.get().eq_ignore_ascii_case(name))
        .and_then(|pair| std::str::from_utf8(pair.value.get()).ok())
        .filter(|value| !value.is_empty())
}

/// What a truck's reply head says: its status, and the need its marker raises.
fn read_head(bytes: &[u8]) -> Result<(u32, Option<u64>), Fail> {
    let mut status = None;
    let mut axles = None;
    for rec in Records::new(bytes) {
        let rec = rec.map_err(|_| Fail::refused(R_INVALID))?;
        if rec.tag == head::H_STATUS {
            status = rec.pod::<U32Rec>().ok().map(|s| s.value);
        } else if rec.tag == head::PAIR {
            if let Ok((name, value)) = rec.pair() {
                if name.eq_ignore_ascii_case(AXLES_HEADER) {
                    axles = std::str::from_utf8(value)
                        .ok()
                        .and_then(|v| v.trim().parse::<u64>().ok());
                }
            }
        }
    }
    let status = status.ok_or_else(|| Fail::refused(R_INVALID))?;
    Ok((status, axles))
}

fn attempt(out: &mut Out<'_>, verdict: u32, class: u32) -> Result<(), Fail> {
    out.put_pod(
        t::ATTEMPT,
        &p::AttemptRec {
            verdict,
            class,
            retry_after_s: 0,
        },
    )?;
    Ok(())
}

impl Plane for WitnessPlane {
    type Session = Haul;

    fn request(
        &self,
        _: &Host,
        req: &PlaneReq<'_>,
        _: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<Haul, Fail> {
        if req.route != ROUTE {
            return Err(Fail::refused_because(R_INVALID, "no such route"));
        }
        let convoy = header(req, CONVOY_HEADER)
            .ok_or_else(|| Fail::refused_because(R_INVALID, "the request names no convoy"))?;
        out.put_pod(t::FORWARD, &p::Forward { flags: 0, _r: 0 })?;
        out.put_fact_text(p::W_MEMBER, convoy)?;
        if let Some(truck) = header(req, TRUCK_HEADER) {
            out.put_fact_text(p::W_UPSTREAM, truck)?;
        }
        if let Some(key) = header(req, STICKY_HEADER).filter(|key| key.len() <= STICKY_MAX) {
            out.put_fact_text(p::W_STICKY, key)?;
        }
        if let Some(axles) = header(req, AXLES_HEADER).and_then(|v| v.trim().parse::<u64>().ok()) {
            out.put_fact_text(p::W_NEEDS, &format!("{WANT_KEY}={axles}"))?;
        }
        Ok(Haul::default())
    }

    fn upstream(
        &self,
        _: &Host,
        haul: &mut Haul,
        target: &Target<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        target.upstream.get().clone_into(&mut haul.truck);
        haul.served = None;
        out.put_pod(
            t::UP_CARRIER,
            &p::UpCarrier {
                carrier: p::CARRIER_DEFAULT,
                outbound: p::OUTBOUND_NONE,
            },
        )?;
        out.put_text(head::H_METHOD, "POST")?;
        out.put_text(head::H_PATH, DELIVER)?;
        out.put_pair(head::PAIR, "content-type", b"application/json")?;
        out.put(t::UP_BODY, b"{}")?;
        Ok(())
    }

    fn piece(
        &self,
        _: &Host,
        haul: &mut Haul,
        from: u32,
        exchange: u32,
        flags: u32,
        bytes: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if exchange != 0 || haul.answered {
            return Ok(());
        }
        match from {
            p::FROM_UPSTREAM => {
                if flags & p::P_HEAD != 0 {
                    let (status, axles) = read_head(bytes.get())?;
                    if let Some(axles) = axles {
                        attempt(out, p::ATT_RETRY, p::FC_RETRY_ELSEWHERE)?;
                        out.put_fact_text(p::W_NEEDS, &format!("{WANT_KEY}={axles}"))?;
                        return Ok(());
                    }
                    match status {
                        503 => return attempt(out, p::ATT_RETRY, p::FC_SERVER),
                        500 => return attempt(out, p::ATT_HARD, p::FC_SERVER),
                        other => haul.served = Some(other),
                    }
                }
                if flags & p::P_END != 0 {
                    if let Some(status) = haul.served {
                        haul.answered = true;
                        respond(out, status, haul.truck.as_bytes())?;
                    }
                }
                Ok(())
            }
            p::FROM_CORE => {
                if let Some(status) = refusal_status(bytes.get()) {
                    haul.answered = true;
                    respond(out, status, b"")?;
                } else if flags & p::P_EXHAUSTED != 0 {
                    haul.answered = true;
                    respond(out, 503, b"")?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn end(&self, _: &Host, _: Haul, _: &mut Out<'_>) -> Result<(), Fail> {
        Ok(())
    }
}

busbar_plugin_sdk::plugin!(Plane, WitnessPlane, former_names: "fleet", name: "witness-plane");
busbar_plugin_sdk::export!(PLUGIN);
