// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! K9 (PLANE-DRIVER.md "BOOT (K9)"): the pool a plane seat walks is composed from the instance's configured upstreams
//! ([`SeatMemberSet::of`]), and a FORWARD on a seat composed that way reaches the configured upstream through the real
//! walk ([`PortEgress`] over [`Egress`]), the harness's fake connection table standing in for the connector.

use std::collections::BTreeMap;

use busbar_contract::json::{json, JsonContainerTrait, Value};
use busbar_plugin_sdk::host_side::caller::Accept;

use super::*;
use crate::plane_driver::port_egress::{
    upstream_targets, EgressWalk, PortEgress, ProbeTarget, SeatMemberSet, SessionFacts,
};
use crate::plane_driver::port_session::UpExchange;
use crate::plane_driver::port_upstream::{Members, UpChunks, UpSend, Wants};
use crate::plane_driver::request_admission::RequestMemberSetReceipt;
use crate::upstreams::{ConfiguredUpstreams, Upstreams};

const PIN_HEX: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const OTHER_PIN_HEX: &str = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";

fn upstreams(section: Value) -> Arc<ConfiguredUpstreams> {
    let section = section.as_object().expect("an upstreams map").clone();
    Arc::new(
        ConfiguredUpstreams::from_config(
            &section,
            &BTreeMap::new(),
            &crate::plugin_config::upstream_anchor,
        )
        .expect("the upstreams type"),
    )
}

fn three() -> Arc<ConfiguredUpstreams> {
    upstreams(json!({
        "beta": {"url": "https://beta.test"},
        "alpha": {"url": "https://alpha.test/base"},
        "files": {"command": {"argv": ["/opt/tool/files"]}},
    }))
}

#[test]
fn a_seat_walks_one_member_per_network_upstream_in_name_order_under_its_lane() {
    let pool = SeatMemberSet::of("tools", &three()).expect("the seat composes");
    assert_eq!(pool.member_set, "tools");
    let names: Vec<&str> = pool.members.iter().map(|m| &*m.upstream).collect();
    assert_eq!(
        names,
        ["alpha", "beta"],
        "a command upstream is never walked"
    );
    let walked = pool.member_sets.get("tools").expect("the instance's pool");
    let lanes: Vec<&str> = walked.members().iter().map(|m| m.name.as_str()).collect();
    assert_eq!(lanes, ["tools\u{1f}alpha", "tools\u{1f}beta"]);
    for (index, member) in pool.members.iter().enumerate() {
        assert_eq!(member.destination, DestinationId::new(index as u64));
        assert_eq!(member.need, NeedId(index as u32));
        let route = pool.routes.get(&member.destination).expect("a route");
        assert_eq!(route.need, member.need);
        assert_eq!(route.provider, &*member.upstream);
        assert_eq!(route.base_url, &*member.url);
        assert!(route.auth.is_none());
        assert!(!route.anchors.secures());
    }
    assert_eq!(
        pool.probe_members(),
        [
            ProbeTarget {
                destination: DestinationId::new(0),
                member_set: "tools".into(),
                qualified_member: "tools\u{1f}alpha".into()
            },
            ProbeTarget {
                destination: DestinationId::new(1),
                member_set: "tools".into(),
                qualified_member: "tools\u{1f}beta".into()
            },
        ]
    );
}

#[test]
fn an_upstream_pin_is_held_and_a_check_this_path_cannot_hold_refuses_the_seat() {
    let pinned = SeatMemberSet::of(
        "agents",
        &upstreams(json!({"agent": {"url": "https://agent.test", "tls": {"pin_spki": [PIN_HEX]}}})),
    )
    .expect("one pin composes");
    let route = pinned.routes.values().next().expect("the member's route");
    assert!(route
        .anchors
        .key_pin
        .as_deref()
        .is_some_and(|pin| pin.starts_with("sha256/")));

    let refused = SeatMemberSet::of(
        "agents",
        &upstreams(json!({"agent": {
            "url": "https://agent.test",
            "tls": {"pin_spki": [PIN_HEX, OTHER_PIN_HEX]},
        }})),
    )
    .err()
    .expect("two pins refuse the seat");
    assert!(
        refused.contains("upstreams.agent.tls.pin_spki"),
        "{refused}"
    );
}

#[test]
fn a_seat_reads_only_its_own_upstreams_as_targets() {
    let table: Arc<dyn Upstreams> = three();
    let targets = upstream_targets("tools", table);
    assert!(targets("tools", "tools\u{1f}alpha").is_some());
    assert!(targets("tools", "tools\u{1f}files").is_some());
    assert!(targets("tools", "tools\u{1f}ghost").is_none());
    assert!(targets("other", "tools\u{1f}alpha").is_none());
    assert!(targets("tools", "other\u{1f}alpha").is_none());
    assert!(targets("tools", "alpha").is_none());
    assert_eq!(
        targets("tools", "tools\u{1f}alpha")
            .unwrap()
            .registered_upstream
            .as_deref(),
        Some("alpha")
    );
}

#[test]
fn a_forward_on_a_seat_composed_from_its_upstreams_reaches_the_upstream() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("a runtime");
    let pool = SeatMemberSet::of("tools", &three()).expect("the seat composes");
    let conns = Arc::new(TestConns::new());
    let breaker = Arc::new(TestBreaker::new());
    let egress = Egress {
        caller: InstanceId(1 << 40),
        conns: conns.egress_conns(),
        breaker: crate::plane_driver::fixed_breaker(breaker.clone()),
        capacity: Arc::new(busbar_kernel_egress::ports::MemberPermits::default()),
        clock: TestClock::at(rt.handle().clone(), 1_000).host,
        journal: Arc::new(TestJournal::new()),
        telemetry: Arc::new(crate::plane_driver::walk_telemetry::WalkTelemetry::default()),
        member_sets: pool.member_sets.clone(),
        routes: pool.routes.clone(),
        stream_ceiling_secs: STREAM_CEILING_SECS,
        stated_ceiling_secs: 0,
        error_body_max: DEFAULT_ERROR_BODY_MAX,
        request_body_max: crate::config::limits::default_request_body_max_bytes(),
        caller_fields: None,
        described: Default::default(),
    };
    let walk = PortEgress::new(
        Arc::new(egress),
        Arc::new(crate::teller::Kernel::new()),
        pool.member_set.clone(),
        Accept::default(),
        upstream_targets("tools", three()),
        crate::plane_driver::verify_step::SeatVerify::new(None, "tools"),
    );
    let exchange = UpExchange {
        method: Some("POST".into()),
        path: Some("/v1/call".into()),
        body: b"{}".to_vec(),
        ..UpExchange::default()
    };
    // The walk `PortEgress::walk` runs, built from the same far end and targets, driven on this runtime.
    let facts = SessionFacts {
        pending: None,
        unit: busbar_contract::UnitKey::new(9),
        deadline: None,
        log: None,
        subject: None,
    };
    let token = walk.token();
    let make = |wants: &Wants, receipt: Option<&RequestMemberSetReceipt>| {
        walk.far_end(&facts, None, wants, receipt)
    };
    let verify = crate::plane_driver::verify_step::SeatVerify::new(None, "tools");
    let walked = EgressWalk::new(&make, &token, walk.targets(), &verify);
    let (picked, status) = rt.block_on(async {
        let (mut members, mut send) = (walked.members(), walked.sender());
        let wants = Wants {
            upstream: Some("alpha".into()),
            ..Wants::default()
        };
        let member = members
            .next(&wants)
            .await
            .expect("the pinned upstream is picked");
        let status = {
            let mut open = send
                .open(&member, exchange.clone())
                .await
                .expect("the upstream answers");
            while let Ok(Some(_)) = open.rest.next().await {}
            open.status
        };
        members.served(&member);
        (Some(member.upstream.to_string()), Some(status))
    });
    assert_eq!(picked.as_deref(), Some("alpha"));
    assert_eq!(status, Some(200));
    assert_eq!(
        conns.dialled(),
        ["alpha"],
        "the dial reached the configured URL"
    );
}

/// SECURITY, LEDGER S-R11: a host-bound child's walk ([`PortUpstream::bound_walk`]'s far end) reaches
/// only its bound member of the seat's pool: the pool's other member is never picked, and the plane's
/// own W_UPSTREAM naming another member narrows it to nothing rather than widening it. The walk
/// reaches exactly its pool's members ([`PortUpstream::reaches_member`]).
#[test]
fn a_bound_walk_reaches_only_its_member_and_no_plane_want_widens_it() {
    use crate::plane_driver::port_egress::PortUpstream;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("a runtime");
    let pool = SeatMemberSet::of("tools", &three()).expect("the seat composes");
    let egress = Egress {
        caller: InstanceId(1 << 40),
        conns: Arc::new(TestConns::new()).egress_conns(),
        breaker: crate::plane_driver::fixed_breaker(Arc::new(TestBreaker::new())),
        capacity: Arc::new(busbar_kernel_egress::ports::MemberPermits::default()),
        clock: TestClock::at(rt.handle().clone(), 1_000).host,
        journal: Arc::new(TestJournal::new()),
        telemetry: Arc::new(crate::plane_driver::walk_telemetry::WalkTelemetry::default()),
        member_sets: pool.member_sets.clone(),
        routes: pool.routes.clone(),
        stream_ceiling_secs: STREAM_CEILING_SECS,
        stated_ceiling_secs: 0,
        error_body_max: DEFAULT_ERROR_BODY_MAX,
        request_body_max: crate::config::limits::default_request_body_max_bytes(),
        caller_fields: None,
        described: Default::default(),
    };
    let walk = PortEgress::new(
        Arc::new(egress),
        Arc::new(crate::teller::Kernel::new()),
        pool.member_set.clone(),
        Accept::default(),
        upstream_targets("tools", three()),
        crate::plane_driver::verify_step::SeatVerify::new(None, "tools"),
    );
    assert!(walk.reaches_member("alpha") && walk.reaches_member("beta"));
    assert!(
        !walk.reaches_member("files") && !walk.reaches_member("ghost") && !walk.reaches_member(""),
        "a command upstream, an unknown name and no name are no member of the walk"
    );
    let facts = SessionFacts {
        pending: None,
        unit: busbar_contract::UnitKey::new(9),
        deadline: None,
        log: None,
        subject: None,
    };
    // Every member the bound walk picks under `wants`, until it has none left.
    let picks = |wants: Wants| -> Vec<String> {
        let token = walk.token();
        let make = |wants: &Wants, receipt: Option<&RequestMemberSetReceipt>| {
            walk.far_end_bound(&facts, None, Some("alpha"), wants, receipt)
        };
        let verify = crate::plane_driver::verify_step::SeatVerify::new(None, "tools");
        let walked = EgressWalk::new(&make, &token, walk.targets(), &verify);
        rt.block_on(async {
            let mut members = walked.members();
            let mut picked = Vec::new();
            while let Some(member) = members.next(&wants).await {
                picked.push(member.upstream.to_string());
                members.declined(&member);
            }
            picked
        })
    };
    assert_eq!(
        picks(Wants::default()),
        ["alpha"],
        "the bound walk picks its member alone"
    );
    assert!(
        picks(Wants {
            upstream: Some("beta".into()),
            ..Wants::default()
        })
        .is_empty(),
        "a plane naming another member reaches nothing"
    );
}

/// BYOK, the walks with no pending admission (designer 2A-sec-B 16:32 RC8: `port_egress.rs:441/454` not traced): a
/// session served with no pending admission (a nested child's unit, a port-mount request with no governed key) builds
/// its far end with no receipt, so it walks the seat's OWN member set (`PortEgress::far_end_bound`: no receipt, no
/// walk key), never a catalog set. On a seat whose catalog holds a Caller-source set it therefore captures nothing of
/// the head, the caller's own key on the declared carrier included: zero captures by the rule 9 work counter, at the
/// walk's first pick (`Shared::far`) and at a hook's look (`Shared::inspected`) alike, and the walk is still served.
/// by1 (designer 2A-sec 21:33 / 21:40, replacing this test's old control that such a walk captured once at each):
/// the same receipt-less walk, were its own set a Caller route, still captures nothing; the control is one direct
/// capture of the head counting once. Assembly never keys a Caller route by the seat's own set (`busbar` root `plane_seats::caller_fields_of`:
/// the routes are the catalog's framed walk keys; pinned by `the_seat_s_own_member_set_is_never_a_caller_route`).
#[test]
fn a_walk_with_no_pending_admission_captures_no_caller_key() {
    use crate::auth_bindings::caller_source::{
        caller_work, choose_carrier, UpstreamCredentialSource,
    };
    use crate::plane_driver::port::{HttpHead, HttpIn};
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("a runtime");
    let pool = SeatMemberSet::of("tools", &three()).expect("the seat composes");
    let caller = UpstreamCredentialSource::Caller(
        choose_carrier(
            &[busbar_ports::auth::DeclaredCarrier {
                place: busbar_ports::auth::CarrierPlace::Header,
                field: "x-api-key".into(),
                scheme: None,
                proof: false,
            }],
            &[],
        )
        .expect("a header carrier no chain position reads"),
    );
    // The seat's walk, its egress holding a Caller route for `caller_set`.
    let seat_with = |caller_set: &str| {
        let egress = Egress {
            caller: InstanceId(1 << 40),
            conns: Arc::new(TestConns::new()).egress_conns(),
            breaker: crate::plane_driver::fixed_breaker(Arc::new(TestBreaker::new())),
            capacity: Arc::new(busbar_kernel_egress::ports::MemberPermits::default()),
            clock: TestClock::at(rt.handle().clone(), 1_000).host,
            journal: Arc::new(TestJournal::new()),
            telemetry: Arc::new(crate::plane_driver::walk_telemetry::WalkTelemetry::default()),
            member_sets: pool.member_sets.clone(),
            routes: pool.routes.clone(),
            stream_ceiling_secs: STREAM_CEILING_SECS,
            stated_ceiling_secs: 0,
            error_body_max: DEFAULT_ERROR_BODY_MAX,
            request_body_max: crate::config::limits::default_request_body_max_bytes(),
            caller_fields: crate::plane_driver::CallerRoutes::of([(caller_set, &caller)]),
            described: Default::default(),
        };
        PortEgress::new(
            Arc::new(egress),
            Arc::new(crate::teller::Kernel::new()),
            pool.member_set.clone(),
            Accept::default(),
            upstream_targets("tools", three()),
            crate::plane_driver::verify_step::SeatVerify::new(None, "tools"),
        )
    };
    // The request's head: the caller's own provider key on the declared carrier.
    let head = HttpIn::new(
        HttpHead::Text {
            method: "POST".into(),
            path: "/v1/call".into(),
            query: String::new(),
            headers: vec![("x-api-key".into(), b"sk-caller-own-key".to_vec())],
        },
        bytes::Bytes::new(),
        9,
    );
    // No pending admission: the session `PortEgress::walk` runs for a unit admitted elsewhere, or none.
    let facts = SessionFacts {
        pending: None,
        unit: busbar_contract::UnitKey::new(9),
        deadline: None,
        log: None,
        subject: None,
    };
    let wants = Wants {
        upstream: Some("alpha".into()),
        ..Wants::default()
    };
    // The captures of one fresh walk's first pick, whether it picked, and of another fresh walk's hook look.
    let captures = |walk: &PortEgress| -> (u64, bool, u64) {
        let make = |wants: &Wants, receipt: Option<&RequestMemberSetReceipt>| {
            walk.far_end(&facts, Some(&head), wants, receipt)
        };
        let verify = crate::plane_driver::verify_step::SeatVerify::new(None, "tools");
        let token = walk.token();
        let before = caller_work();
        let walked = EgressWalk::new(&make, &token, walk.targets(), &verify);
        let picked = rt.block_on(async {
            let mut members = walked.members();
            members.next(&wants).await.is_some()
        });
        let at_pick = caller_work() - before;
        let token = walk.token();
        let before = caller_work();
        let looked = EgressWalk::new(&make, &token, walk.targets(), &verify);
        let mut members = looked.members();
        let _ = members.hook_scope(&wants);
        (at_pick, picked, caller_work() - before)
    };
    let (at_pick, picked, at_look) = captures(&seat_with("byok"));
    assert!(
        picked,
        "the walk with no pending admission is served: it picks its member"
    );
    assert_eq!(
        (at_pick, at_look),
        (0, 0),
        "a walk with no pending admission walks the seat's own set: nothing of the head, the caller's key \
         included, is captured, at its pick or at a hook's look"
    );
    // by1 (designer 2A-sec 21:33 / 21:40): a capture needs a caller-credential grant judged for the set and carried
    // by the walk (its receipt). A receipt-less walk handed a set that HAS caller fields captures zero.
    let (at_pick, picked, at_look) = captures(&seat_with(pool.member_set.as_str()));
    assert!(picked, "the receipt-less walk of a Caller-keyed set picks");
    assert_eq!(
        (at_pick, at_look),
        (0, 0),
        "by1: a receipt-less walk handed a set that has caller fields captures nothing of the head, at its pick \
         or at a hook's look"
    );
    // Control, the counter seeing what it measures: capturing that head under the set's caller fields counts once.
    let before = caller_work();
    let _held = head.caller_head(
        &[Box::<str>::from("x-api-key")],
        crate::auth_bindings::caller_source::CallerUnit {
            unit: 9,
            principal: crate::auth::native_chain::ANONYMOUS.into(),
            set: pool.member_set.as_str().into(),
        },
    );
    assert_eq!(
        caller_work() - before,
        1,
        "control: one capture of the head counts once"
    );
}

/// The base URL a member's message-transport request dials: the need `message_ride` names, as `ride` reads it.
fn transport_base(route: &MemberRoute) -> Option<(NeedId, String)> {
    let named = route.message_ride()?;
    let ride = route.ride(named)?;
    Some((ride.need, ride.base_url.to_owned()))
}

#[test]
fn a_need_over_an_upgrade_framer_spells_the_base_url_in_its_scheme() {
    let pool = SeatMemberSet::of(
        "voice",
        &upstreams(json!({
            "secure": {"url": "https://secure.test/v1"},
            "plain": {"url": "http://plain.test:9/v1"},
            "socket": {"url": "wss://socket.test/live"},
        })),
    )
    .expect("the seat composes");
    let route = |name: &str| {
        let member = pool
            .members
            .iter()
            .find(|m| &*m.upstream == name)
            .expect("the member");
        pool.routes.get(&member.destination).expect("its route")
    };
    let secure = route("secure");
    let (need, base) =
        transport_base(secure).expect("an https member has a message-transport ride");
    assert_ne!(
        need, secure.need,
        "the message-transport spelling rides its own need"
    );
    assert_eq!(base, "wss://secure.test/v1", "https is spelled wss");
    assert_eq!(
        secure.ride(0).map(|r| (r.need, r.base_url)),
        Some((secure.need, "https://secure.test/v1")),
        "an HTTP request still dials the base URL as the operator wrote it"
    );
    let plain = route("plain");
    assert_eq!(
        transport_base(plain).map(|(_, base)| base).as_deref(),
        Some("ws://plain.test:9/v1"),
        "http is spelled ws"
    );
    let socket = route("socket");
    assert_eq!(
        socket.message_ride(),
        Some(0),
        "a base URL already in a message-transport scheme is the member's own ride"
    );
    assert!(
        socket.rides.is_empty() && socket.spelled.is_empty(),
        "and it rides no second need"
    );
}

#[test]
fn a_registration_member_rides_every_member_target_need() {
    let pool = SeatMemberSet::of("tools", &three()).expect("the seat composes");
    let mut needs = std::collections::BTreeSet::new();
    for member in &pool.members {
        let route = pool.routes.get(&member.destination).expect("a route");
        assert!(
            needs.insert(route.need),
            "{}: its own need is its own",
            member.upstream
        );
        assert_eq!(
            route.rides.len(),
            1,
            "{}: an http(s) registration rides one more need, its message-transport spelling",
            member.upstream
        );
        let (ride, keep) = route.rides.first_key_value().expect("the one ride");
        assert!(
            needs.insert(*ride),
            "{}: no two needs of a seat are the same, own or ridden",
            member.upstream
        );
        assert_eq!(
            keep, &route.keep,
            "the ride keeps the member's response-head rule"
        );
        let named = ride.0 + 1;
        assert_eq!(route.ride(named).map(|r| r.need), Some(*ride));
        assert_eq!(transport_base(route).map(|(need, _)| need), Some(*ride));
        let base = route.ride(named).expect("the ride").base_url;
        assert_eq!(
            base.split_once("://").map(|(_, rest)| rest),
            member.url.split_once("://").map(|(_, rest)| rest),
            "{}: the ride dials the member's own authority and path",
            member.upstream
        );
    }
    let unbound = needs.iter().map(|n| n.0).max().expect("needs") + 2;
    for route in pool.routes.values() {
        assert!(
            route.ride(unbound).is_none(),
            "a need no member binds is no ride"
        );
    }
}

#[test]
fn connection_route_binds_nested_declared_exchange_without_shared_auth_or_peer_identity() {
    let pool = SeatMemberSet::of(
        "tools",
        &upstreams(json!({"one": {
            "url": "https://resource.example/rpc",
            "allow_private": true,
            "tls": {"pin_spki": [PIN_HEX]},
        }})),
    )
    .expect("the seat composes");
    let route = pool.routes.values().next().expect("the member's route");
    assert!(
        route.auth.is_none(),
        "a registration route carries no shared configured auth"
    );
    assert_eq!(
        route.rides.len(),
        1,
        "the registration rides its message-transport spelling"
    );
    for need in route.rides.keys() {
        let base = route.ride(need.0 + 1).expect("the ride").base_url;
        assert_eq!(
            base, "wss://resource.example/rpc",
            "a ride is the member's own origin, never another (an exchange endpoint is its auth's, not a ride)"
        );
        let anchors = route.anchors_for(*need);
        assert!(
            anchors.client_identity.is_none(),
            "no client identity rides"
        );
        assert_eq!(
            anchors.key_pin, route.anchors.key_pin,
            "the member's own pin, at its own origin"
        );
        assert!(
            anchors.private_reach,
            "the member's own reach, at its own origin"
        );
    }
    assert!(
        route
            .spelled
            .iter()
            .all(|(_, url)| url.starts_with("wss://resource.example/")),
        "nothing is spelled at another origin: {:?}",
        route.spelled
    );
}

/// A member registered through the provider catalog (`decisions.models.classifier`) is walked by its own name, in a set
/// of its own: that is the walk a hook's child bound to it takes. A group it belongs to is never walked for it, and a
/// member only a group holds is not bound. RED before the fix: a bound walk knew the seat's registrations alone, so the
/// documented grant (`target_binding: classifier`) named no member and refused the boot.
#[test]
fn a_bound_walk_takes_a_catalog_members_own_walk() {
    use crate::plane_driver::port_egress::PortUpstream;
    const ALONE: &str = "9:decisions:model:10:classifier";
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("a runtime");
    let named = |name: &'static str, table: &Arc<ConfiguredUpstreams>| {
        let seat = SeatMemberSet::of("decisions", table).expect("the set composes");
        let mut set = seat.member_sets.get("decisions").expect("one set").clone();
        set.name = busbar_contract::kept::Text::Fixed(name);
        (set, seat.routes)
    };
    let alone = upstreams(json!({"classifier": {"url": "https://classifier.test"}}));
    let both = upstreams(json!({
        "classifier": {"url": "https://classifier.test"},
        "other": {"url": "https://other.test"},
    }));
    // The seat registers nothing of its own: every member is the catalog's.
    let own = SeatMemberSet::of("decisions", &upstreams(json!({}))).expect("an empty seat");
    let mut member_sets = own.member_sets.clone();
    let (group, routes) = named("9:decisions:pool:4:pair", &both);
    let (single, _) = named(ALONE, &alone);
    for set in [group, single] {
        member_sets.insert(set.name.clone(), set);
    }
    let egress = Egress {
        caller: InstanceId(1 << 40),
        conns: Arc::new(TestConns::new()).egress_conns(),
        breaker: crate::plane_driver::fixed_breaker(Arc::new(TestBreaker::new())),
        capacity: Arc::new(busbar_kernel_egress::ports::MemberPermits::default()),
        clock: TestClock::at(rt.handle().clone(), 1_000).host,
        journal: Arc::new(TestJournal::new()),
        telemetry: Arc::new(crate::plane_driver::walk_telemetry::WalkTelemetry::default()),
        member_sets,
        routes,
        stream_ceiling_secs: STREAM_CEILING_SECS,
        stated_ceiling_secs: 0,
        error_body_max: DEFAULT_ERROR_BODY_MAX,
        request_body_max: crate::config::limits::default_request_body_max_bytes(),
        caller_fields: None,
        described: Default::default(),
    };
    let registered = upstream_targets("decisions", both);
    let walk = PortEgress::new(
        Arc::new(egress),
        Arc::new(crate::teller::Kernel::new()),
        own.member_set,
        Accept::default(),
        Arc::new(move |_: &str, member: &str| registered("decisions", member)),
        crate::plane_driver::verify_step::SeatVerify::new(None, "decisions"),
    );
    assert!(walk.reaches_member("classifier"));
    assert!(
        !walk.reaches_member("other") && !walk.reaches_member("pair") && !walk.reaches_member(""),
        "a member only a group holds, a group and no name are no bound member"
    );
    let facts = SessionFacts {
        pending: None,
        unit: busbar_contract::UnitKey::new(9),
        deadline: None,
        log: None,
        subject: None,
    };
    let token = walk.token();
    let make = |wants: &Wants, receipt: Option<&RequestMemberSetReceipt>| {
        walk.far_end_bound(&facts, None, Some("classifier"), wants, receipt)
    };
    let verify = crate::plane_driver::verify_step::SeatVerify::new(None, "decisions");
    let walked = EgressWalk::new(&make, &token, walk.targets(), &verify);
    let picked = rt.block_on(async {
        let mut members = walked.members();
        let mut picked = Vec::new();
        while let Some(member) = members.next(&Wants::default()).await {
            picked.push((member.member_set.to_string(), member.upstream.to_string()));
            members.declined(&member);
        }
        picked
    });
    assert_eq!(picked, [(ALONE.to_owned(), "classifier".to_owned())]);
}

/// The lane a hook's child is admitted and held on ([`PortUpstream::bound_lane`]) is the one its walk bills: the picked
/// member's own qualified name.
#[test]
fn a_bound_members_lane_is_the_lane_its_walk_bills() {
    use crate::plane_driver::port_egress::PortUpstream;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("a runtime");
    let pool = SeatMemberSet::of("tools", &three()).expect("the seat composes");
    let egress = Egress {
        caller: InstanceId(1 << 40),
        conns: Arc::new(TestConns::new()).egress_conns(),
        breaker: crate::plane_driver::fixed_breaker(Arc::new(TestBreaker::new())),
        capacity: Arc::new(busbar_kernel_egress::ports::MemberPermits::default()),
        clock: TestClock::at(rt.handle().clone(), 1_000).host,
        journal: Arc::new(TestJournal::new()),
        telemetry: Arc::new(crate::plane_driver::walk_telemetry::WalkTelemetry::default()),
        member_sets: pool.member_sets.clone(),
        routes: pool.routes.clone(),
        stream_ceiling_secs: STREAM_CEILING_SECS,
        stated_ceiling_secs: 0,
        error_body_max: DEFAULT_ERROR_BODY_MAX,
        request_body_max: crate::config::limits::default_request_body_max_bytes(),
        caller_fields: None,
        described: Default::default(),
    };
    let walk = PortEgress::new(
        Arc::new(egress),
        Arc::new(crate::teller::Kernel::new()),
        pool.member_set.clone(),
        Accept::default(),
        upstream_targets("tools", three()),
        crate::plane_driver::verify_step::SeatVerify::new(None, "tools"),
    );
    let facts = SessionFacts {
        pending: None,
        unit: busbar_contract::UnitKey::new(9),
        deadline: None,
        log: None,
        subject: None,
    };
    let token = walk.token();
    let verify = crate::plane_driver::verify_step::SeatVerify::new(None, "tools");
    for member in ["alpha", "beta"] {
        let make = |wants: &Wants, receipt: Option<&RequestMemberSetReceipt>| {
            walk.far_end_bound(&facts, None, Some(member), wants, receipt)
        };
        let walked = EgressWalk::new(&make, &token, walk.targets(), &verify);
        let picked = rt
            .block_on(async { walked.members().next(&Wants::default()).await })
            .expect("the bound member is picked");
        assert_eq!(
            walk.bound_lane(member).as_deref(),
            Some(&*picked.qualified_member)
        );
    }
    assert!(walk.bound_lane("ghost").is_none());
}
