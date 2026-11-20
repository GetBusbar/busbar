// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The egress half of a port-driven session over a fake far end: how the walk's picks become candidates, how an
//! exchange becomes the far end's request, how its reply is read back piece by piece, how the plane's verdicts
//! reach the breaker, and which dials are judged before they are made.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use busbar_contract::abi::auth::{NO_MEMBER_AUTH_FIELD, SCOPE_REQUEST_FIELD};
use busbar_contract::caps::{Pass, Route};
use busbar_contract::transport::codes::{
    FAULT_HARD, FAULT_NONE, FAULT_RATE_LIMIT, FAULT_TRANSIENT,
};
use busbar_plugin_abi::host_side::caller::Accept;
use busbar_plugin_abi::plane::{
    ATT_HARD, ATT_RETRY, CARRIER_GRPC, CARRIER_HTTP, FC_RATE_LIMIT, FC_SERVER, OUTBOUND_NONE,
};

use super::{is_request_of, request_of, route_of, EgressWalk, MemberTarget, WalkMembers, WalkSend};
use crate::plane_driver::far_end::{dial_admitted, UnitRoute};
use crate::plane_driver::port_session::{finish, UpExchange};
use crate::plane_driver::port_upstream::{
    Candidate, Chunk, Failure, Members, SendFailed, UpChunks, UpSend, Wants,
};
use crate::plane_driver::route::{FarEnd, FarPiece, OutboundRequest, Pick};

fn token() -> Pass<Route> {
    let kernel = crate::teller::Kernel::new();
    Pass::mint(kernel.seal())
}

fn member(name: &str) -> Pick {
    Pick::Member {
        name: name.into(),
        pool: "pool".into(),
        passthrough: false,
        provider: "p".into(),
    }
}

fn spent() -> Pick {
    Pick::Exhausted {
        status: 503,
        retry_after: None,
        detail: "",
    }
}

/// A far end whose picks, replies and acceptance of a send are scripted; it records what it was asked.
#[derive(Default)]
struct Fake {
    picks: Mutex<VecDeque<Pick>>,
    pieces: Mutex<VecDeque<Option<FarPiece>>>,
    refuse_send: bool,
    sent: Mutex<Vec<OutboundRequest>>,
    judged: Mutex<Vec<u8>>,
    /// The waits the plane's verdicts carried, in order.
    waits: Mutex<Vec<Option<u64>>>,
}

impl FarEnd for Fake {
    async fn member(&self, _: &Pass<Route>, _: u32) -> Pick {
        self.picks.lock().unwrap().pop_front().unwrap_or_else(spent)
    }

    async fn send(&self, _: &Pass<Route>, request: OutboundRequest) -> bool {
        self.sent.lock().unwrap().push(request);
        !self.refuse_send
    }

    async fn next(&self, _: &Pass<Route>) -> Option<FarPiece> {
        self.pieces.lock().unwrap().pop_front().flatten()
    }

    fn judged_stating(&self, _: &Pass<Route>, fault: u8, _: Option<&str>) {
        self.judged.lock().unwrap().push(fault);
    }

    fn judged_waiting(&self, token: &Pass<Route>, fault: u8, retry_after_s: Option<u64>) {
        self.waits.lock().unwrap().push(retry_after_s);
        self.judged_stating(token, fault, None);
    }

    async fn write(&self, _: &Pass<Route>, _: OutboundRequest) -> bool {
        true
    }
}

fn head_piece(status: u32) -> FarPiece {
    FarPiece {
        status: Some((status, 0)),
        head: vec![(b"content-type".to_vec(), b"text/event-stream".to_vec())],
        ..FarPiece::default()
    }
}

fn body_piece(bytes: &[u8], last: bool) -> FarPiece {
    FarPiece {
        bytes: bytes.to_vec(),
        last,
        ..FarPiece::default()
    }
}

fn exchange() -> UpExchange {
    UpExchange {
        id: 0,
        method: Some("POST".into()),
        path: Some("/v1/chat".into()),
        headers: vec![(b"x-a".to_vec(), b"b".to_vec())],
        body: b"{}".to_vec(),
        ..UpExchange::default()
    }
}

fn candidate() -> Candidate {
    Candidate {
        pool: "pool".into(),
        qualified_member: "fixture-member".into(),
        identity: crate::plane_driver::port_upstream::TargetIdentity::Registration,
        resource: None,
        upstream: "a".into(),
        provider: "{}".into(),
        base_path: "".into(),
        flags: 0,
        params: Vec::new(),
    }
}

fn target_for(_pool: &str, name: &str) -> Option<MemberTarget> {
    (name != "skip").then(|| MemberTarget {
        identity: crate::plane_driver::port_upstream::TargetIdentity::Registration,
        resource: None,
        registered_upstream: None,
        definition: None,
        provider: "{\"k\":1}".into(),
        base_path: "/v1".into(),
        flags: 2,
        params: vec![("region".into(), "eu".into())],
    })
}

#[test]
fn target_definition_retains_the_actual_registration_allocation() {
    use std::sync::Arc;

    let definition = crate::upstreams::UpstreamDef::from_config(
        "actual",
        &busbar_contract::json::json!({"url": "https://example.com"}),
        &crate::config::min3::UpstreamCfg::default(),
        &|_| unreachable!("this registration has no custom trust anchor"),
    )
    .unwrap();
    let actual = Arc::new(definition.clone());
    let lookalike = Arc::new(definition);
    let target = super::TargetDefinition::new(Arc::clone(&actual));
    assert!(Arc::ptr_eq(target.as_arc(), &actual));
    assert_eq!(target, target.clone());
    assert_ne!(target, super::TargetDefinition::new(lookalike));
}

#[test]
fn target_lookup_preserves_the_selected_member_qualification() {
    let fake = Fake::default();
    fake.picks
        .lock()
        .unwrap()
        .push_back(member("seat\u{1f}model"));
    let tok = token();
    let cell = Mutex::new(Some(fake));
    let make =
        |_: &Wants, _: Option<&super::RequestPoolReceipt>| cell.lock().unwrap().take().unwrap();
    let targets = |pool: &str, name: &str| {
        (pool == "pool" && name == "seat\u{1f}model").then(MemberTarget::bare)
    };
    let walk = EgressWalk::new(&make, &tok, &targets);
    let got = finish(walk.members().next(&Wants::default()));
    assert!(
        got.is_some(),
        "the exact configured member must reach its target record"
    );
    assert_eq!(&*got.unwrap().upstream, "model");
}

#[test]
fn the_same_member_in_two_pools_uses_each_pools_resolved_target() {
    let fake = Fake::default();
    for pool in ["fast", "careful"] {
        fake.picks.lock().unwrap().push_back(Pick::Member {
            name: "seat\u{1f}model".into(),
            pool: pool.into(),
            passthrough: false,
            provider: "configured".into(),
        });
    }
    let tok = token();
    let cell = Mutex::new(Some(fake));
    let make =
        |_: &Wants, _: Option<&super::RequestPoolReceipt>| cell.lock().unwrap().take().unwrap();
    let targets = |pool: &str, member: &str| {
        if member != "seat\u{1f}model" {
            return None;
        }
        let mut target = MemberTarget::bare();
        target.identity = crate::plane_driver::port_upstream::TargetIdentity::Model {
            dialect: format!("{pool}-dialect").into(),
            model: format!("{pool}-wire").into(),
        };
        target.resource = Some(format!("{pool}-resource").into());
        Some(target)
    };
    let walk = EgressWalk::new(&make, &tok, &targets);
    for pool in ["fast", "careful"] {
        let picked = finish(walk.members().next(&Wants::default())).unwrap();
        assert_eq!(&*picked.pool, pool);
        assert_eq!(&*picked.qualified_member, "seat\u{1f}model");
        assert_eq!(
            picked.resource.as_deref(),
            Some(format!("{pool}-resource").as_str())
        );
        picked.with_target(1, "caller-dialect", "alias", |target| {
            assert_eq!(target.dialect, format!("{pool}-dialect"));
            assert_eq!(target.model, format!("{pool}-wire"));
        });
    }
}

#[test]
fn a_pick_becomes_a_candidate_named_as_the_operator_and_stated_as_its_target() {
    let fake = Fake::default();
    fake.picks.lock().unwrap().push_back(member("a"));
    let tok = token();
    let made = AtomicUsize::new(0);
    let cell = Mutex::new(Some(fake));
    let make = |_: &Wants, _: Option<&super::RequestPoolReceipt>| {
        made.fetch_add(1, Ordering::Relaxed);
        cell.lock().unwrap().take().unwrap()
    };
    let walk = EgressWalk::new(&make, &tok, &target_for);
    let mut members = walk.members();
    let got = finish(members.next(&Wants::default())).unwrap();
    assert_eq!(&*got.upstream, "a");
    assert_eq!(&*got.provider, "{\"k\":1}");
    assert_eq!(&*got.base_path, "/v1");
    assert_eq!(got.flags, 2);
    assert_eq!(got.params, vec![("region".into(), "eu".into())]);
    // The walk is out of members: the pool's terminal ends it.
    assert!(finish(members.next(&Wants::default())).is_none());
    assert_eq!(
        made.load(Ordering::Relaxed),
        1,
        "the far end is built once, from the first wants"
    );
}

#[test]
fn the_far_end_is_built_from_the_wants_the_plane_forwarded_with() {
    let tok = token();
    let seen = Mutex::new(None);
    let make = |w: &Wants, _: Option<&super::RequestPoolReceipt>| {
        *seen.lock().unwrap() = Some(w.clone());
        Fake::default()
    };
    let walk = EgressWalk::new(&make, &tok, &target_for);
    let wants = Wants {
        stream: true,
        upstream: Some("pinned".into()),
        affinity: Some("k".into()),
        ..Wants::default()
    };
    let _ = finish(walk.members().next(&wants));
    assert_eq!(seen.lock().unwrap().as_ref(), Some(&wants));
}

#[test]
fn a_member_the_plane_has_no_upstream_for_is_passed_over() {
    let fake = Fake::default();
    fake.picks.lock().unwrap().push_back(member("skip"));
    fake.picks.lock().unwrap().push_back(member("b"));
    let tok = token();
    let cell = Mutex::new(Some(fake));
    let make =
        |_: &Wants, _: Option<&super::RequestPoolReceipt>| cell.lock().unwrap().take().unwrap();
    let walk = EgressWalk::new(&make, &tok, &target_for);
    let got = finish(walk.members().next(&Wants::default())).unwrap();
    assert_eq!(&*got.upstream, "b");
}

/// Builds a walk over `fake`, takes its first pick (so the far end exists), and hands both ends to `body`.
fn with_walk<R>(
    fake: Fake,
    body: impl FnOnce(WalkMembers<'_, '_, Fake>, WalkSend<'_, '_, Fake>) -> R,
) -> R {
    let tok = token();
    let cell = Mutex::new(Some(fake));
    let make =
        |_: &Wants, _: Option<&super::RequestPoolReceipt>| cell.lock().unwrap().take().unwrap();
    let walk = EgressWalk::new(&make, &tok, &target_for);
    let mut members = walk.members();
    let _ = finish(members.next(&Wants::default()));
    body(members, walk.sender())
}

fn picking(fake: Fake) -> Fake {
    fake.picks.lock().unwrap().push_back(member("a"));
    fake
}

fn judged_of(fake: Fake, run: impl FnOnce(&mut WalkMembers<'_, '_, Fake>)) -> Vec<u8> {
    let tok = token();
    let cell = Mutex::new(Some(picking(fake)));
    let make =
        |_: &Wants, _: Option<&super::RequestPoolReceipt>| cell.lock().unwrap().take().unwrap();
    let walk = EgressWalk::new(&make, &tok, &target_for);
    let mut members = walk.members();
    let _ = finish(members.next(&Wants::default()));
    run(&mut members);
    walk.far()
        .map(|far| far.judged.lock().unwrap().clone())
        .unwrap()
}

#[test]
fn the_plane_s_verdicts_are_the_breaker_s_inputs() {
    let hard = Failure {
        verdict: ATT_HARD,
        class: FC_SERVER,
        retry_after_s: 0,
    };
    let limited = Failure {
        verdict: ATT_RETRY,
        class: FC_RATE_LIMIT,
        retry_after_s: 9,
    };
    let transient = Failure {
        verdict: ATT_RETRY,
        class: FC_SERVER,
        retry_after_s: 0,
    };
    let told = judged_of(Fake::default(), |m| {
        m.failed(&candidate(), &hard);
        m.failed(&candidate(), &limited);
        m.failed(&candidate(), &transient);
        m.served(&candidate());
    });
    assert_eq!(
        told,
        vec![FAULT_HARD, FAULT_RATE_LIMIT, FAULT_TRANSIENT, FAULT_NONE]
    );
}

#[test]
fn an_exchange_is_sent_as_the_far_end_s_request_and_its_reply_is_read_piece_by_piece() {
    let fake = picking(Fake::default());
    {
        let mut pieces = fake.pieces.lock().unwrap();
        pieces.push_back(Some(head_piece(200)));
        pieces.push_back(Some(body_piece(b"a", false)));
        pieces.push_back(Some(body_piece(b"b", true)));
    }
    with_walk(fake, |_, mut send| {
        let member = candidate();
        let mut open = finish(send.open(&member, exchange())).unwrap();
        assert_eq!(open.status, 200);
        assert_eq!(
            open.headers,
            vec![(b"content-type".to_vec(), b"text/event-stream".to_vec())]
        );
        assert_eq!(
            finish(open.rest.next()).unwrap(),
            Some(Chunk::Body(b"a".to_vec()))
        );
        assert_eq!(
            finish(open.rest.next()).unwrap(),
            Some(Chunk::Body(b"b".to_vec()))
        );
        assert_eq!(finish(open.rest.next()).unwrap(), None);
    });
}

#[test]
fn the_request_carries_the_exchange_the_member_and_the_pool() {
    let request = request_of(&"lane:a".into(), &"pool".into(), 3, exchange()).unwrap();
    assert_eq!(request.member, "lane:a");
    assert_eq!(request.pool, "pool");
    assert_eq!(request.attempt_no, 3);
    assert_eq!(request.verb, b"POST".to_vec());
    assert_eq!(request.target, b"/v1/chat".to_vec());
    assert_eq!(request.fields, vec![(b"x-a".to_vec(), b"b".to_vec())]);
    assert_eq!(request.body, b"{}".to_vec());
    assert_eq!(request.need, 0, "the member's own need");
}

#[test]
fn outbound_none_waives_the_member_credential_and_a_scope_rides_with_the_request_not_in_its_head() {
    let none = UpExchange {
        outbound: OUTBOUND_NONE,
        scope: Some("tenant-1".into()),
        ..exchange()
    };
    let request = request_of(&"a".into(), &"p".into(), 1, none.clone()).unwrap();
    assert!(
        request.no_member_auth,
        "OUTBOUND_NONE waives the member's credential"
    );
    assert_eq!(request.scope.as_deref(), Some(&b"tenant-1"[..]));
    assert_eq!(
        request.fields, none.headers,
        "the head is the plane's own fields, nothing added"
    );
    assert!(request.fields.iter().all(|(n, _)| {
        !n.eq_ignore_ascii_case(NO_MEMBER_AUTH_FIELD.as_bytes())
            && !n.eq_ignore_ascii_case(SCOPE_REQUEST_FIELD.as_bytes())
    }));
    let plain = request_of(&"a".into(), &"p".into(), 1, exchange()).unwrap();
    assert!(
        !plain.no_member_auth,
        "any other mode sends the member's credential"
    );
    assert_eq!(plain.scope, None);
}

/// HEAD-OUT: turning an exchange into the far end's request moves its parts in and allocates
/// nothing, a waiver and a scope included (it used to push two marker fields into the head: three
/// allocations).
#[cfg(not(target_env = "msvc"))]
#[test]
fn request_of_allocates_nothing_for_a_waived_scoped_exchange() {
    let member: busbar_contract::kept::Text = "lane:a".into();
    let pool: busbar_contract::kept::Text = "pool".into();
    let rich = UpExchange {
        outbound: OUTBOUND_NONE,
        scope: Some("tenant-1".into()),
        ..exchange()
    };
    crate::ThreadAllocated::reset();
    let request = request_of(&member, &pool, 1, rich);
    let allocated = crate::ThreadAllocated::bytes();
    assert!(request.is_some());
    assert_eq!(allocated, 0, "request_of allocated {allocated} bytes");
}

#[test]
fn is_request_of_agrees_with_building_the_request_and_comparing_it() {
    for outbound in [OUTBOUND_NONE, 0] {
        let rich = UpExchange {
            outbound,
            scope: Some("tenant-1".into()),
            ..exchange()
        };
        let built = request_of(&"lane:a".into(), &"pool".into(), 3, rich.clone()).unwrap();
        // The old form: build a whole request from the parts and compare it.
        let agrees = |request: &OutboundRequest| {
            is_request_of(request, "lane:a", "pool", &rich)
                == (request_of(
                    &"lane:a".into(),
                    &"pool".into(),
                    request.attempt_no,
                    rich.clone(),
                )
                .as_ref()
                    == Some(request))
        };
        assert!(is_request_of(&built, "lane:a", "pool", &rich));
        assert!(agrees(&built));
        // One difference in each of the other fields.
        let mut differs: Vec<OutboundRequest> = Vec::new();
        for edit in [
            (|r: &mut OutboundRequest| r.member = format!("{}x", r.member).as_str().into())
                as fn(&mut OutboundRequest),
            |r| r.pool = format!("{}x", r.pool).as_str().into(),
            |r| r.verb.push(b'x'),
            |r| r.target.push(b'x'),
            |r| r.fields.push((b"x".to_vec(), b"y".to_vec())),
            |r| {
                r.fields.pop();
            },
            |r| r.fields[0].1.push(b'x'),
            |r| r.body.push(b'x'),
            |r| r.need = 1,
            |r| r.text = true,
            |r| r.scope = None,
            |r| r.scope.get_or_insert_with(Vec::new).push(b'x'),
            |r| r.no_member_auth = !r.no_member_auth,
            // A marker field a request carries in its head is not the exchange's typed fact.
            |r| {
                r.fields
                    .push((NO_MEMBER_AUTH_FIELD.as_bytes().to_vec(), b"1".to_vec()))
            },
        ] {
            let mut other = built.clone();
            edit(&mut other);
            differs.push(other);
        }
        // The attempt number is taken from the request itself, so it always matches.
        let mut later = built.clone();
        later.attempt_no += 1;
        assert!(is_request_of(&later, "lane:a", "pool", &rich));
        assert!(agrees(&later));
        for other in &differs {
            assert!(!is_request_of(other, "lane:a", "pool", &rich), "{other:?}");
            assert!(agrees(other));
        }
        // Carrier and missing parts: nothing is built, nothing matches.
        let grpc = UpExchange {
            carrier: CARRIER_GRPC,
            ..rich.clone()
        };
        assert!(!is_request_of(&built, "lane:a", "pool", &grpc));
        let no_path = UpExchange {
            path: None,
            ..rich.clone()
        };
        assert!(!is_request_of(&built, "lane:a", "pool", &no_path));
    }
}

#[test]
fn an_exchange_this_carrier_does_not_send_is_not_a_request() {
    let grpc = UpExchange {
        carrier: CARRIER_GRPC,
        ..exchange()
    };
    assert!(request_of(&"a".into(), &"p".into(), 1, grpc.clone()).is_none());
    let no_path = UpExchange {
        path: None,
        ..exchange()
    };
    assert!(request_of(&"a".into(), &"p".into(), 1, no_path.clone()).is_none());
    let http = UpExchange {
        carrier: CARRIER_HTTP,
        ..exchange()
    };
    assert!(request_of(&"a".into(), &"p".into(), 1, http).is_some());
}

#[test]
fn a_send_the_far_end_refuses_is_a_failed_send() {
    let fake = Fake {
        refuse_send: true,
        ..picking(Fake::default())
    };
    with_walk(fake, |_, mut send| {
        assert!(matches!(
            finish(send.open(&candidate(), exchange())),
            Err(SendFailed)
        ));
    });
}

#[test]
fn a_reply_the_walk_s_own_table_failed_over_is_a_failed_send_before_the_plane_sees_it() {
    let fake = picking(Fake::default());
    fake.pieces.lock().unwrap().push_back(Some(FarPiece {
        fail_over: true,
        last: true,
        ..FarPiece::default()
    }));
    with_walk(fake, |_, mut send| {
        assert!(matches!(
            finish(send.open(&candidate(), exchange())),
            Err(SendFailed)
        ));
    });
}

#[test]
fn a_reply_cut_after_its_head_is_an_error_on_the_next_read() {
    let fake = picking(Fake::default());
    {
        let mut pieces = fake.pieces.lock().unwrap();
        pieces.push_back(Some(head_piece(200)));
        pieces.push_back(Some(FarPiece {
            last: true,
            cut: true,
            ..FarPiece::default()
        }));
    }
    with_walk(fake, |_, mut send| {
        let member = candidate();
        let mut open = finish(send.open(&member, exchange())).unwrap();
        assert!(finish(open.rest.next()).is_err());
    });
}

#[test]
fn trailing_fields_are_their_own_chunk() {
    let fake = picking(Fake::default());
    {
        let mut pieces = fake.pieces.lock().unwrap();
        pieces.push_back(Some(head_piece(200)));
        pieces.push_back(Some(FarPiece {
            bytes: b"grpc-status: 0\r\n".to_vec(),
            fields: true,
            last: true,
            ..FarPiece::default()
        }));
    }
    with_walk(fake, |_, mut send| {
        let member = candidate();
        let mut open = finish(send.open(&member, exchange())).unwrap();
        assert_eq!(
            finish(open.rest.next()).unwrap(),
            Some(Chunk::Trailers(b"grpc-status: 0\r\n".to_vec()))
        );
        assert_eq!(finish(open.rest.next()).unwrap(), None);
    });
}

#[test]
fn a_whole_send_joins_the_body_and_drops_the_trailers() {
    let fake = picking(Fake::default());
    {
        let mut pieces = fake.pieces.lock().unwrap();
        pieces.push_back(Some(head_piece(201)));
        pieces.push_back(Some(body_piece(b"x", false)));
        pieces.push_back(Some(body_piece(b"y", true)));
    }
    with_walk(fake, |_, mut send| {
        let member = candidate();
        let mut open = finish(send.open(&member, exchange())).unwrap();
        assert_eq!(open.status, 201);
        assert_eq!(
            finish(super::whole_body(&mut open.rest)).unwrap(),
            b"xy".to_vec()
        );
    });
}

// ---- every dial is judged ------------------------------------------------------------------------------

/// #297 model A: a unit with no owning registration holds the empty acceptance, so it dials verified
/// TLS only; there is no unjudged legacy route and no loopback exemption.
#[test]
fn a_unit_with_no_owning_registration_dials_verified_tls_only() {
    let unowned = UnitRoute::default().accept;
    assert_eq!(unowned, Accept::default());
    assert!(!dial_admitted(unowned, "http://10.0.0.5:8000/v1"));
    assert!(!dial_admitted(unowned, "http://127.0.0.1:8000/v1"));
    assert!(!dial_admitted(unowned, "http://localhost:8000/v1"));
    assert!(!dial_admitted(unowned, "http://[::1]:8000/v1"));
    assert!(dial_admitted(unowned, "https://api.example.com/v1"));
}

#[test]
fn verified_tls_is_the_default_and_plaintext_is_refused_without_its_acceptance() {
    let verified = Accept::default();
    assert!(dial_admitted(verified, "https://api.example.com/v1"));
    assert!(dial_admitted(verified, "HTTPS://api.example.com/v1"));
    assert!(dial_admitted(verified, "wss://api.example.com/ws"));
    assert!(!dial_admitted(verified, "http://localhost:8000/v1"));
    assert!(!dial_admitted(verified, "http://127.0.0.1:8000/v1"));
    assert!(!dial_admitted(verified, "ws://api.example.com/ws"));
    assert!(!dial_admitted(verified, "unix:/run/x.sock"));
}

#[test]
fn plaintext_is_admitted_only_by_the_plaintext_acceptance() {
    let plain = Accept(Accept::PLAINTEXT);
    assert!(dial_admitted(plain, "http://localhost:8000/v1"));
    assert!(dial_admitted(plain, "https://api.example.com/v1"));
    let unverified = Accept(Accept::UNVERIFIED_TLS);
    assert!(
        !dial_admitted(unverified, "http://localhost:8000/v1"),
        "accepting unverified TLS does not accept plaintext"
    );
    assert!(dial_admitted(unverified, "https://api.example.com/v1"));
}

#[test]
fn the_route_a_session_walks_under_states_the_wants_and_the_acceptance() {
    let wants = Wants {
        stream: true,
        upstream: Some("pinned".into()),
        affinity: Some("k".into()),
        ..Wants::default()
    };
    let key = busbar_contract::UnitKey::new(7);
    let route = route_of("pool".into(), key, Accept(Accept::PLAINTEXT), &wants);
    assert_eq!(route.pool, "pool");
    assert_eq!(route.unit, key);
    assert!(route.wants_stream);
    assert_eq!(route.allowed_member.as_deref(), Some("pinned"));
    assert!(route.affinity.is_some());
    assert_eq!(route.accept, Accept(Accept::PLAINTEXT));
    let plain = route_of("pool".into(), key, Accept::default(), &Wants::default());
    assert_eq!(plain.affinity, None);
    assert_eq!(plain.allowed_member, None);
    assert_eq!(
        plain.accept,
        Accept::default(),
        "judged even with no acceptance"
    );
}

#[test]
fn the_plane_s_wait_rides_with_its_verdict_into_the_breaker() {
    let fake = Fake::default();
    let tok = token();
    let cell = Mutex::new(Some(picking(fake)));
    let make =
        |_: &Wants, _: Option<&super::RequestPoolReceipt>| cell.lock().unwrap().take().unwrap();
    let walk = EgressWalk::new(&make, &tok, &target_for);
    let mut members = walk.members();
    let _ = finish(members.next(&Wants::default()));
    members.failed(
        &candidate(),
        &Failure {
            verdict: ATT_RETRY,
            class: FC_RATE_LIMIT,
            retry_after_s: 9,
        },
    );
    members.failed(
        &candidate(),
        &Failure {
            verdict: ATT_RETRY,
            class: FC_SERVER,
            retry_after_s: 0,
        },
    );
    let waits = walk.far().map(|far| far.waits.lock().unwrap().clone());
    assert_eq!(
        waits,
        Some(vec![Some(9), None]),
        "no wait stated is no wait"
    );
}

/// PROOF-093-C row 163 at the walk's seam: once the walk is exhausted, a far end whose LAST attempted member
/// refused its credential makes the walk state no Retry-After, whatever wait the exhaustion carried; a far end
/// whose last member failed on anything else keeps it.
#[test]
fn an_exhausted_walk_whose_last_member_refused_its_credential_states_no_wait() {
    struct Refused(Fake, bool);
    impl FarEnd for Refused {
        async fn member(&self, t: &Pass<Route>, n: u32) -> Pick {
            self.0.member(t, n).await
        }
        async fn send(&self, t: &Pass<Route>, request: OutboundRequest) -> bool {
            self.0.send(t, request).await
        }
        async fn next(&self, t: &Pass<Route>) -> Option<FarPiece> {
            self.0.next(t).await
        }
        fn credential_refused(&self, _: &Pass<Route>) -> bool {
            self.1
        }
        async fn write(&self, t: &Pass<Route>, request: OutboundRequest) -> bool {
            self.0.write(t, request).await
        }
    }
    for (refused, want) in [(true, None), (false, Some(2))] {
        let fake = Fake::default();
        fake.picks.lock().unwrap().push_back(Pick::Exhausted {
            status: 503,
            retry_after: Some(2),
            detail: "",
        });
        let tok = token();
        let cell = Mutex::new(Some(Refused(fake, refused)));
        let make =
            |_: &Wants, _: Option<&super::RequestPoolReceipt>| cell.lock().unwrap().take().unwrap();
        let walk = EgressWalk::new(&make, &tok, &target_for);
        let mut members = walk.members();
        assert!(finish(members.next(&Wants::default())).is_none());
        assert_eq!(members.retry_after(), want, "credential refused: {refused}");
    }
}

#[test]
fn an_exhausted_walk_keeps_the_wait_it_stated_for_the_client() {
    let fake = Fake::default();
    fake.picks.lock().unwrap().push_back(Pick::Exhausted {
        status: 503,
        retry_after: Some(30),
        detail: "",
    });
    let tok = token();
    let cell = Mutex::new(Some(fake));
    let make =
        |_: &Wants, _: Option<&super::RequestPoolReceipt>| cell.lock().unwrap().take().unwrap();
    let walk = EgressWalk::new(&make, &tok, &target_for);
    let mut members = walk.members();
    assert_eq!(
        members.retry_after(),
        None,
        "nothing stated before the walk ends"
    );
    assert!(finish(members.next(&Wants::default())).is_none());
    assert_eq!(members.retry_after(), Some(30));
}

// ---- probe verdicts: one probe round, one finding, the plane's first ------------------------------------

/// How a scripted probe plane reads the far end's answer to its probe.
#[derive(Clone, Copy, Debug)]
enum Reads {
    /// It states no reading: no ATTEMPT on the answer, no F_PROBE_OK at `end`.
    Nothing,
    /// `end` states F_PROBE_OK: 1 (well) or 0.
    Well(bool),
    /// The answer's HEAD is answered ATTEMPT(verdict, class).
    Verdict(u32, u32),
}

struct ProbePlane(Reads);

struct ProbeSession;

fn unasked() -> busbar_ports::PortError {
    busbar_ports::PortError::Refused {
        code: 1,
        text: "not a probe call".into(),
        error: None,
    }
}

impl crate::plane_driver::port_session::Calls for ProbePlane {
    type Session = ProbeSession;

    fn request(
        &self,
        _: &busbar_ports::plane::PlaneIn<'_>,
        _: &[u8],
        _: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<ProbeSession, busbar_ports::PortError> {
        Err(unasked())
    }

    fn piece(
        &self,
        _: &mut ProbeSession,
        _: u32,
        _: u32,
        flags: u32,
        _: &[u8],
        sink: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), busbar_ports::PortError> {
        if let (Reads::Verdict(verdict, class), busbar_plugin_abi::plane::P_HEAD) = (self.0, flags)
        {
            sink(busbar_ports::plane::PlaneOut::Attempt {
                verdict,
                class,
                retry_after_s: 0,
                reason: "",
            });
        }
        Ok(())
    }

    fn rewrite(
        &self,
        _: &mut ProbeSession,
        _: &[u8],
        _: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), busbar_ports::PortError> {
        Ok(())
    }

    fn end(
        &self,
        _: ProbeSession,
        sink: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), busbar_ports::PortError> {
        if let Reads::Well(well) = self.0 {
            sink(busbar_ports::plane::PlaneOut::Fact(
                busbar_plugin_abi::plane::F_PROBE_OK,
                busbar_ports::FactRef::U(u64::from(well)),
            ));
        }
        Ok(())
    }

    fn probe(
        &self,
        _: &busbar_ports::plane::TargetIn<'_>,
        sink: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<ProbeSession, busbar_ports::PortError> {
        sink(busbar_ports::plane::PlaneOut::UpMethod("GET"));
        sink(busbar_ports::plane::PlaneOut::UpPath("/health"));
        sink(busbar_ports::plane::PlaneOut::UpEnd);
        Ok(ProbeSession)
    }

    fn render(
        &self,
        _: &busbar_ports::plane::PlaneIn<'_>,
        _: u32,
        _: &[u8],
        _: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), busbar_ports::PortError> {
        Err(unasked())
    }

    fn upstream(
        &self,
        _: &mut ProbeSession,
        _: &busbar_ports::plane::TargetIn<'_>,
        _: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), busbar_ports::PortError> {
        Err(unasked())
    }
}

struct NoEffects;

impl crate::plane_driver::port_session::Effects for NoEffects {
    fn emit(&self, _: u64, _: &[u8]) {}
}

/// The production probe walk ([`super::EgressProbes`]) over `rig`'s member `m0` (pool `p`, destination 1).
fn probe_walk(rig: &crate::plane_driver::far_end::tests::ProbeEgress) -> super::EgressProbes {
    use std::sync::Arc;
    let targets: super::Targets = Arc::new(|_: &str, _: &str| {
        Some(MemberTarget {
            base_path: "/v1".into(),
            ..MemberTarget::bare()
        })
    });
    super::PortEgress::new(
        Arc::clone(&rig.egress),
        Arc::new(crate::teller::Kernel::new()),
        "p".into(),
        Accept::default(),
        targets,
    )
    .probes(vec![super::ProbeTarget {
        destination: busbar_kernel_egress::ports::DestinationId::new(1),
        pool: "p".into(),
        qualified_member: "m0".into(),
    }])
}

/// One probe round of member `m0`, whose far end answers `status`, the plane reading the answer as `reads`,
/// within `timeout`: answers every finding the breaker was told as a probe's, after asserting the round
/// was dialled once and told the breaker nothing as organic traffic.
async fn probe_round(
    status: u32,
    reads: Reads,
    timeout: std::time::Duration,
) -> Vec<(
    busbar_kernel_egress::ports::DestinationId,
    busbar_kernel_egress::ports::Outcome,
)> {
    use crate::probe::ProbeTarget as _;
    use std::sync::Arc;
    let rig = crate::plane_driver::far_end::tests::ProbeEgress::answering(status);
    let probes = crate::plane_driver::port_probes::PortProbes::new(
        Arc::new(ProbePlane(reads)),
        Arc::new(probe_walk(&rig)),
        "openai".into(),
        "probe-model".into(),
        Arc::new(NoEffects),
    );
    probes.probe(0, timeout).await;
    assert_eq!(
        rig.opened(),
        1,
        "{status} {reads:?}: the probe was sent once"
    );
    let (observed, probed) = rig.outcomes();
    assert!(
        observed.is_empty(),
        "{status} {reads:?}: a probe is no organic traffic: {observed:?}"
    );
    probed
}

const PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

fn found(
    outcome: busbar_kernel_egress::ports::Outcome,
) -> Vec<(
    busbar_kernel_egress::ports::DestinationId,
    busbar_kernel_egress::ports::Outcome,
)> {
    vec![(busbar_kernel_egress::ports::DestinationId::new(1), outcome)]
}

/// v1.5.5 `test_probe_auth_failure_is_hard_down_not_transient` (PROOF-093-D row 71, P094 ruling on NEEDS
/// 156): a probe answered 401, the plane stating no reading of it, trips the member HARD-DOWN (the breaker's
/// `probed(HardDown)` arms the long sticky cooldown on every cell of the destination, busbar-kernel-breaker
/// `hard_down_all`), and that is the round's one finding: no transient is recorded beside it.
#[tokio::test]
async fn test_probe_auth_failure_is_hard_down_not_transient() {
    use busbar_kernel_egress::ports::Outcome;
    assert_eq!(
        probe_round(401, Reads::Nothing, PROBE_TIMEOUT).await,
        found(Outcome::HardDown),
        "a refused credential is the member's own: hard-down, never retried on the short transient cooldown"
    );
}

/// v1.5.5 `test_probe_server_error_is_transient_not_hard_down` (PROOF-093-D row 72): what the probe service
/// reports reaches the breaker as a probe's finding: Healthy is a success, Unhealthy a transient (never a
/// hard-down), Declined nothing at all; one report, one finding.
#[tokio::test]
async fn test_probe_server_error_is_transient_not_hard_down() {
    use crate::plane_driver::port_probes::ProbeFar as _;
    use crate::plane_driver::port_upstream::ProbeOutcome;
    use busbar_kernel_egress::ports::Outcome;
    let rig = crate::plane_driver::far_end::tests::ProbeEgress::new(true);
    let walk = probe_walk(&rig);
    walk.reported(0, ProbeOutcome::Healthy);
    walk.reported(0, ProbeOutcome::Unhealthy);
    walk.reported(0, ProbeOutcome::Declined);
    let (observed, probed) = rig.outcomes();
    let mut want = found(Outcome::Success);
    want.extend(found(Outcome::Transient { retry_after: None }));
    assert_eq!(probed, want);
    assert!(observed.is_empty(), "{observed:?}");
    assert_eq!(rig.opened(), 0, "a report dials nothing");
}

/// v1.5.5 `test_probe_with_an_unrepresentable_timeout_still_classifies` (PROOF-093-D row 73): a probe given a
/// timeout no deadline can represent (2^63 seconds) still completes, and classifies its 401 as hard-down.
#[tokio::test]
async fn test_probe_with_an_unrepresentable_timeout_still_classifies() {
    use busbar_kernel_egress::ports::Outcome;
    assert_eq!(
        probe_round(
            401,
            Reads::Nothing,
            std::time::Duration::from_secs(1u64 << 63)
        )
        .await,
        found(Outcome::HardDown)
    );
}

/// v1.5.5 `a_client_fault_answer_records_nothing` (PROOF-093-D row 76): a probe answered 400 (the probe's
/// own request was at fault, not the member), the plane stating no reading, records nothing against the
/// member: its one finding is `RecordNothing`, which the breaker folds into no cell.
#[tokio::test]
async fn a_client_fault_answer_records_nothing() {
    use busbar_kernel_egress::ports::Outcome;
    assert_eq!(
        probe_round(400, Reads::Nothing, PROBE_TIMEOUT).await,
        found(Outcome::RecordNothing)
    );
}

/// v1.5.5 `a_probe_answer_the_plane_reads_as_a_fault_records_that_fault` (PROOF-093-D row 78): the plane's
/// reading of a probe's answer is the finding, whatever the transport read: a 400 the plane answers
/// ATTEMPT(RETRY) records a transient, a 502 it answers ATTEMPT(HARD, AUTH) records a hard-down.
#[tokio::test]
async fn a_probe_answer_the_plane_reads_as_a_fault_records_that_fault() {
    use busbar_kernel_egress::ports::Outcome;
    use busbar_plugin_abi::plane::FC_AUTH;
    for (status, reads, outcome) in [
        (
            400,
            Reads::Verdict(ATT_RETRY, FC_SERVER),
            Outcome::Transient { retry_after: None },
        ),
        (502, Reads::Verdict(ATT_HARD, FC_AUTH), Outcome::HardDown),
    ] {
        assert_eq!(
            probe_round(status, reads, PROBE_TIMEOUT).await,
            found(outcome),
            "{status} {reads:?}"
        );
    }
}

/// v1.5.5 `a_probe_answer_the_plane_states_no_reading_of_records_the_tables` (PROOF-093-D row 79): a probe
/// answer the plane states no reading of is recorded by the transport's status table, once: a 502 is a
/// transient. A plane that states F_PROBE_OK speaks for itself (0: a transient, 1: a success).
#[tokio::test]
async fn a_probe_answer_the_plane_states_no_reading_of_records_the_tables() {
    use busbar_kernel_egress::ports::Outcome;
    let transient = Outcome::Transient { retry_after: None };
    assert_eq!(
        probe_round(502, Reads::Nothing, PROBE_TIMEOUT).await,
        found(transient)
    );
    assert_eq!(
        probe_round(502, Reads::Well(false), PROBE_TIMEOUT).await,
        found(transient)
    );
    assert_eq!(
        probe_round(502, Reads::Well(true), PROBE_TIMEOUT).await,
        found(Outcome::Success)
    );
}

/// B-REQUEST-OF: what turning one exchange (12 header fields, 4 KiB body) into the far end's request
/// costs, copied (the exchange cloned first, as the selected path does) against moved, in time and in bytes allocated on this thread. Prints the
/// numbers (run with `--no-capture`); asserts the moved request equals the held one.
#[test]
fn b_request_of_held_against_moved() {
    const CYCLES: usize = 2_000;
    let rich = || UpExchange {
        method: Some("POST".into()),
        path: Some("/v1/chat/completions".into()),
        headers: (0..12)
            .map(|n| (format!("x-field-{n}").into_bytes(), vec![b'v'; 24]))
            .collect(),
        body: vec![b'b'; 4096],
        ..UpExchange::default()
    };
    let spare: Vec<UpExchange> = (0..CYCLES).map(|_| rich()).collect();
    crate::ThreadAllocated::reset();
    let start = std::time::Instant::now();
    let mut kept = Vec::with_capacity(CYCLES);
    for exchange in &spare {
        kept.push(request_of(
            &"lane:a".into(),
            &"pool".into(),
            1,
            exchange.clone(),
        ));
    }
    let held_ns = start.elapsed().as_nanos() as usize / CYCLES;
    let held_bytes = crate::ThreadAllocated::bytes() as usize / CYCLES;
    drop(kept);
    let moved_input: Vec<UpExchange> = (0..CYCLES).map(|_| rich()).collect();
    crate::ThreadAllocated::reset();
    let start = std::time::Instant::now();
    let mut out = Vec::with_capacity(CYCLES);
    for exchange in moved_input {
        out.push(request_of(&"lane:a".into(), &"pool".into(), 1, exchange));
    }
    let moved_ns = start.elapsed().as_nanos() as usize / CYCLES;
    let moved_bytes = crate::ThreadAllocated::bytes() as usize / CYCLES;
    println!(
        "B-REQUEST-OF held: {held_ns} ns, {held_bytes} bytes; moved: {moved_ns} ns, {moved_bytes} bytes"
    );
    assert_eq!(
        out[0],
        request_of(&"lane:a".into(), &"pool".into(), 1, spare[0].clone())
    );
}

/// MONEY (#42): the lane a served member's money is filed under is the lane the rate card is asked
/// about before the member is dialled. A provider model is billed under its configured model name,
/// the root `rate_card:` key (never under the plane's bare session lane, which no card prices);
/// a model the card in force does not name is unpriced and is never dialled; a registration is
/// billed under its plane-qualified name, priced by its plane's own card.
#[test]
fn a_provider_model_is_billed_under_its_model_name_and_a_model_the_card_does_not_price_is_never_dialled(
) {
    use crate::plane_driver::port_upstream::TargetIdentity;
    let model = |name: &str| Candidate {
        identity: TargetIdentity::Model {
            dialect: "openai".into(),
            model: "wire-model".into(),
        },
        qualified_member: format!("llm{}{name}", crate::governance::PLANE_LANE_SEP).into(),
        upstream: name.into(),
        ..candidate()
    };
    let card: std::collections::BTreeMap<String, crate::config::RateEntryCfg> = [(
        "priced".to_string(),
        crate::config::RateEntryCfg {
            input_utok: 2000.0,
            output_utok: 8000.0,
            ..Default::default()
        },
    )]
    .into();
    let cost = crate::cost::CostModel::resolve_parts(Some(&card), 0, &Default::default());

    let priced = model("priced");
    assert_eq!(super::money_lane(&priced), "priced");
    assert!(!cost.model_unpriced(super::money_lane(&priced)));
    let mut tokens = std::collections::BTreeMap::new();
    tokens.insert("input".to_string(), busbar_contract::Count::from(7u64));
    tokens.insert("output".to_string(), busbar_contract::Count::from(3u64));
    assert_eq!(
        cost.price_counts_nanos(super::money_lane(&priced), &tokens),
        Some(38_000_000),
        "7 x 2000 + 3 x 8000 micro-units, in nano-units, exactly"
    );

    let unpriced = model("unpriced");
    assert_eq!(super::money_lane(&unpriced), "unpriced");
    assert!(
        cost.model_unpriced(super::money_lane(&unpriced)),
        "a model the present card does not name is refused before it is dialled"
    );

    let registration = candidate();
    assert_eq!(super::money_lane(&registration), "fixture-member");
}
