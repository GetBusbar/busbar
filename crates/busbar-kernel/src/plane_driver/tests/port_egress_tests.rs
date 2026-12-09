// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The egress half of a port-driven session over a fake far end: how the walk's picks become candidates, how an
//! exchange becomes the far end's request, how its reply is read back piece by piece, how the plane's verdicts
//! reach the breaker, and which dials are judged before they are made.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use busbar_contract::auth_calls::codes::{NO_MEMBER_AUTH_FIELD, SCOPE_REQUEST_FIELD};
use busbar_contract::caps::{Pass, Route};
use busbar_contract::transport::codes::FAULT_CALLER;
use busbar_contract::transport::codes::{
    FAULT_HARD, FAULT_NONE, FAULT_RATE_LIMIT, FAULT_TRANSIENT,
};
use busbar_plugin_sdk::host_side::caller::Accept;
use busbar_plugin_sdk::plane::{
    ATT_HARD, ATT_RETRY, FC_BILLING, FC_CONTEXT_LENGTH, FC_MEMBER_DOWN, FC_RATE_LIMIT,
    FC_RETRY_ELSEWHERE, FC_SERVER, OUTBOUND_NONE,
};
use busbar_ports::plane::core_carrier;

use super::{
    header_affinity, request_of, route_of, EgressWalk, MemberTarget, WalkMembers, WalkSend,
};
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
        member_set: "pool".into(),
        caller_owned: false,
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

    /// A further exchange on the member whose response completed (`WalkSend::open` after the first,
    /// T149): the real far end re-admits it and sends; this one sends it as it sends the first.
    async fn followup(&self, token: &Pass<Route>, request: OutboundRequest) -> bool {
        self.send(token, request).await
    }

    async fn next(&self, _: &Pass<Route>) -> Option<FarPiece> {
        self.pieces.lock().unwrap().pop_front().flatten()
    }

    fn judged_stating(&self, _: &Pass<Route>, fault: u8, _: Option<&str>) {
        self.judged.lock().unwrap().push(fault);
    }

    fn judged_waiting(
        &self,
        token: &Pass<Route>,
        fault: u8,
        retry_after_s: Option<u64>,
        reason: Option<&str>,
    ) {
        self.waits.lock().unwrap().push(retry_after_s);
        self.judged_stating(token, fault, reason);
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
        member_set: "pool".into(),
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

fn target_for(_set: &str, name: &str) -> Option<MemberTarget> {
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
    let make = |_: &Wants, _: Option<&super::RequestMemberSetReceipt>| {
        cell.lock().unwrap().take().unwrap()
    };
    let targets = |pool: &str, name: &str| {
        (pool == "pool" && name == "seat\u{1f}model").then(MemberTarget::bare)
    };
    let verify = crate::plane_driver::verify_step::SeatVerify::new(None, "seat");
    let walk = EgressWalk::new(&make, &tok, &targets, &verify);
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
            member_set: pool.into(),
            caller_owned: false,
            provider: "configured".into(),
        });
    }
    let tok = token();
    let cell = Mutex::new(Some(fake));
    let make = |_: &Wants, _: Option<&super::RequestMemberSetReceipt>| {
        cell.lock().unwrap().take().unwrap()
    };
    let targets = |pool: &str, member: &str| {
        if member != "seat\u{1f}model" {
            return None;
        }
        let mut target = MemberTarget::bare();
        target.identity = crate::plane_driver::port_upstream::TargetIdentity::Catalog {
            wire_format: format!("{pool}-dialect").into(),
            wire_name: format!("{pool}-wire").into(),
        };
        target.resource = Some(format!("{pool}-resource").into());
        Some(target)
    };
    let verify = crate::plane_driver::verify_step::SeatVerify::new(None, "seat");
    let walk = EgressWalk::new(&make, &tok, &targets, &verify);
    for pool in ["fast", "careful"] {
        let picked = finish(walk.members().next(&Wants::default())).unwrap();
        assert_eq!(&*picked.member_set, pool);
        assert_eq!(&*picked.qualified_member, "seat\u{1f}model");
        assert_eq!(
            picked.resource.as_deref(),
            Some(format!("{pool}-resource").as_str())
        );
        picked.with_target(1, "caller-dialect", "alias", |target| {
            assert_eq!(target.protocol, format!("{pool}-dialect"));
            assert_eq!(target.member, format!("{pool}-wire"));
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
    let make = |_: &Wants, _: Option<&super::RequestMemberSetReceipt>| {
        made.fetch_add(1, Ordering::Relaxed);
        cell.lock().unwrap().take().unwrap()
    };
    let verify = crate::plane_driver::verify_step::SeatVerify::new(None, "seat");
    let walk = EgressWalk::new(&make, &tok, &target_for, &verify);
    let mut members = walk.members();
    let got = finish(members.next(&Wants::default())).unwrap();
    assert_eq!(&*got.upstream, "a");
    assert_eq!(&*got.provider, "{\"k\":1}");
    assert_eq!(&*got.base_path, "/v1");
    // The record states 2 (TGT_CALLER_OWNED), which core alone sets: this pick presents no caller's
    // credential, so the candidate states none (DESIGN-REFINE section 13).
    assert_eq!(got.flags, 0);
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
    let make = |w: &Wants, _: Option<&super::RequestMemberSetReceipt>| {
        *seen.lock().unwrap() = Some(w.clone());
        Fake::default()
    };
    let verify = crate::plane_driver::verify_step::SeatVerify::new(None, "seat");
    let walk = EgressWalk::new(&make, &tok, &target_for, &verify);
    let wants = Wants {
        stream: true,
        upstream: Some("pinned".into()),
        sticky: Some("k".into()),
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
    let make = |_: &Wants, _: Option<&super::RequestMemberSetReceipt>| {
        cell.lock().unwrap().take().unwrap()
    };
    let verify = crate::plane_driver::verify_step::SeatVerify::new(None, "seat");
    let walk = EgressWalk::new(&make, &tok, &target_for, &verify);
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
    let make = |_: &Wants, _: Option<&super::RequestMemberSetReceipt>| {
        cell.lock().unwrap().take().unwrap()
    };
    let verify = crate::plane_driver::verify_step::SeatVerify::new(None, "seat");
    let walk = EgressWalk::new(&make, &tok, &target_for, &verify);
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
    let make = |_: &Wants, _: Option<&super::RequestMemberSetReceipt>| {
        cell.lock().unwrap().take().unwrap()
    };
    let verify = crate::plane_driver::verify_step::SeatVerify::new(None, "seat");
    let walk = EgressWalk::new(&make, &tok, &target_for, &verify);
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
        class: busbar_plugin_sdk::plane::FC_AUTH,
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

/// 1.6 growth (plane.rs FC_RETRY_ELSEWHERE, FC_MEMBER_DOWN), by their documented meaning: MEMBER_DOWN = the
/// member is unusable for every request until its breaker recovers (the breaker's hard input, whatever the
/// verdict); RETRY_ELSEWHERE = this member cannot serve this request and another may (nothing counts against
/// the member's health). The older classes read as before.
#[test]
fn member_down_takes_the_member_down_and_retry_elsewhere_counts_nothing_against_it() {
    let failure = |verdict, class| Failure {
        verdict,
        class,
        retry_after_s: 0,
    };
    let told = judged_of(Fake::default(), |m| {
        m.failed(&candidate(), &failure(ATT_RETRY, FC_MEMBER_DOWN));
        m.failed(&candidate(), &failure(ATT_HARD, FC_MEMBER_DOWN));
        m.failed(&candidate(), &failure(ATT_RETRY, FC_RETRY_ELSEWHERE));
        m.failed(&candidate(), &failure(ATT_RETRY, FC_CONTEXT_LENGTH));
        m.failed(&candidate(), &failure(ATT_HARD, FC_BILLING));
    });
    assert_eq!(
        told,
        vec![
            FAULT_HARD,
            FAULT_HARD,
            FAULT_CALLER,
            FAULT_TRANSIENT,
            FAULT_HARD
        ]
    );
}

/// The breaker's reading of an ATT_HARD answer by class (plane.rs: "BILLING and AUTH mark the member
/// hard-down"; docs/circuit-breaker.md "Hard-down vs transient"). A hard-down benches the member for the
/// sticky cooldown on one answer, so only FC_AUTH, FC_BILLING and FC_MEMBER_DOWN give it; any other class,
/// one core does not know included, is a transient that counts toward the trip.
fn fault_of_hard(class: u32) -> u8 {
    super::fault_of(&Failure {
        verdict: ATT_HARD,
        class,
        retry_after_s: 0,
    })
}

#[test]
fn a_hard_auth_answer_is_a_hard_down() {
    assert_eq!(fault_of_hard(busbar_plugin_sdk::plane::FC_AUTH), FAULT_HARD);
}

#[test]
fn a_hard_billing_answer_is_a_hard_down() {
    assert_eq!(fault_of_hard(FC_BILLING), FAULT_HARD);
}

#[test]
fn a_hard_member_down_answer_is_a_hard_down() {
    assert_eq!(fault_of_hard(FC_MEMBER_DOWN), FAULT_HARD);
}

#[test]
fn a_hard_server_answer_is_a_transient_not_a_hard_down() {
    assert_eq!(fault_of_hard(FC_SERVER), FAULT_TRANSIENT);
}

#[test]
fn a_hard_answer_of_a_class_core_does_not_know_is_a_transient_not_a_hard_down() {
    assert_eq!(fault_of_hard(u32::MAX), FAULT_TRANSIENT);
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
    assert_eq!(request.member_set, "pool");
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
fn an_exchange_this_carrier_does_not_send_is_not_a_request() {
    let unsupported = UpExchange {
        carrier: crate::config_validate::schemes::UNCARRIED,
        ..exchange()
    };
    assert!(request_of(&"a".into(), &"p".into(), 1, unsupported).is_none());
    let no_path = UpExchange {
        path: None,
        ..exchange()
    };
    assert!(request_of(&"a".into(), &"p".into(), 1, no_path.clone()).is_none());
    let http = UpExchange {
        carrier: core_carrier::HTTP,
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
            bytes: b"example-status: 0\r\n".to_vec(),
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
            Some(Chunk::Trailers(b"example-status: 0\r\n".to_vec()))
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
        sticky: Some("k".into()),
        ..Wants::default()
    };
    let key = busbar_contract::UnitKey::new(7);
    let route = route_of("pool".into(), key, Accept(Accept::PLAINTEXT), &wants);
    assert_eq!(route.member_set, "pool");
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
    let make = |_: &Wants, _: Option<&super::RequestMemberSetReceipt>| {
        cell.lock().unwrap().take().unwrap()
    };
    let verify = crate::plane_driver::verify_step::SeatVerify::new(None, "seat");
    let walk = EgressWalk::new(&make, &tok, &target_for, &verify);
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
        let make = |_: &Wants, _: Option<&super::RequestMemberSetReceipt>| {
            cell.lock().unwrap().take().unwrap()
        };
        let verify = crate::plane_driver::verify_step::SeatVerify::new(None, "seat");
        let walk = EgressWalk::new(&make, &tok, &target_for, &verify);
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
    let make = |_: &Wants, _: Option<&super::RequestMemberSetReceipt>| {
        cell.lock().unwrap().take().unwrap()
    };
    let verify = crate::plane_driver::verify_step::SeatVerify::new(None, "seat");
    let walk = EgressWalk::new(&make, &tok, &target_for, &verify);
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
        if let (Reads::Verdict(verdict, class), busbar_plugin_sdk::plane::P_HEAD) = (self.0, flags)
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
                busbar_plugin_sdk::plane::F_PROBE_OK,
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
        crate::plane_driver::verify_step::SeatVerify::new(None, "p"),
    )
    .probes(vec![super::ProbeTarget {
        destination: busbar_kernel_egress::ports::DestinationId::new(1),
        member_set: "p".into(),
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
    use std::sync::Arc;
    let rig = crate::plane_driver::far_end::tests::ProbeEgress::answering(status);
    let probes = crate::plane_driver::port_probes::PortProbes::new(
        Arc::new(ProbePlane(reads)),
        Arc::new(probe_walk(&rig)),
        "alpha".into(),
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

/// BUSBAR-5040: a probe whose answer is a definitive failure trips the lane hard-down in every member-set cell
/// at once (`probed(HardDown)`, `hard_down_all`), and that is named as 5040, at warn. A healthy or transient
/// probe names no 5040.
#[tokio::test]
async fn test_a_probe_hard_down_across_all_cells_logs_busbar_5040() {
    use crate::plane_driver::port_probes::ProbeFar as _;
    use crate::plane_driver::port_upstream::ProbeOutcome;
    use busbar_kernel_egress::ports::Outcome;
    #[derive(Clone, Default)]
    struct Lines(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Lines {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let code = crate::diagnostics::LANE_HARD_DOWN_ALL_CELLS
        .banner()
        .to_string();
    for (outcome, hard) in [
        (ProbeOutcome::Healthy, false),
        (ProbeOutcome::Unhealthy, false),
        (ProbeOutcome::Read(Outcome::HardDown), true),
    ] {
        let rig = crate::plane_driver::far_end::tests::ProbeEgress::new(true);
        let walk = probe_walk(&rig);
        let lines = Lines::default();
        let writer = lines.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .without_time()
            .finish();
        tracing::subscriber::with_default(subscriber, || walk.reported(0, outcome));
        let logged = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
        assert_eq!(
            logged.contains(&code),
            hard,
            "{code} names a hard-down across all cells, and only that; got:\n{logged}"
        );
    }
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
    use busbar_plugin_sdk::plane::FC_AUTH;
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
/// about before the member is dialled. A provider model is billed under its plane-qualified model
/// name, the key its plane's own card (`pools.rate_card`, ROOT-TERM-CUT) prices it by (never under
/// the plane's bare session lane, which no card prices); a model the card in force does not name is
/// unpriced and is never dialled; a registration is billed under its plane-qualified name too.
#[test]
fn a_provider_model_is_billed_under_its_model_name_and_a_model_the_card_does_not_price_is_never_dialled(
) {
    use crate::plane_driver::port_upstream::TargetIdentity;
    let model = |name: &str| Candidate {
        identity: TargetIdentity::Catalog {
            wire_format: "alpha".into(),
            wire_name: "wire-model".into(),
        },
        qualified_member: format!("models{}{name}", crate::governance::PLANE_LANE_SEP).into(),
        upstream: name.into(),
        ..candidate()
    };
    // The models plane's own card, composed under its plane as the configuration composes it.
    let plane_card: std::collections::BTreeMap<String, crate::config::RateEntryCfg> = [(
        "priced".to_string(),
        crate::config::RateEntryCfg::of([
            (busbar_contract::test_units::UNIT_INPUT, 2000000),
            (busbar_contract::test_units::UNIT_OUTPUT, 8000000),
            (busbar_contract::test_units::UNIT_CACHE_READ, 0),
            (busbar_contract::test_units::UNIT_CACHE_WRITE, 2000000),
        ]),
    )]
    .into();
    let card = busbar_kernel_ledger::cost::compose_plane_rate_cards(
        None,
        &std::collections::BTreeMap::from([("models".to_string(), plane_card)]),
    );
    let cost = crate::cost::CostBasis::resolve_parts(card.as_ref(), 0, &Default::default());

    let priced = model("priced");
    assert_eq!(
        super::money_lane(&priced),
        format!("models{}priced", crate::governance::PLANE_LANE_SEP)
    );
    assert!(!cost.lane_unpriced(super::money_lane(&priced)));
    let mut tokens = std::collections::BTreeMap::new();
    tokens.insert("input".to_string(), busbar_contract::Count::from(7u64));
    tokens.insert("output".to_string(), busbar_contract::Count::from(3u64));
    assert_eq!(
        cost.price_counts_nanos(super::money_lane(&priced), &tokens),
        Some(38_000_000),
        "7 x 2000 + 3 x 8000 micro-units, in nano-units, exactly"
    );

    let unpriced = model("unpriced");
    assert_eq!(
        super::money_lane(&unpriced),
        format!("models{}unpriced", crate::governance::PLANE_LANE_SEP)
    );
    assert!(
        cost.lane_unpriced(super::money_lane(&unpriced)),
        "a model the present card does not name is refused before it is dialled"
    );

    let registration = candidate();
    assert_eq!(super::money_lane(&registration), "fixture-member");
}

/// The plane instance of the unpriced-walk fixture: its own name, so its catalog binding is its own.
const PRICED_SEAT: &str = "fwdgap4seat";

/// A far end scoped to the request's resolved walk (the walk key its receipt names), whose picks
/// are scripted; it counts the picks it is asked for and records every request it is sent.
struct PricedFar {
    scope: Option<busbar_contract::kept::Text>,
    picks: Mutex<VecDeque<Pick>>,
    asked: AtomicUsize,
    sent: Mutex<Vec<OutboundRequest>>,
}

impl FarEnd for PricedFar {
    fn scope(&self, _: &Pass<Route>) -> Option<crate::plane_driver::RoutedScope> {
        self.scope
            .clone()
            .map(|member_set| crate::plane_driver::RoutedScope {
                member_set,
                container: busbar_contract::kept::Text::EMPTY,
            })
    }

    async fn member(&self, _: &Pass<Route>, _: u32) -> Pick {
        self.asked.fetch_add(1, Ordering::SeqCst);
        self.picks.lock().unwrap().pop_front().unwrap_or_else(spent)
    }

    async fn send(&self, _: &Pass<Route>, request: OutboundRequest) -> bool {
        self.sent.lock().unwrap().push(request);
        false
    }

    async fn next(&self, _: &Pass<Route>) -> Option<FarPiece> {
        None
    }

    async fn write(&self, _: &Pass<Route>, _: OutboundRequest) -> bool {
        false
    }
}

/// The plane's request answer: it declares no usage, so its request is an ordinary (not selected) one.
struct Declares;
impl crate::plane_driver::port_session::Calls for Declares {
    type Session = ();
    fn request(
        &self,
        _: &busbar_ports::plane::PlaneIn<'_>,
        _: &[u8],
        _: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), busbar_ports::PortError> {
        Ok(())
    }
    fn piece(
        &self,
        _: &mut (),
        _: u32,
        _: u32,
        _: u32,
        _: &[u8],
        _: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), busbar_ports::PortError> {
        unreachable!()
    }
    fn rewrite(
        &self,
        _: &mut (),
        _: &[u8],
        _: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), busbar_ports::PortError> {
        unreachable!()
    }
    fn end(
        &self,
        _: (),
        _: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), busbar_ports::PortError> {
        Ok(())
    }
    fn probe(
        &self,
        _: &busbar_ports::plane::TargetIn<'_>,
        _: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), busbar_ports::PortError> {
        unreachable!()
    }
    fn render(
        &self,
        _: &busbar_ports::plane::PlaneIn<'_>,
        _: u32,
        _: &[u8],
        _: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), busbar_ports::PortError> {
        unreachable!()
    }
    fn upstream(
        &self,
        _: &mut (),
        _: &busbar_ports::plane::TargetIn<'_>,
        _: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), busbar_ports::PortError> {
        unreachable!()
    }
}

/// The request's invocation, and nothing it may emit before it is admitted.
struct Invoked(crate::host_services::InvocationContext);
impl crate::plane_driver::port_session::Effects for Invoked {
    fn invocation(&self) -> Option<&crate::host_services::InvocationContext> {
        Some(&self.0)
    }
    fn emit(&self, _: u64, _: &[u8]) {
        panic!("a request that is not admitted emits nothing")
    }
}

struct NoNest;
impl crate::host_services::NestRoute for NoNest {
    fn nest(
        &self,
        _: crate::host_services::InvocationContext,
        _: crate::host_services::Nest,
        _: crate::host_services::NestDone,
    ) {
        panic!("the unpriced-walk request nests no child")
    }
}

struct Posted;
impl crate::plane_driver::EndPost for Posted {
    fn post(&self, _: &crate::teller::UnitCtx, _: crate::teller::Ended) {}
}

/// The seat's catalog (`crate::tests::pools_grammar`): one member `m`, the walk a FORWARD naming
/// `m` resolves to.
fn priced_seat_routes() -> crate::plane_driver::request_admission::RequestRoutes {
    use crate::config::{self, providers};
    use std::sync::Arc;
    crate::tests::bind_llm_plane_as(PRICED_SEAT);
    let grammar = crate::tests::pools_grammar(PRICED_SEAT);
    let definitions = providers::catalog_from_str(
        "provider:\n  protocol: wire\n  base_url: https://upstream.example\n",
        &grammar,
    )
    .unwrap();
    let deployment = config::deploy_from_yaml_str(
        "providers:\n  provider: {api_key: none}\npools:\n  models:\n    m:\n      provider: provider\n      upstream_model: wire-m\n  p: {members: [m]}\n",
        &grammar,
    )
    .unwrap();
    let mut resolved = config::resolve_with_provider_planes(
        &deployment,
        &definitions,
        &[crate::tests::pools_plane(PRICED_SEAT, &["wire"])],
    )
    .unwrap();
    crate::plane_driver::request_admission::RequestRoutes::new(
        PRICED_SEAT,
        Some(Arc::from("pool")),
        Some(Arc::new(resolved.catalogs.remove(PRICED_SEAT).unwrap())),
        None,
    )
    .unwrap()
}

/// One request on [`PRICED_SEAT`] (unit `unit`), admitted for real on its own egress walk as the
/// production path admits it: its walk resolved and its money asked of the real [`PlaneMoney`]
/// over a real `GovState`, under a rate card that prices the one lane `models<SEP>priced`. The walk
/// is then asked for its first member over the plane's scripted `picks`. A `counted` unit's route
/// charges no money unit. Answers the member the walk handed out to be dialled (if any), how many
/// picks the far end was asked for, and how many requests it was sent.
///
/// [`PlaneMoney`]: crate::plane_driver::PlaneMoney
async fn first_member_under_the_card(
    unit: u64,
    picks: Vec<Pick>,
    counted: bool,
) -> (Option<Candidate>, usize, usize) {
    use crate::host_services::{InvocationContext, KernelServices, ServingGeneration};
    use crate::plane_driver::port_admission::{AdmittedUnit, Pending};
    use crate::plane_driver::port_session::Task;
    use crate::plane_driver::request_admission::RequestAllocation;
    use std::collections::BTreeMap;
    use std::sync::Arc;

    // The models plane's own card, composed under its plane as the configuration composes it
    // (as `a_provider_model_is_billed_under_its_model_name_...` composes it): it prices `priced`.
    let plane_card: BTreeMap<String, crate::config::RateEntryCfg> = [(
        "priced".to_string(),
        crate::config::RateEntryCfg::of([
            (busbar_contract::test_units::UNIT_INPUT, 2000000),
            (busbar_contract::test_units::UNIT_OUTPUT, 8000000),
            (busbar_contract::test_units::UNIT_CACHE_READ, 0),
            (busbar_contract::test_units::UNIT_CACHE_WRITE, 2000000),
        ]),
    )]
    .into();
    let card = busbar_kernel_ledger::cost::compose_plane_rate_cards(
        None,
        &BTreeMap::from([("models".to_string(), plane_card)]),
    );
    let groups = BTreeMap::from([(
        "g".to_string(),
        crate::config::groups::GroupCfg {
            enabled: true,
            ..Default::default()
        },
    )]);
    let cost = Arc::new(crate::cost::CostBasis::resolve_parts(
        card.as_ref(),
        0,
        &groups,
    ));

    let gov = Arc::new(
        crate::governance::GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .expect("gov"),
    );
    let money = Arc::new(crate::plane_driver::PlaneMoney::new(
        Arc::clone(&gov),
        Arc::new(Posted),
    ));
    let key = Arc::new(busbar_contract::records::VirtualKey {
        id: "unpriced-walk".into(),
        generation_hash: "h:unpriced-walk".into(),
        name: "unpriced-walk".into(),
        enabled: true,
        group: Some("g".into()),
        allowed_scopes: Some(vec![busbar_contract::records::ScopeRef::of(
            "pool",
            crate::plane_grants::grant::ALL_ITEMS,
        )]),
        revision: 1,
        ..Default::default()
    });
    let core = Arc::new(KernelServices::new());
    let caller = busbar_contract::services::Caller::for_test(
        Arc::from(PRICED_SEAT),
        busbar_contract::kinds::codes::KindCode::Plane,
    );
    let _lease = core.admit_native_invocation(&caller).unwrap();
    assert!(core.units().pre_admitted_for(
        unit,
        &caller,
        crate::host_units::UnitRecord {
            principal: Some(key),
            depth: 0,
            delegate: None,
        }
    ));
    let context = InvocationContext::new(
        Arc::new(ServingGeneration::new(core, Arc::new(NoNest))),
        caller,
        unit,
    )
    .unwrap();

    let allocation = RequestAllocation::new(context.clone(), cost, 100).unwrap();
    let allocation = if counted {
        allocation.counted()
    } else {
        allocation
    };
    let classes: Arc<[String]> = Arc::from(vec!["tokens".to_string()]);
    // The listener's ordinary commit (`port_mount`): the real admission, its rollback, its unit.
    let pending = Arc::new(Pending::new(
        allocation,
        Arc::new(priced_seat_routes()),
        None,
        move |receipt| {
            let request = money
                .admit_existing(
                    receipt
                        .begin()
                        .expect("the walk's receipt begins its commit"),
                    Arc::clone(&classes),
                    crate::plane_driver::FeeRefund::CallerStatus,
                )
                .expect("the request's money is admitted");
            let rollback = money
                .admission_rollback(&request)
                .expect("the admission's rollback is armed");
            let unit = crate::plane_driver::port::Unit {
                ctx: crate::teller::UnitCtx {
                    call: busbar_contract::caps::CallId::UNBOUND,
                    key: request.unit(),
                    origin: busbar_contract::caps::OriginKind::Client,
                    session: None,
                    generation: crate::registry::Generation::FIRST,
                    admin_listener: false,
                    kernel_verb_only: false,
                },
                money: crate::plane_driver::port_money::PortMoney::new(
                    money.clone(),
                    classes,
                    Arc::new(crate::plane_driver::CoreAudit),
                ),
                journal: None,
            };
            Ok(AdmittedUnit::ordinary(request, unit, rollback).expect("the unit is admitted"))
        },
    ));

    // The request's own declaration, from the plane's actual request answer.
    let calls = Declares;
    let effects = Invoked(context.clone());
    let declaration = {
        let input = busbar_ports::plane::PlaneIn {
            route: 1,
            flags: 0,
            auth: 0,
            method: "POST",
            path: "/",
            query: "",
            headers: &[],
            identity: &[],
            request_id: context.unit(),
            carrier: 0,
            work: "",
            ticket_record: &[],
        };
        let (task, _) =
            Task::begin(&calls, &input, &[], &effects).expect("the plane's request begins");
        task.request_declaration()
            .expect("the request states its declaration")
    };

    let tok = token();
    let scripted = Mutex::new(Some(VecDeque::from(picks)));
    let make = |_: &Wants, receipt: Option<&super::RequestMemberSetReceipt>| PricedFar {
        scope: receipt
            .and_then(|receipt| receipt.walk_key())
            .map(|key| key.into()),
        picks: Mutex::new(scripted.lock().unwrap().take().unwrap_or_default()),
        asked: AtomicUsize::new(0),
        sent: Mutex::new(Vec::new()),
    };
    let verify = crate::plane_driver::verify_step::SeatVerify::new(None, "seat");
    let walk = EgressWalk::new(&make, &tok, &target_for, &verify)
        .pending(Arc::clone(&pending))
        .expect("the walk is the request's own");
    let wants = Wants {
        member: Some("m".into()),
        ..Wants::default()
    };
    let mut members = walk.members();
    pending
        .admit(Some(&mut members), Some(&wants), declaration)
        .expect("the request is admitted on its walk");
    assert!(
        pending.admitted().is_some(),
        "the walk below runs under a live admission"
    );
    let picked = members.next(&wants).await;
    let far = walk
        .far()
        .expect("the admitted walk's far end was built from its receipt");
    let asked = far.asked.load(Ordering::SeqCst);
    let sent = far.sent.lock().unwrap().len();
    (picked, asked, sent)
}

/// A far end scoped to the request's resolved walk that shows one candidate, the seat's member `m`, served by
/// the configured provider `provider`; it counts every pick and send it is asked for.
struct ShownFar {
    scope: Option<busbar_contract::kept::Text>,
    picks: AtomicUsize,
    sent: AtomicUsize,
}

impl FarEnd for ShownFar {
    fn scope(&self, _: &Pass<Route>) -> Option<crate::plane_driver::RoutedScope> {
        self.scope
            .clone()
            .map(|member_set| crate::plane_driver::RoutedScope {
                member_set,
                container: busbar_contract::kept::Text::EMPTY,
            })
    }

    fn candidates(
        &self,
        _: &Pass<Route>,
        _: crate::hooks::RequestedSignals,
        each: &mut dyn FnMut(crate::plane_driver::CandidateFacts, &busbar_contract::kept::Text),
    ) -> bool {
        let name = busbar_contract::kept::Text::from("m");
        each(
            crate::plane_driver::CandidateFacts {
                wire_name: name.clone(),
                provider: "provider".into(),
                ..Default::default()
            },
            &name,
        );
        true
    }

    async fn member(&self, _: &Pass<Route>, _: u32) -> Pick {
        self.picks.fetch_add(1, Ordering::SeqCst);
        spent()
    }

    async fn send(&self, _: &Pass<Route>, _: OutboundRequest) -> bool {
        self.sent.fetch_add(1, Ordering::SeqCst);
        false
    }

    async fn next(&self, _: &Pass<Route>) -> Option<FarPiece> {
        None
    }

    async fn write(&self, _: &Pass<Route>, _: OutboundRequest) -> bool {
        false
    }
}

/// S-LLM-PROVIDER-MISMATCH, 1A RULING (m): a request whose W_PROVIDER no member of its resolved walk is served
/// by is refused AT WALK RESOLUTION, before its money is asked: the 404 `no_destination` (`R_NOT_FOUND`), as a
/// name no route serves is, with the request's one admission callback never run (no unit opened, no budget
/// held or spent, no fee counted, no usage unit), nothing picked or sent, one `provider_unserved` audit row.
/// The control: a provider that serves the walk's member reaches the money as before.
#[tokio::test]
async fn an_unserved_provider_is_refused_at_walk_resolution_before_any_money() {
    use crate::host_services::{InvocationContext, KernelServices, ServingGeneration};
    use crate::plane_driver::port_admission::Pending;
    use crate::plane_driver::port_session::{SessionError, Task};
    use crate::plane_driver::request_admission::RequestAllocation;
    use std::sync::Arc;

    for (unit, word, money_asked) in [(4_201, "elsewhere", false), (4_202, "provider", true)] {
        let key = Arc::new(busbar_contract::records::VirtualKey {
            id: "unserved-provider".into(),
            generation_hash: "h:unserved-provider".into(),
            name: "unserved-provider".into(),
            enabled: true,
            group: Some("g".into()),
            allowed_scopes: Some(vec![busbar_contract::records::ScopeRef::of(
                "pool",
                crate::plane_grants::grant::ALL_ITEMS,
            )]),
            revision: 1,
            ..Default::default()
        });
        let core = Arc::new(KernelServices::new());
        let caller = busbar_contract::services::Caller::for_test(
            Arc::from(PRICED_SEAT),
            busbar_contract::kinds::codes::KindCode::Plane,
        );
        let _lease = core.admit_native_invocation(&caller).unwrap();
        assert!(core.units().pre_admitted_for(
            unit,
            &caller,
            crate::host_units::UnitRecord {
                principal: Some(key),
                depth: 0,
                delegate: None,
            }
        ));
        let context = InvocationContext::new(
            Arc::new(ServingGeneration::new(core, Arc::new(NoNest))),
            caller,
            unit,
        )
        .unwrap();
        let groups = std::collections::BTreeMap::from([(
            "g".to_string(),
            crate::config::groups::GroupCfg {
                enabled: true,
                ..Default::default()
            },
        )]);
        let cost = Arc::new(crate::cost::CostBasis::resolve_parts(None, 0, &groups));
        let allocation = RequestAllocation::new(context.clone(), cost, 100).unwrap();
        // The request's one admission callback: it opens the unit and asks the money. Counted, then refused
        // with a status no path here answers, so a run is seen and nothing is held.
        let asked = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&asked);
        let pending = Arc::new(Pending::new(
            allocation,
            Arc::new(priced_seat_routes()),
            None,
            move |_receipt| {
                counted.fetch_add(1, Ordering::SeqCst);
                Err(crate::refusal::ClientRefusal {
                    status: 599,
                    code: 0,
                    text: "the money was asked".into(),
                })
            },
        ));
        let calls = Declares;
        let effects = Invoked(context.clone());
        let declaration = {
            let input = busbar_ports::plane::PlaneIn {
                route: 1,
                flags: 0,
                auth: 0,
                method: "POST",
                path: "/",
                query: "",
                headers: &[],
                identity: &[],
                request_id: context.unit(),
                carrier: 0,
                work: "",
                ticket_record: &[],
            };
            let (task, _) =
                Task::begin(&calls, &input, &[], &effects).expect("the plane's request begins");
            task.request_declaration()
                .expect("the request states its declaration")
        };
        let tok = token();
        let make = |_: &Wants, receipt: Option<&super::RequestMemberSetReceipt>| ShownFar {
            scope: receipt
                .and_then(|receipt| receipt.walk_key())
                .map(|key| key.into()),
            picks: AtomicUsize::new(0),
            sent: AtomicUsize::new(0),
        };
        let audit = Arc::new(crate::trust::plane_book::TrustAudit::recording());
        let verify = crate::plane_driver::verify_step::SeatVerify {
            book: None,
            audit: Arc::clone(&audit),
            plane: Arc::from(PRICED_SEAT),
        };
        let walk = EgressWalk::new(&make, &tok, &target_for, &verify)
            .pending(Arc::clone(&pending))
            .expect("the walk is the request's own");
        let wants = Wants {
            member: Some("m".into()),
            provider: Some(word.into()),
            ..Wants::default()
        };
        let mut members = walk.members();
        let admitted = pending.admit(Some(&mut members), Some(&wants), declaration);
        assert_eq!(
            asked.load(Ordering::SeqCst),
            usize::from(money_asked),
            "{word}: the money is asked only for a provider the walk serves"
        );
        assert!(pending.admitted().is_none(), "{word}: no unit is opened");
        let far = walk
            .far()
            .expect("the walk's far end was built from its receipt");
        assert_eq!(
            far.picks.load(Ordering::SeqCst),
            0,
            "{word}: nothing picked"
        );
        assert_eq!(far.sent.load(Ordering::SeqCst), 0, "{word}: nothing sent");
        if money_asked {
            assert!(
                matches!(&admitted, Err(SessionError::AdmissionRefused(r)) if r.status == 599),
                "{word}: {admitted:?}"
            );
            assert!(audit.actions().is_empty(), "{:?}", audit.actions());
        } else {
            assert!(
                matches!(
                    &admitted,
                    Err(SessionError::AdmissionRefused(r))
                        if r.status == 404
                            && r.code == busbar_plugin_sdk::fail::refused::R_NOT_FOUND
                ),
                "{word}: {admitted:?}"
            );
            assert_eq!(audit.actions(), ["provider_unserved".to_owned()]);
        }
    }
}

/// MONEY (#42, FWD-GAP-4): through the live walk, with the request's real admission attached
/// (`EgressWalk::pending`), a member whose lane the rate card in force cannot price is never handed
/// out to be dialled: the walk passes it over and hands out the next member, which the card prices;
/// with only the unpriced member to pick, the walk ends with nothing dialled. A call is refused
/// before it is served, never served as free. The control: a counted unit (its route charges no
/// money unit) is priced at nothing, so the same unpriced member is walked as any other.
#[tokio::test]
async fn an_unpriced_member_is_skipped_by_the_walk_and_the_next_priced_member_is_dialled() {
    let lane = |name: &str| format!("models{}{name}", crate::governance::PLANE_LANE_SEP);

    let (picked, asked, sent) = first_member_under_the_card(
        4_101,
        vec![member(&lane("unpriced")), member(&lane("priced"))],
        false,
    )
    .await;
    assert_eq!(
        picked.as_ref().map(super::money_lane),
        Some(lane("priced").as_str()),
        "the walk hands out the priced member, never the unpriced one before it"
    );
    assert_eq!(
        asked, 2,
        "the unpriced member was picked and passed over before the priced one was handed out"
    );
    assert_eq!(sent, 0, "nothing is sent while the walk chooses");

    let (picked, asked, sent) =
        first_member_under_the_card(4_102, vec![member(&lane("unpriced"))], false).await;
    assert_eq!(
        picked.as_ref().map(super::money_lane),
        None,
        "with only the unpriced member picked, the walk ends: nothing is dialled"
    );
    assert_eq!(asked, 2, "the unpriced member, then the pool's end");
    assert_eq!(sent, 0, "nothing was dialled");

    let (picked, _, _) =
        first_member_under_the_card(4_103, vec![member(&lane("unpriced"))], true).await;
    assert_eq!(
        picked.as_ref().map(super::money_lane),
        Some(lane("unpriced").as_str()),
        "a counted unit is priced at nothing: no lane is unpriced for it"
    );
}

/// OWED-095 P095-46 (PROOF-093-G rows 24/25): the per-attempt cap a pool member is staged with, as the
/// native provider catalog resolves it (`off_path::plane_provider_catalog::add_member_set`; the root copies
/// it onto the walked member, `root::plane_seats::extend_catalog`).
/// OPERATOR-EGRESS (DECISIONS-LOG 19 Nov 20:39, SECURITY): the far end of an operator egress is the
/// instance's own pool narrowed to the ONE member the plane names, when an operator may reach it,
/// and to nothing otherwise: no spill or fallback to another member, nothing dialled for an empty
/// or unknown name, and never a member that relays a caller's own credential (by its configured
/// binding or as a passthrough pool member), since an operator egress has no caller.
#[tokio::test]
async fn an_operator_egress_reaches_only_the_one_named_member_an_operator_may_reach() {
    use std::sync::Arc;

    use crate::plane_driver::far_end::tests::ProbeEgress;

    fn walk_over(rig: &ProbeEgress) -> super::PortEgress {
        let targets: super::Targets = Arc::new(|_: &str, _: &str| Some(MemberTarget::bare()));
        super::PortEgress::new(
            Arc::clone(&rig.egress),
            Arc::new(crate::teller::Kernel::new()),
            "p".into(),
            Accept::default(),
            targets,
            crate::plane_driver::verify_step::SeatVerify::new(None, "p"),
        )
    }

    fn request() -> OutboundRequest {
        OutboundRequest {
            text: false,
            member: busbar_contract::kept::Text::EMPTY,
            member_set: busbar_contract::kept::Text::EMPTY,
            attempt_no: 1,
            verb: b"POST".to_vec(),
            target: b"/connect".to_vec(),
            fields: vec![(b"content-type".to_vec(), b"application/json".to_vec())],
            body: b"{}".to_vec(),
            need: 0,
            scope: None,
            no_member_auth: false,
            open_body: false,
            origin_path: false,
        }
    }

    let t = token();
    let wants = Wants::default();

    // The named member an operator may reach: walked, dialled, and nothing else after it.
    let rig = ProbeEgress::pair();
    let walk = walk_over(&rig);
    let far = walk.operator_far_end("m0", &wants);
    assert!(
        matches!(far.member(&t, 1).await, Pick::Member { name, .. } if name == "m0"),
        "the named member is walked"
    );
    assert!(far.send(&t, request()).await, "and dialled");
    while let Some(piece) = far.next(&t).await {
        far.judged(&t, FAULT_NONE);
        if piece.last {
            break;
        }
    }
    assert!(
        !matches!(far.member(&t, 2).await, Pick::Member { .. }),
        "no other member of the pool is ever walked after it"
    );
    let opened = rig.opened_urls();
    assert_eq!(opened.len(), 1, "one dial: {opened:?}");
    assert!(opened[0].starts_with("https://a.test/"), "{opened:?}");

    // No name, an unknown name: no member.
    for named in ["", "nobody"] {
        let rig = ProbeEgress::pair();
        let walk = walk_over(&rig);
        let far = walk.operator_far_end(named, &wants);
        assert!(
            !matches!(far.member(&t, 1).await, Pick::Member { .. }),
            "{named:?}: an operator egress reaches no member"
        );
        assert!(
            rig.opened_urls().is_empty(),
            "{named:?}: nothing is dialled"
        );
    }

    // A Caller-source member (the caller brings the key; BYOK-MODEL) is never reached by an operator: the
    // operator egress has no caller, and its source is read off its selected row.
    let mut rig = ProbeEgress::pair();
    Arc::get_mut(&mut rig.egress)
        .expect("the rig's walk is not shared yet")
        .routes
        .get_mut(&busbar_kernel_egress::ports::DestinationId::new(1))
        .unwrap()
        .auth = Some(crate::plane_driver::far_end::tests::byok_far_end_tests::caller_binding(0).0);
    let walk = walk_over(&rig);
    let far = walk.operator_far_end("m0", &wants);
    assert!(
        !matches!(far.member(&t, 1).await, Pick::Member { .. }),
        "a Caller-source pool member is never an operator's far end"
    );
    assert!(rig.opened_urls().is_empty(), "nothing is dialled");
}

mod staged_attempt_caps {
    use crate::plane_driver::provider_catalog::ProviderPlane;

    const CATALOG: &str = "p:\n  protocol: wire-a\n  base_url: https://upstream.example/api\n";
    const SCHEMA: &str = r#"{"type":"object","properties":{},"additionalProperties":false}"#;
    /// `patient` states a model cap, `plain` none; `fast` overrides `patient`'s for its member and
    /// states none for `plain`; `slow` states none of its own.
    const DEPLOY: &str = "providers:\n  p:\n    api_key: {module: fixture-secret, settings: {slot: lane-key}}\npools:\n  models:\n    patient:\n      provider: p\n      attempt_timeout_ms: 10000\n    plain:\n      provider: p\n  fast:\n    members:\n      - model: patient\n        attempt_timeout_ms: 50\n      - model: plain\n  slow:\n    members:\n      - model: patient\n";

    /// The cap the route `selector` (a pool, or a model named directly) stages for its member `model`.
    fn staged(selector: &str, model: &str) -> Option<u64> {
        let grammar = crate::tests::pools_grammar("chat");
        let definitions = crate::config::providers::catalog_from_str(CATALOG, &grammar)
            .expect("catalog core grammar");
        let deploy =
            crate::config::deploy_from_yaml_str(DEPLOY, &grammar).expect("deployment core grammar");
        let planes = [ProviderPlane {
            instance: "chat".into(),
            image: "image-chat".into(),
            protocols: ["wire-a".to_owned()].into(),
            schema: SCHEMA.into(),
            member_paths: vec!["/models/*".into()],
            group_paths: vec!["/*".into()],
            words: busbar_contract::member_set::MemberSetWords {
                set: "pool",
                sets: "pools",
                member: "model",
                members: "models",
            },
            want_keys: vec!["context_max".into()],
            settings_schema: Some(super::LLM_SETTINGS_SCHEMA.into()),
            caller_carriers: Vec::new(),
        }];
        let resolved = crate::config::resolve_with_provider_planes(&deploy, &definitions, &planes)
            .unwrap_or_else(|errors| panic!("{errors:?}"));
        let plan = &resolved.catalogs["chat"];
        let key = plan
            .select(selector)
            .unwrap_or_else(|| panic!("route `{selector}` is staged"));
        plan.target(key, &format!("chat\u{1f}{model}"))
            .unwrap_or_else(|| panic!("`{model}` is a member of `{selector}`"))
            .attempt_timeout_ms
    }

    /// v1.5.5 `test_no_cap_anywhere_is_none` (cut-root/TESTS.tsv:479, P094 ruling): a member whose model,
    /// pool and own entry state no `attempt_timeout_ms` is staged with none (no invented cap), in a pool
    /// and on its direct route alike; the caps that are configured are staged beside it.
    #[test]
    fn test_no_cap_anywhere_is_none() {
        assert_eq!(
            staged("fast", "plain"),
            None,
            "no cap anywhere: none staged"
        );
        assert_eq!(staged("plain", "plain"), None, "nor on its direct route");
        assert_eq!(
            staged("fast", "patient"),
            Some(50),
            "the member's own cap beats its model's"
        );
        assert_eq!(
            staged("slow", "patient"),
            Some(10_000),
            "a member with none takes its model's"
        );
    }

    /// v1.5.5 `test_empty_cands_uses_model_default` (cut-root/TESTS.tsv:480): a route naming a model
    /// directly (no pool) stages the model's own cap, and none when the model states none.
    #[test]
    fn test_empty_cands_uses_model_default() {
        assert_eq!(staged("patient", "patient"), Some(10_000));
        assert_eq!(staged("plain", "plain"), None);
    }
}

/// OWED-095 P095-46 (PROOF-093-G rows 29-33): what the native walk tells the breaker, and when. The walk
/// runs over the rig's member `m0` (pool `p`, destination 1) with the production breaker unit behind it,
/// bound as the root binds it, and a manual clock an hour ahead of the wall.
mod walked_breaker {
    use std::sync::{Arc, Mutex};

    use busbar_contract::caps::{Pass, Route};
    use busbar_contract::clock::{HostClock, Manual, Reading};
    use busbar_contract::transport::codes::FAULT_NONE;
    use busbar_kernel_breaker::cfg::BreakerCfg;
    use busbar_kernel_breaker::{BreakerUnit, LaneState};
    use busbar_kernel_egress::ports::{
        Admit, Breaker, Classified, DestinationId, Outcome, Unavailable, UpstreamStatus,
    };
    use busbar_plugin_sdk::host_side::caller::Accept;

    use crate::plane_driver::far_end::tests::ProbeEgress;
    use crate::plane_driver::port_probes::ProbeFar as _;
    use crate::plane_driver::port_upstream::ProbeOutcome;
    use crate::plane_driver::route::{FarEnd, OutboundRequest, Pick};
    use crate::plane_driver::{fixed_breaker, BreakerSource, Egress, UnitRoute};

    const POOL: &str = "p";
    const DEST: DestinationId = DestinationId::new(1);

    /// The production breaker unit, bound as `root::adapters::BreakerAdapter` binds it (every pool cell and
    /// the default cell on the default ladder, `store::set_breaker_cfg(None)`), recording every clock
    /// reading it is handed and what for.
    struct Walked {
        unit: BreakerUnit,
        cfg: BreakerCfg,
        told: Mutex<Vec<(&'static str, Option<Outcome>, u64)>>,
    }

    impl Walked {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                unit: BreakerUnit::new(),
                cfg: crate::store::set_breaker_cfg(None),
                told: Mutex::default(),
            })
        }

        fn note(&self, what: &'static str, outcome: Option<Outcome>, now: u64) {
            self.told.lock().unwrap().push((what, outcome, now));
        }

        /// Every reading handed for `what`.
        fn nows(&self, what: &str) -> Vec<u64> {
            self.told
                .lock()
                .unwrap()
                .iter()
                .filter(|(w, _, _)| *w == what)
                .map(|(_, _, now)| *now)
                .collect()
        }

        /// How many outcomes the walk recorded on its cells (`observe`), and how many were failures.
        fn observed(&self) -> (usize, usize) {
            let told = self.told.lock().unwrap();
            let recorded = told
                .iter()
                .filter(|(w, o, _)| *w == "observe" && *o != Some(Outcome::RecordNothing))
                .count();
            let failed = told
                .iter()
                .filter(|(w, o, _)| {
                    *w == "observe"
                        && matches!(
                            o,
                            Some(Outcome::Transient { .. } | Outcome::RateLimit { .. })
                        )
                })
                .count();
            (recorded, failed)
        }

        /// `(outcomes, errors)` in the `pool` cell's window at `now`.
        fn window(&self, pool: &str, now: u64) -> (usize, usize) {
            self.unit
                .cell(pool, DEST)
                .outcomes_in_window(now, self.cfg.trip.window_s)
        }

        fn state(
            &self,
            pool: &str,
            destination: DestinationId,
            now: u64,
            t: &Pass<Route>,
        ) -> LaneState {
            busbar_kernel_breaker::Breaker::state(&self.unit, pool, destination, now, t)
        }
    }

    impl Breaker for Walked {
        fn try_admit(
            &self,
            pool: &str,
            destination: DestinationId,
            now: u64,
        ) -> Result<Admit, Unavailable> {
            self.note("try_admit", None, now);
            self.unit
                .try_admit(pool, destination, now)
                .map_err(|state| match state {
                    LaneState::Suppressed { until } => Unavailable::BreakerOpen { until },
                    LaneState::BudgetExhausted => Unavailable::BudgetExhausted,
                    LaneState::ProbeInFlight | LaneState::Ready => Unavailable::ProbeInFlight,
                })
        }

        fn unavailable(
            &self,
            pool: &str,
            destination: DestinationId,
            now: u64,
            token: &Pass<Route>,
        ) -> Option<Unavailable> {
            match self.state(pool, destination, now, token) {
                LaneState::Ready => None,
                LaneState::Suppressed { until } => Some(Unavailable::BreakerOpen { until }),
                LaneState::BudgetExhausted => Some(Unavailable::BudgetExhausted),
                LaneState::ProbeInFlight => Some(Unavailable::ProbeInFlight),
            }
        }

        fn ready(
            &self,
            pool: &str,
            destination: DestinationId,
            now: u64,
            token: &Pass<Route>,
        ) -> bool {
            matches!(self.state(pool, destination, now, token), LaneState::Ready)
        }

        fn admissible(&self, destination: DestinationId) -> bool {
            self.unit.budget_remaining(destination) != Some(0)
        }

        fn cooldown_remaining(
            &self,
            pool: &str,
            destination: DestinationId,
            now: u64,
            token: &Pass<Route>,
        ) -> u64 {
            match self.state(pool, destination, now, token) {
                LaneState::Suppressed { until } => until.saturating_sub(now),
                _ => 0,
            }
        }

        fn classify(&self, _: DestinationId, status: UpstreamStatus) -> Classified {
            use busbar_kernel_breaker::classify::Reading as Answer;
            let reading = if status.class.is_none() && status.fault.is_none() {
                Answer::NoAnswer
            } else {
                Answer::Answered(status.fault)
            };
            busbar_kernel_breaker::port::classify_upstream(
                busbar_kernel_breaker::port::UpstreamStatus {
                    retry_after: status.retry_after,
                    reading,
                },
            )
        }

        fn observe(
            &self,
            pool: &str,
            destination: DestinationId,
            outcome: Outcome,
            now: u64,
            token: &Pass<Route>,
        ) -> bool {
            self.note("observe", Some(outcome), now);
            busbar_kernel_breaker::Breaker::observe(
                &self.unit,
                pool,
                destination,
                outcome,
                &self.cfg,
                now,
                token,
            )
        }

        fn suppressed_since(&self, destination: DestinationId, now: u64) -> Option<u64> {
            self.unit.suppressed_since(destination, now)
        }

        fn probed(
            &self,
            destination: DestinationId,
            outcome: Outcome,
            now: u64,
            token: &Pass<Route>,
        ) {
            self.note("probed", Some(outcome), now);
            self.unit.probed(
                destination,
                outcome,
                &|_| Some(self.cfg.clone()),
                now,
                token,
            );
        }

        fn release_probe(&self, pool: &str, destination: DestinationId, epoch: u64, now: u64) {
            self.note("release_probe", None, now);
            self.unit.release_probe(pool, destination, epoch);
        }

        fn spend_budget(&self, destination: DestinationId) -> bool {
            self.unit.spend_budget(destination)
        }

        fn refund_budget(&self, destination: DestinationId) {
            self.unit.refund_budget(destination);
        }
    }

    /// The walk's own clock, an hour ahead of the wall (a reading taken from the wall instead lands an hour
    /// before the walk's, outside its window and past its cooldowns), and its whole seconds.
    fn walk_clock() -> (HostClock, Manual, u64) {
        const HOUR_NS: u64 = 3_600 * 1_000_000_000;
        let wall = busbar_contract::clock::system_now();
        let (clock, manual) = HostClock::manual(Reading {
            wall_ns: wall.wall_ns + HOUR_NS,
            mono_ns: wall.mono_ns,
        });
        (clock, manual, (wall.wall_ns + HOUR_NS) / 1_000_000_000)
    }

    /// `rig`'s walk with `breaker` behind it and `clock` as its clock.
    fn walked(rig: &ProbeEgress, breaker: BreakerSource, clock: HostClock) -> Arc<Egress> {
        let e = &rig.egress;
        Arc::new(Egress {
            caller: e.caller,
            conns: Arc::clone(&e.conns),
            breaker,
            capacity: Arc::clone(&e.capacity),
            clock,
            journal: Arc::clone(&e.journal),
            telemetry: Arc::clone(&e.telemetry),
            member_sets: e.member_sets.clone(),
            routes: e.routes.clone(),
            stream_ceiling_secs: e.stream_ceiling_secs,
            stated_ceiling_secs: e.stated_ceiling_secs,
            error_body_max: e.error_body_max,
            request_body_max: e.request_body_max,
            caller_fields: e.caller_fields.clone(),
            described: Default::default(),
        })
    }

    fn fixed(breaker: &Arc<Walked>) -> BreakerSource {
        fixed_breaker(Arc::clone(breaker) as Arc<dyn Breaker>)
    }

    /// The production probe walk over `egress`: one probe target per `(pool, m0)`, all on destination 1.
    fn probes(egress: &Arc<Egress>, pools: &[&str]) -> super::super::EgressProbes {
        let targets: super::super::Targets = Arc::new(|_: &str, _: &str| {
            Some(super::super::MemberTarget {
                base_path: "/v1".into(),
                ..super::super::MemberTarget::bare()
            })
        });
        super::super::PortEgress::new(
            Arc::clone(egress),
            Arc::new(crate::teller::Kernel::new()),
            POOL.into(),
            Accept::default(),
            targets,
            crate::plane_driver::verify_step::SeatVerify::new(None, POOL),
        )
        .probes(
            pools
                .iter()
                .map(|pool| super::super::ProbeTarget {
                    destination: DEST,
                    member_set: (*pool).into(),
                    qualified_member: "m0".into(),
                })
                .collect(),
        )
    }

    fn request() -> OutboundRequest {
        OutboundRequest {
            text: false,
            member: busbar_contract::kept::Text::EMPTY,
            member_set: busbar_contract::kept::Text::EMPTY,
            attempt_no: 1,
            verb: b"POST".to_vec(),
            target: b"/chat".to_vec(),
            fields: vec![(b"content-type".to_vec(), b"application/json".to_vec())],
            body: b"{}".to_vec(),
            need: 0,
            scope: None,
            no_member_auth: false,
            open_body: false,
            origin_path: false,
        }
    }

    fn route() -> UnitRoute {
        UnitRoute {
            member_set: POOL.into(),
            ..UnitRoute::default()
        }
    }

    /// One organic unit over `egress`: `m0` picked, the request sent, the answer read to its end.
    async fn one_unit(egress: &Egress) {
        let t = super::token();
        let far = egress.unit(route());
        assert!(
            matches!(far.member(&t, 1).await, Pick::Member { .. }),
            "the walk picks m0"
        );
        assert!(far.send(&t, request()).await, "the request is sent");
        while let Some(piece) = far.next(&t).await {
            far.judged(&t, FAULT_NONE);
            if piece.last {
                break;
            }
        }
    }

    /// v1.5.5 `a_success_is_recorded_on_the_walks_clock` (cut-root/TESTS.tsv:486): the port walk records
    /// every outcome, a success among them, at its own clock's reading, never the wall's: six served units
    /// and one answered 503 all land in the cell's window read at the walk's clock.
    #[tokio::test]
    async fn a_success_is_recorded_on_the_walks_clock() {
        let (clock, _manual, walk_secs) = walk_clock();
        let breaker = Walked::new();
        let (served, failing) = (ProbeEgress::answering(200), ProbeEgress::answering(503));
        let ok = walked(&served, fixed(&breaker), clock.clone());
        let bad = walked(&failing, fixed(&breaker), clock);
        for _ in 0..6 {
            one_unit(&ok).await;
        }
        one_unit(&bad).await;
        let observed = breaker.nows("observe");
        assert!(
            observed.iter().all(|now| *now == walk_secs),
            "every outcome is recorded at the walk's reading {walk_secs}: {observed:?}"
        );
        let (recorded, failed) = breaker.observed();
        assert!(
            recorded - failed >= 6 && failed >= 1,
            "the six successes and the failure were recorded: {:?}",
            breaker.told.lock().unwrap()
        );
        assert_eq!(
            breaker.window(POOL, walk_secs),
            (recorded, failed),
            "the window at the walk's clock holds every outcome the walk recorded"
        );
    }

    /// v1.5.5 `a_probe_success_joins_the_walks_window` (cut-root/TESTS.tsv:487): a probe's success is
    /// recorded at the walk's clock, so it sits in the window the walk's own outcomes are judged in.
    #[tokio::test]
    async fn a_probe_success_joins_the_walks_window() {
        let (clock, _manual, walk_secs) = walk_clock();
        let breaker = Walked::new();
        let (served, failing) = (ProbeEgress::answering(200), ProbeEgress::answering(503));
        let ok = walked(&served, fixed(&breaker), clock.clone());
        let bad = walked(&failing, fixed(&breaker), clock);
        one_unit(&ok).await;
        let far = probes(&ok, &[POOL]);
        for _ in 0..5 {
            far.reported(0, ProbeOutcome::Healthy);
        }
        one_unit(&bad).await;
        assert_eq!(
            breaker.nows("probed"),
            vec![walk_secs; 5],
            "every probe success is recorded at the walk's reading"
        );
        let (recorded, failed) = breaker.observed();
        assert!(failed >= 1 && recorded > failed);
        assert_eq!(
            breaker.window(POOL, walk_secs),
            (recorded + 5, failed),
            "the probes' successes sit in the window the walk's failures are judged in"
        );
    }

    /// v1.5.5 `probe_failures_and_hard_downs_cool_on_the_walks_clock` (cut-root/TESTS.tsv:488): a failed
    /// probe benches the member on the walk's clock (its cooldown is still running when read at the walk's
    /// reading, an hour after the wall's), and the walk's hard-down parks every cell of the member for the
    /// whole sticky cooldown, read at the walk's clock.
    #[tokio::test]
    async fn probe_failures_and_hard_downs_cool_on_the_walks_clock() {
        let t = super::token();
        let served = ProbeEgress::answering(200);

        let (clock, _manual, walk_secs) = walk_clock();
        let breaker = Walked::new();
        let ok = walked(&served, fixed(&breaker), clock);
        one_unit(&ok).await;
        probes(&ok, &[POOL]).reported(0, ProbeOutcome::Unhealthy);
        assert_eq!(breaker.nows("probed"), vec![walk_secs]);
        for pool in ["", POOL] {
            let cooling = breaker.cooldown_remaining(pool, DEST, walk_secs, &t);
            assert!(
                (1..=breaker.cfg.max_cooldown_secs).contains(&cooling),
                "a failed probe benches cell {pool:?} on the walk's clock: {cooling}"
            );
        }

        let (clock, _manual, walk_secs) = walk_clock();
        let breaker = Walked::new();
        let refused = ProbeEgress::answering(401);
        one_unit(&walked(&served, fixed(&breaker), clock.clone())).await;
        one_unit(&walked(&refused, fixed(&breaker), clock)).await;
        assert!(
            breaker
                .told
                .lock()
                .unwrap()
                .iter()
                .any(|(w, o, now)| *w == "observe"
                    && *o == Some(Outcome::HardDown)
                    && *now == walk_secs),
            "the walk recorded the 401 hard-down at its reading: {:?}",
            breaker.told.lock().unwrap()
        );
        let sticky = breaker.unit.hard_down_cooldown_secs();
        for pool in ["", POOL] {
            assert_eq!(
                breaker.cooldown_remaining(pool, DEST, walk_secs, &t),
                sticky,
                "the walk's hard-down parks cell {pool:?} for the sticky cooldown, read at the walk's clock"
            );
        }
    }

    /// v1.5.5 `a_successful_probe_counts_once_on_the_lanes_ok_whatever_its_pools` (cut-root/TESTS.tsv:485):
    /// a member walked in three pools has a cell in each beside its own default (lane) cell; one probe
    /// success of it counts once on the lane's cell, and once on each pool's, never once per pool.
    #[tokio::test]
    async fn a_successful_probe_counts_once_on_the_lanes_ok_whatever_its_pools() {
        let t = super::token();
        let (clock, _manual, walk_secs) = walk_clock();
        let breaker = Walked::new();
        let served = ProbeEgress::answering(200);
        let egress = walked(&served, fixed(&breaker), clock);
        let pools = ["first", "second", "third"];
        for pool in pools {
            assert!(!breaker.observe(pool, DEST, Outcome::Success, walk_secs, &t));
        }
        let before: Vec<_> = std::iter::once("")
            .chain(pools)
            .map(|pool| breaker.window(pool, walk_secs).0)
            .collect();
        let far = probes(&egress, &pools);
        for _ in 0..2 {
            far.reported(0, ProbeOutcome::Healthy);
        }
        let after: Vec<_> = std::iter::once("")
            .chain(pools)
            .map(|pool| breaker.window(pool, walk_secs).0)
            .collect();
        assert_eq!(
            after[0] - before[0],
            2,
            "a successful probe counts once on the lane's cell, not once per pool"
        );
        for (k, pool) in pools.iter().enumerate() {
            assert_eq!(after[k + 1] - before[k + 1], 2, "and once on pool {pool}'s");
        }
    }

    #[tokio::test]
    async fn a_proxy_fault_releases_the_walks_probe_without_a_verdict() {
        let t = super::token();
        let (clock, manual, walk_secs) = walk_clock();
        let breaker = Walked::new();
        let proxy = ProbeEgress::proxy_fault();
        let egress = walked(&proxy, fixed(&breaker), clock);
        assert!(breaker.observe(POOL, DEST, Outcome::HardDown, walk_secs, &t));
        let advance = breaker.unit.hard_down_cooldown_secs() + 1;
        manual.advance(std::time::Duration::from_secs(advance));

        let far = egress.unit(route());
        assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
        let cell = breaker.unit.cell(POOL, DEST);
        assert!(cell.probe_in_flight());
        assert!(far.send(&t, request()).await);
        assert!(far.next(&t).await.expect("proxy failure piece").fail_over);
        assert_eq!(
            far.failure(&t),
            Some(busbar_kernel_egress::ports::net::PROXY)
        );
        assert_eq!(breaker.nows("observe"), vec![walk_secs]);
        assert!(breaker.nows("probed").is_empty());
        assert_eq!(breaker.nows("release_probe"), vec![walk_secs + advance]);
        assert!(!cell.probe_in_flight());

        let next = egress.unit(route());
        assert!(matches!(next.member(&t, 1).await, Pick::Member { .. }));
        assert!(cell.probe_in_flight());
    }

    #[tokio::test]
    async fn an_unfinished_answer_refunds_under_the_published_lower_cap() {
        use crate::config::transaction::{config_transaction, Outcome as ConfigOutcome, TxnError};
        use crate::state::AppHandle;

        let t = super::token();
        let breaker = Walked::new();
        breaker.unit.set_budget(DEST, 4);
        let ledger = breaker.unit.budget(DEST).unwrap();
        let served = ProbeEgress::answering(200);
        let egress = walked(&served, fixed(&breaker), walk_clock().0);
        let far = egress.unit(route());
        assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
        assert!(far.send(&t, request()).await);
        assert!(far.next(&t).await.is_some());
        assert_eq!(
            ledger.remaining(),
            Some(3),
            "the answer's head spent one unit"
        );

        let handle = Arc::new(AppHandle::new(crate::inbound::native::tests::app()));
        let staged = Arc::clone(&ledger);
        config_transaction(&handle, |txn| {
            let prior = Arc::clone(txn.app());
            Ok::<_, TxnError>(ConfigOutcome::asynchronous(async move {
                let mut next = (*prior).clone();
                next.publication_generation = crate::config::generation::reserve(Some(&prior))
                    .await
                    .map_err(TxnError::Validation)?;
                next.stage_request_budgets(Arc::new(move || staged.cap_remaining(1)))
                    .map_err(TxnError::Validation)?;
                Ok(ConfigOutcome::commit(Arc::new(next), || Ok(()), ()))
            }))
        })
        .await
        .expect("the lower cap is published");
        assert_eq!(ledger.remaining(), Some(1));

        drop(far);
        assert_eq!(
            ledger.remaining(),
            Some(1),
            "the unfinished answer's refund"
        );
    }

    /// v1.5.5 `budget_refunds_and_probe_releases_keep_their_originating_unit` (cut-root/TESTS.tsv:484): a
    /// unit's walk keeps the breaker of the generation it started under. A request-count budget unit
    /// spent under the first generation and refunded after an apply returns to the first generation; a
    /// probe armed under it and released after the apply is released there; the new generation is not
    /// touched by either, and a unit started after the apply walks the new generation.
    #[tokio::test]
    async fn budget_refunds_and_probe_releases_keep_their_originating_unit() {
        let t = super::token();
        let (clock, manual, walk_secs) = walk_clock();
        let first = Walked::new();
        first.unit.set_budget(DEST, 2);
        let second = Walked::new();
        second.unit.set_budget(DEST, 11);
        let live: Arc<Mutex<Arc<dyn Breaker>>> =
            Arc::new(Mutex::new(Arc::clone(&first) as Arc<dyn Breaker>));
        let source: BreakerSource = {
            let live = Arc::clone(&live);
            Arc::new(move || Arc::clone(&*live.lock().unwrap()))
        };
        let apply = |to: &Arc<Walked>| {
            *live.lock().unwrap() = Arc::clone(to) as Arc<dyn Breaker>;
        };
        let served = ProbeEgress::answering(200);
        let egress = walked(&served, source, clock);

        // The budget: spent by the answer's head under the first generation, refunded as the unit is
        // dropped before its answer completes, after the apply.
        let far = egress.unit(route());
        assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
        assert!(far.send(&t, request()).await);
        assert!(far.next(&t).await.is_some(), "the answer's head");
        assert_eq!(
            first.unit.budget_remaining(DEST),
            Some(1),
            "the answer spent one unit of the first generation's budget"
        );
        apply(&second);
        drop(far);
        assert_eq!(
            first.unit.budget_remaining(DEST),
            Some(2),
            "the refund returned to the generation that spent it"
        );
        assert_eq!(second.unit.budget_remaining(DEST), Some(11));

        // The probe: the first generation's cell hard-down, its cooldown over, the unit's pick wins its
        // probe; the unit is dropped unsent after the apply.
        apply(&first);
        assert!(first.observe(POOL, DEST, Outcome::HardDown, walk_secs, &t));
        manual.advance(std::time::Duration::from_secs(
            first.unit.hard_down_cooldown_secs() + 1,
        ));
        let later = walk_secs + first.unit.hard_down_cooldown_secs() + 1;
        let far = egress.unit(route());
        assert!(matches!(far.member(&t, 1).await, Pick::Member { .. }));
        assert!(
            first.unit.cell(POOL, DEST).probe_in_flight(),
            "the pick won the first generation's probe"
        );
        apply(&second);
        drop(far);
        assert_eq!(
            first.nows("release_probe"),
            vec![later],
            "the probe was released on the generation that armed it"
        );
        assert!(!first.unit.cell(POOL, DEST).probe_in_flight());
        assert!(second.nows("release_probe").is_empty());
        assert!(
            second.nows("try_admit").is_empty(),
            "nothing of either unit reached the new generation"
        );
        assert_eq!(second.unit.budget_remaining(DEST), Some(11));

        let after = egress.unit(route());
        assert!(matches!(after.member(&t, 1).await, Pick::Member { .. }));
        let admitted = second.nows("try_admit");
        assert!(
            !admitted.is_empty() && admitted.iter().all(|now| *now == later),
            "a unit started after the apply walks the new generation: {admitted:?}"
        );
    }
}

/// A Verify whose trust book holds `member` of plane instance `seat` as a counterparty it has
/// never sighted, so the operator has approved nothing of it (CONNECT-SIGHT).
fn holding_unsighted(member: &str) -> crate::plane_driver::verify_step::SeatVerify {
    let book = crate::trust::book::TrustBook::default();
    let instance: std::sync::Arc<str> = std::sync::Arc::from("seat");
    book.admit(
        &instance,
        [(
            member.to_owned(),
            crate::trust::section::TrustEntry {
                pin: None,
                policy: crate::trust::reverify::Policy {
                    ttl_ms: 0,
                    recovery_backoff_ms: 0,
                },
                approved: std::collections::BTreeMap::new(),
            },
        )],
        [],
    );
    crate::plane_driver::verify_step::SeatVerify::new(Some(std::sync::Arc::new(book)), "seat")
}

/// What an operator verb FORWARDs with: pinned to member `a`, stating W_SIGHT or not.
fn operator_wants(sight: bool) -> Wants {
    Wants {
        upstream: Some("a".into()),
        sight,
        ..Wants::default()
    }
}

/// The operator's sighting fetch (W_SIGHT on an operator egress) reaches the one member it names
/// although the trust book holds it unapproved, and the member is picked as a sighting: the plane
/// is told TGT_SIGHT beside the member's own flags.
#[test]
fn an_operator_sighting_fetch_reaches_a_member_the_book_holds_unapproved_as_a_sighting() {
    use busbar_plugin_sdk::plane::TGT_SIGHT;
    let tok = token();
    let cell = Mutex::new(Some(picking(Fake::default())));
    let make = |_: &Wants, _: Option<&super::RequestMemberSetReceipt>| {
        cell.lock().unwrap().take().unwrap()
    };
    let verify = holding_unsighted("a");
    let walk = EgressWalk::new(&make, &tok, &target_for, &verify).operator_sighting();
    let mut members = walk.members();
    let got = finish(members.next(&operator_wants(true)))
        .expect("the operator's sighting fetch reaches the member it names");
    assert_eq!(&*got.upstream, "a");
    // The record states 2 (TGT_CALLER_OWNED), which core alone sets and this pick does not
    // (DESIGN-REFINE section 13): the candidate states the sighting and nothing else.
    assert_eq!(
        got.flags,
        crate::plane_driver::port_upstream::target_flags(2, false) | TGT_SIGHT,
        "a sighting, beside the member's own flags"
    );
    assert_eq!(got.flags, TGT_SIGHT);
    assert_eq!(members.refusal(), None, "nothing was refused");
}

/// An operator FORWARD that states no W_SIGHT is verified as every walk is (PM ruling, G-E2E 20
/// Nov): it is never a sighting, so a member the trust book holds unapproved is refused as not
/// trusted and nothing is picked.
#[test]
fn an_operator_forward_without_the_sighting_want_is_never_a_sighting() {
    let tok = token();
    let cell = Mutex::new(Some(picking(Fake::default())));
    let make = |_: &Wants, _: Option<&super::RequestMemberSetReceipt>| {
        cell.lock().unwrap().take().unwrap()
    };
    let verify = holding_unsighted("a");
    let walk = EgressWalk::new(&make, &tok, &target_for, &verify).operator_sighting();
    let mut members = walk.members();
    assert!(finish(members.next(&operator_wants(false))).is_none());
    assert_eq!(
        members.refusal(),
        Some(busbar_plugin_sdk::fail::refused::R_NOT_TRUSTED)
    );
}

/// W_SIGHT outside an operator egress (a caller's request, a host-bound child) reaches no member:
/// the far end is never built, nothing is picked, and the session is refused as not trusted.
#[test]
fn a_sighting_fetch_stated_outside_an_operator_egress_reaches_no_member() {
    let tok = token();
    let cell = Mutex::new(Some(picking(Fake::default())));
    let make = |_: &Wants, _: Option<&super::RequestMemberSetReceipt>| {
        cell.lock().unwrap().take().unwrap()
    };
    let verify = holding_unsighted("a");
    let walk = EgressWalk::new(&make, &tok, &target_for, &verify);
    let mut members = walk.members();
    assert!(finish(members.next(&operator_wants(true))).is_none());
    assert_eq!(
        members.refusal(),
        Some(busbar_plugin_sdk::fail::refused::R_NOT_TRUSTED)
    );
    assert!(walk.far().is_none(), "no far end was built for it");
    assert!(cell.lock().unwrap().is_some(), "nothing was picked");
}

/// A sighting fetch is the plane's own listing request, plane-neutral (a listing document's GET, a
/// list-request POST): one plain HTTP request and reply is sent and its reply read; a
/// message-transport handshake, another carrier or a message on the exchange is never sent.
#[test]
fn a_sighting_fetch_sends_only_plain_http_exchanges() {
    let fake = picking(Fake::default());
    {
        let mut pieces = fake.pieces.lock().unwrap();
        for _ in 0..2 {
            pieces.push_back(Some(head_piece(200)));
            pieces.push_back(Some(body_piece(b"{}", true)));
        }
    }
    let tok = token();
    let cell = Mutex::new(Some(fake));
    let make = |_: &Wants, _: Option<&super::RequestMemberSetReceipt>| {
        cell.lock().unwrap().take().unwrap()
    };
    let verify = holding_unsighted("a");
    let walk = EgressWalk::new(&make, &tok, &target_for, &verify).operator_sighting();
    let mut members = walk.members();
    let member = finish(members.next(&operator_wants(true))).expect("the member is sighted");
    let mut send = walk.sender();
    for refused in [
        UpExchange {
            carrier: core_carrier::FRAMED_DUPLEX,
            method: Some("GET".into()),
            body: Vec::new(),
            ..exchange()
        },
        UpExchange {
            carrier: core_carrier::FRAMED_MESSAGES,
            ..exchange()
        },
        UpExchange {
            msgs: vec![(0, b"m".to_vec())],
            ..exchange()
        },
    ] {
        assert!(
            matches!(finish(send.open(&member, refused)), Err(SendFailed)),
            "a sighting fetch is one plain request and reply"
        );
    }
    assert!(
        walk.far().unwrap().sent.lock().unwrap().is_empty(),
        "nothing else is ever dialled"
    );
    let card = UpExchange {
        method: Some("GET".into()),
        path: Some("/v1/.well-known/document".into()),
        body: Vec::new(),
        ..exchange()
    };
    for listing in [card, exchange()] {
        let mut open =
            finish(send.open(&member, listing)).expect("a plain listing request is sent");
        assert_eq!(open.status, 200);
        assert_eq!(
            finish(open.rest.next()).unwrap(),
            Some(Chunk::Body(b"{}".to_vec()))
        );
        assert_eq!(finish(open.rest.next()).unwrap(), None);
    }
    let sent = walk.far().unwrap().sent.lock().unwrap();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0].verb, b"GET".to_vec());
    assert_eq!(sent[1].verb, b"POST".to_vec());
}

/// The llm plane's settings schema, as much of it as says which member keys are the plane's own: a
/// model owns `upstream_model` (its far-end name), `default_max_tokens`, `reasoning` and
/// `prompt_caching`; a pool member owns `reasoning`.
const LLM_SETTINGS_SCHEMA: &str = r##"{"$defs":{"set":{"properties":{"members":{"items":{"properties":{"reasoning":{}}}}}}},"properties":{"models":{"additionalProperties":{"properties":{"upstream_model":{"x-busbar-role":"upstream-name"},"default_max_tokens":{},"reasoning":{},"prompt_caching":{}}}},"pools":{"additionalProperties":{"$ref":"#/$defs/set"}}},"additionalProperties":{"$ref":"#/$defs/set"}}"##;

/// Every exchange of a sighting fetch is one plain request and reply (W_SIGHT), the further ones the
/// plane opens on the member too: the next page of its listing, or the session handshake a tool server
/// needs before it lists (`initialize`), is sent as the first was. A further exchange that is a
/// stream, another carrier or a message is never sent.
#[test]
fn a_sighting_fetch_sends_a_further_plain_exchange_and_nothing_else() {
    let fake = picking(Fake::default());
    {
        let mut pieces = fake.pieces.lock().unwrap();
        for _ in 0..2 {
            pieces.push_back(Some(head_piece(200)));
            pieces.push_back(Some(body_piece(b"{}", true)));
        }
    }
    let tok = token();
    let cell = Mutex::new(Some(fake));
    let make = |_: &Wants, _: Option<&super::RequestMemberSetReceipt>| {
        cell.lock().unwrap().take().unwrap()
    };
    let verify = holding_unsighted("a");
    let walk = EgressWalk::new(&make, &tok, &target_for, &verify).operator_sighting();
    let mut members = walk.members();
    let member = finish(members.next(&operator_wants(true))).expect("the member is sighted");
    let mut send = walk.sender();
    {
        let mut first = finish(send.open(&member, exchange())).expect("the listing is sent");
        assert_eq!(first.status, 200);
        assert_eq!(
            finish(first.rest.next()).unwrap(),
            Some(Chunk::Body(b"{}".to_vec()))
        );
        assert_eq!(finish(first.rest.next()).unwrap(), None);
    }
    for refused in [
        UpExchange {
            id: 1,
            carrier: core_carrier::FRAMED_DUPLEX,
            method: Some("GET".into()),
            body: Vec::new(),
            ..exchange()
        },
        UpExchange {
            id: 1,
            carrier: core_carrier::FRAMED_MESSAGES,
            ..exchange()
        },
        UpExchange {
            id: 1,
            msgs: vec![(0, b"m".to_vec())],
            ..exchange()
        },
    ] {
        assert!(
            matches!(finish(send.follow(&member, refused)), Err(SendFailed)),
            "a further exchange of a sighting fetch is a plain request and reply or nothing"
        );
    }
    assert_eq!(
        walk.far().unwrap().sent.lock().unwrap().len(),
        1,
        "no refused further exchange is dialled"
    );
    let further = UpExchange {
        id: 1,
        body: br#"{"method":"initialize"}"#.to_vec(),
        ..exchange()
    };
    {
        let mut next =
            finish(send.follow(&member, further)).expect("a plain further exchange is sent");
        assert_eq!(next.status, 200);
        assert_eq!(
            finish(next.rest.next()).unwrap(),
            Some(Chunk::Body(b"{}".to_vec()))
        );
    }
    let sent = walk.far().unwrap().sent.lock().unwrap();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[1].verb, b"POST".to_vec());
}

/// A Caller source reading `x-api-key` (as assembly fixes it from a plane's declaration).
fn caller_source() -> crate::auth_bindings::caller_source::UpstreamCredentialSource {
    crate::auth_bindings::caller_source::UpstreamCredentialSource::Caller(
        crate::auth_bindings::caller_source::choose_carrier(
            &[busbar_ports::auth::DeclaredCarrier {
                place: busbar_ports::auth::CarrierPlace::Header,
                field: "x-api-key".into(),
                scheme: None,
                proof: false,
            }],
            &[],
        )
        .unwrap(),
    )
}

/// BYOK-MODEL rule 5 (designer 2A-sec P1): what a walk captures of the admitted head is a fact of its ROUTE, fixed
/// at assembly: a walk of a Caller-source member set captures that set's carrier; a walk of an Operator-source set
/// on the same seat captures nothing; a seat with no Caller-source member holds no routes at all (rule 9).
#[test]
fn only_a_walk_of_a_caller_source_set_captures_the_admitted_head() {
    use crate::auth_bindings::caller_source::UpstreamCredentialSource;
    use crate::plane_driver::CallerRoutes;
    let (caller, operator) = (caller_source(), UpstreamCredentialSource::Operator);
    let routes = CallerRoutes::of([("byok", &caller), ("byok", &caller), ("own", &operator)])
        .expect("a seat with a Caller-source member holds its routes");
    assert_eq!(
        routes.fields("byok"),
        Some(&[Box::<str>::from("x-api-key")][..]),
        "the Caller-source set's walk captures its carrier, once"
    );
    assert_eq!(
        routes.fields("own"),
        None,
        "a walk of an Operator-source set captures nothing of the head"
    );
    assert!(
        CallerRoutes::of([("own", &operator)]).is_none(),
        "a seat with no Caller-source member holds no routes"
    );
}

/// The WARN lines written while it is the thread's subscriber.
#[derive(Clone, Default)]
struct WarnLines(std::sync::Arc<Mutex<Vec<u8>>>);

impl std::io::Write for WarnLines {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl WarnLines {
    fn carrying(&self, needle: &str) -> usize {
        String::from_utf8_lossy(&self.0.lock().unwrap())
            .lines()
            .filter(|line| line.contains(needle))
            .count()
    }
}

/// BYOK-MODEL rule 8 (designer 2A-sec P4): the refusal latch is per ROUTE (member set): two sets' refusals in one
/// minute are two rows, each naming the set it counts; a set's repeats are its own.
#[test]
fn each_caller_route_counts_and_names_its_own_refusals() {
    use crate::plane_driver::CallerRoutes;
    const MINUTE: u64 = 60_000_000_000;
    let lines = WarnLines::default();
    let writer = lines.clone();
    let _logging = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .without_time()
            .with_max_level(tracing::Level::WARN)
            .finish(),
    );
    let caller = caller_source();
    let routes =
        CallerRoutes::of([("p4-set-a", &caller), ("p4-set-b", &caller)]).expect("two routes");
    let refuse = |set: &str, at: u64| {
        crate::cold::far_end::caller_credential_refused(
            routes
                .refusals(set)
                .expect("a Caller-source route has its latch"),
            set,
            "p4-provider",
            "x-api-key",
            false,
            "anonymous",
            at,
        );
    };
    refuse("p4-set-a", 5);
    refuse("p4-set-a", 6);
    refuse("p4-set-b", 7);
    assert_eq!(
        lines.carrying("egress.caller_credential_refused"),
        2,
        "one row per route in the minute"
    );
    assert_eq!(lines.carrying("p4-set-a"), 1, "set A's row");
    assert_eq!(
        lines.carrying("p4-set-b"),
        1,
        "set B's row, under its own name"
    );
    refuse("p4-set-b", MINUTE + 5);
    assert_eq!(
        lines.carrying("repeats=0"),
        3,
        "set B's next row counts no repeat of set A's"
    );
}

#[test]
fn an_ordinary_member_sends_first_and_further_framed_message_requests() {
    let fake = picking(Fake::default());
    for _ in 0..2 {
        fake.pieces.lock().unwrap().push_back(Some(FarPiece {
            status: Some((200, 0)),
            last: true,
            ..FarPiece::default()
        }));
    }
    let grpc = UpExchange {
        carrier: core_carrier::FRAMED_MESSAGES,
        path: Some("/a2a.v1.A2AService/GetTask".into()),
        headers: vec![(b"content-type".to_vec(), b"application/grpc".to_vec())],
        body: vec![0, 0, 0, 0, 1, 42],
        ..exchange()
    };
    with_walk(fake, |_, mut send| {
        let member = candidate();
        assert_eq!(
            finish(send.open(&member, grpc.clone()))
                .expect("the first framed message request is sent")
                .status,
            200
        );
        let further = UpExchange {
            id: 1,
            ..grpc.clone()
        };
        assert_eq!(
            finish(send.follow(&member, further))
                .expect("the further framed message request is sent")
                .status,
            200
        );
        let sent = send.0.far.get().unwrap().sent.lock().unwrap();
        assert_eq!(sent.len(), 2);
        for request in sent.iter() {
            assert_eq!(request.member, "a");
            assert_eq!(request.verb, b"POST");
            assert_eq!(request.target, b"/a2a.v1.A2AService/GetTask");
            assert_eq!(request.fields, grpc.headers);
            assert_eq!(request.body, grpc.body);
            assert!(!request.open_body);
        }
    });
}

/// `affinity.header_name` (default `x-session-id`) is honored: a request carrying a non-empty value in that header
/// walks under that value's sticky number (the same number the plane's own `W_STICKY` would give it); another
/// header, an empty value and an over-long one state none. The header name matches case-insensitively.
#[test]
fn the_affinity_header_a_request_carries_is_its_sticky_key() {
    use crate::plane_driver::port::{HttpHead, HttpIn};
    let head = |fields: &[(&str, &str)]| {
        HttpIn::new(
            HttpHead::Text {
                method: "POST".into(),
                path: "/v1/chat".into(),
                query: String::new(),
                headers: fields
                    .iter()
                    .map(|(n, v)| ((*n).to_owned(), v.as_bytes().to_vec()))
                    .collect(),
            },
            bytes::Bytes::new(),
            1,
        )
    };
    let one = header_affinity(&head(&[("X-Session-Id", "s-1")]), "x-session-id")
        .expect("the header names a session");
    assert_eq!(
        Some(one),
        header_affinity(&head(&[("x-session-id", "s-1")]), "x-session-id"),
        "case-insensitive name, same key"
    );
    assert_eq!(
        Some(one),
        route_of(
            "pool".into(),
            busbar_contract::UnitKey::new(1),
            Accept::default(),
            &Wants {
                sticky: Some("s-1".into()),
                ..Wants::default()
            }
        )
        .affinity,
        "the same number the plane's own W_STICKY of that value gives"
    );
    assert_ne!(
        Some(one),
        header_affinity(&head(&[("x-session-id", "s-2")]), "x-session-id")
    );
    assert_eq!(
        header_affinity(&head(&[("x-other", "s-1")]), "x-session-id"),
        None
    );
    assert_eq!(
        header_affinity(&head(&[("x-session-id", "")]), "x-session-id"),
        None
    );
    let long = "k".repeat(257);
    assert_eq!(
        header_affinity(&head(&[("x-session-id", &long)]), "x-session-id"),
        None
    );
    assert!(header_affinity(&head(&[("x-sess", "s-1")]), "x-sess").is_some());
}

/// A framed-duplex exchange rides the member's own message transport, named by `u32::MAX` alone; a
/// framed-messages exchange is named by the value below it, and a plain one by the member's own need (0).
#[test]
fn only_u32_max_names_the_member_message_transport_and_the_value_below_it_is_framed_messages() {
    use crate::plane_driver::route::RIDE_MESSAGES;
    assert_eq!(RIDE_MESSAGES, u32::MAX);
    let need = |carrier: u32, body: &[u8]| {
        let exchange = UpExchange {
            carrier,
            body: body.to_vec(),
            ..exchange()
        };
        request_of(&"a".into(), &"p".into(), 1, exchange)
            .expect("a request")
            .need
    };
    assert_eq!(need(core_carrier::FRAMED_DUPLEX, b""), u32::MAX);
    assert_eq!(need(core_carrier::FRAMED_MESSAGES, b"{}"), u32::MAX - 1);
    assert_eq!(need(core_carrier::HTTP, b"{}"), 0);
}

/// HOOKS-ATTACH (MAIN rulings 9 Dec 2026): a call's hooks are scoped by the registration its
/// FORWARD routes it to, so that registration's own `hooks:` list is selected: the member it pins
/// (W_UPSTREAM, by its operator name), else the member or set it selects (W_MEMBER). A FORWARD
/// naming neither names no registration.
#[test]
fn a_calls_hook_scope_names_the_registration_its_forward_routes_it_to() {
    let tok = token();
    let make = |_: &Wants, _: Option<&super::RequestMemberSetReceipt>| PricedFar {
        scope: Some("seat".into()),
        picks: Mutex::new(VecDeque::new()),
        asked: AtomicUsize::new(0),
        sent: Mutex::new(Vec::new()),
    };
    let targets = |_: &str, _: &str| -> Option<MemberTarget> { None };
    let verify = crate::plane_driver::verify_step::SeatVerify::new(None, "seat");
    let walk = EgressWalk::new(&make, &tok, &targets, &verify);
    let named = |upstream: Option<&str>, member: Option<&str>| Wants {
        upstream: upstream.map(Into::into),
        member: member.map(Into::into),
        ..Wants::default()
    };
    for (wants, container) in [
        (named(Some("seat\u{1f}alpha"), None), "alpha"),
        (named(Some("alpha"), Some("pool")), "alpha"),
        (named(None, Some("beta")), "beta"),
        (named(None, None), ""),
    ] {
        let scope = walk
            .members()
            .hook_scope(&wants)
            .expect("the walk states its scope");
        assert_eq!(&*scope.member_set, "seat", "{wants:?}");
        assert_eq!(&*scope.container, container, "{wants:?}");
    }
}

/// XC-F10 with HOOKS-ATTACH (L2): a member pinned on its own (W_UPSTREAM) whose walk is its
/// failover pool is scoped (pool, member): the pool's walk, selecting the pinned member's own
/// table there (`native_hook_bindings` construction
/// `a_section_pool_runs_its_members_one_list_and_one_whose_lists_differ_is_refused` proves that
/// table holds the list every member of the pool shares).
#[test]
fn a_pinned_twin_walked_over_its_pool_is_scoped_by_the_pool_and_the_member() {
    let tok = token();
    let make = |_: &Wants, _: Option<&super::RequestMemberSetReceipt>| PricedFar {
        scope: Some("twins".into()),
        picks: Mutex::new(VecDeque::new()),
        asked: AtomicUsize::new(0),
        sent: Mutex::new(Vec::new()),
    };
    let targets = |_: &str, _: &str| -> Option<MemberTarget> { None };
    let verify = crate::plane_driver::verify_step::SeatVerify::new(None, "seat");
    let walk = EgressWalk::new(&make, &tok, &targets, &verify);
    let wants = Wants {
        upstream: Some("seat\u{1f}a".into()),
        ..Wants::default()
    };
    let scope = walk
        .members()
        .hook_scope(&wants)
        .expect("the walk states its scope");
    assert_eq!(
        (&*scope.member_set, &*scope.container),
        ("twins", "a"),
        "the pool's walk, the pinned member's table"
    );
}
