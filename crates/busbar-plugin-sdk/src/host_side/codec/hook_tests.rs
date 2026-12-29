// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The hook codec's tests: the describe reader and the view writer.

use super::*;
use crate::kinds::hook::hook::{self as abi, BudgetRec, CandidateRec, CostTermRec, Points, tag};
use crate::records::{Reply, tag as gtag};

type View<'a> = HookView<'a, ViewFact<'a>>;

fn describe(points: Option<u32>, words: &[&str]) -> Reply {
    let mut r = Reply::new();
    if let Some(mask) = points {
        r.put_pod(tag::D_POINTS, &Points { mask, _r: 0 }).unwrap();
    }
    for w in words {
        r.put_text(tag::D_WORD, w).unwrap();
    }
    r
}

fn route_mask() -> u32 {
    1 << abi::POINT_ROUTE
}

#[test]
fn words_are_returned_in_describe_order() {
    let d = describe(Some(route_mask()), &["cheapest", "least_busy", "a-b_9"]);
    let got = decode_words(Records::new(d.as_bytes())).unwrap();
    let got: Vec<&str> = got.iter().map(|w| &**w).collect();
    assert_eq!(got, ["cheapest", "least_busy", "a-b_9"]);
}

#[test]
fn no_word_needs_no_points() {
    let d = describe(None, &[]);
    assert!(decode_words(Records::new(d.as_bytes())).unwrap().is_empty());
}

#[test]
fn a_word_without_route_declared_is_refused() {
    let d = describe(Some(1 << abi::POINT_NOTIFY), &["cheapest"]);
    assert!(decode_words(Records::new(d.as_bytes())).is_err());
    let d = describe(None, &["cheapest"]);
    assert!(decode_words(Records::new(d.as_bytes())).is_err());
}

#[test]
fn nine_words_are_refused_and_eight_pass() {
    let names = ["a", "b", "c", "d", "e", "f", "g", "h", "i"];
    let d = describe(Some(route_mask()), &names[..8]);
    assert_eq!(decode_words(Records::new(d.as_bytes())).unwrap().len(), 8);
    let d = describe(Some(route_mask()), &names);
    assert!(decode_words(Records::new(d.as_bytes())).is_err());
}

#[test]
fn the_word_grammar_is_enforced() {
    let long = "a".repeat(33);
    let ok = "a".repeat(32);
    for bad in ["", "Cheap", "1x", "-x", "a b", "a.b", long.as_str()] {
        let d = describe(Some(route_mask()), &[bad]);
        assert!(decode_words(Records::new(d.as_bytes())).is_err(), "{bad:?}");
    }
    let d = describe(Some(route_mask()), &[ok.as_str()]);
    assert!(decode_words(Records::new(d.as_bytes())).is_ok());
}

#[test]
fn a_non_utf8_word_is_refused() {
    let mut d = describe(Some(route_mask()), &[]);
    d.put(tag::D_WORD, &[0xff, 0xfe]).unwrap();
    assert!(decode_words(Records::new(d.as_bytes())).is_err());
}

fn cand(index: u32, flags: u32) -> CandidateRec {
    CandidateRec {
        index,
        flags,
        latency_ms: 40,
        budget_remaining_micros: -5,
        error_rate_ppm: 7,
        breaker: 0,
        rate_headroom_ppm: 9,
        latency_p95_ms: 0,
        weight: 2,
        available_concurrency: 4,
    }
}

fn recs(bytes: &[u8]) -> Vec<(u16, Vec<u8>)> {
    Records::new(bytes)
        .map(|r| {
            let r = r.unwrap();
            (r.tag, r.body.to_vec())
        })
        .collect()
}

#[test]
fn a_view_is_signals_candidates_budgets_then_the_optional_parts() {
    let tags = ["t1", "t2"];
    let terms = [
        CostTermIn {
            class: "input",
            price_per_unit: Some(0.5),
            expected_units: 10.0,
        },
        CostTermIn {
            class: "output",
            price_per_unit: None,
            expected_units: 2.0,
        },
    ];
    let cands = [
        CandidateIn {
            rec: cand(0, abi::C_HAS_LATENCY | abi::C_HAS_BUDGET),
            member: "m0",
            provider: "p0",
            tier: Some("gold"),
            tags: &tags,
            capacity: &[],
            cost_terms: &terms,
        },
        CandidateIn {
            rec: cand(1, 0),
            member: "m1",
            provider: "p1",
            tier: None,
            tags: &[],
            capacity: &[],
            cost_terms: &[],
        },
    ];
    let budgets = [
        BudgetIn {
            id: "b1",
            period: "day",
            group: Some("g"),
            remaining_micros: 100,
            spend_micros_at_current_rate: Some(30),
            window_start_s: 1234,
        },
        BudgetIn {
            id: "b2",
            period: "month",
            group: None,
            remaining_micros: -1,
            spend_micros_at_current_rate: None,
            window_start_s: 5,
        },
    ];
    let signals = [
        (abi::S_ATTEMPT, ViewFact::U(2)),
        (abi::S_SET, ViewFact::Text("main")),
    ];
    let fields = [
        ("tool_count", ViewFact::U(3)),
        ("model", ViewFact::Text("m-asked")),
        ("zero", ViewFact::U(0)),
        ("most", ViewFact::U(u64::MAX)),
    ];
    let v = View {
        signals: &signals,
        fields: &fields,
        candidates: &cands,
        budgets: &budgets,
        conversation: Some(b"{\"messages\":[]}"),
        content_type: None,
        body: Some(b"raw"),
        identity: None,
    };
    let mut w = Reply::new();
    encode_view(&mut w, &v).unwrap();
    let got = recs(w.as_bytes());
    let order: Vec<u16> = got.iter().map(|r| r.0).collect();
    assert_eq!(
        order,
        [
            gtag::FACT,
            gtag::FACT_TEXT,
            tag::P_FIELD,
            tag::P_FIELD,
            tag::P_FIELD,
            tag::P_FIELD,
            tag::CANDIDATE,
            tag::CANDIDATE,
            tag::BUDGET,
            tag::BUDGET,
            gtag::FACT_TEXT,
            tag::CONTENT,
            tag::BODY
        ]
    );
    let all = Records::new(w.as_bytes())
        .map(|r| r.unwrap())
        .collect::<Vec<_>>();
    // Each field is one pair, its number written as decimal text, in the order given.
    let pairs: Vec<(&str, &[u8])> = all[2..6].iter().map(|r| r.pair().unwrap()).collect();
    assert_eq!(
        pairs,
        [
            ("tool_count", b"3".as_slice()),
            ("model", b"m-asked".as_slice()),
            ("zero", b"0".as_slice()),
            ("most", b"18446744073709551615".as_slice()),
        ]
    );
    let (rec0, tail0) = all[6].pod_tail::<CandidateRec>().unwrap();
    assert_eq!(rec0.index, 0);
    assert_eq!(rec0.flags, abi::C_HAS_LATENCY | abi::C_HAS_BUDGET);
    assert_eq!(rec0.weight, 2);
    let inner = recs(tail0);
    let inner_tags: Vec<u16> = inner.iter().map(|r| r.0).collect();
    assert_eq!(
        inner_tags,
        [
            tag::C_MEMBER,
            tag::C_PROVIDER,
            tag::C_TIER,
            tag::C_TAG,
            tag::C_TAG,
            tag::C_COST_TERM,
            tag::C_COST_TERM
        ]
    );
    assert_eq!(inner[0].1, b"m0");
    assert_eq!(inner[2].1, b"gold");
    let nested0 = Records::new(tail0).collect::<Result<Vec<_>, _>>().unwrap();
    let (t0, c0) = nested0[5].pod_tail::<CostTermRec>().unwrap();
    assert_eq!(
        (t0.price_per_unit, t0.expected_units, t0.flags),
        (0.5, 10.0, 0)
    );
    assert_eq!(c0, b"input");
    let (t1, c1) = nested0[6].pod_tail::<CostTermRec>().unwrap();
    assert!(t1.price_per_unit.is_nan());
    assert_eq!(t1.flags, abi::COST_UNPRICED);
    assert_eq!(c1, b"output");
    // A candidate with no tier has no C_TIER record.
    let (_, tail1) = all[7].pod_tail::<CandidateRec>().unwrap();
    let t: Vec<u16> = recs(tail1).iter().map(|r| r.0).collect();
    assert_eq!(t, [tag::C_MEMBER, tag::C_PROVIDER]);
    // Budgets.
    let (b1, bt1) = all[8].pod_tail::<BudgetRec>().unwrap();
    assert_eq!(
        (
            b1.remaining_micros,
            b1.spend_micros_at_current_rate,
            b1.window_start_s,
            b1.flags
        ),
        (100, 30, 1234, abi::B_HAS_SPEND)
    );
    let t: Vec<u16> = recs(bt1).iter().map(|r| r.0).collect();
    assert_eq!(t, [tag::B_ID, tag::B_PERIOD, tag::B_GROUP]);
    let (b2, bt2) = all[9].pod_tail::<BudgetRec>().unwrap();
    assert_eq!((b2.spend_micros_at_current_rate, b2.flags), (0, 0));
    let t: Vec<u16> = recs(bt2).iter().map(|r| r.0).collect();
    assert_eq!(t, [tag::B_ID, tag::B_PERIOD]);
    // The conversation is the CONTENT document, its type stated just before it.
    let (head, kind) = all[10].pod_tail::<crate::records::FactTextRec>().unwrap();
    assert_eq!(
        (head.key, kind),
        (abi::S_CONTENT_TYPE, CONVERSATION_TYPE.as_bytes())
    );
    assert_eq!(all[11].body, b"{\"messages\":[]}");
    assert_eq!(all[12].body, b"raw");
}

#[test]
fn a_view_with_no_conversation_states_no_content_type() {
    let v = View {
        signals: &[],
        fields: &[("message_count", ViewFact::U(1))],
        candidates: &[],
        budgets: &[],
        conversation: None,
        content_type: None,
        body: None,
        identity: None,
    };
    let mut w = Reply::new();
    encode_view(&mut w, &v).unwrap();
    let order: Vec<u16> = recs(w.as_bytes()).iter().map(|r| r.0).collect();
    assert_eq!(order, [tag::P_FIELD]);
}

/// ARCH-E13 (CC-17, the generic hook view, docs/plugin-interface-1.6-growth.md "Hook (kind 4)"):
/// every candidate names its member as C_MEMBER, the record the shipped hooks select and forward
/// a member by (hook-complexity's tier lists, hook-webrequest's `member`).
#[test]
fn a_candidate_names_its_member() {
    let cands = [CandidateIn {
        rec: cand(0, 0),
        member: "member-a",
        provider: "p0",
        tier: None,
        tags: &[],
        capacity: &[],
        cost_terms: &[],
    }];
    let v = View {
        signals: &[],
        fields: &[],
        candidates: &cands,
        budgets: &[],
        conversation: None,
        content_type: None,
        body: None,
        identity: None,
    };
    let mut w = Reply::new();
    encode_view(&mut w, &v).unwrap();
    let all: Vec<_> = Records::new(w.as_bytes()).map(|r| r.unwrap()).collect();
    assert_eq!(all.len(), 1);
    let (_, tail) = all[0].pod_tail::<CandidateRec>().unwrap();
    let members: Vec<Vec<u8>> = recs(tail)
        .into_iter()
        .filter(|r| r.0 == tag::C_MEMBER)
        .map(|r| r.1)
        .collect();
    assert_eq!(
        members,
        [b"member-a".to_vec()],
        "one C_MEMBER per candidate"
    );
}

/// E01 phase 2 item 5 (ARCH-E13): a plane's CONTENT goes to the hook under the type the plane
/// declared (S_CONTENT_TYPE), never as a conversation.
#[test]
fn a_plane_content_is_sent_under_its_declared_type() {
    let v = View {
        signals: &[],
        fields: &[],
        candidates: &[],
        budgets: &[],
        conversation: Some(b"<doc/>"),
        content_type: Some("chat1"),
        body: None,
        identity: None,
    };
    let mut w = Reply::new();
    encode_view(&mut w, &v).unwrap();
    let all: Vec<_> = Records::new(w.as_bytes()).map(|r| r.unwrap()).collect();
    let (head, kind) = all[0].pod_tail::<crate::records::FactTextRec>().unwrap();
    assert_eq!((head.key, kind), (abi::S_CONTENT_TYPE, &b"chat1"[..]));
    assert_eq!((all[1].tag, all[1].body), (tag::CONTENT, &b"<doc/>"[..]));
    assert_eq!(all.len(), 2);
}

/// Candidate capacities are encoded as opaque `C_TAG_PAIR` `capacity.<name>` attributes between tags and cost terms.
#[test]
fn a_candidates_capacities_are_named_attributes() {
    let terms = [CostTermIn {
        class: "work",
        price_per_unit: Some(1.0),
        expected_units: 1.0,
    }];
    let cands = [CandidateIn {
        rec: cand(0, 0),
        member: "m0",
        provider: "p0",
        tier: None,
        tags: &["t1"],
        capacity: &[("context_max", 128_000), ("depth", 0)],
        cost_terms: &terms,
    }];
    let v = View {
        signals: &[],
        fields: &[],
        candidates: &cands,
        budgets: &[],
        conversation: None,
        content_type: None,
        body: None,
        identity: None,
    };
    let mut w = Reply::new();
    encode_view(&mut w, &v).unwrap();
    let all: Vec<_> = Records::new(w.as_bytes()).map(|r| r.unwrap()).collect();
    assert_eq!(all.len(), 1);
    let (_, tail) = all[0].pod_tail::<CandidateRec>().unwrap();
    let nested = Records::new(tail).collect::<Result<Vec<_>, _>>().unwrap();
    let order: Vec<u16> = nested.iter().map(|r| r.tag).collect();
    assert_eq!(
        order,
        [
            tag::C_MEMBER,
            tag::C_PROVIDER,
            tag::C_TAG,
            tag::C_TAG_PAIR,
            tag::C_TAG_PAIR,
            tag::C_COST_TERM
        ]
    );
    assert_eq!(
        nested[3].pair().unwrap(),
        ("capacity.context_max", b"128000".as_slice())
    );
    assert_eq!(
        nested[4].pair().unwrap(),
        ("capacity.depth", b"0".as_slice())
    );
    assert_eq!(core::mem::size_of::<CandidateRec>(), 48);
}

#[test]
fn identity_records_follow_the_body() {
    let mut ident = Reply::new();
    ident.put_text(gtag::ID_SUBJECT, "alice").unwrap();
    ident.put_text(gtag::ID_GROUP, "staff").unwrap();
    let v = View {
        signals: &[],
        fields: &[],
        candidates: &[],
        budgets: &[],
        conversation: None,
        content_type: None,
        body: Some(b"x"),
        identity: Some(ident.as_bytes()),
    };
    let mut w = Reply::new();
    encode_view(&mut w, &v).unwrap();
    let got = recs(w.as_bytes());
    let order: Vec<u16> = got.iter().map(|r| r.0).collect();
    assert_eq!(order, [tag::BODY, gtag::ID_SUBJECT, gtag::ID_GROUP]);
    assert_eq!(got[1].1, b"alice");
}

#[test]
fn an_empty_view_writes_nothing() {
    let v = View {
        signals: &[],
        fields: &[],
        candidates: &[],
        budgets: &[],
        conversation: None,
        content_type: None,
        body: None,
        identity: None,
    };
    let mut w = Reply::new();
    encode_view(&mut w, &v).unwrap();
    assert_eq!(w.len(), 0);
}

/// `PRIOR_TAIL` writes a single bytes record when non-empty and nothing when empty.
#[test]
fn the_prior_tail_is_one_bytes_record_and_an_empty_tail_is_not_written() {
    let mut w = Reply::new();
    encode_prior_tail(&mut w, b"").unwrap();
    assert!(w.as_bytes().is_empty());
    encode_prior_tail(&mut w, b"released bytes").unwrap();
    let got: Vec<_> = Records::new(w.as_bytes()).map(|r| r.unwrap()).collect();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].tag, tag::PRIOR_TAIL);
    assert_eq!(got[0].body, b"released bytes");
}

/// Send/output hook definitions bind only at hook revision >= 2 with `POINT_ROUTE` (gate) or `POINT_NOTIFY` (tap).
#[test]
fn a_send_or_output_hook_binds_only_at_revision_2_with_the_point_its_role_needs() {
    let notify = 1 << abi::POINT_NOTIFY;
    let both = route_mask() | notify;
    assert_eq!(bind_send_output(both, 2, false), Ok(()));
    assert_eq!(bind_send_output(both, 2, true), Ok(()));
    assert_eq!(bind_send_output(route_mask(), 2, false), Ok(()));
    assert_eq!(bind_send_output(notify, 2, true), Ok(()));
    assert_eq!(
        bind_send_output(notify, 2, false),
        Err(SendOutputBind::Points {
            needs: abi::POINT_ROUTE
        })
    );
    assert_eq!(
        bind_send_output(route_mask(), 2, true),
        Err(SendOutputBind::Points {
            needs: abi::POINT_NOTIFY
        })
    );
    assert_eq!(
        bind_send_output(both, 1, false),
        Err(SendOutputBind::Revision { image: 1 })
    );
    assert_eq!(
        bind_send_output(both, 0, true),
        Err(SendOutputBind::Revision { image: 0 })
    );
}

#[test]
fn malformed_verdict_after_rewrite_wipes_decoded_rewrite_payload() {
    let mut r = Reply::new();
    r.put_pod(
        tag::VERDICT,
        &abi::Verdict {
            verb: abi::VERB_REWRITE,
            reject_status: 0,
        },
    )
    .unwrap();
    r.put(tag::REWRITE, b"rewritten-secret-payload").unwrap();
    r.put(0xFFFE, b"bad").unwrap();

    let before = crate::secure::wipe_counts().1;
    assert!(decode_verdict(Records::new(r.as_bytes())).is_err());
    assert_eq!(
        crate::secure::wipe_counts().1 - before,
        1,
        "decode_verdict error after REWRITE must wipe the discarded rewrite buffer"
    );
}

/// What `write` moves by the protected copy into a reply, beside the reply it filled.
fn protected(write: impl FnOnce(&mut Reply)) -> (usize, Reply) {
    let mut w = Reply::with_capacity(8 << 10);
    crate::secure::reset_copied_bytes();
    write(&mut w);
    (crate::secure::copied_bytes(), w)
}

/// The content a hook is shown is a caller's payload: it is copied in custody, so the reply that carried it wipes.
#[test]
fn the_content_and_body_of_a_view_are_copied_in_custody() {
    let content = [b'c'; 1500];
    for (conversation, body) in [(Some(&content[..]), None), (None, Some(&content[..]))] {
        let v = View {
            signals: &[],
            fields: &[],
            candidates: &[],
            budgets: &[],
            conversation,
            content_type: None,
            body,
            identity: None,
        };
        let (copied, w) = protected(|w| encode_view(w, &v).unwrap());
        assert_eq!(copied, content.len());
        assert!(recs(w.as_bytes()).iter().any(|r| r.1 == content));
    }
}

/// A request field's value is the caller's payload too.
#[test]
fn the_field_values_of_a_view_are_copied_in_custody() {
    let value = "v".repeat(700);
    let v = View {
        signals: &[],
        fields: &[("system", ViewFact::Text(&value))],
        candidates: &[],
        budgets: &[],
        conversation: None,
        content_type: None,
        body: None,
        identity: None,
    };
    let (copied, w) = protected(|w| encode_view(w, &v).unwrap());
    assert!(copied >= value.len(), "{copied}");
    assert_eq!(recs(w.as_bytes()).len(), 1);
}

/// The overlap already released is the same payload.
#[test]
fn the_prior_tail_is_copied_in_custody() {
    let tail = [b't'; 700];
    let (copied, w) = protected(|w| encode_prior_tail(w, &tail).unwrap());
    assert_eq!(copied, tail.len());
    assert_eq!(recs(w.as_bytes())[0].1, tail);
}

#[test]
fn reject_carries_validated_rsp_headers_and_refuses_forbidden_or_non_reject() {
    let mut r = Reply::new();
    r.put_pod(
        tag::VERDICT,
        &abi::Verdict {
            verb: abi::VERB_REJECT,
            reject_status: 503,
        },
    )
    .unwrap();
    r.put_pair(tag::RSP_HEADER, "retry-after", b"12").unwrap();
    r.put_pair(tag::RSP_HEADER, "payment-required", b"eyJ2IjoyfQ==")
        .unwrap();
    let (verdict, _) = decode_verdict(Records::new(r.as_bytes())).expect("decodes");
    assert_eq!(verdict.reject_status, Some(503));
    assert_eq!(
        verdict.headers,
        vec![
            ("retry-after", &b"12"[..]),
            ("payment-required", &b"eyJ2IjoyfQ=="[..]),
        ]
    );

    // Hop-by-hop headers are rejected fail-closed.
    for bad in [
        "connection",
        "transfer-encoding",
        "content-length",
        "proxy-authenticate",
    ] {
        let mut r = Reply::new();
        r.put_pod(
            tag::VERDICT,
            &abi::Verdict {
                verb: abi::VERB_REJECT,
                reject_status: 429,
            },
        )
        .unwrap();
        r.put_pair(tag::RSP_HEADER, bad, b"1").unwrap();
        assert!(
            decode_verdict(Records::new(r.as_bytes())).is_err(),
            "{bad} must be rejected"
        );
    }

    // RSP_HEADER is only valid on VERB_REJECT.
    let mut allow = Reply::new();
    allow
        .put_pod(
            tag::VERDICT,
            &abi::Verdict {
                verb: abi::VERB_ABSTAIN,
                reject_status: 0,
            },
        )
        .unwrap();
    allow
        .put_pair(tag::RSP_HEADER, "retry-after", b"5")
        .unwrap();
    assert_eq!(
        decode_verdict(Records::new(allow.as_bytes())).err(),
        Some(RecErr::Unknown(tag::RSP_HEADER))
    );
}
