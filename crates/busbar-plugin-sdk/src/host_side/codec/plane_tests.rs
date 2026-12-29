// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plane request encoder and describe decoder tests.

use crate::records::{FactRec, PairRec, Rec, Reply};
use crate::types::{Bytes, Str};

use super::*;

fn recs(bytes: &[u8]) -> Vec<Rec<'_>> {
    Records::new(bytes)
        .collect::<Result<Vec<_>, _>>()
        .expect("the encoder writes well-framed records")
}

fn texts<'a>(records: &[Rec<'a>], want: u16) -> Vec<&'a str> {
    records
        .iter()
        .map(|rec| {
            assert_eq!(rec.tag, want);
            rec.text().expect("UTF-8")
        })
        .collect()
}

#[test]
fn a_refusal_is_one_record_with_its_status_code_and_text() {
    let mut w = Reply::new();
    encode_refusal(&mut w, 403, refused::R_DENIED, "denied by policy").expect("fits");
    let records = recs(w.as_bytes());
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].tag, tag::REFUSAL);
    let (head, text) = records[0]
        .pod_tail::<plane::RefusalRec>()
        .expect("RefusalRec");
    assert_eq!((head.status, head.code), (403, refused::R_DENIED));
    assert_eq!(text, b"denied by policy");
}

#[test]
fn a_refusal_status_is_clamped_and_its_text_cut_at_a_char_boundary() {
    let mut long = "a".repeat(299);
    long.push('é'); // bytes 299..301: a 300-byte cut would split it
    let mut w = Reply::new();
    encode_refusal(&mut w, 200, refused::R_INVALID, &long).expect("fits");
    encode_refusal(&mut w, 700, refused::R_INVALID, "").expect("fits");
    let records = recs(w.as_bytes());
    let (low, text) = records[0]
        .pod_tail::<plane::RefusalRec>()
        .expect("RefusalRec");
    assert_eq!(low.status, 400);
    assert_eq!(text, "a".repeat(299).as_bytes());
    let (high, empty) = records[1]
        .pod_tail::<plane::RefusalRec>()
        .expect("RefusalRec");
    assert_eq!(high.status, 599);
    assert!(empty.is_empty());
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "generic code")]
fn a_kind_code_in_a_refusal_is_a_core_bug() {
    let mut w = Reply::new();
    let _ = encode_refusal(&mut w, 403, 0x100, "kind code");
}

#[test]
fn an_upstream_head_is_status_pairs_then_the_tls_facts() {
    let mut w = Reply::new();
    let pairs = [Pair {
        name: Str::EMPTY,
        value: Bytes::EMPTY,
    }];
    encode_upstream_head(&mut w, 201, &pairs, Some(true), Some(false)).expect("fits");
    encode_upstream_head(&mut w, 502, &[], None, None).expect("fits");
    let records = recs(w.as_bytes());
    assert_eq!(records.len(), 5);
    assert_eq!(records[0].tag, generic::H_STATUS);
    assert_eq!(records[0].pod::<U32Rec>().expect("U32Rec").value, 201);
    assert_eq!(records[1].tag, generic::PAIR);
    assert_eq!(records[1].pair().expect("pair shape"), ("", &b""[..]));
    assert_eq!(records[1].body.len(), size_of::<PairRec>());
    let pin = records[2].pod::<FactRec>().expect("FactRec");
    assert_eq!(
        (records[2].tag, pin.key, pin.value),
        (generic::FACT, fact::FACT_TLS_PIN, 1)
    );
    let id = records[3].pod::<FactRec>().expect("FactRec");
    assert_eq!(
        (records[3].tag, id.key, id.value),
        (generic::FACT, fact::FACT_TLS_CLIENT_ID, 0)
    );
    // The second head: no pin and no client identity configured, so no facts.
    assert_eq!(records[4].tag, generic::H_STATUS);
    assert_eq!(records[4].pod::<U32Rec>().expect("U32Rec").value, 502);
}

#[test]
fn committed_answers_are_one_record_each_in_answer_order() {
    let mut w = Reply::new();
    let answers = [
        (1, 1, 0, 0),
        (2, 2, 3, 0),
        (3, 0, 0, refused::R_RATE_LIMITED),
    ];
    encode_committed(&mut w, &answers).expect("fits");
    let records = recs(w.as_bytes());
    assert_eq!(records.len(), 3);
    for (rec, want) in records.iter().zip(answers) {
        assert_eq!(rec.tag, tag::COMMITTED);
        let got = rec.pod::<plane::CommittedRec>().expect("CommittedRec");
        assert_eq!((got.check, got.outcome, got.failed, got.status), want);
    }
}

#[test]
fn trust_answers_carry_item_states_or_the_named_member() {
    let items = [
        TrustItem {
            name: "search",
            verdict: plane::DISTRUST_NONE,
            approved: Some([1; 32]),
            sighted: Some([2; 32]),
        },
        TrustItem {
            name: "fetch",
            verdict: plane::DISTRUST_NOT_APPROVED,
            approved: None,
            sighted: Some([3; 32]),
        },
    ];
    let answers = [
        TrustAnswer {
            check: 7,
            verdict: plane::DISTRUST_CHANGED,
            catalog: None,
            items: &items,
            named: "",
        },
        TrustAnswer {
            check: 8,
            verdict: plane::SIGNED_ALGORITHM,
            catalog: None,
            items: &[],
            named: "HS256",
        },
        TrustAnswer {
            check: 9,
            verdict: plane::SIGNED_VERIFIED,
            catalog: None,
            items: &[],
            named: "",
        },
    ];
    let mut w = Reply::new();
    encode_trust_answers(&mut w, &answers).expect("fits");
    let records = recs(w.as_bytes());
    assert_eq!(records.len(), 3);

    assert_eq!(records[0].tag, tag::TRUST_ANS);
    let (ans, tail) = records[0].pod_tail::<plane::TrustAns>().expect("TrustAns");
    assert_eq!((ans.check, ans.verdict), (7, plane::DISTRUST_CHANGED));
    let states = recs(tail);
    assert_eq!(states.len(), 2);
    assert_eq!(states[0].tag, tag::TR_ITEM_STATE);
    let (first, rest) = states[0]
        .pod_tail::<plane::TrustItemState>()
        .expect("state");
    assert_eq!(
        (first.verdict, first.flags, first.name_len, first._r),
        (
            plane::DISTRUST_NONE,
            plane::TS_APPROVED | plane::TS_SIGHTED,
            6,
            0
        )
    );
    let mut want = b"search".to_vec();
    want.extend_from_slice(&[1; 32]);
    want.extend_from_slice(&[2; 32]);
    assert_eq!(rest, &want[..]);
    let (second, rest) = states[1]
        .pod_tail::<plane::TrustItemState>()
        .expect("state");
    assert_eq!(
        (second.verdict, second.flags, second.name_len),
        (plane::DISTRUST_NOT_APPROVED, plane::TS_SIGHTED, 5)
    );
    let mut want = b"fetch".to_vec();
    want.extend_from_slice(&[3; 32]);
    assert_eq!(rest, &want[..]);

    let (ans, tail) = records[1].pod_tail::<plane::TrustAns>().expect("TrustAns");
    assert_eq!(
        (ans.check, ans.verdict, tail),
        (8, plane::SIGNED_ALGORITHM, &b"HS256"[..])
    );
    let (ans, tail) = records[2].pod_tail::<plane::TrustAns>().expect("TrustAns");
    assert_eq!((ans.check, ans.verdict), (9, plane::SIGNED_VERIFIED));
    assert!(tail.is_empty());
}

#[test]
fn a_named_member_is_cut_to_128_bytes_at_a_char_boundary() {
    let mut named = "x".repeat(127);
    named.push('ü');
    let answers = [TrustAnswer {
        check: 1,
        verdict: plane::SIGNED_CRITICAL,
        catalog: None,
        items: &[],
        named: &named,
    }];
    let mut w = Reply::new();
    encode_trust_answers(&mut w, &answers).expect("fits");
    let records = recs(w.as_bytes());
    let (_, tail) = records[0].pod_tail::<plane::TrustAns>().expect("TrustAns");
    assert_eq!(tail, "x".repeat(127).as_bytes());
}

#[test]
fn trust_state_carries_catalog_even_without_items() {
    let mut w = Reply::new();
    encode_trust_answers(
        &mut w,
        &[TrustAnswer {
            check: 9,
            verdict: plane::DISTRUST_NONE,
            catalog: Some([42; 32]),
            items: &[],
            named: "",
        }],
    )
    .expect("fits");
    let records = recs(w.as_bytes());
    let (answer, tail) = records[0].pod_tail::<plane::TrustAns>().expect("answer");
    assert_eq!(answer.check, 9);
    let state = recs(tail);
    assert_eq!(state.len(), 1);
    assert_eq!(state[0].tag, tag::TR_CATALOG);
    assert_eq!(state[0].body, [42; 32]);
}

#[test]
fn a_catalog_is_one_cat_member_text_per_member() {
    let mut w = Reply::new();
    encode_catalog(&mut w, &["gpt-5", "claude-opus", ""]).expect("fits");
    let records = recs(w.as_bytes());
    assert_eq!(
        texts(&records, tag::CAT_MEMBER),
        ["gpt-5", "claude-opus", ""]
    );
    // `texts` holds every record to CAT_MEMBER: core states no CAT_MODEL beside it.
}

#[test]
fn lookup_hits_carry_the_lookup_index_then_key_and_value() {
    let mut w = Reply::new();
    let hits: [(u32, &[u8], &[u8]); 2] = [(0, b"task/1", b"{\"s\":1}"), (2, b"k", b"")];
    encode_lookup_hits(&mut w, &hits).expect("fits");
    encode_chain_state(&mut w, 2, 9, 4).expect("fits");
    let records = recs(w.as_bytes());
    assert_eq!(records.len(), 3);
    for (rec, (lookup, key, value)) in records.iter().zip(hits) {
        assert_eq!(rec.tag, tag::LOOKUP_HIT);
        let (hit, tail) = rec.pod_tail::<plane::LookupHit>().expect("LookupHit");
        assert_eq!(hit.lookup, lookup);
        assert_eq!(hit.key_len as usize, key.len());
        let (k, v) = tail.split_at(key.len());
        assert_eq!((k, v), (key, value));
    }
    assert_eq!(records[2].tag, tag::CHAIN_STATE);
    let state = records[2].pod::<plane::ChainState>().expect("ChainState");
    assert_eq!(
        (state.lookup, state._r, state.len, state.broken_at),
        (2, 0, 9, 4)
    );
}

#[test]
fn entitle_and_judge_answers_are_one_record_each() {
    let mut w = Reply::new();
    encode_entitle_answers(&mut w, &[(4, true), (5, false)]).expect("fits");
    encode_judged(
        &mut w,
        &[(6, plane::DEST_ALLOWED), (7, plane::DEST_INTERNAL)],
    )
    .expect("fits");
    let records = recs(w.as_bytes());
    assert_eq!(records.len(), 4);
    let granted: Vec<_> = records[..2]
        .iter()
        .map(|rec| {
            assert_eq!(rec.tag, tag::ENTITLE_ANS);
            let ans = rec.pod::<plane::EntitleAns>().expect("EntitleAns");
            (ans.check, ans.granted)
        })
        .collect();
    assert_eq!(granted, [(4, 1), (5, 0)]);
    let judged: Vec<_> = records[2..]
        .iter()
        .map(|rec| {
            assert_eq!(rec.tag, tag::JUDGE_ANS);
            let ans = rec.pod::<plane::JudgeAns>().expect("JudgeAns");
            (ans.check, ans.verdict)
        })
        .collect();
    assert_eq!(
        judged,
        [(6, plane::DEST_ALLOWED), (7, plane::DEST_INTERNAL)]
    );
}

#[test]
fn pool_health_answers_round_trip_in_intent_order_and_a_refusal_carries_no_count() {
    let answers = [
        MemberSetAnswer {
            check: 8,
            status: 0,
            usable: true,
            inflight: 3,
            trip_count: 5,
        },
        MemberSetAnswer {
            check: 9,
            status: 0,
            usable: false,
            inflight: 0,
            trip_count: u64::MAX,
        },
        MemberSetAnswer {
            check: 10,
            status: refused::R_NOT_FOUND,
            usable: true,
            inflight: 7,
            trip_count: 2,
        },
    ];
    let mut w = Reply::new();
    encode_set_answers(&mut w, &answers).expect("fits");
    let records = recs(w.as_bytes());
    assert_eq!(records.len(), 3);
    let read: Vec<_> = records
        .iter()
        .map(|rec| {
            assert_eq!(rec.tag, tag::MEMBER_SET_HEALTH_ANS);
            let (ans, tail) = rec.pod_tail::<plane::MemberSetAns>().expect("MemberSetAns");
            assert!(tail.is_empty(), "MEMBER_SET_HEALTH_ANS has no tail");
            assert_eq!(ans._r, 0);
            (
                ans.check,
                ans.status,
                ans.usable,
                ans.inflight,
                ans.trip_count,
            )
        })
        .collect();
    assert_eq!(
        read,
        [
            (8, 0, 1, 3, 5),
            (9, 0, 0, 0, u64::MAX),
            (10, refused::R_NOT_FOUND, 0, 0, 0),
        ]
    );
}

#[test]
fn work_answers_nest_the_reference_then_the_target() {
    let answers = [
        WorkAnswer {
            check: 1,
            status: 0,
            state: plane::WORK_LIVE,
            reference: "wk-1",
            target: "",
        },
        WorkAnswer {
            check: 2,
            status: 0,
            state: plane::WORK_LIVE,
            reference: "wk-1",
            target: "/v1/example/abc?alt=sse",
        },
        WorkAnswer {
            check: 3,
            status: refused::R_UNSUPPORTED,
            state: 0,
            reference: "",
            target: "",
        },
    ];
    let mut w = Reply::new();
    encode_work_answers(&mut w, &answers).expect("fits");
    let records = recs(w.as_bytes());
    assert_eq!(records.len(), 3);
    type Want<'a> = (u32, u32, u32, &'a [(u16, &'a str)]);
    let want: [Want<'_>; 3] = [
        (1, 0, plane::WORK_LIVE, &[(tag::WK_REF, "wk-1")]),
        (
            2,
            0,
            plane::WORK_LIVE,
            &[
                (tag::WK_REF, "wk-1"),
                (tag::WK_TARGET, "/v1/example/abc?alt=sse"),
            ],
        ),
        (3, refused::R_UNSUPPORTED, 0, &[]),
    ];
    for (rec, (check, status, state, nested)) in records.iter().zip(want) {
        assert_eq!(rec.tag, tag::WORK_ANS);
        let (ans, tail) = rec.pod_tail::<plane::WorkAns>().expect("WorkAns");
        assert_eq!(
            (ans.check, ans.status, ans.state, ans._r),
            (check, status, state, 0)
        );
        let got: Vec<_> = recs(tail)
            .iter()
            .map(|r| (r.tag, r.text().expect("UTF-8")))
            .collect();
        assert_eq!(got, nested);
    }
}

#[test]
fn the_provider_schema_is_at_most_one_text() {
    let mut none = Reply::new();
    none.put_text(tag::D_PROVIDER_PROTOCOL, "anthropic")
        .expect("fits");
    assert_eq!(
        decode_provider_schema(Records::new(none.as_bytes())),
        Ok(None)
    );

    let schema = r#"{"type":"object","properties":{"error_map":{"type":"object"}}}"#;
    let mut one = Reply::new();
    one.put_text(tag::D_PROVIDER_PROTOCOL, "anthropic")
        .expect("fits");
    one.put_text(tag::D_PROVIDER_SCHEMA, schema).expect("fits");
    assert_eq!(
        decode_provider_schema(Records::new(one.as_bytes())),
        Ok(Some(schema))
    );

    let mut two = Reply::new();
    two.put_text(tag::D_PROVIDER_SCHEMA, schema).expect("fits");
    two.put_text(tag::D_PROVIDER_SCHEMA, schema).expect("fits");
    assert_eq!(
        decode_provider_schema(Records::new(two.as_bytes())),
        Err(RecErr::Size)
    );

    let mut bad = Reply::new();
    bad.put(tag::D_PROVIDER_SCHEMA, &[0xff, 0xfe])
        .expect("fits");
    assert_eq!(
        decode_provider_schema(Records::new(bad.as_bytes())),
        Err(RecErr::Utf8)
    );
    // A framing error anywhere in the describe answer is the decoder's error.
    let mut cut = one.as_bytes().to_vec();
    cut.truncate(cut.len() - 8);
    assert_eq!(
        decode_provider_schema(Records::new(&cut)),
        Err(RecErr::Truncated)
    );
}

#[test]
fn a_chan_attach_is_one_ch_attach_record_with_the_ready_tail() {
    let mut w = Reply::new();
    encode_chan_attach(&mut w, 7, 9, true, b"tail-bytes").expect("fits");
    let records = recs(w.as_bytes());
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].tag, tag::CH_ATTACH);
    let (head, tail) = records[0]
        .pod_tail::<plane::ChanAttach>()
        .expect("ChanAttach");
    assert_eq!((head.generation, head.slot, head.greet), (7, 9, 1));
    assert_eq!(head._r, 0);
    assert_eq!(tail, b"tail-bytes");

    let mut w = Reply::new();
    encode_chan_attach(&mut w, 1, 2, false, &[]).expect("fits");
    let records = recs(w.as_bytes());
    let (head, tail) = records[0]
        .pod_tail::<plane::ChanAttach>()
        .expect("ChanAttach");
    assert_eq!(head.greet, 0);
    assert!(tail.is_empty());
}

#[test]
fn credential_results_echo_each_check_and_only_a_successful_mint_carries_a_bearer() {
    use crate::need::need_status::{DENIED, OK};
    let mut reply = Reply::new();
    credential_answer(&mut reply, 1, OK, 50, Some(("first", "signed"))).unwrap();
    credential_answer(&mut reply, 2, OK, 0, None).unwrap();
    credential_answer(&mut reply, 3, DENIED, 50, Some(("hidden", "secret"))).unwrap();
    let records = recs(reply.as_bytes());
    let [mint, revoke, refusal] = records.as_slice() else {
        panic!("three results")
    };
    assert!(matches!(
        decode_credential_answer(*mint),
        Ok((
            1,
            CredentialResult::Minted {
                id: "first",
                token: "signed",
                exp: 50
            }
        ))
    ));
    assert!(matches!(
        decode_credential_answer(*revoke),
        Ok((2, CredentialResult::Revoked))
    ));
    assert!(matches!(
        decode_credential_answer(*refusal),
        Ok((3, CredentialResult::Refused(DENIED)))
    ));

    let mut malformed = Reply::new();
    malformed
        .put_pod_tail(
            tag::CREDENTIAL_ANS,
            &plane::CredentialAns {
                check: 3,
                status: DENIED,
                exp: 0,
            },
            b"unexpected payload",
        )
        .unwrap();
    assert!(decode_credential_answer(recs(malformed.as_bytes())[0]).is_err());
}

#[test]
fn an_issued_credential_reads_back_and_a_refusal_carries_no_text_and_no_expiry() {
    let mut w = Reply::new();
    encode_issued(&mut w, &[(1, 0, 99, "bbt1.x"), (2, 4, 99, "never sent")]).expect("fits");
    let records = recs(w.as_bytes());
    assert_eq!(records.len(), 2);
    assert!(records.iter().all(|rec| rec.tag == tag::I_ISSUED));
    let (ok, text) = records[0]
        .pod_tail::<plane::IssuedRec>()
        .expect("IssuedRec");
    assert_eq!(
        (ok.check, ok.status, ok.expires_at_s, text),
        (1, 0, 99, &b"bbt1.x"[..])
    );
    let (no, text) = records[1]
        .pod_tail::<plane::IssuedRec>()
        .expect("IssuedRec");
    assert_eq!(
        (no.check, no.status, no.expires_at_s, text.len()),
        (2, 4, 0, 0)
    );
}

/// A declined attempt dials nothing, so an upstream header beside the decline is refused in either order.
#[test]
fn fix1_a_declined_upstream_answer_states_no_header() {
    use super::answer::{Call, Silent, decode_answer, misplaced};
    use super::usage::Declaration;
    let decline = plane::AttemptRec {
        verdict: plane::ATT_DECLINE,
        class: 0,
        retry_after_s: 0,
    };
    let judge = |headers: &[bool]| {
        let mut w = Reply::new();
        for &header in headers {
            let put = if header {
                w.put_pair(generic::PAIR, "x-key", b"v")
            } else {
                w.put_pod_tail(tag::ATTEMPT, &decline, b"")
            };
            put.expect("fits");
        }
        decode_answer(
            Call::Upstream,
            false,
            Declaration::legacy(),
            Records::new(w.as_bytes()),
            &mut |_| {},
            &mut Silent,
        )
    };
    assert_eq!(judge(&[false]), Ok(()), "a decline alone");
    assert_eq!(judge(&[true]), Ok(()), "a header alone");
    for both in [[false, true], [true, false]] {
        assert_eq!(judge(&both), Err(misplaced(tag::ATTEMPT)), "{both:?}");
    }
}

/// A plane's JUDGE names one of the five classes, never the operator's own, and no flag but the two (BUSBAR-6014).
#[test]
fn a_judge_ask_with_a_class_or_flag_no_plane_may_state_is_refused() {
    use super::answer::{Call, Silent, decode_answer};
    use super::usage::Declaration;
    use crate::fail::FaultReason;
    use crate::need::egress;
    let judge = |class: u32, flags: u32| {
        let ask = plane::JudgeRec {
            check: 1,
            class,
            flags,
            _r: 0,
        };
        let mut w = Reply::new();
        w.put_pod_tail(tag::JUDGE, &ask, b"https://10.0.0.5/")
            .expect("fits");
        decode_answer(
            Call::Request,
            false,
            Declaration::legacy(),
            Records::new(w.as_bytes()),
            &mut |_| {},
            &mut Silent,
        )
    };
    let refused = Err(FaultReason::BadRecords(RecErr::Size));
    for (class, flags) in [(egress::OPERATOR_INFRASTRUCTURE, 0), (5, 0), (1, 4)] {
        assert_eq!(judge(class, flags), refused, "class {class} flags {flags}");
    }
    let both = plane::JUDGE_RESOLVE | plane::JUDGE_REFUSE_PRIVATE;
    for class in [
        egress::DEFAULT,
        egress::PROVIDER,
        egress::OPEN_WEB,
        egress::LOOPBACK_ALLOWED,
    ] {
        assert_eq!(judge(class, both), Ok(()), "class {class}");
    }
}

/// A `request` answer states its upstream exchange inline only under a declaration that is single-ask.
#[test]
fn an_inline_upstream_exchange_needs_a_single_ask_declaration() {
    use super::answer::{Call, Silent, decode_answer, misplaced};
    use super::usage::Declaration;
    let carrier = plane::UpCarrier {
        carrier: plane::CARRIER_DEFAULT,
        outbound: 0,
    };
    let forward = plane::Forward { flags: 0, _r: 0 };
    for inline in [tag::UP_CARRIER, generic::H_METHOD, tag::UP_BODY_UNCHANGED] {
        let mut w = Reply::new();
        w.put_pod(tag::FORWARD, &forward).expect("fits");
        let put = match inline {
            tag::UP_CARRIER => w.put_pod(inline, &carrier),
            generic::H_METHOD => w.put_text(inline, "POST"),
            _ => w.put(inline, b""),
        };
        put.expect("fits");
        let judge = |single_ask: bool| {
            decode_answer(
                Call::Request,
                false,
                Declaration::legacy().with_single_ask(single_ask),
                Records::new(w.as_bytes()),
                &mut |_| {},
                &mut Silent,
            )
        };
        assert_eq!(judge(true), Ok(()), "{inline:#06x}");
        assert_eq!(judge(false), Err(misplaced(inline)), "{inline:#06x}");
    }
}

/// One RUN_USAGE body: its nested records, in the order given.
fn run_usage_body(records: &[(u16, &[u8])]) -> Reply {
    let mut w = Reply::new();
    for (tag, body) in records {
        w.put(*tag, body).expect("fits");
    }
    w
}

/// Two work references (J1a: a RUN_USAGE's run is one), as bytes and as text.
const RUN_REF: &[u8] = b"00112233445566778899aabbccddeeff";
const RUN_REF_TEXT: &str = "00112233445566778899aabbccddeeff";
const RUN_REF_2: &[u8] = b"ffeeddccbbaa99887766554433221100";

#[test]
fn run_usage_reads_the_run_id_then_its_evidence_digest() {
    let w = run_usage_body(&[(tag::WK_REF, RUN_REF), (tag::RU_EVIDENCE, &[7; 32])]);
    let run = decode_run_usage(w.as_bytes()).expect("a well-formed RUN_USAGE");
    assert_eq!(
        run,
        RunUsage {
            run: RUN_REF_TEXT,
            evidence: [7; 32],
        }
    );
    let w = run_usage_body(&[(tag::WK_REF, RUN_REF_2), (tag::RU_EVIDENCE, &[0; 32])]);
    assert_eq!(
        decode_run_usage(w.as_bytes())
            .expect("another work reference")
            .run
            .as_bytes(),
        RUN_REF_2
    );
}

#[test]
fn a_work_reference_parses_as_core_reads_it() {
    assert_eq!(
        parse_work_reference(RUN_REF),
        Some([
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff
        ])
    );
    assert_eq!(parse_work_reference(b""), None);
}

/// J1a: the run text reaches core's log fields and its WORK_FIND as the plane wrote it, so decode takes it only
/// as a work reference (32 lowercase hex digits), the one form WORK_FIND and WORK_SETTLE accept.
#[test]
fn run_usage_whose_run_is_not_a_work_reference_is_refused_at_decode() {
    let not_references: [&[u8]; 7] = [
        b"wk-1",
        b"run\nBUSBAR-0000 forged log line",
        b"00112233445566778899AABBCCDDEEFF",
        b"00112233445566778899aabbccddeef",
        b"00112233445566778899aabbccddeeff0",
        b"00112233445566778899aabbccddeefg",
        b"../../00112233445566778899aabbcc",
    ];
    for run in not_references {
        let w = run_usage_body(&[(tag::WK_REF, run), (tag::RU_EVIDENCE, &[7; 32])]);
        assert!(
            decode_run_usage(w.as_bytes()).is_err(),
            "a run that is not a work reference is refused: {:?}",
            String::from_utf8_lossy(run)
        );
    }
}

#[test]
fn run_usage_that_names_no_run_or_no_whole_digest_is_refused() {
    let too_long = "w".repeat(MAX_RUN_ID + 1);
    let broken: [&[(u16, &[u8])]; 8] = [
        &[],
        &[(tag::WK_REF, RUN_REF)],
        &[(tag::RU_EVIDENCE, &[7; 32])],
        &[(tag::WK_REF, b""), (tag::RU_EVIDENCE, &[7; 32])],
        &[
            (tag::WK_REF, too_long.as_bytes()),
            (tag::RU_EVIDENCE, &[7; 32]),
        ],
        &[(tag::WK_REF, RUN_REF), (tag::RU_EVIDENCE, &[7; 31])],
        &[(tag::RU_EVIDENCE, &[7; 32]), (tag::WK_REF, RUN_REF)],
        &[
            (tag::WK_REF, RUN_REF),
            (tag::RU_EVIDENCE, &[7; 32]),
            (tag::WK_REF, RUN_REF_2),
        ],
    ];
    for records in broken {
        let w = run_usage_body(records);
        assert!(
            decode_run_usage(w.as_bytes()).is_err(),
            "refused: {records:?}"
        );
    }
    let w = run_usage_body(&[(tag::WK_REF, &[0xff, 0xfe]), (tag::RU_EVIDENCE, &[7; 32])]);
    assert!(decode_run_usage(w.as_bytes()).is_err(), "a run id is text");
}

/// A COMMIT op's key is 1..=`max_key` bytes whichever op it is, and no op has a bit it does not define.
#[test]
fn every_commit_op_bounds_its_key_and_its_flags() {
    use super::walk::read_commit_ops;
    use crate::records::{RecDelRec, RecPredRec, RecPutRec, commit};
    const MAX: usize = 4;
    let op = |tag: u16, flags: u32, reserved: u32, key: &[u8]| {
        let key_len = u32::try_from(key.len()).expect("short");
        let mut w = Reply::new();
        match tag {
            generic::REC_PRED => w.put_pod_tail(tag, &RecPredRec { flags, key_len }, key),
            generic::REC_PUT => {
                let head = RecPutRec {
                    flags,
                    key_len,
                    ttl_s: 0,
                };
                w.put_pod_tail(tag, &head, key)
            }
            _ => w.put_pod_tail(
                tag,
                &RecDelRec {
                    flags,
                    _r: reserved,
                },
                key,
            ),
        }
        .expect("fits");
        let mut seen = 0;
        read_commit_ops(w.as_bytes(), MAX, &mut |_| seen += 1).map(|()| seen)
    };
    for (tag, kind) in [
        (generic::REC_PRED, commit::PRED_PRESENT),
        (generic::REC_PUT, 0),
        (generic::REC_DEL, 0),
    ] {
        assert_eq!(op(tag, kind, 0, b"key4").ok(), Some(1), "{tag:#06x}");
        assert_eq!(op(tag, kind | commit::REC_CALLER, 0, b"k").ok(), Some(1));
        assert!(op(tag, kind, 0, b"key-5").is_err(), "{tag:#06x}: too long");
        assert!(op(tag, kind, 0, b"").is_err(), "{tag:#06x}: no key");
        assert!(op(tag, kind | 0x200, 0, b"k").is_err(), "{tag:#06x}: a bit");
    }
    assert!(op(generic::REC_DEL, 0, 1, b"k").is_err(), "a reserved word");
}

#[test]
fn a_held_push_opens_with_its_reference_and_is_whole() {
    use super::push::{held_named_body, read_set};
    let push = |first: u16| {
        let mut w = Reply::new();
        w.put_text(first, "ref/task").expect("fits");
        w.put(tag::BODY, b"body").expect("fits");
        w
    };
    let whole = push(tag::PUSH_REF);
    assert_eq!(
        held_named_body(whole.as_bytes()),
        Some(("ref/task", &b"body"[..]))
    );
    assert_eq!(held_named_body(push(generic::H_METHOD).as_bytes()), None);
    let mut torn = whole.as_bytes().to_vec();
    torn.extend_from_slice(&[1, 2, 3]);
    assert_eq!(held_named_body(&torn), None, "a torn record after the BODY");

    let set = |url: &str| {
        let mut w = Reply::new();
        w.put_text(generic::H_METHOD, "POST").expect("fits");
        w.put_text(tag::PUSH_URL, url).expect("fits");
        w.put_text(tag::PUSH_REF, "task").expect("fits");
        read_set(w.as_bytes(), 4, 256, 64).is_ok()
    };
    assert!(set("https://example.com/push"));
    assert!(!set(""), "an address is not empty");
}
