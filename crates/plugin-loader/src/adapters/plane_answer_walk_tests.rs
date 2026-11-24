// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PERF-ANSWER-ONE-WALK pins: every refusal the host's judgement of a plane answer makes (the envelope check, the
//! plane decode, the cross-record rules) is the same value from the same answer, an envelope refusal is still
//! told apart from a decode refusal (the first is charged to the instance), and a refused answer hands nothing to
//! the sink (whole or nothing), however the judgement walks the records.

use super::*;
use busbar_plugin_abi::fail::fact::FACT_RETRY_AFTER_S;
use busbar_plugin_abi::fail::{failed, refused, FAIL_TEXT_WIRE_MAX};
use busbar_plugin_abi::records::{FailRec, TokenRec};

/// The answer judged as `call`'s, with no usage classes declared: the result and the items the sink saw.
fn run(status: Status, bytes: &[u8], opener: bool, call: Call) -> (Result<(), Judged>, usize) {
    let describe = PlaneDescribe::default();
    let declaration =
        Declaration::new(0, &describe.usage_classes, &describe.attempt_classes).unwrap();
    let mut seen = 0usize;
    let got = judge(status, bytes, opener, call, declaration, None, &mut |_| {
        seen += 1
    });
    (got, seen)
}

/// An OK `request` answer: the refusal (or Ok) and the sink count.
fn ok(bytes: &[u8]) -> (Result<(), Judged>, usize) {
    run(Status::OK, bytes, false, Call::Request)
}

/// RESPOND 200, `pairs` header PAIRs, a BODY and END: `3 + pairs` items.
fn served(pairs: usize) -> Reply {
    let mut r = Reply::new();
    r.put_pod(
        t::RESPOND,
        &p::Respond {
            status: 200,
            flags: 0,
        },
    )
    .unwrap();
    for at in 0..pairs {
        r.put_pair(g::PAIR, "x-pin", format!("{at}").as_bytes())
            .unwrap();
    }
    r.put(t::BODY, b"{\"ok\":true}").unwrap();
    r.put(t::END, b"").unwrap();
    r
}

fn forward(r: &mut Reply) {
    r.put_pod(t::FORWARD, &p::Forward { flags: 0, _r: 0 })
        .unwrap();
}

fn token() -> Reply {
    let mut r = Reply::new();
    r.put_pod(
        g::TOKEN,
        &TokenRec {
            token: (1 << 63) | 5,
        },
    )
    .unwrap();
    r
}

fn joined(first: &Reply, then: &Reply) -> Vec<u8> {
    let mut bytes = first.as_bytes().to_vec();
    bytes.extend_from_slice(then.as_bytes());
    bytes
}

fn envelope(reason: FaultReason) -> (Result<(), Judged>, usize) {
    (Err(Judged::Envelope(reason)), 0)
}

fn decode(reason: FaultReason) -> (Result<(), Judged>, usize) {
    (Err(Judged::Decode(reason)), 0)
}

fn misplaced_tag(tag: u16) -> FaultReason {
    FaultReason::BadRecords(RecErr::Unknown(tag))
}

#[test]
fn a_whole_answer_reaches_the_sink_item_by_item() {
    assert_eq!(ok(served(2).as_bytes()), (Ok(()), 5));
    // Longer than any answer the adapter holds back on its stack: every item still arrives, once.
    assert_eq!(ok(served(40).as_bytes()), (Ok(()), 43));
    // A session opener's leading TOKEN is the session's, not an item.
    let opener = joined(&token(), &served(1));
    assert_eq!(run(Status::OK, &opener, true, Call::Request), (Ok(()), 4));
}

#[test]
fn a_broken_frame_is_an_envelope_fault_and_reaches_nobody() {
    let whole = served(1);
    let mut truncated = whole.as_bytes().to_vec();
    truncated.truncate(truncated.len() - 4);
    assert_eq!(
        ok(&truncated),
        envelope(FaultReason::BadRecords(RecErr::Truncated))
    );
    let mut reserved = whole.as_bytes().to_vec();
    reserved[2] = 1;
    assert_eq!(
        ok(&reserved),
        envelope(FaultReason::BadRecords(RecErr::Reserved))
    );
    // A frame broken after many good items: still nothing delivered.
    let mut late = served(40).as_bytes().to_vec();
    late.truncate(late.len() - 4);
    assert_eq!(
        ok(&late),
        envelope(FaultReason::BadRecords(RecErr::Truncated))
    );
}

#[test]
fn a_tag_no_ok_answer_may_carry_is_an_envelope_fault() {
    // A TOKEN outside a session opener's first record is a forged context (P079B).
    let tokened = joined(&token(), &served(1));
    assert_eq!(ok(&tokened), envelope(FaultReason::UnknownTag(g::TOKEN)));
    let late_token = joined(&served(1), &token());
    assert_eq!(
        run(Status::OK, &late_token, true, Call::Request),
        envelope(FaultReason::UnknownTag(g::TOKEN))
    );
    for tag in [g::ERROR, g::FAIL, g::NEED, 0x0048, 0x000A, 0x5000, 0xFFFF] {
        let mut r = served(1);
        r.put(tag, b"").unwrap();
        assert_eq!(
            ok(r.as_bytes()),
            envelope(FaultReason::UnknownTag(tag)),
            "{tag:#06x}"
        );
    }
}

#[test]
fn a_record_the_plane_may_not_answer_is_a_decode_fault() {
    // A generic describe item and an undefined kind tag pass the envelope; the plane decode refuses them.
    for tag in [g::D_METHODS, 0x4FFF] {
        let mut r = served(1);
        r.put(tag, b"").unwrap();
        assert_eq!(
            ok(r.as_bytes()),
            decode(FaultReason::UnknownTag(tag)),
            "{tag:#06x}"
        );
    }
    // A malformed field: a status outside 100..=599.
    let mut r = Reply::new();
    r.put_pod(
        t::RESPOND,
        &p::Respond {
            status: 99,
            flags: 0,
        },
    )
    .unwrap();
    r.put(t::END, b"").unwrap();
    assert_eq!(
        ok(r.as_bytes()),
        decode(FaultReason::BadRecords(RecErr::Size))
    );
    // An END with a payload.
    let mut r = served(0);
    r.put(t::END, b"x").unwrap();
    assert_eq!(
        ok(r.as_bytes()),
        decode(FaultReason::BadRecords(RecErr::Size))
    );
    // A METRIC body too short for its observation: no item, no metric.
    let mut r = served(1);
    r.put(g::METRIC, b"abc").unwrap();
    assert_eq!(
        ok(r.as_bytes()),
        decode(FaultReason::BadRecords(RecErr::Size))
    );
}

#[test]
fn a_duplicate_or_late_record_is_a_decode_fault_and_reaches_nobody() {
    let mut twice = Reply::new();
    forward(&mut twice);
    forward(&mut twice);
    assert_eq!(ok(twice.as_bytes()), decode(misplaced_tag(t::FORWARD)));
    // FORWARD beside client records is judged only at the end of the answer.
    let mut late = served(40);
    forward(&mut late);
    assert_eq!(ok(late.as_bytes()), decode(misplaced_tag(t::FORWARD)));
    // A render answer without its END, also judged at the end.
    let mut render = Reply::new();
    render
        .put_pod(
            t::RESPOND,
            &p::Respond {
                status: 503,
                flags: 0,
            },
        )
        .unwrap();
    render.put(t::BODY, b"down").unwrap();
    assert_eq!(
        run(Status::OK, render.as_bytes(), false, Call::Render),
        decode(misplaced_tag(t::END))
    );
}

#[test]
fn an_envelope_fault_anywhere_outranks_an_earlier_decode_fault() {
    let mut twice = Reply::new();
    forward(&mut twice);
    forward(&mut twice);
    let mut truncated = joined(&twice, &served(1));
    truncated.truncate(truncated.len() - 4);
    assert_eq!(
        ok(&truncated),
        envelope(FaultReason::BadRecords(RecErr::Truncated))
    );
    let mut error = Reply::new();
    error.put(g::ERROR, b"").unwrap();
    assert_eq!(
        ok(&joined(&twice, &error)),
        envelope(FaultReason::UnknownTag(g::ERROR))
    );
    let mut describe = Reply::new();
    describe.put(g::D_METHODS, b"").unwrap();
    assert_eq!(
        ok(&joined(&describe, &token())),
        envelope(FaultReason::UnknownTag(g::TOKEN))
    );
}

fn fail(status: Status, code: u32, text: &[u8]) -> Reply {
    let mut r = Reply::new();
    r.put_pod_tail(
        g::FAIL,
        &FailRec {
            status: status.0,
            code,
        },
        text,
    )
    .unwrap();
    r
}

#[test]
fn a_refused_or_failed_answer_is_judged_whole_by_its_envelope() {
    let refused_ok = fail(Status::REFUSED, refused::R_INVALID, b"no");
    assert_eq!(
        run(Status::REFUSED, refused_ok.as_bytes(), false, Call::Request),
        (Ok(()), 0)
    );
    assert_eq!(
        run(Status::REFUSED, &[], false, Call::Request),
        envelope(FaultReason::MissingFail)
    );
    let mut refused_fact = fail(Status::REFUSED, refused::R_INVALID, b"no");
    refused_fact.put_fact(FACT_RETRY_AFTER_S, 5).unwrap();
    assert_eq!(
        run(
            Status::REFUSED,
            refused_fact.as_bytes(),
            false,
            Call::Request
        ),
        envelope(misplaced_tag(g::FACT))
    );
    let mut twice = fail(Status::FAILED, failed::F_UPSTREAM, b"down");
    twice.put_fact(FACT_RETRY_AFTER_S, 5).unwrap();
    twice.put_fact(FACT_RETRY_AFTER_S, 6).unwrap();
    assert_eq!(
        run(Status::FAILED, twice.as_bytes(), false, Call::Request),
        envelope(misplaced_tag(g::FACT))
    );
    let long = vec![b'x'; FAIL_TEXT_WIRE_MAX + 1];
    let oversized = fail(Status::FAILED, failed::F_UPSTREAM, &long);
    assert_eq!(
        run(Status::FAILED, oversized.as_bytes(), false, Call::Request),
        envelope(FaultReason::BadRecords(RecErr::Size))
    );
    let crossed = fail(Status::REFUSED, refused::R_INVALID, b"no");
    assert_eq!(
        run(Status::FAILED, crossed.as_bytes(), false, Call::Request),
        envelope(FaultReason::BadStatus(Status::REFUSED.0))
    );
    let bad_text = fail(Status::FAILED, failed::F_UPSTREAM, &[0xFF, 0xFE]);
    assert_eq!(
        run(Status::FAILED, bad_text.as_bytes(), false, Call::Request),
        envelope(FaultReason::BadRecords(RecErr::Utf8))
    );
    for (status, reason) in [
        (Status::NEED, FaultReason::NeedOutsideAsync),
        (Status::FAULT, FaultReason::Panic),
        (Status(77), FaultReason::BadStatus(77)),
    ] {
        assert_eq!(
            run(status, served(1).as_bytes(), false, Call::Request),
            envelope(reason)
        );
    }
}

/// Binding condition 2: whole or nothing covers the side effects of the walk too. A request answer that opens with
/// valid METRIC, USAGE (money), STORE, AUDIT and FACT records, then many good items, then a refusal at item 40 (an
/// envelope tag, a decode tag, a broken frame, or a rule judged only after the last record) hands the sink
/// nothing and the metric recorder nothing. The control (the same answer without the refusal) hands all of it.
#[test]
fn a_late_refusal_leaves_no_side_effect_of_the_earlier_items() {
    fn effects(r: &mut Reply) {
        r.put_metric(1, 1, 2.0, &[]).unwrap();
        r.put_pod_tail(
            t::USAGE,
            &p::UsageRec {
                amount: 1200,
                scale: 0,
                source: p::SRC_REPORTED,
            },
            b"request_units",
        )
        .unwrap();
        r.put_pod_tail(
            t::STORE,
            &p::StoreRec {
                flags: 0,
                key_len: 6,
                ttl_s: 0,
            },
            b"task/1done",
        )
        .unwrap();
        r.put_pod_tail(
            t::AUDIT,
            &p::AuditRec {
                verdict: p::AUDIT_APPLIED,
                action_len: 5,
            },
            b"spendmember-0",
        )
        .unwrap();
        r.put_fact(1, 7).unwrap();
        r.put_metric(1, 1, 3.0, &[]).unwrap();
    }
    // 6 side-effect records (2 of them METRICs) then RESPOND, 31 PAIRs, BODY, END: item 40 is the next record.
    let whole = || {
        let mut r = Reply::new();
        effects(&mut r);
        let served = served(31);
        let mut bytes = r.as_bytes().to_vec();
        bytes.extend_from_slice(served.as_bytes());
        bytes
    };
    let run_recorded = |bytes: &[u8]| {
        let describe = PlaneDescribe::default();
        let declaration =
            Declaration::new(0, &describe.usage_classes, &describe.attempt_classes).unwrap();
        let (mut items, mut metrics) = (0usize, 0usize);
        let got = judge_recorded(
            Status::OK,
            bytes,
            false,
            Call::Request,
            declaration,
            None,
            &mut |_| items += 1,
            &mut |_| metrics += 1,
        );
        (got, items, metrics)
    };
    assert_eq!(
        run_recorded(&whole()),
        (Ok(()), 4 + 34, 2),
        "the control: every item and both METRICs, once"
    );
    let with = |tail: &dyn Fn(&mut Reply)| {
        let mut r = Reply::new();
        tail(&mut r);
        let mut bytes = whole();
        bytes.extend_from_slice(r.as_bytes());
        bytes
    };
    let cases: [(&str, Vec<u8>, Judged); 4] = [
        (
            "an ERROR record (envelope)",
            with(&|r| r.put(g::ERROR, b"").unwrap()),
            Judged::Envelope(FaultReason::UnknownTag(g::ERROR)),
        ),
        (
            "an undefined kind tag (decode)",
            with(&|r| r.put(0x4FFF, b"").unwrap()),
            Judged::Decode(FaultReason::UnknownTag(0x4FFF)),
        ),
        (
            "a late FORWARD (judged after the last record)",
            with(&|r| forward(r)),
            Judged::Decode(misplaced_tag(t::FORWARD)),
        ),
        (
            "a broken frame",
            {
                let mut bytes = with(&|r| r.put(t::BODY, b"more").unwrap());
                bytes.truncate(bytes.len() - 4);
                bytes
            },
            Judged::Envelope(FaultReason::BadRecords(RecErr::Truncated)),
        ),
    ];
    for (what, bytes, refusal) in cases {
        assert_eq!(
            run_recorded(&bytes),
            (Err(refusal), 0, 0),
            "{what}: nothing delivered, nothing recorded"
        );
    }
}

/// Binding condition 3: an answer of more than `HELD` (32) items takes the two-walk path (judged in one walk,
/// then decoded again into the sink). At 31, 32 (held, one walk), 33, 34, 64 (two walks) and the most items a
/// plane answer can carry (the plane's default `max_out`, 32 MiB, filled with the smallest header records), the
/// sink sees every item exactly once and in answer order, the recorder every METRIC exactly once and in order
/// (METRICs count toward the hold: they sit at the boundary), and a refusal right after the boundary hands
/// nothing.
#[test]
fn the_hold_boundary_neither_drops_nor_doubles_an_item() {
    /// One PAIR record `x: <4-byte index>`, as bytes, and where its index sits.
    fn pair_template() -> (Vec<u8>, usize) {
        let mut r = Reply::new();
        r.put_pair(g::PAIR, "x", &[0xA5, 0x5A, 0xC3, 0x3C]).unwrap();
        let bytes = r.as_bytes().to_vec();
        let at = bytes
            .windows(4)
            .position(|w| w == [0xA5, 0x5A, 0xC3, 0x3C])
            .expect("the value is in the record");
        (bytes, at)
    }
    /// RESPOND, `pairs` indexed PAIRs, BODY, END; METRIC id 0 first and id 1 last when `metrics`.
    fn answer(pairs: usize, metrics: bool) -> Vec<u8> {
        let (template, at) = pair_template();
        let mut head = Reply::new();
        if metrics {
            head.put_metric(0, 1, 1.0, &[]).unwrap();
        }
        head.put_pod(
            t::RESPOND,
            &p::Respond {
                status: 200,
                flags: 0,
            },
        )
        .unwrap();
        let mut tail = Reply::new();
        tail.put(t::BODY, b"b").unwrap();
        tail.put(t::END, b"").unwrap();
        if metrics {
            tail.put_metric(1, 1, 1.0, &[]).unwrap();
        }
        let mut bytes = Vec::with_capacity(head.len() + pairs * template.len() + tail.len());
        bytes.extend_from_slice(head.as_bytes());
        for index in 0..pairs {
            let start = bytes.len();
            bytes.extend_from_slice(&template);
            bytes[start + at..start + at + 4].copy_from_slice(&(index as u32).to_le_bytes());
        }
        bytes.extend_from_slice(tail.as_bytes());
        bytes
    }
    /// Judges `bytes`; checks the items arrive as RESPOND, PAIR 0..pairs, BODY, END, each once.
    fn check(bytes: &[u8], pairs: usize, metrics: bool) {
        let describe = PlaneDescribe::default();
        let declaration =
            Declaration::new(0, &describe.usage_classes, &describe.attempt_classes).unwrap();
        let mut next = 0usize;
        let mut wrong = None;
        let mut seen_metrics = Vec::new();
        let got = judge_recorded(
            Status::OK,
            bytes,
            false,
            Call::Request,
            declaration,
            None,
            &mut |item| {
                let fits = match (&item, next) {
                    (PlaneOut::Respond { status: 200 }, 0) => true,
                    (PlaneOut::Header("x", value), n) if (1..=pairs).contains(&n) => {
                        value[..] == ((n - 1) as u32).to_le_bytes()[..]
                    }
                    (PlaneOut::Body(b"b"), n) => n == pairs + 1,
                    (PlaneOut::End, n) => n == pairs + 2,
                    _ => false,
                };
                if !fits && wrong.is_none() {
                    wrong = Some(next);
                }
                next += 1;
            },
            &mut |m| seen_metrics.push(m.id),
        );
        let held = pairs + 3 + if metrics { 2 } else { 0 };
        assert_eq!(got, Ok(()), "{held} held items");
        assert_eq!(
            wrong, None,
            "{held} held items: item out of order or doubled"
        );
        assert_eq!(next, pairs + 3, "{held} held items: every item once");
        let want: &[u32] = if metrics { &[0, 1] } else { &[] };
        assert_eq!(seen_metrics, want, "{held} held items: every METRIC once");
    }
    // Held = pairs + 3 (+ 2 METRICs).
    for held in [31usize, 32, 33, 34, 64] {
        check(&answer(held - 3, false), held - 3, false);
        check(&answer(held - 5, true), held - 5, true);
    }
    // The most items a plane answer can carry.
    let max_out = busbar_contract::transport::registry::DEFAULT_REQUEST_BODY_MAX_BYTES;
    let (template, _) = pair_template();
    let fixed = answer(0, true).len();
    let most = (max_out - fixed) / template.len();
    let bytes = answer(most, true);
    assert!(bytes.len() <= max_out && bytes.len() + template.len() > max_out);
    check(&bytes, most, true);
    // A refusal right after the boundary: nothing at all.
    for held in [32usize, 33] {
        let mut bytes = answer(held - 5, true);
        let mut bad = Reply::new();
        bad.put(0x4FFF, b"").unwrap();
        bytes.extend_from_slice(bad.as_bytes());
        let (mut items, mut metrics) = (0, 0);
        let describe = PlaneDescribe::default();
        let declaration =
            Declaration::new(0, &describe.usage_classes, &describe.attempt_classes).unwrap();
        let got = judge_recorded(
            Status::OK,
            &bytes,
            false,
            Call::Request,
            declaration,
            None,
            &mut |_| items += 1,
            &mut |_| metrics += 1,
        );
        assert_eq!(
            (got, items, metrics),
            (Err(Judged::Decode(FaultReason::UnknownTag(0x4FFF))), 0, 0),
            "{held} held items then a refusal"
        );
    }
}

/// Binding condition 4: the items an answer holds back live on the worker's stack. Worst case, stated: the hold
/// exists only between the plugin's return and the hand-over to the sink, and nothing in that window calls a
/// plugin (the walk is iterative, never recursive on nested records; the sink is the kernel's decoder,
/// `plane_driver::port_session::Answer::take`), so one thread holds at most one at a time. Bounded here far more
/// conservatively, as if every level of the host call stack (the outermost call plus `CallStack`'s 4 nested
/// custody levels) held one: that must stay inside 1/32 of the 2 MiB stack every core thread runs on (Rust's
/// `std::thread` and tokio's worker default; core sets no `stack_size`), and one hold inside 8 KiB.
#[test]
fn the_held_items_stay_inside_the_worker_stack_budget() {
    const THREAD_STACK: usize = 2 << 20;
    let hold = size_of::<[Option<Held<'static>>; HELD]>();
    let nest = 1 + busbar_plugin_abi::host_side::caller::CallStack::default()
        .ids
        .len();
    println!(
        "HOLD bytes={hold} per answer, worst case {nest} nested = {} of a {THREAD_STACK}-byte stack",
        nest * hold
    );
    assert!(
        hold <= 8 << 10,
        "one answer holds {hold} bytes of items on the stack (budget 8 KiB)"
    );
    assert!(
        nest * hold <= THREAD_STACK / 32,
        "{nest} nested holds of {hold} bytes exceed 1/32 of the worker stack"
    );
}
