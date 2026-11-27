// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PERF-ANSWER-ONE-WALK, binding condition 1: "identical refusals" proven DIFFERENTIALLY. The old three-walk judge
//! (`plane_old_judge.rs`, kept compiled in the test build) and the one-walk judge (`judge_recorded`, the shim's
//! `Envelope::Deferred` plus `PlaneAdapter::finish_deferred`) judge the same inputs and must agree exactly: the
//! same `Judged` value (`Envelope` = charged to the instance, `Decode` = not charged), the same items handed to
//! the sink in the same order, the same METRICs handed to the recorder in the same order, and nothing at all from
//! a refused answer.
//!
//! Inputs: a hand corpus (every refusal class, envelope vs decode precedence, the TOKEN of an opener and a forged
//! one, REFUSED/FAILED tails, answers across the 32-item hold), then a seeded generator of random record sequences
//! (valid items, every envelope-refused tag, decode-refused tags, random tags over the whole u16 range, random
//! statuses and REFUSED/FAILED tails, both callers, every deferred call kind, two declarations), each judged
//! whole, truncated at every offset, and with single bytes flipped. A live arm runs both orders through a real
//! linked plane image and a real `PlaneAdapter`: the same `PortError`, the instance quarantined (charged) exactly
//! when the old order charged it, and a refused opener's session dropped in both.
//!
//! The harness proves it can see a difference: a judge that answers the decode's refusal without asking the
//! envelope first is caught on the corpus.
//!
//! Runs in CI on every pipeline (it is an ordinary unit test) until the old judge is deleted.

use super::*;
use busbar_plugin_sdk::fail::fact::FACT_RETRY_AFTER_S;
use busbar_plugin_sdk::fail::{refused, FAIL_TEXT_WIRE_MAX};
use busbar_plugin_sdk::records::{FailRec, TokenRec};

use super::old_judge;

/// What one judgement did: its result, every sink item (printed) and every METRIC (id, op, value bits), in order.
#[derive(Debug, PartialEq)]
struct Outcome {
    judged: Result<(), Judged>,
    items: Vec<String>,
    metrics: Vec<(u32, u32, u64)>,
}

/// A sink item, printed for comparison: the fields of the common items, the variant of the rest.
fn print(o: &PlaneOut<'_>) -> String {
    match o {
        PlaneOut::Respond { status } => format!("Respond {status}"),
        PlaneOut::Header(name, value) => format!("Header {name} {value:?}"),
        PlaneOut::Body(b) => format!("Body {b:?}"),
        PlaneOut::Msg { flags, bytes } => format!("Msg {flags} {bytes:?}"),
        PlaneOut::End => "End".into(),
        PlaneOut::Trailers => "Trailers".into(),
        PlaneOut::Forward { stream } => format!("Forward {stream}"),
        PlaneOut::Want(key, value) => format!("Want {key} {value:?}"),
        PlaneOut::Fact(key, value) => format!("Fact {key} {value:?}"),
        PlaneOut::Conversation(b) => format!("Conversation {b:?}"),
        PlaneOut::Usage {
            class,
            amount,
            scale,
            source,
        } => format!("Usage {class} {amount} {scale} {source}"),
        PlaneOut::Expect {
            class,
            amount,
            scale,
        } => format!("Expect {class} {amount} {scale}"),
        PlaneOut::Audit {
            verdict,
            action,
            resource,
        } => format!("Audit {verdict} {action} {resource}"),
        PlaneOut::Store {
            flags,
            ttl_s,
            key,
            value,
        } => format!("Store {flags} {ttl_s} {key:?} {value:?}"),
        PlaneOut::UpBody(b) => format!("UpBody {b:?}"),
        PlaneOut::UpEnd => "UpEnd".into(),
        other => format!("{:?}", core::mem::discriminant(other)),
    }
}

type Judge = fn(
    Status,
    &[u8],
    bool,
    Call,
    Declaration<'_>,
    Option<u32>,
    &mut dyn FnMut(PlaneOut<'_>),
    &mut dyn FnMut(MetricObsIn<'_>),
) -> Result<(), Judged>;

fn outcome(judge: Judge, input: &Input, declaration: Declaration<'_>) -> Outcome {
    let mut items = Vec::new();
    let mut metrics = Vec::new();
    let judged = judge(
        input.status,
        &input.bytes,
        input.opener,
        input.call,
        declaration,
        input.exchange,
        &mut |o| items.push(print(&o)),
        &mut |m| metrics.push((m.id, m.op, m.value.to_bits())),
    );
    Outcome {
        judged,
        items,
        metrics,
    }
}

#[derive(Clone)]
struct Input {
    status: Status,
    bytes: Vec<u8>,
    opener: bool,
    call: Call,
    exchange: Option<u32>,
}

/// The facts the inputs are judged under: none, and the preparation facts (an upstream answer then takes the
/// `validate_preparation` pass).
fn declarations(describe: &PlaneDescribe) -> Vec<Declaration<'_>> {
    let mut all = vec![
        Declaration::new(0, &describe.usage_classes, &describe.attempt_classes)
            .expect("no facts declared"),
    ];
    if let Ok(prepared) = Declaration::new(
        FB_PREPARED_ESTIMATES,
        &describe.usage_classes,
        &describe.attempt_classes,
    ) {
        all.push(prepared);
    }
    all
}

/// Both judges over `input`, under every declaration: equal outcomes, and a refusal delivers nothing. Answers how
/// many refusals it saw (Envelope, Decode).
fn agree(input: &Input, describe: &PlaneDescribe, new: Judge) -> Result<(usize, usize), String> {
    let mut seen = (0, 0);
    for declaration in declarations(describe) {
        let old = outcome(old_judge::judge, input, declaration);
        let one = outcome(new, input, declaration);
        if old != one {
            return Err(format!(
                "status {:?} opener {} call {:?} exchange {:?} bytes {:02x?}\n old: {old:?}\n new: {one:?}",
                input.status, input.opener, input.call, input.exchange, input.bytes
            ));
        }
        match old.judged {
            Ok(()) => {}
            Err(refusal) => {
                if !old.items.is_empty() || !old.metrics.is_empty() {
                    return Err(format!("a refused answer delivered something: {old:?}"));
                }
                match refusal {
                    Judged::Envelope(_) => seen.0 += 1,
                    Judged::Decode(_) => seen.1 += 1,
                }
            }
        }
    }
    Ok(seen)
}

// ---- the record alphabet ----

fn token(r: &mut Reply, token: u64) {
    r.put_pod(g::TOKEN, &TokenRec { token }).unwrap();
}

fn respond(r: &mut Reply, status: u32) {
    r.put_pod(t::RESPOND, &p::Respond { status, flags: 0 })
        .unwrap();
}

fn served(r: &mut Reply, pairs: usize) {
    respond(r, 200);
    for at in 0..pairs {
        r.put_pair(g::PAIR, "x-pin", format!("{at}").as_bytes())
            .unwrap();
    }
    r.put(t::BODY, b"{\"ok\":true}").unwrap();
    r.put(t::END, b"").unwrap();
}

fn fail(r: &mut Reply, status: Status, code: u32, text: &[u8]) {
    r.put_pod_tail(
        g::FAIL,
        &FailRec {
            status: status.0,
            code,
        },
        text,
    )
    .unwrap();
}

/// A small deterministic generator (xorshift64*): the same seed, the same corpus, on every CI run.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len() as u64) as usize]
    }
}

/// Tags an OK answer may never carry (the envelope refuses them).
const ENVELOPE_REFUSED: [u16; 9] = [
    g::TOKEN,
    g::ERROR,
    g::FAIL,
    g::NEED,
    0x0048,
    0x000A,
    0x5000,
    0xABCD,
    0xFFFF,
];

/// One random record, good or bad, into `r`.
fn record(rng: &mut Rng, r: &mut Reply) {
    match rng.below(26) {
        0 => respond(r, rng.pick(&[200, 404, 503, 99, 600])),
        1..=3 => r
            .put_pair(g::PAIR, "x-h", format!("{}", rng.below(1000)).as_bytes())
            .unwrap(),
        4 => r.put(t::BODY, b"chunk").unwrap(),
        5 => r.put(t::END, b"").unwrap(),
        6 => r.put(t::END, b"x").unwrap(),
        7 => r
            .put_pod(t::FORWARD, &p::Forward { flags: 0, _r: 0 })
            .unwrap(),
        8 => r.put(t::TRAILERS, b"").unwrap(),
        9 => r
            .put_metric(rng.below(4) as u32, 1, rng.below(100) as f64, &[])
            .unwrap(),
        10 => r.put(g::METRIC, b"abc").unwrap(),
        11 => r
            .put_pod_tail(
                t::USAGE,
                &p::UsageRec {
                    amount: rng.below(5000),
                    scale: rng.pick(&[0, 3, 12]),
                    source: p::SRC_REPORTED,
                },
                rng.pick(&[&b"request_units"[..], b"Bad Class", b""]),
            )
            .unwrap(),
        12 => r
            .put_pod_tail(
                t::STORE,
                &p::StoreRec {
                    flags: 0,
                    key_len: rng.pick(&[0, 6, 99]),
                    ttl_s: 0,
                },
                b"task/1done",
            )
            .unwrap(),
        13 => r
            .put_pod_tail(
                t::AUDIT,
                &p::AuditRec {
                    verdict: rng.pick(&[p::AUDIT_APPLIED, 0, 99]),
                    action_len: 5,
                },
                b"spendmember-0",
            )
            .unwrap(),
        14 => r.put_fact(rng.pick(&[1, 7, 0x100]), 7).unwrap(),
        15 => r.put_fact_text(1, "text fact").unwrap(),
        16 => r
            .put_pod_tail(t::MSG, &p::MsgRec { flags: 0, _r: 0 }, b"delta")
            .unwrap(),
        17 => r.put(t::UP_BODY, b"up").unwrap(),
        18 => r.put(t::UP_END, b"").unwrap(),
        19 => r.put(g::CONVERSATION, b"[]").unwrap(),
        20 => r.put(rng.pick(&ENVELOPE_REFUSED), b"").unwrap(),
        21 => r
            .put(
                rng.pick(&[g::D_METHODS, 0x4FFF, t::CHANNEL, rt::SELECTED_RESOURCE]),
                b"",
            )
            .unwrap(),
        22 => r.put(rng.next() as u16, b"random").unwrap(),
        23 => token(r, (1 << 63) | rng.below(9)),
        24 => r.put(g::TEXT, b"text").unwrap(),
        _ => r.put(0x0100 + rng.below(0x3F00) as u16, b"kind").unwrap(),
    }
}

/// One random REFUSED/FAILED tail.
fn fail_tail(rng: &mut Rng, status: Status, r: &mut Reply) {
    let named = if rng.below(6) == 0 {
        rng.pick(&[Status::REFUSED, Status::FAILED])
    } else {
        status
    };
    match rng.below(8) {
        0 => {}
        1 => r.put(g::TEXT, b"no fail").unwrap(),
        2 => fail(r, named, 1, &vec![b'x'; FAIL_TEXT_WIRE_MAX + 1]),
        3 => fail(r, named, 1, &[0xFF, 0xFE]),
        _ => fail(r, named, refused::R_INVALID, b"no"),
    }
    for _ in 0..rng.below(3) {
        match rng.below(5) {
            0 => r
                .put_pod(
                    g::ERROR,
                    &busbar_plugin_sdk::records::U32Rec { value: 7, _r: 0 },
                )
                .unwrap(),
            1 | 2 => r.put_fact(FACT_RETRY_AFTER_S, rng.below(9)).unwrap(),
            3 => r.put_fact(99, 1).unwrap(),
            _ => r.put(g::TEXT, b"junk").unwrap(),
        }
    }
}

const CALLS: [Call; 10] = [
    Call::Request,
    Call::Upstream,
    Call::Probe,
    Call::Render,
    Call::Piece(p::FROM_CORE),
    Call::Piece(p::FROM_CLIENT),
    Call::Piece(p::FROM_UPSTREAM),
    Call::Rewrite,
    Call::End,
    Call::Demux,
];

fn generated(rng: &mut Rng) -> Input {
    let call = rng.pick(&CALLS);
    let opener =
        (matches!(call, Call::Request | Call::Probe) && rng.below(4) != 0) || rng.below(8) == 0;
    let status = match rng.below(12) {
        0 => Status::REFUSED,
        1 => Status::FAILED,
        2 => rng.pick(&[Status::NEED, Status::FAULT, Status(77)]),
        _ => Status::OK,
    };
    let mut r = Reply::new();
    if status == Status::REFUSED || status == Status::FAILED {
        fail_tail(rng, status, &mut r);
    } else {
        if opener && rng.below(3) != 0 {
            token(&mut r, (1 << 63) | 5);
        }
        // Up to 48 records: across the 32 items an answer holds back.
        let n = rng.pick(&[0, 1, 3, 8, 31, 32, 33, 48]);
        if rng.below(3) == 0 {
            served(&mut r, n as usize);
        } else {
            for _ in 0..n {
                record(rng, &mut r);
            }
        }
        if rng.below(2) == 0 {
            record(rng, &mut r);
        }
    }
    Input {
        status,
        bytes: r.as_bytes().to_vec(),
        opener,
        call,
        exchange: rng.pick(&[None, Some(0), Some(1)]),
    }
}

/// The hand corpus: every case `plane_answer_walk_tests.rs` pins, in each call kind it names.
fn corpus() -> Vec<Input> {
    let ok = |call: Call, opener: bool, build: &dyn Fn(&mut Reply)| {
        let mut r = Reply::new();
        build(&mut r);
        Input {
            status: Status::OK,
            bytes: r.as_bytes().to_vec(),
            opener,
            call,
            exchange: None,
        }
    };
    let mut all = vec![
        ok(Call::Request, false, &|r| served(r, 2)),
        ok(Call::Request, false, &|r| served(r, 40)),
        ok(Call::Request, true, &|r| {
            token(r, (1 << 63) | 5);
            served(r, 1)
        }),
        // A forged TOKEN: outside an opener, and late in an opener's answer.
        ok(Call::Request, false, &|r| {
            token(r, (1 << 63) | 5);
            served(r, 1)
        }),
        ok(Call::Request, true, &|r| {
            served(r, 1);
            token(r, (1 << 63) | 5)
        }),
        ok(Call::Render, false, &|r| {
            respond(r, 503);
            r.put(t::BODY, b"down").unwrap()
        }),
        // Envelope outranks decode: a duplicate FORWARD, then an ERROR / a TOKEN / a broken frame.
        ok(Call::Request, false, &|r| {
            for _ in 0..2 {
                r.put_pod(t::FORWARD, &p::Forward { flags: 0, _r: 0 })
                    .unwrap();
            }
            r.put(g::ERROR, b"").unwrap()
        }),
        ok(Call::Request, false, &|r| {
            r.put(g::D_METHODS, b"").unwrap();
            token(r, (1 << 63) | 5)
        }),
        // A late FORWARD after 40 items; a late refusal after METRIC, USAGE and STORE.
        ok(Call::Request, false, &|r| {
            served(r, 40);
            r.put_pod(t::FORWARD, &p::Forward { flags: 0, _r: 0 })
                .unwrap()
        }),
        ok(Call::Request, false, &|r| {
            r.put_metric(1, 1, 2.0, &[]).unwrap();
            r.put_pod_tail(
                t::USAGE,
                &p::UsageRec {
                    amount: 1,
                    scale: 0,
                    source: p::SRC_REPORTED,
                },
                b"request_units",
            )
            .unwrap();
            served(r, 35);
            r.put(0x4FFF, b"").unwrap()
        }),
    ];
    for tag in ENVELOPE_REFUSED
        .into_iter()
        .chain([g::D_METHODS, 0x4FFF, g::METRIC])
    {
        all.push(ok(Call::Request, false, &|r| {
            served(r, 1);
            r.put(tag, b"").unwrap()
        }));
    }
    type Tail<'a> = (Status, &'a dyn Fn(&mut Reply));
    let tails: [Tail<'_>; 8] = [
        (Status::REFUSED, &|r: &mut Reply| {
            fail(r, Status::REFUSED, 1, b"no")
        }),
        (Status::REFUSED, &|_: &mut Reply| {}),
        (Status::REFUSED, &|r: &mut Reply| {
            fail(r, Status::REFUSED, 1, b"no");
            r.put_fact(FACT_RETRY_AFTER_S, 5).unwrap()
        }),
        (Status::FAILED, &|r: &mut Reply| {
            fail(r, Status::FAILED, 1, b"down");
            r.put_fact(FACT_RETRY_AFTER_S, 5).unwrap();
            r.put_fact(FACT_RETRY_AFTER_S, 6).unwrap()
        }),
        (Status::FAILED, &|r: &mut Reply| {
            fail(r, Status::REFUSED, 1, b"no")
        }),
        (Status::NEED, &|r: &mut Reply| served(r, 1)),
        (Status::FAULT, &|r: &mut Reply| served(r, 1)),
        (Status(77), &|r: &mut Reply| served(r, 1)),
    ];
    for (status, build) in tails {
        let mut r = Reply::new();
        build(&mut r);
        all.push(Input {
            status,
            bytes: r.as_bytes().to_vec(),
            opener: false,
            call: Call::Request,
            exchange: None,
        });
    }
    all
}

/// `input`, then every truncation of it, then a few single-byte flips.
fn variants(input: &Input, rng: &mut Rng, every_offset: bool) -> Vec<Input> {
    let mut out = vec![input.clone()];
    let len = input.bytes.len();
    let step = if every_offset { 1 } else { 1 + len / 24 };
    for cut in (0..len).step_by(step.max(1)) {
        let mut v = input.clone();
        v.bytes.truncate(cut);
        out.push(v);
    }
    for _ in 0..4 {
        if len == 0 {
            break;
        }
        let mut v = input.clone();
        let at = rng.below(len as u64) as usize;
        v.bytes[at] ^= 1 << rng.below(8);
        out.push(v);
    }
    out
}

#[test]
fn the_one_walk_judges_every_answer_exactly_as_the_three_walks_did() {
    let describe = PlaneDescribe::default();
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut seen = (0usize, 0usize);
    let mut judged = 0usize;
    let mut check = |input: &Input| {
        let (envelope, decode) =
            agree(input, &describe, judge_recorded).unwrap_or_else(|e| panic!("{e}"));
        seen.0 += envelope;
        seen.1 += decode;
        judged += 1;
    };
    // The hand corpus truncated at every offset, then as every call kind judges it.
    for input in corpus() {
        for v in variants(&input, &mut rng, true) {
            check(&v);
        }
        for call in CALLS {
            for v in variants(
                &Input {
                    call,
                    ..input.clone()
                },
                &mut rng,
                false,
            ) {
                check(&v);
            }
        }
    }
    for at in 0..2000 {
        let input = generated(&mut rng);
        for v in variants(&input, &mut rng, at < 200) {
            check(&v);
        }
    }
    println!(
        "DIFFERENTIAL judged={judged} envelope_refusals={} decode_refusals={}",
        seen.0, seen.1
    );
    // The corpus reaches both kinds of refusal many times (else it proves nothing about their precedence).
    assert!(seen.0 > 100 && seen.1 > 100, "{seen:?}");
}

/// The judge as it would be if it answered the decode's refusal without asking the envelope first (a mutant the
/// harness must catch).
#[allow(clippy::too_many_arguments)]
fn decode_first(
    status: Status,
    bytes: &[u8],
    opener: bool,
    call: Call,
    declaration: Declaration<'_>,
    exchange: Option<u32>,
    sink: &mut dyn FnMut(PlaneOut<'_>),
    record: &mut dyn FnMut(MetricObsIn<'_>),
) -> Result<(), Judged> {
    if status != Status::OK {
        return old_judge::judge(
            status,
            bytes,
            opener,
            call,
            declaration,
            exchange,
            sink,
            record,
        );
    }
    // An opener's leading TOKEN is skipped, as the envelope skips it; nothing else of the envelope runs.
    let at = match Records::new(bytes).next() {
        Some(Ok(first)) if opener && first.tag == g::TOKEN => 8 + first.body.len().div_ceil(8) * 8,
        _ => 0,
    };
    let recs = Records::new(bytes.get(at..).unwrap_or(&[]));
    decode_recording(call, false, declaration, None, exchange, recs, sink, record)
        .map_err(Judged::Decode)
}

#[test]
fn the_differential_harness_catches_a_judge_that_lets_the_decode_outrank_the_envelope() {
    let describe = PlaneDescribe::default();
    let caught = corpus()
        .iter()
        .filter(|input| agree(input, &describe, decode_first).is_err())
        .count();
    assert!(
        caught > 0,
        "the harness cannot tell envelope-first from decode-first"
    );
}

// ---- the live arm: a real linked plane image, a real PlaneAdapter ----

mod live {
    use super::*;
    use std::collections::HashMap;
    use std::sync::atomic::AtomicBool;
    use std::sync::{Mutex, OnceLock};

    use crate::host_fns::HOST;
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::ffi::host::{OpenAnswer, OutLease};
    use busbar_plugin_sdk::ffi::image::Admitted;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::host_side::caller::InstanceLimits;
    use busbar_plugin_sdk::host_side::driver::{Image, Instance, InstanceParts};
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plane::{self as kind, PlaneReq, Target};
    use busbar_plugin_sdk::plugin::{Endpoints, Open};
    use busbar_plugin_sdk::records::Out;
    use busbar_plugin_sdk::types::KindCode;
    use busbar_plugin_sdk::Plane;
    use busbar_ports::plane::{PlaneIn, PlanePort};

    use crate::instance::SlotRecord;

    const MAX_OUT: usize = 1 << 16;

    /// What the image answers a `request` with id `n`: these records after its session TOKEN, or REFUSED.
    #[derive(Clone)]
    enum Script {
        Records(Vec<(u16, Vec<u8>)>),
        Refused,
    }

    fn scripts() -> &'static Mutex<HashMap<u64, Script>> {
        static S: OnceLock<Mutex<HashMap<u64, Script>>> = OnceLock::new();
        S.get_or_init(Default::default)
    }

    /// The request ids whose plugin-side session was dropped (cancelled by the host, or ended).
    fn dropped() -> &'static Mutex<Vec<u64>> {
        static D: OnceLock<Mutex<Vec<u64>>> = OnceLock::new();
        D.get_or_init(Default::default)
    }

    mod scripted {
        use super::*;

        pub struct Scripted;
        pub struct Sess(pub u64);
        impl Drop for Sess {
            fn drop(&mut self) {
                dropped().lock().unwrap().push(self.0);
            }
        }

        impl Plane for Scripted {
            type Session = Sess;
            fn request(
                &self,
                _h: &Host,
                req: &PlaneReq<'_>,
                _body: Bytes<'_>,
                out: &mut Out<'_>,
            ) -> Result<Sess, Fail> {
                let script = scripts().lock().unwrap().get(&req.request_id).cloned();
                match script {
                    Some(Script::Records(records)) => {
                        for (tag, body) in records {
                            out.put(tag, &body)?;
                        }
                        Ok(Sess(req.request_id))
                    }
                    _ => Err(Fail::refused_because(refused::R_INVALID, "scripted")),
                }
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
                _s: &mut Sess,
                _from: u32,
                _exchange: u32,
                _flags: u32,
                _bytes: Bytes<'_>,
                _out: &mut Out<'_>,
            ) -> Result<(), Fail> {
                Ok(())
            }
            fn end(&self, _h: &Host, _s: Sess, _out: &mut Out<'_>) -> Result<(), Fail> {
                Ok(())
            }
            fn render(
                &self,
                _h: &Host,
                _req: &PlaneReq<'_>,
                _what: u32,
                _arg: Bytes<'_>,
                _out: &mut Out<'_>,
            ) -> Result<(), Fail> {
                Ok(())
            }
            async fn admin(
                &self,
                _h: &'static Host,
                _op: u32,
                _arg: ChainBytes,
            ) -> Result<Reply, Fail> {
                Ok(Reply::new())
            }
        }

        impl Open for Scripted {
            async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
                Ok(Scripted)
            }
            fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
                Ok(())
            }
        }

        busbar_plugin_sdk::plugin!(Plane, Scripted);
    }

    /// A fresh instance of the scripted image on a slot of the process slot table (whose fault sink
    /// quarantines it), and the adapter over it, as the registry builds them.
    fn adapter() -> (Arc<Instance>, PlaneAdapter<crate::chains::DeniedNeeds>) {
        let process = crate::test_host::shared_process().expect("the process plugin resources");
        let lease = process.slots().alloc(
            SlotRecord {
                kind: KindCode::Plane,
                name: Arc::from("scripted"),
                scrub: Arc::new(Scrub::new()),
                errors: &ErrorBook::None,
                undeclared_warned: AtomicBool::new(false),
            },
            &crate::watchdog::describe_row(),
        );
        let admitted = Admitted::linked(&scripted::PLUGIN).expect("the linked plane image admits");
        let mut out = OutLease::new(vec![0; 4096], MAX_OUT).expect("a free ACTIVE slot");
        let OpenAnswer::Done(Status::OK, Some(live)) =
            admitted.open::<kind::Marker>(&HOST, b"{}".to_vec(), 0, &mut out)
        else {
            panic!("open answers OK with INSTANCE");
        };
        drop(out);
        let inst = Instance::new(
            InstanceParts {
                image: Arc::new(Image::Linked),
                identity: Arc::from(env!("CARGO_PKG_NAME")),
                name: Arc::from("scripted"),
                id: 1,
                slot: lease.slot(),
                cell: Arc::clone(lease.cell()),
                epoch: lease.epoch(),
                limits: InstanceLimits::default(),
                max_out: MAX_OUT,
                methods: kind::ALL,
                facts: 0,
                scrub: Arc::new(Scrub::new()),
                tether: Box::new(lease),
            },
            live,
        );
        let proxy = Proxy::bind(Arc::clone(&inst)).expect("a plane instance");
        let adapter = PlaneAdapter::new(
            proxy,
            Arc::new(crate::chains::DeniedNeeds),
            PlaneDescribe::default(),
            &ErrorBook::None,
        );
        (inst, adapter)
    }

    fn req(request_id: u64) -> PlaneIn<'static> {
        PlaneIn {
            route: 0,
            flags: 0,
            auth: 0,
            method: "POST",
            path: "/differential",
            query: "",
            headers: &[],
            identity: &[],
            request_id,
            carrier: 0,
            work: "",
            ticket_record: &[],
        }
    }

    /// What one order did with request `id`: the error (or Ok), the items, whether the instance is still live,
    /// and whether the plugin-side session was dropped by the time the call returned.
    #[derive(Debug, PartialEq)]
    struct Live {
        result: Result<(), PortError>,
        items: Vec<String>,
        live: bool,
        dropped: bool,
    }

    fn was_dropped(id: u64) -> bool {
        dropped().lock().unwrap().contains(&id)
    }

    /// The old order: the eager shim (`Answer::parse_opener`, charged there; the session dropped there), then the
    /// old `finish` (origin/dev 0e1670de4a).
    fn old_order(id: u64) -> Live {
        let (inst, adapter) = adapter();
        let mut items = Vec::new();
        let req = req(id);
        let wire = plane_req(&req);
        let result = sync_out(MAX_OUT, |out| {
            let (session, answer) = adapter
                .proxy()
                .request(out, NOW, &wire, b"")
                .map_err(PortError::Call)?;
            old_judge::finish(&adapter, Call::Request, &answer, &mut |o| {
                items.push(print(&o))
            })?;
            session.ok_or_else(no_token)
        });
        let dropped = was_dropped(id);
        Live {
            result: result.map(drop),
            items,
            live: inst.is_live(),
            dropped,
        }
    }

    /// The one-walk order: `PlanePort::request` as it ships.
    fn new_order(id: u64) -> Live {
        let (inst, adapter) = adapter();
        let mut items = Vec::new();
        let result = adapter.request(&req(id), b"", &mut |o| items.push(print(&o)));
        let dropped = was_dropped(id);
        Live {
            result: result.map(drop),
            items,
            live: inst.is_live(),
            dropped,
        }
    }

    fn rec(tag: u16, build: impl FnOnce(&mut Reply)) -> (u16, Vec<u8>) {
        let mut r = Reply::new();
        build(&mut r);
        // The body of the one record `build` wrote.
        let first = Records::new(r.as_bytes())
            .next()
            .expect("one record")
            .expect("framed");
        (tag, first.body.to_vec())
    }

    fn respond_rec(status: u32) -> (u16, Vec<u8>) {
        rec(t::RESPOND, |r| respond(r, status))
    }

    #[test]
    fn the_one_walk_refuses_charges_and_drops_sessions_exactly_as_the_shim_did() {
        let whole = |pairs: usize| {
            let mut records = vec![respond_rec(200)];
            for _ in 0..pairs {
                records.push(rec(g::PAIR, |r| r.put_pair(g::PAIR, "x-h", b"v").unwrap()));
            }
            records.push((t::BODY, b"{}".to_vec()));
            records.push((t::END, Vec::new()));
            records
        };
        let with = |pairs: usize, tail: Vec<(u16, Vec<u8>)>| {
            let mut records = whole(pairs);
            records.extend(tail);
            Script::Records(records)
        };
        let token = rec(g::TOKEN, |r| token(r, (1 << 63) | 9));
        let cases: Vec<(&str, Script)> = vec![
            ("a whole answer", with(2, vec![])),
            ("past the hold", with(40, vec![])),
            (
                "a forged TOKEN (envelope, charged)",
                with(1, vec![token.clone()]),
            ),
            ("a forged TOKEN past the hold", with(40, vec![token])),
            (
                "ERROR (envelope, charged)",
                with(1, vec![(g::ERROR, Vec::new())]),
            ),
            (
                "FAIL (envelope, charged)",
                with(40, vec![(g::FAIL, Vec::new())]),
            ),
            (
                "0x5000 (envelope, charged)",
                with(1, vec![(0x5000, Vec::new())]),
            ),
            (
                "0x4FFF (decode, not charged)",
                with(1, vec![(0x4FFF, Vec::new())]),
            ),
            (
                "a late FORWARD (decode)",
                with(
                    40,
                    vec![rec(t::FORWARD, |r| {
                        r.put_pod(t::FORWARD, &p::Forward { flags: 0, _r: 0 })
                            .unwrap()
                    })],
                ),
            ),
            (
                "decode first, envelope later: the envelope's",
                Script::Records(vec![
                    (g::D_METHODS, Vec::new()),
                    respond_rec(200),
                    (g::ERROR, Vec::new()),
                ]),
            ),
            ("REFUSED", Script::Refused),
        ];
        // Ids far from any other test's.
        for (at, (what, script)) in cases.into_iter().enumerate() {
            let (old_id, new_id) = (0xD1FF_0000 + 2 * at as u64, 0xD1FF_0001 + 2 * at as u64);
            {
                let mut all = scripts().lock().unwrap();
                all.insert(old_id, script.clone());
                all.insert(new_id, script);
            }
            let old = old_order(old_id);
            let new = new_order(new_id);
            assert_eq!(new, old, "{what}");
            if old.result.is_err() {
                assert!(old.items.is_empty(), "{what}: a refused answer delivered");
                if matches!(old.result, Err(PortError::Call(CallError::Fault(_)))) {
                    assert!(
                        old.dropped,
                        "{what}: the refused opener's session was not dropped"
                    );
                }
            }
        }
    }
}
