// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! INTERFACE-MOVE, plane part (rows 2, 8, 10, 11, 20): the loader's reading of the plane words the move retires
//! and of the records it adds. The new and retired items are named here by number, so these tests state the
//! rule before the words change: a retired number is refused wherever it is stated, never read as what it once
//! meant; a new record decodes exactly once per answer, with its stated bounds.

use crate::adapters::plane::{
    decode_answer, decode_describe, retired_word, Call, DescribeInvalid, PlaneDescribe,
    RetiredRefusals, RetiredWord,
};
use busbar_plugin_sdk::fail::FaultReason;
use busbar_plugin_sdk::plane::{self as p, tag as t};
use busbar_plugin_sdk::records::tag as g;
use busbar_plugin_sdk::records::{RecErr, Records, Reply, Writer};
use busbar_ports::codec::fallback_usage::Declaration;

// Row 8: the SIGN intent (SignRec { check, flags } + payload), retired by the move.
const SIGN: u16 = 0x011F;
// Row 2: the usage-observation scope intent (ObsScopeRec { check, op }), retired by the move.
const OBS_SCOPE: u16 = 0x013B;
// The retired money words (SDK rc.2): USAGE, EXPECT, USAGE_UNREAD (answer records) and D_USAGE_CLASS, D_UNIT_SUM
// (describe items). Their numbers are on the plane's retired list.
const USAGE: u16 = 0x0118;
const EXPECT: u16 = 0x013A;
const USAGE_UNREAD: u16 = 0x0202;
const D_USAGE_CLASS: u16 = 0x0183;
const D_UNIT_SUM: u16 = 0x01C8;
// Row 2: the run-usage answer record and its nested evidence digest (the run id rides WK_REF) and the run
// lifetime nested in WORK_OPEN (U32Rec seconds): the plane kind's own tags (one alphabet).
use busbar_plugin_sdk::plane::tag::{RUN_USAGE, RU_EVIDENCE, WK_LIFETIME};
// J1a: the run id is a work reference (32 lowercase hex digits).
const RUN_A: &str = "00112233445566778899aabbccddeeff";
const RUN_B: &str = "ffeeddccbbaa99887766554433221100";
const THIRTY_DAYS_S: u32 = 2_592_000;
// Row 1-I: the selected-session words, by number: SELECTED_RESOURCE, PREPARED_ESTIMATES, PREPARED_ESTIMATE,
// ATTEMPT_USAGE, ATTEMPT_USAGE_END (answer records) and D_ATTEMPT_CLASS (describe); and the two fact bits.
const SELECTED_SESSION_RECORDS: [u16; 5] = [0x0160, 0x0161, 0x0162, 0x0163, 0x0164];
const D_ATTEMPT_CLASS: u16 = 0x0198;
const FB_ATTEMPT_USAGE: u32 = 1 << 1;
const FB_PREPARED_ESTIMATES: u32 = 1 << 2;
/// The fault of a record the plane decoders refuse by its shape or bounds: FAULT BadRecords(Size).
const SIZE: FaultReason = FaultReason::BadRecords(RecErr::Size);
/// The fault of a reason byte outside the wire set: FAULT BadRecords(Reserved).
const RESERVED: FaultReason = FaultReason::BadRecords(RecErr::Reserved);

/// The number of items `r` decodes to as an answer of `call`, or the fault.
fn decoded(call: Call, r: &Reply) -> Result<usize, busbar_plugin_sdk::fail::FaultReason> {
    let mut items = 0usize;
    decode_answer(
        call,
        false,
        Declaration::legacy(),
        Records::new(r.as_bytes()),
        &mut |_| items += 1,
    )
    .map(|()| items)
}

fn ledger(r: &mut Reply) {
    r.put_ledger("tokens", 3).unwrap();
}

#[test]
fn a_sign_intent_is_refused_as_retired() {
    let mut r = Reply::new();
    let mut body = Vec::new();
    body.extend_from_slice(&1u32.to_le_bytes());
    body.extend_from_slice(&1u32.to_le_bytes());
    body.extend_from_slice(b"payload");
    r.put(SIGN, &body).unwrap();
    assert_eq!(
        decoded(Call::Request, &r),
        Err(FaultReason::UnknownTag(SIGN)),
        "SIGN left the plane interface: a plane stating it is refused, never signed for"
    );
}

#[test]
fn a_usage_or_expect_record_is_a_retired_word_and_refused() {
    for (tag, call) in [
        (USAGE, Call::End),
        (EXPECT, Call::Request),
        (USAGE_UNREAD, Call::End),
    ] {
        assert!(
            p::RETIRED_TAGS.contains(&tag),
            "{tag:#06x} is on the plane retired list"
        );
        let mut r = Reply::new();
        r.put(tag, &[0u8; 16]).unwrap();
        assert_eq!(
            retired_word(Records::new(r.as_bytes())),
            Some(RetiredWord::Tag(tag)),
            "{tag:#06x} is coded as a retired word"
        );
        // A retired number is refused as the tag the kind no longer declares (as SIGN and OBS_SCOPE are), never
        // read as what it once meant.
        assert_eq!(
            decoded(call, &r),
            Err(FaultReason::UnknownTag(tag)),
            "{tag:#06x} is a plane fault, never read as what it once meant"
        );
    }
    let mut r = Reply::new();
    ledger(&mut r);
    assert_eq!(decoded(Call::End, &r), Ok(1), "a ledger row reads");
}

#[test]
fn ledger_unread_is_one_reason_byte_at_most_once_per_answer() {
    let unread = |reasons: &[&[u8]]| {
        let mut r = Reply::new();
        for reason in reasons {
            r.put(g::LEDGER_UNREAD, reason).unwrap();
        }
        decoded(Call::End, &r)
    };
    // The wire set is what a plane can know (designer 1A 14:43): 1 unreadable, 2 truncated (cut before its
    // usage arrived). Core's own words (unpriced, refused_*, expired) are never on the wire.
    assert_eq!(unread(&[&[1]]), Ok(1), "unreadable");
    assert_eq!(unread(&[&[2]]), Ok(1), "truncated");
    for reason in [3u8, 4, 5] {
        assert_eq!(
            unread(&[&[reason]]),
            Err(RESERVED),
            "no wire reason {reason}"
        );
    }
    assert_eq!(
        unread(&[&[1], &[1]]),
        Err(FaultReason::BadRecords(RecErr::Unknown(g::LEDGER_UNREAD))),
        "twice in one answer"
    );
    assert_eq!(unread(&[&[0]]), Err(RESERVED), "no reason");
    assert_eq!(unread(&[&[6]]), Err(RESERVED), "a closed set");
    assert_eq!(unread(&[&[1, 0]]), Err(SIZE), "one byte exactly");
    assert_eq!(unread(&[&[]]), Err(SIZE), "one byte exactly");
}

fn run_usage(r: &mut Reply, run: &str, evidence: &[u8]) {
    let mut tail = Reply::new();
    tail.put_text(t::WK_REF, run).unwrap();
    tail.put(RU_EVIDENCE, evidence).unwrap();
    r.put(RUN_USAGE, tail.as_bytes()).unwrap();
}

#[test]
fn run_usage_names_one_run_and_its_evidence_once_per_answer() {
    let mut r = Reply::new();
    run_usage(&mut r, RUN_A, &[7u8; 32]);
    ledger(&mut r);
    assert_eq!(decoded(Call::Piece(p::FROM_UPSTREAM), &r), Ok(2));

    let mut twice = Reply::new();
    run_usage(&mut twice, RUN_A, &[7u8; 32]);
    run_usage(&mut twice, RUN_B, &[7u8; 32]);
    assert_eq!(
        decoded(Call::Piece(p::FROM_UPSTREAM), &twice),
        Err(FaultReason::BadRecords(RecErr::Unknown(RUN_USAGE))),
        "at most one per answer"
    );
    for (run, evidence) in [
        ("", &[7u8; 32][..]),
        (RUN_A, &[7u8; 31][..]),
        (RUN_A, &[7u8; 33][..]),
    ] {
        let mut bad = Reply::new();
        run_usage(&mut bad, run, evidence);
        assert_eq!(
            decoded(Call::Piece(p::FROM_UPSTREAM), &bad),
            Err(SIZE),
            "run {run:?}, evidence {} bytes",
            evidence.len()
        );
    }
    let mut long = Reply::new();
    run_usage(&mut long, &"r".repeat(129), &[7u8; 32]);
    assert_eq!(
        decoded(Call::Piece(p::FROM_UPSTREAM), &long),
        Err(SIZE),
        "a run id is at most 128 bytes"
    );
}

#[test]
fn an_observation_scope_is_refused_as_retired() {
    let mut r = Reply::new();
    let mut body = Vec::new();
    body.extend_from_slice(&1u32.to_le_bytes());
    body.extend_from_slice(&1u32.to_le_bytes());
    r.put(OBS_SCOPE, &body).unwrap();
    assert_eq!(
        decoded(Call::Request, &r),
        Err(FaultReason::UnknownTag(OBS_SCOPE))
    );
}

#[test]
fn a_work_open_states_its_run_lifetime_within_thirty_days() {
    let open = |lifetime: Option<u32>| {
        let mut inner = Reply::new();
        inner.put_text(t::WK_TARGET, "/poll/run-1").unwrap();
        if let Some(seconds) = lifetime {
            let mut body = Vec::new();
            body.extend_from_slice(&seconds.to_le_bytes());
            body.extend_from_slice(&0u32.to_le_bytes());
            inner.put(WK_LIFETIME, &body).unwrap();
        }
        let mut r = Reply::new();
        r.put_pod_tail(
            t::WORK,
            &p::WorkRec {
                check: 1,
                op: p::WORK_OPEN,
            },
            inner.as_bytes(),
        )
        .unwrap();
        decoded(Call::Request, &r)
    };
    assert_eq!(open(Some(3_600)), Ok(1));
    assert_eq!(open(Some(THIRTY_DAYS_S)), Ok(1));
    assert_eq!(open(None), Err(SIZE), "every run states its lifetime");
    assert_eq!(open(Some(0)), Err(SIZE), "0 is no lifetime");
    assert_eq!(
        open(Some(THIRTY_DAYS_S + 1)),
        Err(SIZE),
        "past core's 30 days"
    );
}

/// A describe of one admitted route and one ledger thing named `thing`.
fn usage_class(thing: &[u8]) -> Result<PlaneDescribe, DescribeInvalid> {
    decode_describe(Records::new(class_describe(thing).as_bytes()), p::ALL, 0)
}

/// The items of [`usage_class`]'s describe.
fn class_describe(thing: &[u8]) -> Reply {
    let mut r = Reply::new();
    r.put_pod(
        t::D_ROUTE_CALLER,
        &p::RouteCallerRec {
            route: 1,
            class: p::CALLER_HOLDER,
        },
    )
    .unwrap();
    let rec = p::RouteRec {
        route: 1,
        methods: 1 << 2,
        flags: 0,
        auth: 0,
    };
    r.put_pod_tail(t::D_ROUTE, &rec, b"/plane-a/{*rest}")
        .unwrap();
    let mut admission = Vec::new();
    for word in [1u32, 2, 2, 1] {
        admission.extend_from_slice(&word.to_le_bytes());
    }
    admission.extend_from_slice(b"agent");
    r.put(t::D_ROUTE_ADMISSION, &admission).unwrap();
    r.put(g::D_LEDGER, thing).unwrap();
    r
}

#[test]
/// SDK rc.2 (owner): a ledger thing is its name alone (no price flag): an unpriced thing is recorded, never billed,
/// and never refuses a configuration, so every declared thing may stay unpriced.
fn a_ledger_thing_is_its_name_alone_and_may_stay_unpriced() {
    let declared = usage_class(b"tokens.in").expect("a thing loads");
    assert_eq!(declared.usage_classes.len(), 1);
    assert_eq!(declared.price_optional, vec![Box::<str>::from("tokens.in")]);
    assert_eq!(
        usage_class(b"Tokens In").unwrap_err(),
        DescribeInvalid("describe.ledger"),
        "a name outside the thing grammar"
    );
}

/// The retired describe items (D_USAGE_CLASS, D_UNIT_SUM) are refused as retired, whatever else the describe
/// states: the plane's things are the generic D_LEDGER items now.
#[test]
fn the_retired_money_describe_items_are_refused_as_retired() {
    for tag in [D_USAGE_CLASS, D_UNIT_SUM] {
        assert!(
            p::RETIRED_TAGS.contains(&tag),
            "{tag:#06x} is on the plane retired list"
        );
        let mut r = class_describe(b"tokens.in");
        r.put(tag, b"tokens.in").unwrap();
        assert_eq!(
            decode_describe(Records::new(r.as_bytes()), p::ALL, 0).err(),
            Some(DescribeInvalid("describe.retired")),
            "{tag:#06x}"
        );
    }
}

/// Row 1-I: the selected-session words leave the plane interface. Their numbers are on the plane's retired lists
/// (never reused), an answer stating one is refused as the plane fault it already is, and the refusal is coded as
/// a retired word (BUSBAR-7115), never read as what it once meant.
#[test]
fn the_selected_session_words_are_retired_and_refused_as_retired() {
    for tag in SELECTED_SESSION_RECORDS
        .into_iter()
        .chain([D_ATTEMPT_CLASS])
    {
        assert!(
            p::RETIRED_TAGS.contains(&tag),
            "{tag:#06x} is on the plane retired list"
        );
    }
    assert!(p::RETIRED_VALUES.contains(&("FB_ATTEMPT_USAGE", FB_ATTEMPT_USAGE)));
    assert!(p::RETIRED_VALUES.contains(&("FB_PREPARED_ESTIMATES", FB_PREPARED_ESTIMATES)));
    for tag in SELECTED_SESSION_RECORDS {
        let mut r = Reply::new();
        r.put(tag, &[0u8; 24]).unwrap();
        assert_eq!(
            retired_word(Records::new(r.as_bytes())),
            Some(RetiredWord::Tag(tag)),
            "{tag:#06x} is coded as a retired word"
        );
    }
    for tag in [0x0160u16, 0x0161, 0x0163, 0x0164] {
        let mut r = Reply::new();
        r.put(tag, &[0u8; 24]).unwrap();
        assert_eq!(
            decoded(Call::Piece(p::FROM_UPSTREAM), &r),
            Err(FaultReason::BadRecords(RecErr::Unknown(tag))),
            "{tag:#06x} is a plane fault"
        );
    }
}

/// Row 1-I: a describe stating D_ATTEMPT_CLASS is refused as a retired item, whatever else it states.
#[test]
fn a_describe_stating_an_attempt_class_is_refused_as_retired() {
    let mut r = class_describe(b"tokens.in");
    r.put(D_ATTEMPT_CLASS, b"tokens.in").unwrap();
    assert_eq!(
        decode_describe(Records::new(r.as_bytes()), p::ALL, 0).err(),
        Some(DescribeInvalid("describe.retired"))
    );
}

/// J3: each plane instance counts its own coded refusals (BUSBAR-7115 / 7116), so one noisy plane hides no other
/// instance's first refusal: an instance's first refusal is always logged, then each power of two of its count.
#[test]
fn each_instance_counts_its_own_coded_refusals_and_logs_its_first() {
    let (noisy, quiet) = (RetiredRefusals::new(), RetiredRefusals::new());
    let logged: Vec<bool> = (0..5).map(|_| noisy.count()).collect();
    assert_eq!(
        logged,
        [true, true, false, true, false],
        "the 1st, 2nd and 4th refusal of an instance are logged"
    );
    assert!(
        quiet.count(),
        "another instance's first refusal is always logged"
    );
    assert_eq!((noisy.total(), quiet.total()), (5, 1));
}

/// J3: a retired describe item or a retired fact bit is the retired-word refusal the registry codes at admission
/// (BUSBAR-7115); any other describe refusal is not.
#[test]
fn a_retired_describe_word_is_coded_as_a_retired_word() {
    let mut r = class_describe(b"tokens.in");
    r.put(D_ATTEMPT_CLASS, b"tokens.in").unwrap();
    let refused = decode_describe(Records::new(r.as_bytes()), p::ALL, 0).unwrap_err();
    assert!(crate::adapters::plane::retired_describe(refused));
    let fact = decode_describe(
        Records::new(class_describe(b"tokens.in").as_bytes()),
        p::ALL,
        u64::from(FB_ATTEMPT_USAGE),
    )
    .unwrap_err();
    assert!(crate::adapters::plane::retired_describe(fact));
    assert!(!crate::adapters::plane::retired_describe(
        usage_class(b"Tokens In").unwrap_err()
    ));
}

/// Every event the test saw, as `name=value` text per event.
#[derive(Default)]
struct Seen(std::sync::Mutex<Vec<String>>);

struct Text<'a>(&'a mut String);

impl tracing_core::field::Visit for Text<'_> {
    fn record_debug(&mut self, field: &tracing_core::Field, value: &dyn core::fmt::Debug) {
        use core::fmt::Write as _;
        let _ = write!(self.0, " {}={:?}", field.name(), value);
    }
}

struct Tap(std::sync::Arc<Seen>);

impl tracing_core::Subscriber for Tap {
    fn enabled(&self, _: &tracing_core::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing_core::span::Attributes<'_>) -> tracing_core::span::Id {
        tracing_core::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing_core::span::Id, _: &tracing_core::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing_core::span::Id, _: &tracing_core::span::Id) {}
    fn event(&self, event: &tracing_core::Event<'_>) {
        let mut line = String::new();
        event.record(&mut Text(&mut line));
        self.0 .0.lock().unwrap().push(line);
    }
    fn enter(&self, _: &tracing_core::span::Id) {}
    fn exit(&self, _: &tracing_core::span::Id) {}
}

/// The events `run` logged.
fn logged_by(run: impl FnOnce()) -> Vec<String> {
    let seen = std::sync::Arc::new(Seen::default());
    let dispatch = tracing_core::Dispatch::new(Tap(seen.clone()));
    tracing_core::dispatcher::with_default(&dispatch, run);
    let lines = seen.0.lock().unwrap().clone();
    lines
}

/// BUSBAR-7115: a plane answer stating a retired word is refused and the operator log names the instance with
/// the code; the first refusal of an instance is always logged.
#[test]
fn a_plane_answer_stating_a_retired_word_logs_busbar_7115_with_its_instance() {
    let mut r = Reply::new();
    r.put(USAGE, &[0u8; 16]).unwrap();
    let refusals = RetiredRefusals::new();
    let lines = logged_by(|| {
        crate::adapters::plane::note_retired_word_for_tests(
            "inst-7115",
            &refusals,
            Records::new(r.as_bytes()),
        );
    });
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("diag=BUSBAR-7115"), "{}", lines[0]);
    assert!(lines[0].contains("inst-7115"), "{}", lines[0]);
    assert!(!lines[0].contains("BUSBAR-7116"), "{}", lines[0]);
    assert_eq!(refusals.total(), 1);
}

/// BUSBAR-7116: a WORK_OPEN whose run lifetime is 0, or past thirty days, is the same coded refusal.
#[test]
fn a_work_open_with_an_invalid_run_lifetime_logs_busbar_7116() {
    for lifetime in [0u32, THIRTY_DAYS_S + 1] {
        let mut inner = Reply::new();
        inner.put_text(t::WK_TARGET, "/poll/run-1").unwrap();
        let mut body = Vec::new();
        body.extend_from_slice(&lifetime.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        inner.put(WK_LIFETIME, &body).unwrap();
        let mut r = Reply::new();
        r.put_pod_tail(
            t::WORK,
            &p::WorkRec {
                check: 1,
                op: p::WORK_OPEN,
            },
            inner.as_bytes(),
        )
        .unwrap();
        let refusals = RetiredRefusals::new();
        let lines = logged_by(|| {
            crate::adapters::plane::note_retired_word_for_tests(
                "inst-7116",
                &refusals,
                Records::new(r.as_bytes()),
            );
        });
        assert_eq!(lines.len(), 1, "{lifetime}: {lines:?}");
        assert!(lines[0].contains("diag=BUSBAR-7116"), "{}", lines[0]);
        assert!(lines[0].contains("inst-7116"), "{}", lines[0]);
        assert!(!lines[0].contains("BUSBAR-7115"), "{}", lines[0]);
    }
}
