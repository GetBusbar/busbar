// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `e2e_xdialect`: the cross-dialect translation matrix on the real binary (DESIGN-REFINE §24.3,
//! card XD-1). OUR OWN TEST, never called conformance.
//!
//! One test per linked plane runs that plane's table (`<plane>-plugin/tests/vendor_spec/xdialect/`
//! at the revision the engine is pinned to; A2A uses the engine-owned corpus whose source revision
//! is recorded in `fixtures/xdialect/a2a/SOURCE.md`) through `e2e_support::xdialect`; each is gated on the
//! linked plane as `inbound_table.rs` is. A plane whose pinned checkout has no table fails with
//! `no translation table at the pinned revision`: the red-first record, turned green by its plane
//! card (XD-2 llm, XD-3 decisions, XD-4 streaming, XD-5 a2a, XD-6 mcp).
//!
//! The self-test holds the harness itself: the checks are pure functions over what was captured,
//! so it plants a silent drop, an invented member, a bill that differs between two pairs and an
//! answer the caller's document refuses, and sees each one reported (and a clean exchange pass).

#![cfg(unix)]

mod common;
mod e2e_support;

use std::collections::BTreeMap;
use std::time::Duration;

use busbar_contract::json::{self, JsonValueTrait as _, Value};
use busbar_plugin_test::spec::{self, Cell, Expect, MessageKind, Mode, Shapes};
use e2e_support::xdialect::{
    self, aip193_refusal_holds, answer_valid, bare_refusal_holds, bill_holds, billing_identity,
    bind_call_id, caller_request_valid, carriers_declared, cell_line, crc32, door_entries,
    ends_failed, ends_whole, measured_held, run_bill_holds, semantics, stream_holds, tool_call_id,
    unheld_admitted, Aftermath, AnswerExpect, Answered, Cut, Entries, Exchange, Fault, Framing,
    Messages, PlaneBilling, Rule, Run, RunBill, StreamEvent, StreamExpect, SESSION_HOLD,
};

/// A plane's table as several tests: part `n` of `of` runs the cells of its share of the table's
/// cases through [`xdialect::run_part`] (the whole judgement, only fewer rows on a node of its own),
/// and the guard test holds that the parts between them run every row exactly once. The part
/// numbers are listed once, here, and the count of parts is the length of that list.
macro_rules! xdialect_parts {
    ($cfg:meta, $plane:literal, $guard:ident, of = $of:literal, $($name:ident = $part:literal),+ $(,)?) => {
        $(
            #[cfg($cfg)]
            #[test]
            fn $name() {
                xdialect::run_part($plane, $part, $of);
            }
        )+

        #[cfg($cfg)]
        #[test]
        fn $guard() {
            let parts: &[usize] = &[$($part),+];
            assert!(
                parts.len() == $of,
                "XDIALECT {}: {} part tests are listed, `of` is {}",
                $plane,
                parts.len(),
                $of
            );
            xdialect::parts_cover($plane, parts);
        }
    };
}

// The llm table is 548 rows in 54 cases, 770 runs; its heaviest case (`chat_text_stream`, 36 stream
// rows of four runs) is one part of its own, since a case is never cut.
xdialect_parts!(
    linked_section_pools,
    "llm",
    e2e_xdialect_llm_parts_cover_every_row_once,
    of = 24,
    e2e_xdialect_llm_part_00 = 0,
    e2e_xdialect_llm_part_01 = 1,
    e2e_xdialect_llm_part_02 = 2,
    e2e_xdialect_llm_part_03 = 3,
    e2e_xdialect_llm_part_04 = 4,
    e2e_xdialect_llm_part_05 = 5,
    e2e_xdialect_llm_part_06 = 6,
    e2e_xdialect_llm_part_07 = 7,
    e2e_xdialect_llm_part_08 = 8,
    e2e_xdialect_llm_part_09 = 9,
    e2e_xdialect_llm_part_10 = 10,
    e2e_xdialect_llm_part_11 = 11,
    e2e_xdialect_llm_part_12 = 12,
    e2e_xdialect_llm_part_13 = 13,
    e2e_xdialect_llm_part_14 = 14,
    e2e_xdialect_llm_part_15 = 15,
    e2e_xdialect_llm_part_16 = 16,
    e2e_xdialect_llm_part_17 = 17,
    e2e_xdialect_llm_part_18 = 18,
    e2e_xdialect_llm_part_19 = 19,
    e2e_xdialect_llm_part_20 = 20,
    e2e_xdialect_llm_part_21 = 21,
    e2e_xdialect_llm_part_22 = 22,
    e2e_xdialect_llm_part_23 = 23,
);

/// Every message the harness passes over as unpinned has no shape in the llm corpus's `shapes.tsv`.
#[cfg(linked_section_pools)]
#[test]
fn e2e_xdialect_llm_unpinned_hides_no_pinned_message() {
    xdialect::unpinned_hides_no_shape();
}

// The decisions table is 38 rows, about 6 s in loop 40475: one part.
xdialect_parts!(
    linked_section_decisions,
    "decisions",
    e2e_xdialect_decisions_parts_cover_every_row_once,
    of = 1,
    e2e_xdialect_decisions = 0,
);

// The streaming table is 6 rows in 4 cases, 83 s in loop 40475 (boot of the carriers and far ends
// dominates): two parts.
xdialect_parts!(
    linked_section_streams,
    "streams",
    e2e_xdialect_streaming_parts_cover_every_row_once,
    of = 2,
    e2e_xdialect_streaming_part_0 = 0,
    e2e_xdialect_streaming_part_1 = 1,
);

// The A2A table is 150 rows in 5 cases of 30 (send, stream, get, cancel, subscribe), about 2 s a row.
xdialect_parts!(
    linked_section_agents,
    "a2a",
    e2e_xdialect_a2a_parts_cover_every_row_once,
    of = 5,
    e2e_xdialect_a2a_part_0 = 0,
    e2e_xdialect_a2a_part_1 = 1,
    e2e_xdialect_a2a_part_2 = 2,
    e2e_xdialect_a2a_part_3 = 3,
    e2e_xdialect_a2a_part_4 = 4,
);

/// MCP's table is caller revision x upstream form x operation (XD-6), so it runs through its own
/// runner (`e2e_support::xdialect_mcp`): sessions, the HTTP+SSE stream and a stdio child are no
/// single request and answer.
#[cfg(linked_section_tools)]
#[test]
fn e2e_xdialect_mcp() {
    e2e_support::xdialect_mcp::run();
}

// ---------------------------------------------------------------------------------------------
// The self-test
// ---------------------------------------------------------------------------------------------

/// The self-test's own two dialects, `alpha` (the caller) and `beta` (the upstream), defined in one
/// JSON Schema document of its own (never a vendor's).
const SHAPES_DOC: &str = r##"{"$schema":"https://json-schema.org/draft/2020-12/schema","$defs":{
"AlphaRequest":{"type":"object","required":["prompt"],"additionalProperties":false,
  "properties":{"prompt":{"type":"string"},"temperature":{"type":"number"}}},
"AlphaAnswer":{"type":"object","required":["text"],"additionalProperties":false,
  "properties":{"text":{"type":"string"}}},
"BetaRequest":{"type":"object","required":["input"],"additionalProperties":false,
  "properties":{"input":{"type":"string"},"model":{"type":"string"},"seed":{"type":"integer"}}},
"BetaAnswer":{"type":"object","required":["output"],"additionalProperties":false,
  "properties":{"output":{"type":"string"}}}}}"##;

/// A case whose `temperature` has no place in beta and is named nowhere: what a silent drop is.
const PLANTED: &str = r#"{"id":"planted","op":"chat",
 "caller":{"alpha":{"whole":{"path":"/alpha","body":{"prompt":"hi","temperature":0.5}}}},
 "upstream":{"beta":{"whole":{"route":"POST /beta","answer":{"body":{"output":"ok"}}}}},
 "facts":[
   {"id":"prompt","on":"request","at":{"alpha":"/body/prompt","beta":"/body/input"}},
   {"id":"temperature","on":"request","at":{"alpha":"/body/temperature"}},
   {"id":"text","on":"answer","at":{"alpha":"/body/text","beta":"/body/output"}}],
 "set":{"beta":[{"at":"/body/model","value":"m-beta","why":"the deployment maps the model"}]},
 "units":{"input":2,"output":1},
 "units_by_upstream":{"beta":{"request_bytes":40},"gamma":{"request_bytes":52}}}"#;

/// The same case with the drop documented and audited.
const DOCUMENTED: &str = r#"{"id":"documented","op":"chat",
 "caller":{"alpha":{"whole":{"path":"/alpha","body":{"prompt":"hi","temperature":0.5}}}},
 "upstream":{"beta":{"whole":{"route":"POST /beta","answer":{"body":{"output":"ok"}}}}},
 "facts":[
   {"id":"prompt","on":"request","at":{"alpha":"/body/prompt","beta":"/body/input"}},
   {"id":"temperature","on":"request","at":{"alpha":"/body/temperature"}},
   {"id":"text","on":"answer","at":{"alpha":"/body/text","beta":"/body/output"}}],
 "set":{"beta":[{"at":"/body/model","value":"m-beta","why":"the deployment maps the model"}]},
 "dropped":[{"fact":"temperature","caller":"alpha","upstream":"beta","doc":"docs/protocols.md",
   "says":"beta has no temperature","audit":"egress.control_unrepresentable"}],
 "units":{"input":2,"output":1}}"#;

const UNIT: &str = "node_0000000000000001.00000000000000000000000000000001.1";

/// An observed call far longer than any planted measured class: check 6's upper bound is not what
/// the bill plants judge.
const AMPLE: Duration = Duration::from_secs(60);

fn tree(text: &str) -> Value {
    json::parse_value(text.as_bytes()).expect("self-test JSON")
}

fn selftest_cell(caller: &str) -> Cell {
    Cell {
        line: 1,
        caller: caller.to_owned(),
        upstream: "beta".to_owned(),
        op: "chat".to_owned(),
        mode: Mode::Whole,
        case: "planted".to_owned(),
        expect: Expect::Served,
        unheld: false,
    }
}

/// The self-test's shapes, read through the same loader (and digest check) a plane's table is.
fn shapes() -> Shapes {
    let dir = std::env::temp_dir().join(format!("busbar-xdialect-selftest-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("the self-test's directory");
    std::fs::write(dir.join("selftest.json"), SHAPES_DOC).expect("write the self-test's document");
    let digest = busbar_contract::sha256_hex(SHAPES_DOC.as_bytes());
    let mut rows = String::from("protocol\top\tkind\tdocument\tsha256\treader\tpointer\n");
    for (dialect, kind, def) in [
        ("alpha", "request", "AlphaRequest"),
        ("alpha", "answer", "AlphaAnswer"),
        ("beta", "request", "BetaRequest"),
        ("beta", "answer", "BetaAnswer"),
    ] {
        rows.push_str(&format!(
            "{dialect}\tchat\t{kind}\tselftest.json\t{digest}\tschema\t#/$defs/{def}\n"
        ));
    }
    let shapes = Shapes::load(
        &dir,
        &spec::shape_rows(&rows).expect("the self-test's rows"),
    )
    .expect("the self-test's shapes");
    // A document that is not the pinned one is refused before any shape is read from it.
    std::fs::write(dir.join("selftest.json"), format!("{SHAPES_DOC} ")).expect("rewrite it");
    let refused = Shapes::load(&dir, &spec::shape_rows(&rows).expect("the rows"))
        .expect_err("a document whose digest changed");
    assert!(
        refused.why().contains("is not the pinned document"),
        "{refused}"
    );
    let _ = std::fs::remove_dir_all(&dir);
    shapes
}

/// Each planted fault is reported, in the run's own line, for the reason planted.
fn reported(cell: &Cell, faults: &[Fault], check: u8, words: &[&str]) {
    let line = cell_line("selftest", cell, faults);
    println!("{line}");
    assert!(
        faults
            .iter()
            .any(|f| f.check == check && !f.bad_case && words.iter().all(|w| f.why.contains(w))),
        "check {check} reports {words:?}: {line}"
    );
}

#[test]
fn e2e_xdialect_selftest_reports_every_planted_fault() {
    let shapes = shapes();
    let planted = xdialect::case_of("planted", PLANTED);
    let documented = xdialect::case_of("documented", DOCUMENTED);
    let cell = selftest_cell("alpha");
    let caller_env = tree(r#"{"body":{"prompt":"hi","temperature":0.5}}"#);
    let scripted_env = tree(r#"{"body":{"output":"ok"}}"#);
    let answer_env = tree(r#"{"body":{"text":"ok"}}"#);
    let carried = tree(r#"{"body":{"input":"hi","model":"m-beta"}}"#);
    let audit = vec![tree(&format!(
        r#"{{"action":"egress.control_unrepresentable","request_id":"{UNIT}"}}"#
    ))];
    let exchange = |upstream: &Value, audit: &[Value]| -> Vec<Fault> {
        semantics(
            &cell,
            &documented,
            &Exchange {
                caller_env: &caller_env,
                upstream_env: Some(upstream),
                scripted_env: &scripted_env,
                answer_env: Some(&answer_env),
                audit,
                unit: Some(UNIT),
            },
        )
    };

    // The clean exchange passes every check the self-test holds it to.
    let body = tree(r#"{"prompt":"hi","temperature":0.5}"#);
    assert!(caller_request_valid(&shapes, &cell, std::slice::from_ref(&body)).is_empty());
    let clean = exchange(&carried, &audit);
    println!("{}", cell_line("selftest", &cell, &clean));
    assert!(clean.is_empty(), "the clean exchange: {clean:?}");

    // 1. A silent drop: `temperature` has no place in beta and the case names it nowhere.
    let silent = semantics(
        &cell,
        &planted,
        &Exchange {
            caller_env: &caller_env,
            upstream_env: Some(&carried),
            scripted_env: &scripted_env,
            answer_env: Some(&answer_env),
            audit: &audit,
            unit: Some(UNIT),
        },
    );
    reported(&cell, &silent, 4, &["temperature", "silent drop"]);
    // A documented drop the unit did not audit is a fault too.
    reported(
        &cell,
        &exchange(&carried, &[]),
        4,
        &["temperature", "audit row"],
    );

    // A degraded row the case never declared dropped is a fault: the unit's AUDIT_DEGRADED rows
    // are exactly the case's drops.
    let mut extra = audit.clone();
    extra.push(tree(&format!(
        r#"{{"action":"egress.undeclared_unrepresentable","request_id":"{UNIT}"}}"#
    )));
    reported(
        &cell,
        &exchange(&carried, &extra),
        4,
        &["egress.undeclared_unrepresentable", "does not declare"],
    );

    // A far end that states an unreadable usage count (here a negative one), on a case that bills
    // no unit on that upstream, must leave the plane's `plane-usage-unread` row (BUSBAR-5046): the
    // unit billed nothing because the count could not be read, never silently. Without the row it
    // is a fault; with it, or with no unreadable count stated, it holds.
    let unbilled = xdialect::case_of(
        "unbilled",
        &DOCUMENTED
            .replace(r#""id":"documented""#, r#""id":"unbilled""#)
            .replace(r#""units":{"input":2,"output":1}"#, r#""units":{}"#),
    );
    let unreadable_env =
        tree(r#"{"body":{"output":"ok","usage":{"input_tokens":-1,"total_tokens":-1}}}"#);
    let unread_row = tree(&format!(
        r#"{{"action":"plane-usage-unread","request_id":"{UNIT}"}}"#
    ));
    let judged = |scripted: &Value, audit: &[Value]| -> Vec<Fault> {
        semantics(
            &cell,
            &unbilled,
            &Exchange {
                caller_env: &caller_env,
                upstream_env: Some(&carried),
                scripted_env: scripted,
                answer_env: Some(&answer_env),
                audit,
                unit: Some(UNIT),
            },
        )
    };
    reported(
        &cell,
        &judged(&unreadable_env, &audit),
        4,
        &["plane-usage-unread", "unreadable"],
    );
    let mut marked = audit.clone();
    marked.push(unread_row);
    assert!(
        judged(&unreadable_env, &marked).is_empty(),
        "an unreadable count the plane states unread holds"
    );
    assert!(
        judged(&scripted_env, &audit).is_empty(),
        "a case billing nothing on an answer stating no unreadable count needs no unread row"
    );

    // 2. An invented member: beta was sent a `seed` nothing in the caller's request or the
    //    configuration explains.
    let invented = exchange(
        &tree(r#"{"body":{"input":"hi","model":"m-beta","seed":7}}"#),
        &audit,
    );
    reported(&cell, &invented, 4, &["/body/seed", "invented"]);

    // 3. A bill that differs between two pairs of one case (a byte class may differ by upstream,
    //    and only by upstream).
    let bill = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(c, n)| ((*c).to_owned(), (*n).to_owned()))
            .collect()
    };
    let gamma = selftest_cell("gamma");
    let bills = vec![
        (
            cell.label(),
            "beta".to_owned(),
            bill(&[("input", "2"), ("output", "1"), ("request_bytes", "40")]),
        ),
        (
            gamma.label(),
            "beta".to_owned(),
            bill(&[("input", "2"), ("output", "3"), ("request_bytes", "40")]),
        ),
    ];
    let differs = billing_identity(&planted, &bills);
    println!("XDIALECT selftest billing {differs:?}");
    assert_eq!(differs.len(), 1, "one bill differs: {differs:?}");
    assert_eq!(differs[0].0, gamma.label(), "{differs:?}");
    assert!(differs[0].1.contains("output"), "{differs:?}");
    let by_upstream = vec![
        (
            cell.label(),
            "beta".to_owned(),
            bill(&[("input", "2"), ("output", "1"), ("request_bytes", "40")]),
        ),
        (
            gamma.label(),
            "gamma".to_owned(),
            bill(&[("input", "2"), ("output", "1"), ("request_bytes", "52")]),
        ),
    ];
    assert!(
        billing_identity(&planted, &by_upstream).is_empty(),
        "a byte class differs by upstream"
    );
    let sealed = tree(
        r#"{"usage":{"classes":{"input":"2","output":"3","request_bytes":"40"},"fee_count":0}}"#,
    );
    let plain = PlaneBilling::default();
    reported(
        &gamma,
        &bill_holds(
            &cell,
            &planted,
            std::slice::from_ref(&sealed),
            &plain,
            AMPLE,
        ),
        6,
        &["output"],
    );
    let right = tree(
        r#"{"usage":{"classes":{"input":"2","output":"1","request_bytes":"40"},"fee_count":0}}"#,
    );
    assert!(bill_holds(&cell, &planted, std::slice::from_ref(&right), &plain, AMPLE).is_empty());
    // An unstated fee is 0 (designer 1A, XD-STACK-HARNESS CHANGE 1): a case that states no fee unit
    // is judged against `fee_count` all the same, so a fee charged where none is due is reported.
    let unstated_fee = tree(
        r#"{"usage":{"classes":{"input":"2","output":"1","request_bytes":"40"},"fee_count":1}}"#,
    );
    reported(
        &cell,
        &bill_holds(
            &cell,
            &planted,
            std::slice::from_ref(&unstated_fee),
            &plain,
            AMPLE,
        ),
        6,
        &["charged", "fee"],
    );

    // 3b. A plane's fee unit and measured class, read from its declared facts: a stated fee is
    //     judged against `fee_count`, a measured class billed above 0 and left out of the
    //     cross-pair comparison. SDK rc.2 carries no unit on a ledger thing (every declared class
    //     is family `count`), so a measured class is known by name; one the plane does not declare
    //     is judged exactly.
    let billing = PlaneBilling::of(&tree(
        r#"{"fee_units":["per_session"],"billable_classes":[
            {"class":"input","family":"count"},{"class":"per_session","family":"count"},
            {"class":"session_ms","family":"count"}]}"#,
    ))
    .expect("declared facts read");
    assert!(billing.fee_units.contains("per_session") && billing.measured.contains("session_ms"));
    let undeclared = PlaneBilling::of(&tree(
        r#"{"fee_units":[],"billable_classes":[{"class":"input","family":"count"}]}"#,
    ))
    .expect("declared facts read");
    assert!(
        undeclared.measured.is_empty(),
        "a plane that does not declare session_ms measures nothing"
    );
    let fee_case = xdialect::case_of(
        "fee",
        r#"{"id":"fee","op":"chat","caller":{"alpha":{"whole":{}}},"upstream":{"beta":{"whole":{}}},
            "facts":[],"units":{"input":2,"per_session":1}}"#,
    );
    let session = |classes: &str, fees: u8| {
        tree(&format!(
            r#"{{"usage":{{"classes":{{{classes}}},"fee_count":{fees}}}}}"#
        ))
    };
    let held = session(r#""input":"2","session_ms":"41""#, 1);
    assert!(
        bill_holds(
            &cell,
            &fee_case,
            std::slice::from_ref(&held),
            &billing,
            AMPLE
        )
        .is_empty(),
        "a stated fee in fee_count and a measured class above 0 hold"
    );
    reported(
        &cell,
        &bill_holds(
            &cell,
            &fee_case,
            &[session(r#""input":"2","session_ms":"41""#, 0)],
            &billing,
            AMPLE,
        ),
        6,
        &["fee", "per_session"],
    );
    // A session under one whole millisecond counts 0, and SDK rc.2 states no LEDGER row for a zero
    // count: absent and 0 both hold; a count that is not whole milliseconds is reported.
    for sub_ms in [r#""input":"2""#, r#""input":"2","session_ms":"0""#] {
        assert!(
            bill_holds(&cell, &fee_case, &[session(sub_ms, 1)], &billing, AMPLE).is_empty(),
            "a sub-millisecond session holds: {sub_ms}"
        );
    }
    // A held session (the scripted far end holds each session SESSION_HOLD after it accepts) is
    // never under one whole millisecond, so a measured class absent or 0 on it is a host that
    // never measured it: reported. Above 0 holds; an unheld call, or a plane that does not declare
    // the class, is judged by bill_holds alone.
    for unmeasured in [r#""input":"2""#, r#""input":"2","session_ms":"0""#] {
        reported(
            &cell,
            &measured_held(&[session(unmeasured, 1)], &billing, SESSION_HOLD),
            6,
            &["session_ms", "held"],
        );
        assert!(
            measured_held(&[session(unmeasured, 1)], &billing, Duration::ZERO).is_empty(),
            "an unheld call may be under one millisecond: {unmeasured}"
        );
        assert!(
            measured_held(&[session(unmeasured, 1)], &undeclared, SESSION_HOLD).is_empty(),
            "a plane that does not declare session_ms measures nothing: {unmeasured}"
        );
    }
    assert!(
        measured_held(std::slice::from_ref(&held), &billing, SESSION_HOLD).is_empty(),
        "a held session measured above 0 holds"
    );
    reported(
        &cell,
        &bill_holds(
            &cell,
            &fee_case,
            &[session(r#""input":"2","session_ms":"4.5""#, 1)],
            &billing,
            AMPLE,
        ),
        6,
        &["session_ms", "whole milliseconds"],
    );
    reported(
        &cell,
        &bill_holds(
            &cell,
            &fee_case,
            &[session(r#""input":"3","session_ms":"41""#, 1)],
            &billing,
            AMPLE,
        ),
        6,
        &["input"],
    );
    // A measured class is bounded above by the wall time the harness observed around the call
    // (designer 1A, CHANGE 2): 41 ms in a call observed for 41 ms holds, in one observed for 40 ms
    // (a doubled or invented duration) it is reported.
    assert!(
        bill_holds(
            &cell,
            &fee_case,
            std::slice::from_ref(&held),
            &billing,
            Duration::from_millis(41),
        )
        .is_empty(),
        "a measured class at the observed time holds"
    );
    reported(
        &cell,
        &bill_holds(
            &cell,
            &fee_case,
            std::slice::from_ref(&held),
            &billing,
            Duration::from_millis(40),
        ),
        6,
        &["session_ms", "41", "observed", "40 ms"],
    );
    let later = session(r#""input":"2","session_ms":"47""#, 1);
    let measured_bills = vec![
        (cell.label(), "beta".to_owned(), billing.comparable(&held)),
        (gamma.label(), "beta".to_owned(), billing.comparable(&later)),
    ];
    assert!(
        billing_identity(&fee_case, &measured_bills).is_empty(),
        "a measured class differs between runs and is never compared"
    );
    let unmeasured_bills = vec![
        (cell.label(), "beta".to_owned(), plain.comparable(&held)),
        (gamma.label(), "beta".to_owned(), plain.comparable(&later)),
    ];
    assert_eq!(
        billing_identity(&fee_case, &unmeasured_bills).len(),
        1,
        "a class the plane does not measure is compared across pairs"
    );

    // 4. An answer the caller's document refuses: alpha's `text` is a string.
    let read = Answered {
        status: 200,
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        body: br#"{"text":5}"#.to_vec(),
        complete: true,
        ..Answered::default()
    };
    let expect = AnswerExpect {
        status: 200,
        content_type: Some("application/json".to_owned()),
    };
    let scripted = [tree(r#"{"output":"ok"}"#)];
    let check = |caller_read: &[Value]| {
        answer_valid(
            &shapes,
            &cell,
            Messages {
                items: &scripted,
                kind: MessageKind::Answer,
            },
            &read,
            &expect,
            Messages {
                items: caller_read,
                kind: MessageKind::Answer,
            },
        )
    };
    reported(
        &cell,
        &check(&[tree(r#"{"text":5}"#)]),
        3,
        &["alpha's documented answer"],
    );
    assert!(check(&[tree(r#"{"text":"ok"}"#)]).is_empty());

    // And a far end failing mid-stream whose caller's stream reads as a whole one.
    let sse = StreamExpect {
        framing: Framing::Sse,
        end: Rule::Data("[DONE]".to_owned()),
        failed: Rule::Cut,
        content: "/t".to_owned(),
    };
    let whole: Vec<u8> = Framing::Sse
        .encode(&[
            StreamEvent {
                name: None,
                data: br#"{"t":"o"}"#.to_vec(),
            },
            StreamEvent {
                name: None,
                data: br#"{"t":"k"}"#.to_vec(),
            },
            StreamEvent {
                name: None,
                data: b"[DONE]".to_vec(),
            },
        ])
        .concat();
    let streamed = Answered {
        status: 200,
        body: whole,
        complete: true,
        ..Answered::default()
    };
    assert!(stream_holds(false, &sse, &streamed, "ok", Some("ok")).is_empty());
    reported(
        &cell,
        &stream_holds(true, &sse, &streamed, "ok", None),
        5,
        &["whole stream"],
    );
    reported(
        &cell,
        &stream_holds(false, &sse, &streamed, "ok", Some("okay")),
        5,
        &["whole row"],
    );
}

/// RULING XD-A2A-GRPC-REST: an AIP-193 caller's refusal is `{"error": Status}` with an ErrorInfo
/// only for an A2A error (none invented for the gateway's own 503); a 0.3 HTTP+JSON caller's is its
/// status, words and Content-Type; an `unheld` row stands only while the build assigns its far
/// end's carrier nothing, and their count is pinned.
#[test]
fn e2e_xdialect_selftest_judges_aip193_bare_refusals_and_the_unheld_outcome() {
    let record = tree(r#"{"unit":"u-1","usage":{"classes":{},"fee_count":0}}"#);
    let after = Aftermath {
        dialled: 0,
        records: std::slice::from_ref(&record),
        audit: &[],
    };
    let refusal = |status: u16, kind: &str, words: &str| spec::Refusal {
        status,
        kind: kind.to_owned(),
        words: words.to_owned(),
        audit: None,
    };
    let answered = |status: u16, media: &str, body: &str| Answered {
        status,
        headers: vec![("content-type".to_owned(), media.to_owned())],
        body: body.as_bytes().to_vec(),
        complete: true,
        ..Answered::default()
    };
    let none_words = "no upstream is available for this request";
    let google_rpc = tree(
        r#"{"503 UNAVAILABLE": {"status": "UNAVAILABLE"},
            "404 TASK_NOT_FOUND": {"status": "NOT_FOUND", "reason": "TASK_NOT_FOUND", "domain": "a2a-protocol.org"}}"#,
    );
    let v10 = selftest_cell("http_json-v10");
    let unavailable = refusal(503, "UNAVAILABLE", none_words);
    // The gateway's own 503, as ruled: no details, so no invented reason.
    let ruled = answered(
        503,
        "application/json",
        r#"{"error":{"code":503,"status":"UNAVAILABLE","message":"no upstream is available for this request"}}"#,
    );
    assert!(
        aip193_refusal_holds(&v10, &unavailable, &ruled, &google_rpc, &after).is_empty(),
        "the ruled AIP-193 503 holds"
    );
    // The same 503 with an invented ErrorInfo (what the pinned plane renders today, loop 40394).
    let invented = answered(
        503,
        "application/json",
        r#"{"error":{"code":503,"status":"UNAVAILABLE","message":"no upstream is available for this request","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"UNAVAILABLE","domain":"a2a-protocol.org"}]}}"#,
    );
    reported(
        &v10,
        &aip193_refusal_holds(&v10, &unavailable, &invented, &google_rpc, &after),
        4,
        &["no A2A error", "ErrorInfo"],
    );
    // A2A's TaskNotFound: NOT_FOUND with exactly one ErrorInfo, reason TASK_NOT_FOUND.
    let not_found = refusal(404, "TASK_NOT_FOUND", "task not found: t-0");
    let with_info = answered(
        404,
        "application/json",
        r#"{"error":{"code":404,"status":"NOT_FOUND","message":"task not found: t-0","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"TASK_NOT_FOUND","domain":"a2a-protocol.org"}]}}"#,
    );
    assert!(
        aip193_refusal_holds(&v10, &not_found, &with_info, &google_rpc, &after).is_empty(),
        "an A2A error with its ErrorInfo holds"
    );
    let bare_404 = answered(
        404,
        "application/json",
        r#"{"error":{"code":404,"status":"NOT_FOUND","message":"task not found: t-0"}}"#,
    );
    reported(
        &v10,
        &aip193_refusal_holds(&v10, &not_found, &bare_404, &google_rpc, &after),
        4,
        &["A2A error", "TASK_NOT_FOUND"],
    );
    let wrong_status = answered(
        404,
        "application/json",
        r#"{"error":{"code":404,"status":"INVALID_ARGUMENT","message":"task not found: t-0","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"TASK_NOT_FOUND","domain":"a2a-protocol.org"}]}}"#,
    );
    reported(
        &v10,
        &aip193_refusal_holds(&v10, &not_found, &wrong_status, &google_rpc, &after),
        4,
        &["error.status", "NOT_FOUND"],
    );
    let unmapped = aip193_refusal_holds(
        &v10,
        &refusal(429, "RESOURCE_EXHAUSTED", "slow down"),
        &ruled,
        &google_rpc,
        &after,
    );
    assert!(
        unmapped
            .iter()
            .any(|f| f.bad_case && f.why.contains("maps no")),
        "a refusal the case maps nowhere is a bad case: {unmapped:?}"
    );

    // A 0.3 HTTP+JSON caller: status, words and Content-Type; the table states no kind.
    let v03 = selftest_cell("http_json-v03");
    let error =
        tree(r#"{"document":"none","words":"/error/message","content_type":"application/json"}"#);
    let bare = refusal(503, "-", none_words);
    assert!(
        bare_refusal_holds(&v03, &bare, &invented, &error, &after).is_empty(),
        "status, words and Content-Type hold"
    );
    let as_text = answered(
        503,
        "text/plain",
        std::str::from_utf8(&invented.body).expect("text"),
    );
    reported(
        &v03,
        &bare_refusal_holds(&v03, &bare, &as_text, &error, &after),
        4,
        &["content type"],
    );
    reported(
        &v03,
        &bare_refusal_holds(
            &v03,
            &refusal(503, "-", "another reason"),
            &invented,
            &error,
            &after,
        ),
        4,
        &["another reason"],
    );
    let kinded = bare_refusal_holds(&v03, &unavailable, &invented, &error, &after);
    assert!(
        kinded
            .iter()
            .any(|f| f.bad_case && f.why.contains("no kind")),
        "a kind stated for a caller with no error document is a bad case: {kinded:?}"
    );

    // The build's carrier line, read once; an `unheld` row stands only while its carrier is unassigned.
    let log = "2026-11-24T22:49:04.143656Z  INFO outbound carriers (assigned by the build): \
               http=busbar-transport-http framed-messages=none framed-duplex=none rtc=busbar-transport-webrtc\n";
    let declared = carriers_declared(log).expect("the carrier line");
    assert_eq!(declared.get("http"), Some(&true));
    assert_eq!(declared.get("framed-messages"), Some(&false));
    assert!(carriers_declared("no such line\n").is_none());
    assert!(unheld_admitted("grpc-v10", Some("framed-messages"), Some(&declared)).is_ok());
    let carried = carriers_declared(
        "outbound carriers (assigned by the build): http=a framed-messages=busbar-transport-grpc\n",
    )
    .expect("the carrier line");
    let refused = unheld_admitted("grpc-v10", Some("framed-messages"), Some(&carried))
        .expect_err("a build that carries the far end's carrier");
    assert!(refused.contains("runs in full as served"), "{refused}");
    assert!(unheld_admitted("grpc-v10", None, Some(&declared)).is_err());
    assert!(unheld_admitted("grpc-v10", Some("grpc"), Some(&declared)).is_err());
    assert!(unheld_admitted("grpc-v10", Some("framed-messages"), None).is_err());
    assert_eq!(xdialect::unheld_pinned("a2a"), 0);
    assert_eq!(xdialect::unheld_pinned("llm"), 0);
}

/// A signed webhook route through core: a caller with no verified signature is told core's one
/// unverified answer before admission (nothing dialled, no unit), and a signed delivery is
/// acknowledged by the plane itself (nothing dialled, no unit). Each planted fault is reported.
#[test]
fn e2e_xdialect_selftest_judges_core_refusals_and_the_planes_own_answers() {
    // The Standard Webhooks specification's own example delivery and its signature.
    let secret = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        "MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw",
    )
    .expect("the example secret");
    assert_eq!(
        xdialect::standard_webhooks_signature(
            &secret,
            "msg_p5jXN8AQM9LWM0D4loKWxJek",
            "1614265330",
            br#"{"test": 2432232314}"#,
        ),
        "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="
    );

    let cell = selftest_cell("alpha");
    let refusal = spec::Refusal {
        status: 401,
        kind: "authentication_error".to_owned(),
        words: "the OpenAI webhook receiver accepts only a delivery whose signature was verified"
            .to_owned(),
        audit: None,
    };
    let answered = |status: u16, media: &str, body: &[u8]| Answered {
        status,
        headers: vec![("content-type".to_owned(), media.to_owned())],
        body: body.to_vec(),
        complete: true,
        ..Answered::default()
    };
    let clean = Aftermath {
        dialled: 0,
        records: &[],
        audit: &[],
    };
    let core = answered(401, "application/json", e2e_support::UNVERIFIED_BODY);
    assert!(
        xdialect::core_refusal_holds(&refusal, &core, &clean).is_empty(),
        "core's one unverified answer holds"
    );
    // The plane's own 401 is not core's answer: the caller reached the plane.
    let planes = answered(
        401,
        "application/json",
        br#"{"error":{"type":"authentication_error","message":"the OpenAI webhook receiver accepts only a delivery whose signature was verified"}}"#,
    );
    reported(
        &cell,
        &xdialect::core_refusal_holds(&refusal, &planes, &clean),
        4,
        &["not core's one unverified answer"],
    );
    // An unserved route's 404 (loop 40576: the route was bound to no verifier).
    let unserved = answered(
        404,
        "application/json",
        br#"{"error":{"code":"not_found","message":"the requested resource was not found"}}"#,
    );
    reported(
        &cell,
        &xdialect::core_refusal_holds(&refusal, &unserved, &clean),
        4,
        &["status 404"],
    );
    let record = tree(r#"{"unit":"u-1","usage":{"classes":{},"fee_count":0}}"#);
    let sealed = Aftermath {
        dialled: 1,
        records: std::slice::from_ref(&record),
        audit: &[],
    };
    let leaked = xdialect::core_refusal_holds(&refusal, &core, &sealed);
    reported(&cell, &leaked, 4, &["dialled the far ends 1"]);
    reported(&cell, &leaked, 4, &["sealed 1 unit record"]);

    // The plane's own acknowledgement of a signed delivery.
    let side = tree(
        r#"{"local_answer":{"received":true,"response_id":"resp_abc","type":"response.completed"}}"#,
    );
    let ack = answered(
        200,
        "application/json",
        br#"{"received":true,"response_id":"resp_abc","type":"response.completed"}"#,
    );
    assert!(
        xdialect::local_answer_holds(&side, &ack, 0, &[]).is_empty(),
        "the plane's own acknowledgement holds"
    );
    reported(
        &cell,
        &xdialect::local_answer_holds(&side, &core, 0, &[]),
        3,
        &["status 401"],
    );
    let other = answered(
        200,
        "application/json",
        br#"{"received":true,"response_id":"resp_other","type":"response.completed"}"#,
    );
    reported(
        &cell,
        &xdialect::local_answer_holds(&side, &other, 0, &[]),
        3,
        &["resp_other"],
    );
    reported(
        &cell,
        &xdialect::local_answer_holds(&side, &ack, 2, &[]),
        2,
        &["dialled the far ends 2"],
    );
    reported(
        &cell,
        &xdialect::local_answer_holds(&side, &ack, 0, std::slice::from_ref(&record)),
        3,
        &["sealed 1 unit record"],
    );
    let unstated = xdialect::local_answer_holds(&tree("{}"), &ack, 0, &[]);
    assert!(
        unstated.iter().any(|f| f.bad_case),
        "a local row that states no answer is a bad case: {unstated:?}"
    );
}

#[test]
fn e2e_xdialect_selftest_framings_round_trip_and_see_a_cut() {
    // The CRC catalogue's check value of CRC-32/ISO-HDLC.
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    let named = |name: Option<&str>, data: &[u8]| StreamEvent {
        name: name.map(str::to_owned),
        data: data.to_vec(),
    };
    for framing in [
        Framing::Sse,
        Framing::JsonArray,
        Framing::AwsEventStream,
        Framing::Grpc,
        Framing::Lines,
    ] {
        let names = matches!(framing, Framing::Sse | Framing::AwsEventStream);
        let frames = vec![
            named(names.then_some("first"), br#"{"t":"o"}"#),
            named(names.then_some("second"), br#"{"t":"k"}"#),
        ];
        let pieces = framing.encode(&frames);
        let bytes: Vec<u8> = pieces.concat();
        let decoded = framing.decode(&bytes);
        assert_eq!(decoded.frames, frames, "{} round-trips", framing.word());
        assert_eq!(decoded.cut, None, "{} whole", framing.word());
        for cut in Cut::ALL {
            assert_eq!(
                cut.writes(&pieces).concat(),
                bytes,
                "{}: {}",
                framing.word(),
                cut.word()
            );
        }
        let short = framing.decode(&bytes[..bytes.len() - 1]);
        assert!(
            short.cut.is_some(),
            "{} sees a stream cut one byte short",
            framing.word()
        );
        assert!(
            !ends_whole(&Rule::Close, true, &short),
            "{}: a cut stream never ends whole",
            framing.word()
        );
        assert!(ends_failed(&Rule::Cut, true, &short), "{}", framing.word());
    }
    let mut corrupt = Framing::AwsEventStream
        .encode(&[named(Some("chunk"), b"{}")])
        .concat();
    let last = corrupt.len() - 1;
    corrupt[last] ^= 1;
    let refused = Framing::AwsEventStream.decode(&corrupt);
    assert!(
        refused
            .cut
            .as_deref()
            .is_some_and(|why| why.contains("CRC")),
        "a message whose CRC is wrong is no event: {refused:?}"
    );
    let done = Framing::Sse.decode(
        &Framing::Sse
            .encode(&[named(None, br#"{"t":"o"}"#), named(None, b"[DONE]")])
            .concat(),
    );
    assert!(ends_whole(&Rule::Data("[DONE]".to_owned()), true, &done));
    assert!(
        !ends_whole(&Rule::Data("[DONE]".to_owned()), false, &done),
        "an unterminated answer"
    );
}

/// A complete HTTP message is the caller's answer at once, though its peer keeps the connection open:
/// the caller reads to the answer's framing and never waits for the peer's EOF (the connection then
/// stays in the caller's pool for the next request, `e2e_support::kept_exchange`).
#[test]
fn e2e_xdialect_http_completion_does_not_wait_for_peer_eof() {
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;

    for response in [
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the HTTP peer");
        let port = listener.local_addr().expect("the peer's address").port();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let peer = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("accept the caller");
            let mut request = Vec::new();
            let mut byte = [0];
            while !request.ends_with(b"\r\n\r\n") {
                conn.read_exact(&mut byte).expect("read the caller's head");
                request.push(byte[0]);
            }
            conn.write_all(response.as_bytes())
                .expect("send the complete answer");
            // Keep the peer open until the caller has its answer.
            let _ = released.recv_timeout(e2e_support::WAIT);
        });
        let started = std::time::Instant::now();
        let answer =
            xdialect::http_call(port, "GET", "/", &[], &[]).expect("read the framed answer");
        let took = started.elapsed();
        let _ = release.send(());
        peer.join().expect("the HTTP peer");
        assert!(
            took < e2e_support::WAIT / 2,
            "caller waited for peer EOF ({took:?})"
        );
        assert_eq!(answer.status, 200);
        assert_eq!(answer.body, b"{}");
        assert!(answer.complete);
    }
}

/// A door's entry follows the cell: the Gemini Live door admits the cell's upstream member for a
/// Live caller, keeps its default for every other caller, and a config with no placeholder is
/// the one config of every cell (the table's existing cells are unchanged).
#[test]
fn e2e_xdialect_door_entry_follows_the_cells_caller() {
    let config = "streams:\n  doors: {realtime: openai_realtime, gemini: {entry:gemini}}\n";
    let mut rules = Entries::new();
    rules.insert(
        "gemini".to_owned(),
        [
            ("default".to_owned(), "gemini_live".to_owned()),
            ("gemini_live".to_owned(), "{upstream}".to_owned()),
        ]
        .into_iter()
        .collect(),
    );
    let cell = |caller: &str, upstream: &str| {
        let mut cell = selftest_cell(caller);
        cell.upstream = upstream.to_owned();
        cell
    };

    // The Live caller reaching the OpenAI Realtime member: the door admits that member.
    assert_eq!(
        door_entries(config, &rules, &cell("gemini_live", "openai_realtime")).as_deref(),
        Ok("streams:\n  doors: {realtime: openai_realtime, gemini: openai_realtime}\n")
    );
    // The Live caller on its own member: the default entry, as before.
    assert_eq!(
        door_entries(config, &rules, &cell("gemini_live", "gemini_live")).as_deref(),
        Ok("streams:\n  doors: {realtime: openai_realtime, gemini: gemini_live}\n")
    );
    // Another caller keeps the default whatever its upstream.
    assert_eq!(
        door_entries(config, &rules, &cell("openai_realtime", "gemini_live")).as_deref(),
        Ok("streams:\n  doors: {realtime: openai_realtime, gemini: gemini_live}\n")
    );
    // A config that writes its doors out has no placeholder and is every cell's config.
    let fixed = "streams:\n  doors: {gemini: gemini_live}\n";
    assert_eq!(
        door_entries(
            fixed,
            &Entries::new(),
            &cell("gemini_live", "openai_realtime")
        )
        .as_deref(),
        Ok(fixed)
    );
    // A placeholder no rule answers is refused, never booted as written.
    let refused = door_entries(config, &Entries::new(), &cell("gemini_live", "gemini_live"))
        .expect_err("a placeholder with no rule");
    assert!(refused.contains("{entry:gemini}"), "{refused}");
}

/// The caller answers a tool call with the id the member sent: a Live `toolCall` frame's, or an
/// OpenAI Realtime function call's, not one written into the script for the Gemini member.
#[test]
fn e2e_xdialect_tool_call_id_comes_from_the_members_frame() {
    let live = br#"{"toolCall":{"functionCalls":[{"id":"function-call-1","name":"get_weather","args":{}}]}}"#;
    let realtime = br#"{"type":"response.function_call_arguments.done","call_id":"call_weather_abc","name":"get_weather"}"#;
    assert_eq!(tool_call_id(live).as_deref(), Some("function-call-1"));
    assert_eq!(tool_call_id(realtime).as_deref(), Some("call_weather_abc"));
    assert_eq!(
        tool_call_id(br#"{"serverContent":{"interrupted":true}}"#),
        None
    );
    assert_eq!(tool_call_id(b"not json"), None);

    let response = tree(
        r#"{"toolResponse":{"functionResponses":[{"id":"{call_id}","name":"get_weather","response":{"temp_c":18}}]}}"#,
    );
    let bound = bind_call_id(&response, "call_weather_abc");
    assert_eq!(
        bound["toolResponse"]["functionResponses"][0]["id"].as_str(),
        Some("call_weather_abc")
    );
    // A script that names the id outright is unchanged by binding.
    let named = tree(r#"{"id":"function-call-14582213604383"}"#);
    assert_eq!(
        bind_call_id(&named, "call_weather_abc").to_string(),
        named.to_string()
    );
}

/// CHECK 6, a run's one bill (`run_bill_holds`, the pure judgement `Matrix::run_bill` polls the
/// payer's `GET /usage` row with): a create and a read of one run (two units under one key) bill
/// the run's 18/2/8 exactly once. No bill is Short (waited for, a fault at `WAIT`); one bill holds;
/// two bills, or a class nothing stated, is Over (a fault at once: a count never falls). Fee units
/// are the request's, judged on its record, never here. A plain `#[test]`: no executor, no node.
#[test]
fn e2e_xdialect_selftest_a_run_is_billed_once_to_its_payer() {
    let billing = PlaneBilling::of(&tree(
        r#"{"fee_units":["per_request"],"billable_classes":[
            {"class":"input","family":"count"},{"class":"cache_read","family":"count"},
            {"class":"output","family":"count"},{"class":"per_request","family":"count"}]}"#,
    ))
    .expect("declared facts read");
    let want: BTreeMap<String, u64> = [("input", 18), ("cache_read", 2), ("output", 8)]
        .into_iter()
        .map(|(class, count)| (class.to_owned(), count))
        .collect();
    // The payer's `by_key` row as `GET /usage` serves it: `requests` filed, each class's count.
    let row = |requests: u64, classes: &str| {
        tree(&format!(
            r#"{{"id":"vk_payer","requests":{requests},"classes":{{{classes}}}}}"#
        ))
    };
    let fees = r#""per_request":{"count":2,"cost":0}"#;
    let once = r#""input":{"count":18,"cost":0},"cache_read":{"count":2,"cost":0},"output":{"count":8.0,"cost":0}"#;
    let short = |judged: RunBill| matches!(judged, RunBill::Short(_));
    let over = |judged: RunBill, words: &[&str]| match judged {
        RunBill::Over(why) => words.iter().all(|w| why.contains(w)),
        _ => false,
    };

    // 0 bills: the run's units are not on the payer's bill (the fees alone, or no class at all).
    assert!(short(run_bill_holds(&row(2, fees), &want, 2, &billing)));
    assert!(short(run_bill_holds(&row(2, ""), &want, 2, &billing)));
    // Part of the bill: still short, never Holds.
    let part = r#""input":{"count":18,"cost":0},"output":{"count":8,"cost":0}"#;
    assert!(short(run_bill_holds(&row(2, part), &want, 2, &billing)));
    // Exactly one bill, every unit filed (a whole count may arrive as `8.0`): Holds.
    assert_eq!(
        run_bill_holds(&row(2, &format!("{once},{fees}")), &want, 2, &billing),
        RunBill::Holds
    );
    // One bill, but the read's unit is not filed yet: Short.
    assert!(short(run_bill_holds(
        &row(1, &format!("{once},{fees}")),
        &want,
        2,
        &billing
    )));
    // Two bills (the read billed the run again): Over, naming the first class over (in class order).
    let twice = r#""input":{"count":36,"cost":0},"cache_read":{"count":4,"cost":0},"output":{"count":16,"cost":0}"#;
    assert!(over(
        run_bill_holds(&row(2, &format!("{twice},{fees}")), &want, 2, &billing),
        &["cache_read", "4", "more than once"]
    ));
    // A class nothing stated: Over.
    assert!(over(
        run_bill_holds(
            &row(
                2,
                &format!(r#"{once},"cache_write":{{"count":5,"cost":0}},{fees}"#)
            ),
            &want,
            2,
            &billing
        ),
        &["cache_write", "5"]
    ));
    // A count that is not whole: Over.
    assert!(over(
        run_bill_holds(
            &row(
                2,
                r#""input":{"count":18.5,"cost":0},"cache_read":{"count":2,"cost":0},"output":{"count":8,"cost":0}"#
            ),
            &want,
            2,
            &billing
        ),
        &["input", "not a whole count"]
    ));
}

/// A stream row's failing far end is charged to its member as one failure, and the models plane
/// benches a member on a failure below its trip threshold (docs/circuit-breaker.md: "on the models
/// plane ... the sub-threshold cooldown is unchanged"). On a lane of one member, every later call
/// to that member on the same node is refused before egress (503 `R_NO_ROUTE`) until the bench
/// ends: the far end is never dialled. So the table's schedule makes no run on a node after a
/// failing run there to the same far end, and every run of every row is still made, once.
#[test]
fn e2e_xdialect_selftest_a_failing_run_does_not_bench_a_later_cell() {
    let stream = |caller: &str, upstream: &str| Cell {
        upstream: upstream.to_owned(),
        mode: Mode::Stream,
        ..selftest_cell(caller)
    };
    let mut refused = stream("delta", "beta");
    refused.expect = Expect::Refused(spec::Refusal {
        status: 400,
        kind: "invalid_request_error".to_owned(),
        words: "refused".to_owned(),
        audit: None,
    });
    let cells = vec![
        stream("alpha", "beta"),
        selftest_cell("gamma"),
        stream("gamma", "beta"),
        stream("alpha", "delta"),
        refused,
        stream("delta", "beta"),
        stream("gamma", "delta"),
    ];
    let stream_runs: Vec<Run> = Cut::ALL
        .iter()
        .map(|cut| Run::Stream(*cut))
        .chain([Run::Failing])
        .collect();
    let plan = xdialect::schedule(&cells);
    for (at, cell) in cells.iter().enumerate() {
        let made: Vec<Run> = plan
            .iter()
            .filter(|pass| pass.cell == at)
            .flat_map(|pass| pass.runs.iter().copied())
            .collect();
        let wanted = match (&cell.expect, cell.mode) {
            (Expect::Refused(_), _) => vec![Run::Refused],
            (_, Mode::Whole) => vec![Run::Whole],
            (_, Mode::Stream) => stream_runs.clone(),
        };
        assert_eq!(made, wanted, "cell {at} ({}) runs", cell.label());
    }
    // (round, far end) -> the cell whose failing run benched that far end's member on that node.
    let mut benched: BTreeMap<(usize, String), usize> = BTreeMap::new();
    for pass in &plan {
        let cell = &cells[pass.cell];
        for run in &pass.runs {
            if *run == Run::Refused {
                // Refused by the plane before any egress: a bench is not what it reads.
                continue;
            }
            if let Some(earlier) = benched.get(&(pass.round, cell.upstream.clone())) {
                panic!(
                    "cell {} ({}) run {run:?} on round {}'s node follows cell {earlier}'s failing \
                     run to the same far end there: its member is benched, the far end is never \
                     dialled",
                    pass.cell,
                    cell.label(),
                    pass.round
                );
            }
            if *run == Run::Failing {
                benched.insert((pass.round, cell.upstream.clone()), pass.cell);
            }
        }
    }
}

/// A whole row whose far end answers a transient status (loop 40576 part_06: a scripted 429/503
/// benches the member, retry-after about 30 s, and 62 later cells read "the far end was never
/// dialled") is one failure of its member, as a stream row's failing run is: its run is made on a
/// round of its own for its far end, sharing the count with the failing runs, so no run to that far
/// end on that node follows it, and every row still runs exactly once.
#[test]
fn e2e_xdialect_selftest_a_transient_far_status_does_not_bench_a_later_cell() {
    let stream = |caller: &str, upstream: &str| Cell {
        upstream: upstream.to_owned(),
        mode: Mode::Stream,
        ..selftest_cell(caller)
    };
    let whole = |caller: &str, case: &str| Cell {
        case: case.to_owned(),
        ..selftest_cell(caller)
    };
    let cells = vec![
        whole("alpha", "far_429"),
        whole("gamma", "planted"),
        stream("alpha", "beta"),
        whole("delta", "far_503"),
        whole("alpha", "planted"),
        whole("gamma", "far_429"),
    ];
    let benches = |cell: &Cell| cell.case.starts_with("far_");
    let plan = xdialect::schedule_with(&cells, benches);
    for (at, cell) in cells.iter().enumerate() {
        let made: Vec<Run> = plan
            .iter()
            .filter(|pass| pass.cell == at)
            .flat_map(|pass| pass.runs.iter().copied())
            .collect();
        let wanted = match cell.mode {
            Mode::Whole => vec![Run::Whole],
            Mode::Stream => Cut::ALL
                .iter()
                .map(|cut| Run::Stream(*cut))
                .chain([Run::Failing])
                .collect(),
        };
        assert_eq!(made, wanted, "cell {at} ({}) runs, once", cell.label());
        if benches(cell) {
            assert!(
                plan.iter()
                    .filter(|pass| pass.cell == at)
                    .all(|pass| pass.round > 0),
                "cell {at} ({}): a transient far status is not answered on the table's own node",
                cell.label()
            );
        }
    }
    // (round, far end) -> the cell whose run benched that far end's member on that node.
    let mut benched: BTreeMap<(usize, String), usize> = BTreeMap::new();
    for pass in &plan {
        let cell = &cells[pass.cell];
        for run in &pass.runs {
            if let Some(earlier) = benched.get(&(pass.round, cell.upstream.clone())) {
                panic!(
                    "cell {} ({}) run {run:?} on round {}'s node follows cell {earlier}'s benching \
                     run to the same far end there",
                    pass.cell,
                    cell.label(),
                    pass.round
                );
            }
            if *run == Run::Failing || (*run == Run::Whole && benches(cell)) {
                benched.insert((pass.round, cell.upstream.clone()), pass.cell);
            }
        }
    }
    // With nothing benching, the plan is the stream-only schedule's.
    assert_eq!(
        xdialect::schedule_with(&cells, |_| false),
        xdialect::schedule(&cells)
    );

    // The connector's transient reading, and the 503 of an exhausted walk states Retry-After.
    for status in [300, 302, 399, 408, 429, 500, 503, 599] {
        assert!(xdialect::transient_status(status), "{status} is transient");
    }
    for status in [200, 201, 400, 401, 404, 409, 422, 600] {
        assert!(
            !xdialect::transient_status(status),
            "{status} is not transient"
        );
    }
    let exhausted = |retry_after: Option<&str>| Answered {
        status: 503,
        headers: retry_after
            .map(|wait| vec![("retry-after".to_owned(), wait.to_owned())])
            .unwrap_or_default(),
        complete: true,
        ..Answered::default()
    };
    let cell = whole("alpha", "far_429");
    assert!(xdialect::retry_after_holds(429, &exhausted(Some("30"))).is_empty());
    reported(
        &cell,
        &xdialect::retry_after_holds(429, &exhausted(None)),
        3,
        &["Retry-After is None"],
    );
    reported(
        &cell,
        &xdialect::retry_after_holds(503, &exhausted(Some("soon"))),
        3,
        &["not delta-seconds"],
    );
    // Not a transient far status, or not a 503: nothing is asked of Retry-After.
    assert!(xdialect::retry_after_holds(400, &exhausted(None)).is_empty());
    let relayed = Answered {
        status: 429,
        ..exhausted(None)
    };
    assert!(xdialect::retry_after_holds(429, &relayed).is_empty());
}
