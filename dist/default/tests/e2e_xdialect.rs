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
    self, answer_valid, bill_holds, billing_identity, bind_call_id, caller_request_valid,
    cell_line, crc32, door_entries, ends_failed, ends_whole, semantics, stream_holds, tool_call_id,
    AnswerExpect, Answered, Cut, Entries, Exchange, Fault, Framing, Messages, PlaneBilling, Rule,
    Run, StreamEvent, StreamExpect,
};

#[cfg(linked_section_pools)]
#[test]
fn e2e_xdialect_llm() {
    xdialect::run("llm");
}

#[cfg(linked_section_decisions)]
#[test]
fn e2e_xdialect_decisions() {
    xdialect::run("decisions");
}

#[cfg(linked_section_streams)]
#[test]
fn e2e_xdialect_streaming() {
    xdialect::run("streams");
}

#[cfg(linked_section_agents)]
#[test]
fn e2e_xdialect_a2a() {
    xdialect::run("a2a");
}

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
    }
}

/// The self-test's shapes, read through the same loader (and digest check) a plane's table is.
fn shapes() -> Shapes {
    let dir = std::env::temp_dir().join(format!("busbar-xdialect-selftest-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("the self-test's directory");
    std::fs::write(dir.join("selftest.json"), SHAPES_DOC).expect("write the self-test's document");
    let digest = busbar_contract::sha256_hex(SHAPES_DOC.as_bytes());
    let mut rows = String::from("dialect\top\tkind\tdocument\tsha256\treader\tpointer\n");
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
    //     cross-pair comparison; a measured class declared in another family is judged exactly.
    let billing = PlaneBilling::of(&tree(
        r#"{"fee_units":["per_session"],"billable_classes":[
            {"class":"input","family":"count"},{"class":"per_session","family":"count"},
            {"class":"session_ms","family":"duration"}]}"#,
    ))
    .expect("declared facts read");
    assert!(billing.fee_units.contains("per_session") && billing.measured.contains("session_ms"));
    let counted = PlaneBilling::of(&tree(
        r#"{"fee_units":[],"billable_classes":[{"class":"session_ms","family":"count"}]}"#,
    ))
    .expect("declared facts read");
    assert!(
        counted.measured.is_empty(),
        "a count-family class is judged exactly"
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
    reported(
        &cell,
        &bill_holds(
            &cell,
            &fee_case,
            &[session(r#""input":"2""#, 1)],
            &billing,
            AMPLE,
        ),
        6,
        &["session_ms", "above 0"],
    );
    reported(
        &cell,
        &bill_holds(
            &cell,
            &fee_case,
            &[session(r#""input":"2","session_ms":"0""#, 1)],
            &billing,
            AMPLE,
        ),
        6,
        &["session_ms", "above 0"],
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

/// A complete HTTP message releases the caller's socket even if its peer keeps it open.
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
        let peer = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("accept the caller");
            conn.set_read_timeout(Some(e2e_support::WAIT / 2))
                .expect("bound the peer's wait for caller release");
            let mut request = Vec::new();
            let mut byte = [0];
            while !request.ends_with(b"\r\n\r\n") {
                conn.read_exact(&mut byte).expect("read the caller's head");
                request.push(byte[0]);
            }
            conn.write_all(response.as_bytes())
                .expect("send the complete answer");
            // Keep the peer open. Completion must make the caller release its own socket.
            matches!(conn.read(&mut byte), Ok(0))
        });
        let answer =
            xdialect::http_call(port, "GET", "/", &[], &[]).expect("read the framed answer");
        assert!(
            peer.join().expect("the HTTP peer"),
            "caller waited for peer EOF"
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
