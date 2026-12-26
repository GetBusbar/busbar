// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Regression tests for GitHub #1873: preserve upstream `x-request-id` on data-plane responses,
//! sanitize repeated `Connection` hop-by-hop nominations, keep admin/operator `x-request-id`
//! authoritative, and reserve fallback `x-request-id` room without extra head reallocation.

use super::*;
use std::cell::{Cell, RefCell};

#[derive(Default)]
struct CaptureOut {
    heads: RefCell<Vec<Vec<u8>>>,
    trailers: RefCell<Vec<Vec<u8>>>,
}

impl crate::pipeline::SyncRespond for CaptureOut {
    fn emit(&self, pieces: u32, _arg: u32, parts: &[&[u8]]) -> Result<(), String> {
        if let Some(head) = parts.first().filter(|_| pieces & t::E_HEAD != 0) {
            self.heads.borrow_mut().push(head.to_vec());
        } else if let Some(tr) = parts
            .first()
            .filter(|_| pieces & t::E_TRAILERS != 0 && pieces & t::E_BODY == 0)
        {
            self.trailers.borrow_mut().push(tr.to_vec());
        }
        Ok(())
    }
    fn cut(&self) {}
    fn waited(&self, _upstream: Duration) {}
    fn upgrade(&self) -> bool {
        false
    }
    fn has_pending(&self) -> bool {
        false
    }
    fn close(&self, _reason: u32) {}
}

fn head(pairs: &[(&str, &str)]) -> Reply {
    let mut head = Reply::new();
    head.put_pod(g::H_STATUS, &U32Rec { value: 200, _r: 0 })
        .expect("fits");
    for (name, value) in pairs {
        head.put_pair(g::PAIR, name, value.as_bytes())
            .expect("fits");
    }
    head
}

fn head_vals<'a>(head: &'a [u8], want: &str) -> Vec<&'a [u8]> {
    Records::new(head)
        .flatten()
        .filter_map(|rec| rec.pair().ok())
        .filter(|(name, _)| name.eq_ignore_ascii_case(want))
        .map(|(_, value)| value)
        .collect()
}

#[test]
fn issue_1873_same_protocol_headers_query_and_upstream_x_request_id_repro() {
    // 1. Same-protocol Anthropic headers are neither withheld nor replaced by core.
    assert!(!is_withheld("anthropic-version", &[]));
    assert!(!is_withheld("anthropic-beta", &[]));
    let member = Member {
        scheme: "https".into(),
        authority: "api.anthropic.com".into(),
        ..Member::default()
    };
    let ex = UpEx {
        method: Some("POST".into()),
        path: Some("/v1/messages".into()),
        headers: vec![
            ("anthropic-version".into(), b"2024-10-22".to_vec().into()),
            (
                "anthropic-beta".into(),
                b"prompt-caching-2024-07-31,extended-thinking-2025-01-24"
                    .to_vec()
                    .into(),
            ),
        ],
        ..UpEx::default()
    };
    let none: [(&str, &[u8]); 0] = [];
    let req = head_of(|| none.iter().copied(), &[], &member, &ex, &[], &[]).expect("fits");
    let ver = head_vals(req.as_bytes(), "anthropic-version");
    assert_eq!(ver, [b"2024-10-22".as_slice()]);
    let beta = head_vals(req.as_bytes(), "anthropic-beta");
    assert_eq!(
        beta,
        [b"prompt-caching-2024-07-31,extended-thinking-2025-01-24".as_slice()]
    );

    // 2. Query strings (e.g. Azure ?api-version=...) survive prefix joining in H_PATH.
    let azure = Member {
        scheme: "https".into(),
        authority: "example.openai.azure.com".into(),
        prefix: "/openai/deployments/gpt-4o".into(),
        ..Member::default()
    };
    let azure_ex = UpEx {
        method: Some("POST".into()),
        path: Some("/chat/completions?api-version=2024-10-21".into()),
        ..UpEx::default()
    };
    let azure_req =
        head_of(|| none.iter().copied(), &[], &azure, &azure_ex, &[], &[]).expect("fits");
    let path = Records::new(azure_req.as_bytes())
        .flatten()
        .find(|rec| rec.tag == g::H_PATH)
        .and_then(|rec| rec.text().ok());
    assert_eq!(
        path,
        Some("/openai/deployments/gpt-4o/chat/completions?api-version=2024-10-21")
    );

    // 3. Same-protocol OpenAI upstream response carrying x-request-id and vendor headers:
    //    upstream_head -> ToClient preserves upstream x-request-id instead of r_<hex>,
    //    while keeping unit.request_id intact for internal logs/traces/audit records.
    let far = head(&[
        ("content-type", "application/json"),
        ("x-request-id", "req_openai_1873"),
        ("openai-version", "2020-10-01"),
        ("openai-processing-ms", "42"),
        ("connection", "keep-alive"),
    ]);
    let relayed = upstream_head(Records::new(far.as_bytes()));
    let sink = CaptureOut::default();
    let state = Cell::new(crate::pipeline::AsyncState::Idle);
    let mut client = ToClient::new(crate::pipeline::DynOut::new(&sink, &state));
    client.unit.request_id = 0x1873;
    client.take(PlaneOut::Respond { status: 200 });
    for rec in Records::new(relayed.as_bytes()).flatten() {
        if let Ok((name, value)) = rec.pair() {
            client.take(PlaneOut::Header(name, value));
        }
    }
    client.take(PlaneOut::Body(br#"{"id":"chatcmpl-1873"}"#));
    client.take(PlaneOut::End);
    client.emit_pending_end().expect("emit openai response");
    assert_eq!(client.unit.request_id, 0x1873);
    drop(client);
    let heads = sink.heads.borrow();
    assert_eq!(heads.len(), 1);
    let rids = head_vals(&heads[0], "x-request-id");
    assert_eq!(rids, [b"req_openai_1873".as_slice()]);
    let oai_ver = head_vals(&heads[0], "openai-version");
    assert_eq!(oai_ver, [b"2020-10-01".as_slice()]);
    let oai_ms = head_vals(&heads[0], "openai-processing-ms");
    assert_eq!(oai_ms, [b"42".as_slice()]);
}

#[test]
fn upstream_x_request_id_is_preserved_and_falls_back_to_unit_id_when_absent() {
    // 1. Streaming flush_pending: mixed-case X-Request-Id is preserved without duplicate.
    let sink = CaptureOut::default();
    let state = Cell::new(crate::pipeline::AsyncState::Idle);
    let mut client = ToClient::new(crate::pipeline::DynOut::new(&sink, &state));
    client.unit.request_id = 0x43;
    client.take(PlaneOut::Respond { status: 200 });
    client.take(PlaneOut::Header("X-Request-Id", b"req_mixed_case"));
    client.flush_pending().expect("flush streaming head");
    drop(client);
    assert_eq!(sink.heads.borrow().len(), 1);
    assert_eq!(
        head_vals(&sink.heads.borrow()[0], "x-request-id"),
        [b"req_mixed_case".as_slice()]
    );

    // 2. Output-gated path: plane x-request-id is preserved on emit_gated.
    let sink = CaptureOut::default();
    let state = Cell::new(crate::pipeline::AsyncState::Idle);
    let mut client = ToClient::new(crate::pipeline::DynOut::new(&sink, &state));
    client.unit.request_id = 0x44;
    client.cold_mut().output_gate_buf = Some(SecureVec::new());
    client.take(PlaneOut::Respond { status: 200 });
    client.take(PlaneOut::Header("x-request-id", b"req_gated"));
    client.emit_gated(b"chunk", false).expect("emit gated head");
    drop(client);
    assert_eq!(sink.heads.borrow().len(), 1);
    assert_eq!(
        head_vals(&sink.heads.borrow()[0], "x-request-id"),
        [b"req_gated".as_slice()]
    );

    // 3. Fallback when plane omits x-request-id: core stamps r_<hex> when request_id != 0.
    let sink = CaptureOut::default();
    let state = Cell::new(crate::pipeline::AsyncState::Idle);
    let mut client = ToClient::new(crate::pipeline::DynOut::new(&sink, &state));
    client.unit.request_id = 0x42;
    client.take(PlaneOut::Respond { status: 200 });
    client.take(PlaneOut::Header("content-type", b"application/json"));
    client.take(PlaneOut::Body(b"{}"));
    client.take(PlaneOut::End);
    client.emit_pending_end().expect("emit fallback");
    drop(client);
    assert_eq!(sink.heads.borrow().len(), 1);
    assert_eq!(
        head_vals(&sink.heads.borrow()[0], "x-request-id"),
        [b"r_0000000000000042".as_slice()]
    );

    // 4. No x-request-id stamped when unit.request_id == 0 and plane omits it.
    let sink = CaptureOut::default();
    let state = Cell::new(crate::pipeline::AsyncState::Idle);
    let mut client = ToClient::new(crate::pipeline::DynOut::new(&sink, &state));
    client.take(PlaneOut::Respond { status: 200 });
    client.take(PlaneOut::End);
    client.emit_pending_end().expect("emit zero id");
    drop(client);
    assert_eq!(sink.heads.borrow().len(), 1);
    assert!(head_vals(&sink.heads.borrow()[0], "x-request-id").is_empty());

    // 5. Core-stamped fields still override plane headers while keeping plane x-request-id.
    let sink = CaptureOut::default();
    let state = Cell::new(crate::pipeline::AsyncState::Idle);
    let mut client = ToClient::new(crate::pipeline::DynOut::new(&sink, &state));
    client.unit.request_id = 0x45;
    client.cold_mut().stamp = Some(("retry-after", Cow::Borrowed(b"7")));
    client.take(PlaneOut::Respond { status: 429 });
    client.take(PlaneOut::Header("retry-after", b"99"));
    client.take(PlaneOut::Header("x-request-id", b"req_429"));
    client.take(PlaneOut::End);
    client.emit_pending_end().expect("emit stamped");
    drop(client);
    assert_eq!(sink.heads.borrow().len(), 1);
    assert_eq!(
        head_vals(&sink.heads.borrow()[0], "retry-after"),
        [b"7".as_slice()]
    );
    assert_eq!(
        head_vals(&sink.heads.borrow()[0], "x-request-id"),
        [b"req_429".as_slice()]
    );

    // 6. Repeated upstream x-request-id values are preserved in order with no extra r_<hex>.
    let sink = CaptureOut::default();
    let state = Cell::new(crate::pipeline::AsyncState::Idle);
    let mut client = ToClient::new(crate::pipeline::DynOut::new(&sink, &state));
    client.unit.request_id = 0x46;
    client.take(PlaneOut::Respond { status: 200 });
    client.take(PlaneOut::Header("x-request-id", b"req_first"));
    client.take(PlaneOut::Header("X-Request-Id", b"req_second"));
    client.take(PlaneOut::End);
    client.emit_pending_end().expect("emit repeated");
    drop(client);
    assert_eq!(sink.heads.borrow().len(), 1);
    assert_eq!(
        head_vals(&sink.heads.borrow()[0], "x-request-id"),
        [b"req_first".as_slice(), b"req_second".as_slice()]
    );

    // 7. Trailer x-request-id stays isolated to trailers; omitted head gets fallback r_<hex>.
    let sink = CaptureOut::default();
    let state = Cell::new(crate::pipeline::AsyncState::Idle);
    let mut client = ToClient::new(crate::pipeline::DynOut::new(&sink, &state));
    client.unit.request_id = 0x47;
    client.take(PlaneOut::Respond { status: 200 });
    client.take(PlaneOut::Header("content-type", b"application/json"));
    client.take(PlaneOut::Trailers);
    client.take(PlaneOut::Header("x-request-id", b"trailer_rid"));
    client.take(PlaneOut::End);
    client.emit_pending_end().expect("emit trailers");
    drop(client);
    assert_eq!(sink.heads.borrow().len(), 1);
    assert_eq!(
        head_vals(&sink.heads.borrow()[0], "x-request-id"),
        [b"r_0000000000000047".as_slice()]
    );
    assert_eq!(sink.trailers.borrow().len(), 1);
    assert_eq!(
        head_vals(&sink.trailers.borrow()[0], "x-request-id"),
        [b"trailer_rid".as_slice()]
    );
}

#[test]
fn repeated_connection_headers_strip_nominated_x_request_id_and_fall_back() {
    let far = head(&[
        ("content-type", "application/json"),
        ("Connection", "X-Request-Id, x-first-hop"),
        ("Connection", "keep-alive, x-second-hop"),
        ("x-request-id", "hop-nominated"),
        ("x-first-hop", "drop-1"),
        ("x-second-hop", "drop-2"),
        ("x-keep", "ok"),
    ]);
    let relayed = upstream_head(Records::new(far.as_bytes()));
    assert!(head_vals(relayed.as_bytes(), "x-request-id").is_empty());
    assert!(head_vals(relayed.as_bytes(), "x-first-hop").is_empty());
    assert!(head_vals(relayed.as_bytes(), "x-second-hop").is_empty());
    assert_eq!(head_vals(relayed.as_bytes(), "x-keep"), [b"ok".as_slice()]);

    // Because the nominated x-request-id was stripped, ToClient falls back to r_<hex>.
    let sink = CaptureOut::default();
    let state = Cell::new(crate::pipeline::AsyncState::Idle);
    let mut client = ToClient::new(crate::pipeline::DynOut::new(&sink, &state));
    client.unit.request_id = 0x48;
    client.take(PlaneOut::Respond { status: 200 });
    for rec in Records::new(relayed.as_bytes()).flatten() {
        if let Ok((name, value)) = rec.pair() {
            client.take(PlaneOut::Header(name, value));
        }
    }
    client.take(PlaneOut::End);
    client.emit_pending_end().expect("emit sanitized");
    drop(client);
    assert_eq!(sink.heads.borrow().len(), 1);
    assert_eq!(
        head_vals(&sink.heads.borrow()[0], "x-request-id"),
        [b"r_0000000000000048".as_slice()]
    );
}

#[test]
fn admin_verb_operator_exchange_keeps_engine_minted_x_request_id() {
    let sink = CaptureOut::default();
    let state = Cell::new(crate::pipeline::AsyncState::Idle);
    let mut client = ToClient::new(crate::pipeline::DynOut::new(&sink, &state));
    client.operator = true;
    client.unit.request_id = 0x99;
    client.take(PlaneOut::Respond { status: 200 });
    client.take(PlaneOut::Header("x-request-id", b"plane_spoofed_id"));
    client.take(PlaneOut::Header("X-Request-Id", b"plane_spoofed_id_2"));
    client.take(PlaneOut::Header("content-type", b"application/json"));
    client.take(PlaneOut::End);
    client.emit_pending_end().expect("emit operator verb");
    drop(client);
    assert_eq!(sink.heads.borrow().len(), 1);
    assert_eq!(
        head_vals(&sink.heads.borrow()[0], "x-request-id"),
        [b"r_0000000000000099".as_slice()]
    );
}

#[test]
fn deferred_fallback_x_request_id_does_not_trigger_extra_head_regrow() {
    let sink = CaptureOut::default();
    let state = Cell::new(crate::pipeline::AsyncState::Idle);
    let mut client = ToClient::new(crate::pipeline::DynOut::new(&sink, &state));
    client.unit.request_id = 0x55;
    client.take(PlaneOut::Respond { status: 200 });
    let large = vec![b'a'; 1100];
    client.take(PlaneOut::Header("x-test", &large));
    let (cap_before, ptr_before) = {
        let head = client.head.as_ref().expect("head");
        (head.buf.len(), head.as_bytes().as_ptr())
    };
    assert!(cap_before >= 1192);
    let head = client.take_head().expect("take head").expect("head");
    assert_eq!(head.buf.len(), cap_before);
    assert_eq!(head.as_bytes().as_ptr(), ptr_before);
    assert_eq!(head.as_bytes().len(), 1192);
    assert_eq!(
        head_vals(head.as_bytes(), "x-request-id"),
        [b"r_0000000000000055".as_slice()]
    );
}

/// A field core replaces, drops or reads is told by its name, whether its known id came along, was left out or was
/// never stated.
#[test]
fn a_client_field_is_the_same_with_and_without_its_known_id() {
    use busbar_plugin_sdk::slab::known_header as kh;
    const FIELDS: [(&str, &str); 7] = [
        ("Content-Type", "text/plain"),
        ("X-Request-Id", "plane"),
        ("x-request-ids", "near miss"),
        ("Retry-After", "9"),
        ("STRICT-TRANSPORT-SECURITY", "max-age=1"),
        ("x-content-type-options", "nosniff"),
        ("x-other", "1"),
    ];
    type Form = fn(&'static str, &'static str) -> PlaneOut<'static>;
    let forms: [Form; 3] = [
        |name, value| PlaneOut::Header(name, value.as_bytes()),
        |name, value| PlaneOut::KnownHeader(kh::NONE, name, value.as_bytes()),
        |name, value| PlaneOut::KnownHeader(kh::from_str(name), name, value.as_bytes()),
    ];
    type Setup = fn(&mut ToClient<'_>);
    let cases: [(&str, Setup, Setup, &[&str]); 4] = [
        ("a caller's", |_| {}, |_| {}, &["plane", "9"]),
        (
            "an operator's",
            |client| client.operator = true,
            |_| {},
            &["r_0000000000000051", "9"],
        ),
        (
            "a stamped",
            |client| client.cold_mut().stamp = Some(("retry-after", Cow::Borrowed(b"7"))),
            |_| {},
            &["plane", "7"],
        ),
        (
            "a suppressed",
            |_| {},
            |client| client.suppress_retry_after = true,
            &["plane"],
        ),
    ];
    for (what, before, after, want) in cases {
        let written = forms.map(|form| {
            let sink = CaptureOut::default();
            let state = Cell::new(crate::pipeline::AsyncState::Idle);
            let mut client = ToClient::new(crate::pipeline::DynOut::new(&sink, &state));
            client.unit.request_id = 0x51;
            before(&mut client);
            client.take(PlaneOut::Respond { status: 200 });
            after(&mut client);
            for (name, value) in FIELDS {
                client.take(form(name, value));
            }
            assert!(client.saw_hsts && client.saw_nosniff, "{what} answer");
            client.take(PlaneOut::Trailers);
            for (name, value) in FIELDS {
                client.take(form(name, value));
            }
            client.take(PlaneOut::End);
            client.emit_pending_end().expect("emit");
            assert_eq!(client.error, None);
            drop(client);
            (sink.heads.into_inner(), sink.trailers.into_inner())
        });
        let [stated, unnamed, known] = &written;
        assert!(stated == unnamed && stated == known, "{what} answer");
        let (heads, trailers) = stated;
        let of = |name: &str| head_vals(&heads[0], name);
        let core: Vec<&[u8]> = [of("x-request-id"), of("retry-after")].concat();
        let want: Vec<&[u8]> = want.iter().map(|value| value.as_bytes()).collect();
        assert_eq!(core, want, "{what} answer");
        assert_eq!(of("x-request-ids"), [b"near miss".as_slice()]);
        // A trailer is no head field: nothing of it is replaced or dropped.
        for (name, value) in FIELDS {
            assert_eq!(head_vals(&trailers[0], name), [value.as_bytes()]);
        }
    }
}
