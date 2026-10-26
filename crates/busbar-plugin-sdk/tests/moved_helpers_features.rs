// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The shared plugin-side helpers that moved here from busbar-contract behind a feature: `billing` and
//! `spans`/`jsonrpc` (JSON), `media` (`codec`), `net` and `protocol`, reached by their sdk path.

use busbar_plugin_sdk::billing::{Billing, TokenUsage, Usage};
use busbar_plugin_sdk::count::Count;
use busbar_plugin_sdk::json::json;

#[test]
fn the_billable_shapes_are_the_sdks() {
    let usage = TokenUsage {
        input: 3,
        output: 4,
        ..TokenUsage::default()
    };
    assert_eq!(Billing::Tokens(usage.clone()), Billing::Tokens(usage));
    assert!(Usage::default().usage_units.is_empty());
    let seconds = Count::parse("12.1").unwrap();
    assert_eq!(
        busbar_plugin_sdk::billing::duration_seconds_to_wire(seconds),
        12.1
    );
    assert_eq!(
        busbar_plugin_sdk::billing::read_count_u64(&json!(27.0)),
        Some(27)
    );
}

#[test]
fn the_span_grammar_scans_an_object() {
    let body = br#"{"a":1,"b":[2]}"#;
    let object = busbar_plugin_sdk::spans::members(body, 0).unwrap();
    assert!(object.last("b").is_some());
    let edited =
        busbar_plugin_sdk::spans::apply_top(body, &[busbar_plugin_sdk::spans::Edit::Remove("a")]);
    assert_eq!(edited.as_deref(), Some(&br#"{"b":[2]}"#[..]));
}

#[test]
fn the_jsonrpc_envelope_writer_is_the_sdks() {
    assert_eq!(
        busbar_plugin_sdk::jsonrpc::result_bytes(b"1", b"true"),
        br#"{"id":1,"jsonrpc":"2.0","result":true}"#.to_vec()
    );
    assert!(!busbar_plugin_sdk::jsonrpc::origin_admitted(
        "http://localhost",
        &[]
    ));
}

#[test]
fn the_media_base64_is_lenient_on_padding() {
    assert_eq!(busbar_plugin_sdk::media::base64_encode(b"foo"), "Zm9v");
    assert_eq!(
        busbar_plugin_sdk::media::base64_decode("Zg").as_deref(),
        Some(&b"f"[..])
    );
}

#[test]
fn the_url_reader_is_the_sdks() {
    let parts = busbar_plugin_sdk::net::parse_url("https://Example.com:8443/x").unwrap();
    assert_eq!(
        (parts.host.as_str(), parts.port),
        ("Example.com", Some(8443))
    );
    assert!(busbar_plugin_sdk::net::ip_is_internal(
        &"10.0.0.1".parse().unwrap()
    ));
}

#[test]
fn the_event_stream_lines_are_the_sdks() {
    assert_eq!(
        busbar_plugin_sdk::protocol::sse_lines("a\r\nb\nc"),
        ["a", "b", "c"]
    );
    assert_eq!(
        busbar_plugin_sdk::protocol::APPLICATION_JSON,
        "application/json"
    );
}
