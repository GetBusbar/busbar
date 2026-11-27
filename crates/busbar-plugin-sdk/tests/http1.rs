// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! S6: `http1`, the HTTP/1.1 head pieces plugins hand-roll outside busbar-transport-http, once in the SDK.
//! The goldens are the plugins' own tests at origin/dev: busbar-transport-ws 974c638 (`read_answer`,
//! `content_length`, `chunked`, `Dechunk`, the 101 it writes), busbar-auth-github 320eb49 (`read_link`) and
//! busbar-hook-webrequest 659f6be (`error_status`'s reason table, itself the `http` crate's).
#![cfg(feature = "http1")]


use std::collections::VecDeque;

use busbar_plugin_sdk::http1::{
    self, BadFraming, CHUNK_LINE_MAX, Dechunk, RESPONSE_HEAD_MAX, chunked, content_length,
    link_with_rel, read_response_head, reason_phrase,
};

/// busbar-transport-ws `an_answer_is_read_once_its_head_is_whole`.
#[test]
fn a_response_head_is_read_once_it_is_whole() {
    let wire = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n\x81\x00";
    assert!(read_response_head(&wire[..30], 0).unwrap().is_none());
    let head = read_response_head(wire, 27).unwrap().expect("whole");
    assert_eq!(head.status, 101);
    assert_eq!(&wire[head.head_len..], b"\x81\x00");
    assert_eq!(
        head.all("sec-websocket-accept").collect::<Vec<_>>(),
        [&b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo="[..]]
    );
    assert_eq!(head.first("upgrade"), Some(&b"websocket"[..]));
    assert!(http1::lists_token(
        head.first("connection").unwrap(),
        "upgrade"
    ));
}

/// busbar-transport-ws `a_malformed_answer_head_is_an_error_not_a_wait` and the limit tests, with its
/// error texts (they reach a published failure).
#[test]
fn a_malformed_response_head_is_an_error_not_a_wait() {
    assert_eq!(
        read_response_head(b"SMTP/1.1 220 hi\r\n\r\n", 0).unwrap_err(),
        "the answer is not HTTP/1.x"
    );
    assert_eq!(
        read_response_head(b"HTTP/1.1 20 x\r\n\r\n", 0).unwrap_err(),
        "the status code is not three digits"
    );
    assert_eq!(
        read_response_head(b"HTTP/1.1 200 x\r\nno colon\r\n\r\n", 0).unwrap_err(),
        "a header line has no colon"
    );
    assert_eq!(
        read_response_head(b"HTTP/1.1 200 x\r\nbad name: v\r\n\r\n", 0).unwrap_err(),
        "a header name is not a token"
    );
    assert_eq!(
        read_response_head(b"HTTP/1.1 200 x\r\nx: a\x01b\r\n\r\n", 0).unwrap_err(),
        "a header value carries a control byte"
    );
    assert_eq!(
        read_response_head(&vec![b'a'; RESPONSE_HEAD_MAX + 1], 0).unwrap_err(),
        "the answer's head is over 64 KiB"
    );
    let mut wire = b"HTTP/1.1 403 x\r\nx-pad: ".to_vec();
    wire.resize(RESPONSE_HEAD_MAX + 1, b'a');
    wire.extend_from_slice(b"\r\n\r\n");
    assert!(read_response_head(&wire, 0).is_err());
    let mut wire = b"HTTP/1.1 403 x\r\nx-pad: ".to_vec();
    wire.resize(RESPONSE_HEAD_MAX - 4, b'a');
    wire.extend_from_slice(b"\r\n\r\n");
    let head = read_response_head(&wire, 0).unwrap().expect("whole");
    assert_eq!(head.head_len, RESPONSE_HEAD_MAX);
}

/// busbar-transport-ws `an_answers_body_framing_is_its_declared_length_or_one_chunked_coding`.
#[test]
fn a_body_is_framed_by_its_declared_length_or_one_chunked_coding() {
    let head = |wire: &[u8]| read_response_head(wire, 0).unwrap().unwrap();
    let a = head(b"HTTP/1.1 403 x\r\ncontent-length: 5, 5\r\n\r\n");
    assert_eq!(content_length(&a), Ok(Some(5)));
    let a = head(b"HTTP/1.1 403 x\r\ncontent-length: 5\r\ncontent-length: 6\r\n\r\n");
    assert_eq!(content_length(&a), Err(BadFraming));
    let a = head(b"HTTP/1.1 403 x\r\ncontent-length: +5\r\n\r\n");
    assert_eq!(content_length(&a), Err(BadFraming));
    let a = head(b"HTTP/1.1 204 x\r\n\r\n");
    assert_eq!(content_length(&a), Ok(None));
    assert_eq!(chunked(&a), Ok(false));
    let a = head(b"HTTP/1.1 403 x\r\ntransfer-encoding: chunked\r\n\r\n");
    assert_eq!(chunked(&a), Ok(true));
    let a = head(b"HTTP/1.1 403 x\r\ntransfer-encoding: gzip, chunked\r\n\r\n");
    assert_eq!(chunked(&a), Err(BadFraming));
}

/// busbar-transport-ws `a_chunked_body_is_decoded_across_feeds` and its malformed cases.
#[test]
fn a_chunked_body_is_decoded_across_feeds() {
    let mut decoder = Dechunk::default();
    let mut inbound: VecDeque<u8> = b"5\r\nhel".iter().copied().collect();
    let mut body = Vec::new();
    assert_eq!(decoder.feed(&mut inbound, &mut body), None);
    inbound.extend(b"lo\r\n0\r\nx: y\r\n\r\n");
    assert_eq!(decoder.feed(&mut inbound, &mut body), Some(true));
    assert_eq!(body, b"hello");

    let mut decoder = Dechunk::default();
    let mut inbound: VecDeque<u8> = b"zz\r\n".iter().copied().collect();
    assert_eq!(decoder.feed(&mut inbound, &mut Vec::new()), Some(false));

    let mut decoder = Dechunk::default();
    let mut inbound: VecDeque<u8> = b"3\r\nabcjunk\r\n".iter().copied().collect();
    let mut body = Vec::new();
    assert_eq!(decoder.feed(&mut inbound, &mut body), Some(false));
    assert_eq!(body, b"abc");

    let mut decoder = Dechunk::default();
    let mut inbound: VecDeque<u8> = std::iter::repeat_n(b'1', CHUNK_LINE_MAX + 1).collect();
    assert_eq!(decoder.feed(&mut inbound, &mut Vec::new()), Some(false));
}

/// The 101 busbar-transport-ws writes, built from the SDK's line writers.
#[test]
fn a_head_is_written_line_by_line() {
    let mut wire = Vec::new();
    http1::push_status_line(&mut wire, 101);
    http1::push_field(&mut wire, "connection", b"Upgrade");
    http1::push_field(&mut wire, "upgrade", b"websocket");
    http1::push_field(
        &mut wire,
        "sec-websocket-accept",
        b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
    );
    wire.extend_from_slice(b"\r\n");
    assert_eq!(
        wire,
        b"HTTP/1.1 101 Switching Protocols\r\nconnection: Upgrade\r\nupgrade: websocket\r\nsec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
    );
    let mut wire = Vec::new();
    http1::push_status_line(&mut wire, 599);
    assert_eq!(wire, b"HTTP/1.1 599 \r\n");
}

#[test]
fn tokens_values_and_lists_are_judged_per_rfc_9110() {
    assert!(http1::is_token("sec-websocket-key"));
    assert!(http1::is_token("!#$%&'*+-.^_`|~09AZaz"));
    assert!(!http1::is_token(""));
    assert!(!http1::is_token("a b"));
    assert!(!http1::is_token("a:b"));
    assert!(http1::is_field_value(b"a\tb c"));
    assert!(!http1::is_field_value(b"a\r\nb"));
    assert!(!http1::is_field_value(b"a\x7fb"));
    assert!(http1::lists_token(b"keep-alive, Upgrade", "upgrade"));
    assert!(!http1::lists_token(b"keep-alive, Upgraded", "upgrade"));
}

/// busbar-hook-webrequest's reason table (the `http` crate's `canonical_reason`), 4xx and 5xx; plus the
/// 1xx-3xx rows of the same crate.
#[test]
fn reason_phrases_are_the_registered_ones() {
    for (code, phrase) in [
        (100, "Continue"),
        (101, "Switching Protocols"),
        (102, "Processing"),
        (103, "Early Hints"),
        (200, "OK"),
        (201, "Created"),
        (202, "Accepted"),
        (203, "Non Authoritative Information"),
        (204, "No Content"),
        (205, "Reset Content"),
        (206, "Partial Content"),
        (207, "Multi-Status"),
        (208, "Already Reported"),
        (226, "IM Used"),
        (300, "Multiple Choices"),
        (301, "Moved Permanently"),
        (302, "Found"),
        (303, "See Other"),
        (304, "Not Modified"),
        (305, "Use Proxy"),
        (307, "Temporary Redirect"),
        (308, "Permanent Redirect"),
        (400, "Bad Request"),
        (401, "Unauthorized"),
        (402, "Payment Required"),
        (403, "Forbidden"),
        (404, "Not Found"),
        (405, "Method Not Allowed"),
        (406, "Not Acceptable"),
        (407, "Proxy Authentication Required"),
        (408, "Request Timeout"),
        (409, "Conflict"),
        (410, "Gone"),
        (411, "Length Required"),
        (412, "Precondition Failed"),
        (413, "Payload Too Large"),
        (414, "URI Too Long"),
        (415, "Unsupported Media Type"),
        (416, "Range Not Satisfiable"),
        (417, "Expectation Failed"),
        (418, "I'm a teapot"),
        (421, "Misdirected Request"),
        (422, "Unprocessable Entity"),
        (423, "Locked"),
        (424, "Failed Dependency"),
        (425, "Too Early"),
        (426, "Upgrade Required"),
        (428, "Precondition Required"),
        (429, "Too Many Requests"),
        (431, "Request Header Fields Too Large"),
        (451, "Unavailable For Legal Reasons"),
        (500, "Internal Server Error"),
        (501, "Not Implemented"),
        (502, "Bad Gateway"),
        (503, "Service Unavailable"),
        (504, "Gateway Timeout"),
        (505, "HTTP Version Not Supported"),
        (506, "Variant Also Negotiates"),
        (507, "Insufficient Storage"),
        (508, "Loop Detected"),
        (510, "Not Extended"),
        (511, "Network Authentication Required"),
    ] {
        assert_eq!(reason_phrase(code), Some(phrase), "{code}");
    }
    for unregistered in [
        0, 99, 104, 209, 306, 419, 420, 427, 430, 450, 509, 512, 599, 600,
    ] {
        assert_eq!(reason_phrase(unregistered), None, "{unregistered}");
    }
}

/// busbar-auth-github `next_link_honours_the_first_rel_and_quoted_values_only`,
/// `an_anchored_link_does_not_supply_the_next_page` and `next_link_requires_a_link_value_delimiter`.
#[test]
fn link_with_rel_reads_rfc_8288_as_github_did() {
    let next = |link| link_with_rel(link, "next");
    assert_eq!(
        next(
            r#"<https://api.github.com/user/orgs?page=2>; rel="next", <https://api.github.com/user/orgs?page=5>; rel="last""#
        ),
        Some(Some("https://api.github.com/user/orgs?page=2"))
    );
    assert_eq!(
        next(r#"<https://a.example/p?page=1>; rel="prev", <https://a.example/p?page=3>; REL=next"#),
        Some(Some("https://a.example/p?page=3"))
    );
    assert_eq!(
        next(r#"<https://a.example/x>; rel="next last""#),
        Some(Some("https://a.example/x"))
    );
    for (link, want) in [
        (r#"<https://a.example/9>; rel="prev"; rel="next""#, None),
        (
            r#"<https://a.example/2>; rel=next; rel="prev""#,
            Some("https://a.example/2"),
        ),
        (
            r#"<https://a.example/9>; rel="last"; title="x;rel=next", <https://a.example/2>; rel="next""#,
            Some("https://a.example/2"),
        ),
        (
            r#"<https://a.example/9>; title="<https://evil.example/>; rel=next"; rel="last""#,
            None,
        ),
        (
            r#"<https://a.example/2>; title="a \"q\" b"; rel="next""#,
            Some("https://a.example/2"),
        ),
        (
            r#"<https://a.example/2> ; REL = "Next""#,
            Some("https://a.example/2"),
        ),
        (
            r#"<https://a.example/2>; title="a\é"; rel="prev n\ext""#,
            Some("https://a.example/2"),
        ),
        (r#"<https://a.example/p?page=1>; rel="nextish""#, None),
    ] {
        assert_eq!(next(link), Some(want), "{link}");
    }
    for unreadable in [
        "garbage",
        "<unterminated; rel=\"next\"",
        r#"<https://a.example/1>; title="open"#,
        r#"<https://a.example/1>; rel="prev" junk, <https://a.example/2>; rel="next""#,
        r#"<https://a.example/1>; =x"#,
        r#"</items?page=2>; rel="next" trailing"#,
        "</items?page=2>; rel=next trailing, </items?page=3>; rel=last",
    ] {
        assert_eq!(next(unreadable), None, "{unreadable}");
    }
    assert_eq!(next(""), Some(None));
    assert_eq!(next(r#"<https://a.example/1>; rel="prev""#), Some(None));
    let anchored = concat!(
        r#"</pages?page=4>; rel="next"; anchor="/archive","#,
        r#" </pages?page=2>; rel="next""#,
    );
    assert_eq!(next(anchored), Some(Some("/pages?page=2")));
    assert_eq!(
        next(r#"</pages?page=4>; rel="next"; anchor="/archive""#),
        Some(None)
    );
    assert_eq!(
        link_with_rel(
            r#"<https://a.example/1>; rel="prev", <https://a.example/9>; rel="last""#,
            "LAST"
        ),
        Some(Some("https://a.example/9"))
    );
}
