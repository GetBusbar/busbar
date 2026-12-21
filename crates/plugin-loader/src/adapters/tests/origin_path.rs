// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for plane `UP_ORIGIN_PATH` path-absolute validation and record placement rules.

use crate::adapters::plane::{decode_answer, Call};
use busbar_plugin_sdk::fail::FaultReason;
use busbar_plugin_sdk::plane::{self as p, tag as t};
use busbar_plugin_sdk::records::{tag as g, RecErr, Records, Reply, Writer};
use busbar_ports::codec::fallback_usage::Declaration;
use busbar_ports::plane::PlaneOut;

const UP_ORIGIN_PATH: u16 = 0x0205;
const MISPLACED: FaultReason = FaultReason::BadRecords(RecErr::Unknown(UP_ORIGIN_PATH));

fn answer(call: Call, write: impl FnOnce(&mut Reply)) -> Result<Vec<String>, FaultReason> {
    let mut reply = Reply::new();
    write(&mut reply);
    let declaration = Declaration::new(0, &[]).expect("a plane declaring no attempt usage");
    let mut items = Vec::new();
    decode_answer(
        call,
        false,
        declaration,
        Records::new(reply.as_bytes()),
        &mut |out| {
            items.push(match out {
                PlaneOut::UpNew { exchange, .. } => format!("new {exchange}"),
                PlaneOut::UpMethod(method) => format!("method {method}"),
                PlaneOut::UpPath(path) => format!("path {path}"),
                PlaneOut::UpScope(scope) => format!("scope {scope}"),
                PlaneOut::UpBody(_) => "body".to_owned(),
                _ => "other".to_owned(),
            });
        },
    )?;
    Ok(items)
}

fn opens_new(reply: &mut Reply) {
    reply
        .put_pod(
            t::UP_NEW,
            &p::UpNew {
                exchange: 1,
                carrier: p::CARRIER_DEFAULT,
                outbound: p::OUTBOUND_DEFAULT,
                _r: 0,
            },
        )
        .unwrap();
}

fn flagged_post(reply: &mut Reply, path: &str) {
    opens_new(reply);
    reply.put_text(g::H_METHOD, "POST").unwrap();
    reply.put_text(g::H_PATH, path).unwrap();
    reply.put(UP_ORIGIN_PATH, &[]).unwrap();
    reply.put(t::UP_BODY, b"{}").unwrap();
}

#[test]
fn an_origin_relative_path_with_the_flag_right_after_it_is_handed_on() {
    for path in [
        "/messages?sessionId=s1",
        "/messages",
        "/",
        "/a/b/",
        "/mcp/messages?sessionId=0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0&x=y",
        "/a.b/c.d",
        "/~u/%41b",
    ] {
        assert_eq!(
            answer(Call::Request, |r| flagged_post(r, path)),
            Ok(vec![
                "new 1".to_owned(),
                "method POST".to_owned(),
                format!("path {path}"),
                "other".to_owned(),
                "body".to_owned(),
            ]),
            "{path:?}: an origin-relative path with its flag decodes, the flag in its place"
        );
    }
    let zero = answer(Call::Upstream, |r| {
        r.put_text(g::H_METHOD, "POST").unwrap();
        r.put_text(g::H_PATH, "/messages?sessionId=s1").unwrap();
        r.put(UP_ORIGIN_PATH, &[]).unwrap();
        r.put(t::UP_BODY, b"{}").unwrap();
    });
    assert_eq!(
        zero,
        Ok(vec![
            "method POST".to_owned(),
            "path /messages?sessionId=s1".to_owned(),
            "other".to_owned(),
            "body".to_owned(),
        ])
    );
}

#[test]
fn every_other_path_with_the_flag_is_a_plane_fault() {
    for path in [
        // Not path-absolute: relative, empty, a scheme, an authority.
        "messages?sessionId=s1",
        "",
        "https://evil.test/messages",
        "http:/messages",
        "//evil.test/messages",
        "///evil.test/messages",
        // An empty segment anywhere.
        "/a//b",
        "/messages?next=//evil.test",
        // A dot segment, spelled or percent-encoded in any case, and `..` anywhere.
        "/..",
        "/a/..",
        "/a/../messages",
        "/./messages",
        "/a/.",
        "/a/%2e%2e/messages",
        "/a/%2E%2e/messages",
        "/a/.%2E/messages",
        "/a/%2e/messages",
        "/messages?x=..",
        // An encoded slash or backslash in the path.
        "/a%2f..%2fb",
        "/a%2Fb",
        "/a%5cb",
        "/a%5Cb",
        // A backslash, a fragment.
        "/a\\b",
        "/\\evil.test/x",
        "/messages#frag",
        // Anything but printable ASCII: space, tab, CR LF, NUL, DEL, non-ASCII.
        "/a b",
        "/a\tb",
        "/a\r\nHost: evil.test",
        "/a\0b",
        "/a\u{7f}b",
        "/caf\u{e9}",
    ] {
        assert_eq!(
            answer(Call::Request, |r| flagged_post(r, path)),
            Err(MISPLACED),
            "{path:?} with the origin-relative flag must be refused as a plane fault"
        );
    }
    assert_eq!(
        answer(Call::Upstream, |r| {
            r.put_text(g::H_METHOD, "POST").unwrap();
            r.put_text(g::H_PATH, "//evil.test/messages").unwrap();
            r.put(UP_ORIGIN_PATH, &[]).unwrap();
        }),
        Err(MISPLACED),
        "exchange 0 is held to the same form"
    );
}

#[test]
fn the_flag_anywhere_but_right_after_its_path_twice_or_with_a_body_is_a_plane_fault() {
    assert_eq!(
        answer(Call::Request, |r| {
            opens_new(r);
            r.put_text(g::H_METHOD, "POST").unwrap();
            r.put(UP_ORIGIN_PATH, &[]).unwrap();
            r.put_text(g::H_PATH, "/messages").unwrap();
        }),
        Err(MISPLACED),
        "before its path"
    );
    assert_eq!(
        answer(Call::Request, |r| {
            opens_new(r);
            r.put_text(g::H_PATH, "/messages").unwrap();
            r.put_text(t::UP_SCOPE, "tools").unwrap();
            r.put(UP_ORIGIN_PATH, &[]).unwrap();
        }),
        Err(MISPLACED),
        "not right after its path"
    );
    assert_eq!(
        answer(Call::Request, |r| {
            opens_new(r);
            r.put_text(g::H_PATH, "/messages").unwrap();
            r.put(UP_ORIGIN_PATH, &[]).unwrap();
            r.put(UP_ORIGIN_PATH, &[]).unwrap();
        }),
        Err(MISPLACED),
        "twice"
    );
    assert_eq!(
        answer(Call::Request, |r| {
            r.put(UP_ORIGIN_PATH, &[]).unwrap();
        }),
        Err(MISPLACED),
        "with no exchange at all"
    );
    assert_eq!(
        answer(Call::Request, |r| {
            opens_new(r);
            r.put_text(g::H_PATH, "/messages").unwrap();
            r.put(UP_ORIGIN_PATH, b"/evil").unwrap();
        }),
        Err(FaultReason::BadRecords(RecErr::Size)),
        "the flag carries nothing"
    );
}
