// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The auth codec's tests: the request writers, the frame and serve readers and the issued-shape reader.

use super::*;
use crate::auth::{self as abi, IssuedShapeRec, tag as t};
use crate::records::{Reply, U32Rec, tag};
use crate::types::{Bytes, Pair, Str};

fn recs(r: &Reply) -> Vec<(u16, Vec<u8>)> {
    Records::new(r.as_bytes())
        .map(|x| {
            let x = x.unwrap();
            (x.tag, x.body.to_vec())
        })
        .collect()
}

fn tags(r: &Reply) -> Vec<u16> {
    recs(r).into_iter().map(|(t, _)| t).collect()
}

fn fact(key: u32, value: u64) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&key.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&value.to_le_bytes());
    b
}

fn auth_in<'a>(headers: &'a [Pair<'a>]) -> AuthIn<'a> {
    AuthIn {
        method: "POST",
        path: "/v1/x",
        query: "a=1",
        authority: "gw.example",
        headers,
        peer: "10.0.0.1:443",
        tls_peer_cert: b"cert",
        body: b"{}",
        now_s: 1_700_000_000,
    }
}

#[test]
fn verify_io_writes_the_request_fields_in_order() {
    let mut w = Reply::new();
    encode_verify_io(&mut w, &auth_in(&[]), None).unwrap();
    assert_eq!(
        recs(&w),
        vec![
            (t::Q_METHOD, b"POST".to_vec()),
            (t::Q_PATH, b"/v1/x".to_vec()),
            (t::Q_QUERY, b"a=1".to_vec()),
            (t::Q_AUTHORITY, b"gw.example".to_vec()),
            (t::Q_PEER, b"10.0.0.1:443".to_vec()),
            (t::Q_TLS_CERT, b"cert".to_vec()),
            (t::Q_BODY, b"{}".to_vec()),
            (tag::FACT, fact(abi::F_NOW_S, 1_700_000_000)),
        ]
    );
}

#[test]
fn verify_io_adds_q_issued_before_the_clock_only_after_a_lookup() {
    let mut w = Reply::new();
    encode_verify_io(&mut w, &auth_in(&[]), Some(b"AKIAEXAMPLE")).unwrap();
    let got = recs(&w);
    assert_eq!(got[7], (t::Q_ISSUED, b"AKIAEXAMPLE".to_vec()));
    assert_eq!(got[8].0, tag::FACT);
    assert_eq!(got.len(), 9);
}

#[test]
fn verify_io_writes_each_header_as_a_pair_between_authority_and_peer() {
    let headers = [Pair {
        name: Str::new("authorization"),
        value: Bytes::new(b"Bearer x"),
    }];
    let mut w = Reply::new();
    encode_verify_io(&mut w, &auth_in(&headers), None).unwrap();
    assert_eq!(
        tags(&w)[..6],
        [
            t::Q_METHOD,
            t::Q_PATH,
            t::Q_QUERY,
            t::Q_AUTHORITY,
            tag::PAIR,
            t::Q_PEER
        ]
    );
}

#[test]
fn login_begin_writes_the_core_minted_inputs_and_the_optional_pair() {
    let begin = |connect, scope| LoginIn::Begin {
        return_to: "/after",
        redirect_uri: "https://gw/cb",
        state_key: "sk",
        nonce: "n",
        connect,
        scope,
        challenge: None,
        prior_grant: None,
        challenge_status: None,
    };
    let mut w = Reply::new();
    encode_login(&mut w, &begin(None, None)).unwrap();
    assert_eq!(
        tags(&w),
        [
            t::L_RETURN_TO,
            t::L_REDIRECT_URI,
            t::L_STATE_KEY,
            t::L_NONCE
        ]
    );
    let mut w = Reply::new();
    encode_login(&mut w, &begin(Some("up"), Some("a b"))).unwrap();
    let got = recs(&w);
    assert_eq!(got[4], (t::L_CONNECT, b"up".to_vec()));
    assert_eq!(got[5], (t::L_SCOPE, b"a b".to_vec()));
}

/// Auth revision 2 (H-MCP-AUTHZ): a STYLE_CHALLENGE connect BEGIN carries the member's challenge and the caller's
/// stored grant after L_SCOPE; a BEGIN without them writes neither.
#[test]
fn login_begin_writes_the_challenge_and_the_prior_grant_last() {
    let mut w = Reply::new();
    encode_login(
        &mut w,
        &LoginIn::Begin {
            return_to: "/after",
            redirect_uri: "https://gw/cb",
            state_key: "sk",
            nonce: "n",
            connect: Some("up"),
            scope: None,
            challenge: Some("Bearer error=\"insufficient_scope\", scope=\"a b\""),
            prior_grant: Some(b"\x00grant"),
            challenge_status: None,
        },
    )
    .unwrap();
    let got = recs(&w);
    assert_eq!(got.len(), 7);
    assert_eq!(
        got[5],
        (
            t::L_CHALLENGE,
            b"Bearer error=\"insufficient_scope\", scope=\"a b\"".to_vec()
        )
    );
    assert_eq!(got[6], (t::L_PRIOR_GRANT, b"\x00grant".to_vec()));
}

#[test]
fn login_complete_and_credential_write_their_inputs() {
    let mut w = Reply::new();
    encode_login(
        &mut w,
        &LoginIn::Complete {
            callback_query: "code=1&state=2",
            state: b"\x00\x01",
            redirect_uri: "https://gw/cb",
            nonce: "n",
            connect: None,
        },
    )
    .unwrap();
    assert_eq!(
        recs(&w),
        vec![
            (t::L_CALLBACK_QUERY, b"code=1&state=2".to_vec()),
            (t::L_STATE, vec![0, 1]),
            (t::L_REDIRECT_URI, b"https://gw/cb".to_vec()),
            (t::L_NONCE, b"n".to_vec()),
        ]
    );
    let mut w = Reply::new();
    encode_login(
        &mut w,
        &LoginIn::Credential {
            username: "ann",
            password: b"pw",
        },
    )
    .unwrap();
    assert_eq!(
        recs(&w),
        vec![
            (t::L_USERNAME, b"ann".to_vec()),
            (t::L_PASSWORD, b"pw".to_vec())
        ]
    );
}

fn upstream<'a>() -> UpstreamIn<'a> {
    UpstreamIn {
        method: "GET",
        url: "https://up/x",
        headers: Head::default(),
        body_sha256: Some([7; 32]),
        caller_cred: &[],
        scope: Some("s1 s2"),
        caller_grant: Some(b"grant"),
        min_valid_s: 30,
        framed: false,
        challenge_status: None,
        challenge_headers: &[],
    }
}

#[test]
fn outbound_writes_the_binding_inputs_and_the_margin_fact() {
    let mut w = Reply::new();
    encode_outbound(&mut w, &upstream()).unwrap();
    assert_eq!(
        recs(&w),
        vec![
            (t::O_METHOD, b"GET".to_vec()),
            (t::O_URL, b"https://up/x".to_vec()),
            (t::O_BODY_SHA256, vec![7; 32]),
            (t::O_SCOPE, b"s1 s2".to_vec()),
            (t::O_CALLER_GRANT, b"grant".to_vec()),
            (tag::FACT, fact(abi::F_MIN_VALID_S, 30)),
        ]
    );
}

#[test]
fn frame_writes_head_chain_payload_and_the_clock_fact() {
    let mut w = Reply::new();
    let req = FrameIn {
        chain: b"seed",
        payload: b"msg",
        last: false,
        now_s: 1_700_000_000,
    };
    encode_frame(&mut w, &req).unwrap();
    let head = |flags: u32| [flags.to_le_bytes(), 0u32.to_le_bytes()].concat();
    assert_eq!(
        recs(&w),
        vec![
            (t::FR_HEAD, head(0)),
            (t::FR_CHAIN, b"seed".to_vec()),
            (t::FR_PAYLOAD, b"msg".to_vec()),
            (tag::FACT, fact(abi::F_NOW_S, 1_700_000_000)),
        ]
    );
    // The orderly end: FRAME_LAST and an empty payload, still written.
    let mut w = Reply::new();
    let last = FrameIn {
        chain: b"s2",
        payload: b"",
        last: true,
        now_s: 5,
    };
    encode_frame(&mut w, &last).unwrap();
    assert_eq!(recs(&w)[0], (t::FR_HEAD, head(abi::FRAME_LAST)));
    assert_eq!(recs(&w)[2], (t::FR_PAYLOAD, Vec::new()));
}

fn frame_answer(out: Option<&[u8]>, next: Option<&[u8]>) -> Reply {
    let mut w = Reply::new();
    if let Some(out) = out {
        w.put(t::FR_OUT, out).unwrap();
    }
    if let Some(next) = next {
        w.put(t::FR_CHAIN_NEXT, next).unwrap();
    }
    w
}

#[test]
fn a_frame_answer_round_trips_within_its_bounds() {
    let mut w = frame_answer(Some(b"wrapped"), Some(b"next"));
    w.put_metric(1, 1, 1.0, &[]).unwrap();
    crate::secure::reset_copied_bytes();
    let got = decode_frame(Records::new(w.as_bytes()), 3).unwrap();
    assert_eq!(
        crate::secure::copied_bytes(),
        b"wrapped".len() + b"next".len(),
        "the message and the state are both kept in custody"
    );
    assert_eq!(got.out.as_slice(), b"wrapped");
    assert_eq!(got.chain_next.as_slice(), b"next");
    // The edges are admitted: a 1024-byte state, FR_OUT of exactly payload + 4 KiB.
    let state = vec![1u8; 1024];
    let out = vec![2u8; 10 + FRAME_OVERHEAD_MAX];
    let w = frame_answer(Some(&out), Some(&state));
    let got = decode_frame(Records::new(w.as_bytes()), 10).unwrap();
    assert_eq!((got.out.len(), got.chain_next.len()), (out.len(), 1024));
    // An empty FR_OUT is the style's to answer.
    let w = frame_answer(Some(b""), Some(b"n"));
    assert!(decode_frame(Records::new(w.as_bytes()), 0).is_ok());
}

#[test]
fn a_frame_answer_outside_its_bounds_or_grammar_is_refused() {
    let refused = |w: &Reply, payload_len: usize| {
        decode_frame(Records::new(w.as_bytes()), payload_len)
            .err()
            .expect("refused")
    };
    let big = vec![0u8; 11 + FRAME_OVERHEAD_MAX];
    assert_eq!(
        refused(&frame_answer(Some(&big), Some(b"n")), 10),
        RecErr::Size
    );
    assert_eq!(
        refused(&frame_answer(Some(b"o"), Some(b"")), 0),
        RecErr::Size
    );
    let state = vec![1u8; 1025];
    assert_eq!(
        refused(&frame_answer(Some(b"o"), Some(&state)), 0),
        RecErr::Size
    );
    assert_eq!(
        refused(&frame_answer(None, Some(b"n")), 0),
        RecErr::Truncated
    );
    assert_eq!(
        refused(&frame_answer(Some(b"o"), None), 0),
        RecErr::Truncated
    );
    // A repeat, or any other tag (an outbound answer, CHAIN_SEED), is an unknown tag: FAULT.
    let mut w = frame_answer(Some(b"o"), Some(b"n"));
    w.put(t::FR_OUT, b"again").unwrap();
    assert_eq!(refused(&w, 0), RecErr::Unknown(t::FR_OUT));
    let mut w = frame_answer(Some(b"o"), Some(b"n"));
    w.put(t::FR_CHAIN_NEXT, b"again").unwrap();
    assert_eq!(refused(&w, 0), RecErr::Unknown(t::FR_CHAIN_NEXT));
    for other in [t::CHAIN_SEED, t::SET_HEADER, t::FR_PAYLOAD] {
        let mut w = frame_answer(Some(b"o"), Some(b"n"));
        w.put(other, b"x").unwrap();
        assert_eq!(refused(&w, 0), RecErr::Unknown(other));
    }
}

#[test]
fn a_chain_state_is_one_to_1024_bytes() {
    assert_eq!(chain_state(b"").err(), Some(RecErr::Size));
    assert_eq!(chain_state(&[0; 1025]).err(), Some(RecErr::Size));
    assert_eq!(chain_state(b"s").unwrap().as_slice(), b"s");
    assert_eq!(chain_state(&[9; 1024]).unwrap().len(), 1024);
}

#[test]
fn serve_writes_the_routed_request() {
    let headers: [(&str, &[u8]); 1] = [("content-type", b"application/scim+json")];
    let mut w = Reply::new();
    encode_serve(
        &mut w,
        &ServeIn {
            method: "POST",
            path: "/Users",
            query: "",
            headers: &headers,
            body: b"{}",
            client: "okta",
        },
    )
    .unwrap();
    assert_eq!(
        tags(&w),
        [
            t::Q_METHOD,
            t::Q_PATH,
            t::Q_QUERY,
            tag::PAIR,
            t::Q_BODY,
            t::Q_CLIENT
        ]
    );
    assert_eq!(recs(&w)[5], (t::Q_CLIENT, b"okta".to_vec()));
}

fn status(w: &mut Reply, v: u32) {
    w.put_pod(t::SV_STATUS, &U32Rec { value: v, _r: 0 })
        .unwrap();
}

#[test]
fn serve_answer_decodes_status_headers_and_body() {
    let mut w = Reply::new();
    status(&mut w, 201);
    w.put_pair(t::SV_HEADER, "location", b"/Users/1").unwrap();
    w.put_pair(t::SV_HEADER, "etag", b"W/1").unwrap();
    w.put(t::SV_BODY, b"{\"id\":1}").unwrap();
    let out = decode_serve_records(Records::new(w.as_bytes())).unwrap();
    assert_eq!(out.status, 201);
    assert_eq!(
        out.headers,
        vec![
            (Box::from("location"), b"/Users/1".to_vec()),
            (Box::from("etag"), b"W/1".to_vec())
        ]
    );
    assert_eq!(out.body, b"{\"id\":1}");
}

#[test]
fn serve_answer_without_a_body_has_an_empty_one() {
    let mut w = Reply::new();
    status(&mut w, 204);
    let out = decode_serve_records(Records::new(w.as_bytes())).unwrap();
    assert!(out.headers.is_empty() && out.body.is_empty());
}

#[test]
fn serve_answer_rejects_what_the_grammar_forbids() {
    let bad = |f: &dyn Fn(&mut Reply)| {
        let mut w = Reply::new();
        f(&mut w);
        match decode_serve_records(Records::new(w.as_bytes())) {
            Err(e) => e,
            Ok(_) => panic!("decode_serve_records accepted a forbidden answer"),
        }
    };
    assert!(matches!(bad(&|_| {}), RecErr::Truncated));
    assert!(matches!(bad(&|w| status(w, 199)), RecErr::Size));
    assert!(matches!(bad(&|w| status(w, 600)), RecErr::Size));
    assert!(matches!(
        bad(&|w| {
            status(w, 200);
            status(w, 200)
        }),
        RecErr::Unknown(_)
    ));
    assert!(matches!(
        bad(&|w| w.put(t::SV_BODY, b"x").unwrap()),
        RecErr::Unknown(_)
    ));
    assert!(matches!(
        bad(&|w| {
            status(w, 200);
            w.put(t::SV_BODY, b"x").unwrap();
            w.put_pair(t::SV_HEADER, "a", b"b").unwrap()
        }),
        RecErr::Unknown(_)
    ));
    assert!(matches!(
        bad(&|w| {
            status(w, 200);
            w.put_text(t::STRIP, "x").unwrap()
        }),
        RecErr::Unknown(_)
    ));
}

const AKIA_IDS: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const B64: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn describe(kind: Option<&str>, shape: Option<(u32, u32, &[&str])>, extra_kind: bool) -> Reply {
    let mut w = Reply::new();
    w.put_pod(
        crate::records::tag::D_METHODS,
        &crate::records::MaskRec { mask: 1 },
    )
    .unwrap();
    if let Some(k) = kind {
        w.put_text(t::D_ISSUED_KIND, k).unwrap();
        if extra_kind {
            w.put_text(t::D_ISSUED_KIND, k).unwrap();
        }
    }
    w.put_text(t::D_OUTBOUND_STYLE, "sigv4").unwrap();
    if let Some((id_len, secret_len, texts)) = shape {
        let mut tail = Reply::new();
        for s in texts {
            tail.put_text(tag::TEXT, s).unwrap();
        }
        w.put_pod_tail(
            t::D_ISSUED_SHAPE,
            &IssuedShapeRec { id_len, secret_len },
            tail.as_bytes(),
        )
        .unwrap();
    }
    w
}

#[test]
fn issued_shape_none_when_neither_is_declared() {
    let w = describe(None, None, false);
    assert_eq!(decode_issued_shape(Records::new(w.as_bytes())), Ok(None));
}

#[test]
fn issued_shape_decodes_sigv4() {
    let w = describe(
        Some("sigv4"),
        Some((20, 40, &["AKIA", AKIA_IDS, B64])),
        false,
    );
    let (kind, shape) = decode_issued_shape(Records::new(w.as_bytes()))
        .unwrap()
        .unwrap();
    assert_eq!(&*kind, "sigv4");
    assert_eq!(
        shape,
        IssuedShape {
            id_prefix: "AKIA".into(),
            id_len: 20,
            id_alphabet: AKIA_IDS.into(),
            secret_len: 40,
            secret_alphabet: B64.into(),
        }
    );
}

#[test]
fn issued_shape_refuses_every_malformed_declaration() {
    let ok: &[&str] = &["AKIA", AKIA_IDS, B64];
    let bad = |kind, shape, dup| {
        let w = describe(kind, shape, dup);
        decode_issued_shape(Records::new(w.as_bytes())).is_err()
    };
    assert!(bad(Some("k"), None, false), "kind without shape");
    assert!(bad(None, Some((20, 40, ok)), false), "shape without kind");
    assert!(bad(Some("k"), Some((20, 40, ok)), true), "two kinds");
    assert!(bad(Some("k"), Some((20, 40, &["AKIA", AKIA_IDS])), false));
    assert!(bad(
        Some("k"),
        Some((20, 40, &["AKIA", AKIA_IDS, B64, "x"])),
        false
    ));
    assert!(
        bad(Some("k"), Some((4, 40, ok)), false),
        "id_len not above the prefix"
    );
    assert!(
        bad(Some("k"), Some((129, 40, ok)), false),
        "id_len over 128"
    );
    assert!(bad(Some("k"), Some((20, 15, ok)), false), "secret under 16");
    assert!(
        bad(Some("k"), Some((20, 257, ok)), false),
        "secret over 256"
    );
    assert!(
        bad(Some("k"), Some((20, 40, &["AKIA", "a", B64])), false),
        "1-symbol alphabet"
    );
    assert!(
        bad(Some("k"), Some((20, 40, &["AKIA", "aab", B64])), false),
        "repeated symbol"
    );
    assert!(
        bad(Some("k"), Some((20, 40, &["AKIA", "a b", B64])), false),
        "space in alphabet"
    );
    assert!(
        bad(Some("k"), Some((20, 40, &["A KI", AKIA_IDS, B64])), false),
        "space in prefix"
    );
    let long_prefix = "A".repeat(17);
    let long_prefix_shape = [long_prefix.as_str(), AKIA_IDS, B64];
    assert!(
        bad(Some("k"), Some((40, 40, &long_prefix_shape[..])), false),
        "prefix over 16"
    );
    assert!(
        !bad(Some("k"), Some((5, 16, &["", AKIA_IDS, B64])), false),
        "empty prefix is allowed"
    );
}
