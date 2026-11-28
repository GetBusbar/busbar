// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The auth codec's responder answer reader tests (A4 design 3).

use super::*;
use crate::records::{Reply, U32Rec};

fn status(w: &mut Reply, value: u32) {
    w.put_pod(t::RSP_STATUS, &U32Rec { value, _r: 0 }).unwrap();
}

fn decoded(w: &Reply, status_allowed: bool) -> Result<Responded, RecErr> {
    decode_respond_ok(Records::new(w.as_bytes()), status_allowed)
}

#[test]
fn a_responder_answer_keeps_its_fields_in_order_and_its_status() {
    let mut w = Reply::new();
    w.put_pair(t::RSP_FIELD, "vary", b"origin").unwrap();
    w.put_pair(
        t::RSP_FIELD,
        "access-control-allow-origin",
        b"https://app.example",
    )
    .unwrap();
    status(&mut w, 204);
    let r = decoded(&w, true).unwrap();
    assert_eq!(r.status(), Some(204));
    let fields: Vec<_> = r.fields().collect();
    assert_eq!(
        fields,
        [
            ("vary", &b"origin"[..]),
            ("access-control-allow-origin", &b"https://app.example"[..]),
        ]
    );
}

#[test]
fn a_responder_may_answer_fields_only_or_nothing() {
    let mut w = Reply::new();
    w.put_pair(t::RSP_FIELD, "vary", b"origin").unwrap();
    let r = decoded(&w, false).unwrap();
    assert_eq!(r.status(), None);
    assert_eq!(r.fields().count(), 1);
    let empty = decoded(&Reply::new(), false).unwrap();
    assert_eq!((empty.status(), empty.fields().count()), (None, 0));
}

#[test]
fn every_forbidden_field_name_is_refused() {
    for name in RSP_FORBIDDEN.iter().copied().chain([
        "proxy-authorization",
        "proxy-authenticate",
        ":status",
        "",
    ]) {
        let mut w = Reply::new();
        w.put_pair(t::RSP_FIELD, name, b"x").unwrap();
        assert_eq!(decoded(&w, true).unwrap_err(), RecErr::Size, "{name:?}");
    }
}

#[test]
fn a_field_name_must_be_a_lowercase_token() {
    for name in ["Vary", "access control", "x\u{e9}", "a,b", "a:b"] {
        let mut w = Reply::new();
        w.put_pair(t::RSP_FIELD, name, b"x").unwrap();
        assert_eq!(decoded(&w, true).unwrap_err(), RecErr::Size, "{name:?}");
    }
}

#[test]
fn a_field_value_with_cr_lf_or_nul_is_refused() {
    for value in [&b"a\rb"[..], b"a\nb", b"a\0b", b"origin\r\nset-cookie: x"] {
        let mut w = Reply::new();
        w.put_pair(t::RSP_FIELD, "vary", value).unwrap();
        assert_eq!(decoded(&w, true).unwrap_err(), RecErr::Size);
    }
}

#[test]
fn at_most_sixteen_fields_are_admitted() {
    let mut w = Reply::new();
    for _ in 0..RSP_FIELDS_MAX {
        w.put_pair(t::RSP_FIELD, "vary", b"origin").unwrap();
    }
    assert_eq!(decoded(&w, true).unwrap().fields().count(), RSP_FIELDS_MAX);
    w.put_pair(t::RSP_FIELD, "vary", b"origin").unwrap();
    assert_eq!(decoded(&w, true).unwrap_err(), RecErr::Size);
}

#[test]
fn at_most_eight_kib_of_fields_are_admitted() {
    let name = "access-control-allow-headers";
    let fits = vec![b'a'; RSP_BYTES_MAX - name.len()];
    let mut w = Reply::new();
    w.put_pair(t::RSP_FIELD, name, &fits).unwrap();
    assert!(decoded(&w, true).is_ok());
    w.put_pair(t::RSP_FIELD, "v", b"").unwrap();
    assert_eq!(decoded(&w, true).unwrap_err(), RecErr::Size);
}

#[test]
fn a_status_outside_200_to_299_is_refused() {
    for value in [0, 199, 300, 401, 599] {
        let mut w = Reply::new();
        status(&mut w, value);
        assert_eq!(decoded(&w, true).unwrap_err(), RecErr::Size, "{value}");
    }
    for value in [200, 299] {
        let mut w = Reply::new();
        status(&mut w, value);
        assert_eq!(
            decoded(&w, true).unwrap().status(),
            u16::try_from(value).ok()
        );
    }
}

#[test]
fn a_status_on_a_method_outside_the_mask_or_twice_is_refused() {
    let mut w = Reply::new();
    status(&mut w, 204);
    assert_eq!(
        decoded(&w, false).unwrap_err(),
        RecErr::Unknown(t::RSP_STATUS)
    );
    status(&mut w, 204);
    assert_eq!(
        decoded(&w, true).unwrap_err(),
        RecErr::Unknown(t::RSP_STATUS)
    );
}

#[test]
fn a_status_with_its_reserved_word_set_is_refused() {
    let mut w = Reply::new();
    w.put_pod(t::RSP_STATUS, &U32Rec { value: 204, _r: 1 })
        .unwrap();
    assert_eq!(decoded(&w, true).unwrap_err(), RecErr::Reserved);
}

#[test]
fn responder_field_storage_does_not_reserve_skipped_metrics() {
    let mut reply = Reply::new();
    reply.put_pair(t::RSP_FIELD, "vary", b"origin").unwrap();
    for _ in 0..32 {
        reply.put_metric(1, 1, 1.0, &[]).unwrap();
    }
    let response = decoded(&reply, true).unwrap();
    assert_eq!(
        response.fields().collect::<Vec<_>>(),
        [("vary", &b"origin"[..])]
    );
    assert!(response.frames.capacity() < reply.len());
}

#[test]
fn an_identity_or_verdict_record_from_a_responder_is_refused() {
    let cases: [fn(&mut Reply); 5] = [
        |w| w.put_text(tag::ID_SUBJECT, "ada").unwrap(),
        |w| w.put_text(t::STRIP, "authorization").unwrap(),
        |w| w.put_text(t::ISSUED_WANTED, "key-id").unwrap(),
        |w| {
            w.put_pod_tail(t::REPLAY, &U64Rec { value: 10 }, b"claim")
                .unwrap()
        },
        |w| {
            w.put_pod(
                tag::FACT,
                &FactRec {
                    key: abi::F_CACHE_S,
                    _r: 0,
                    value: 10,
                },
            )
            .unwrap()
        },
    ];
    for put in cases {
        let mut w = Reply::new();
        w.put_pair(t::RSP_FIELD, "vary", b"origin").unwrap();
        put(&mut w);
        assert!(matches!(decoded(&w, true).unwrap_err(), RecErr::Unknown(_)));
    }
}

#[test]
fn a_responder_record_from_a_verifier_is_refused() {
    let mut field = Reply::new();
    field.put_text(tag::ID_SUBJECT, "ada").unwrap();
    field.put_pair(t::RSP_FIELD, "vary", b"origin").unwrap();
    assert_eq!(
        decode_verify_ok(Records::new(field.as_bytes())).unwrap_err(),
        RecErr::Unknown(t::RSP_FIELD)
    );
    let mut alone = Reply::new();
    status(&mut alone, 204);
    assert_eq!(
        decode_verify_ok(Records::new(alone.as_bytes())).unwrap_err(),
        RecErr::Unknown(t::RSP_STATUS)
    );
}
