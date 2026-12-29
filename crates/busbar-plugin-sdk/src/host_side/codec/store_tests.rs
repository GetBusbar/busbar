// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The store codec's byte-level tests (the persistence-typed ones stay in `busbar-ports`, which calls through).

use crate::records::Reply;

use super::*;

#[test]
fn keyed_records_match_the_joined_wire_layout_and_rollback_on_full() {
    use crate::records::Fixed;
    let head = wire::RowRec { key_len: 3, _r: 0 };
    for value in [&b""[..], &b"value"[..]] {
        let mut expected = Reply::new();
        expected
            .put_pod_tail(wire::tag::ROW, &head, &[&b"key"[..], value].concat())
            .unwrap();
        let mut actual = Reply::new();
        keyed(&mut actual, wire::tag::ROW, &head, b"key", value).unwrap();
        assert_eq!(actual.as_bytes(), expected.as_bytes());
    }
    let mut bytes = [0u8; 32];
    let mut fixed = Fixed::new(&mut bytes);
    fixed.put_text(tag::TEXT, "kept").unwrap();
    let before = fixed.as_bytes().to_vec();
    assert!(keyed(&mut fixed, wire::tag::ROW, &head, b"key", b"value").is_err());
    assert_eq!(fixed.as_bytes(), before);
}

#[test]
fn a_commit_need_refuses_an_empty_key_and_any_bit_it_does_not_define() {
    use crate::records::{RecDelRec, RecPredRec, RecPutRec, commit};
    let read = |w: &Reply| read_need_commit(Records::new(w.as_bytes()), &mut |_| Ok(())).ok();
    let pred = |flags: u32, key: &[u8]| {
        let mut w = Reply::new();
        let key_len = key.len() as u32;
        w.put_pod_tail(tag::REC_PRED, &RecPredRec { flags, key_len }, key)
            .unwrap();
        read(&w)
    };
    let put = |flags: u32, key: &[u8]| {
        let mut w = Reply::new();
        let head = RecPutRec {
            flags,
            key_len: key.len() as u32,
            ttl_s: 0,
        };
        w.put_pod_tail(tag::REC_PUT, &head, key).unwrap();
        read(&w)
    };
    let del = |flags: u32, key: &[u8]| {
        let mut w = Reply::new();
        w.put_pod_tail(tag::REC_DEL, &RecDelRec { flags, _r: 0 }, key)
            .unwrap();
        read(&w)
    };
    assert_eq!(pred(commit::PRED_ABSENT, b"k"), Some(1));
    assert_eq!((put(0, b"k"), del(0, b"k")), (Some(1), Some(1)));
    assert_eq!(pred(commit::PRED_ABSENT, b""), None);
    assert_eq!((put(0, b""), del(0, b"")), (None, None));
    for bit in [commit::REC_CALLER, 0x200, 1 << 31] {
        assert_eq!(pred(commit::PRED_ABSENT | bit, b"k"), None);
        assert_eq!((put(bit, b"k"), del(bit, b"k")), (None, None));
    }
}
