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
