// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The upstream header filter leaves content coding negotiation to the host.

use super::strip_re_derived;

#[test]
fn the_http_encoding_offer_is_stripped_without_changing_grpc_message_coding() {
    let mut head = vec![
        (b"accept-encoding".to_vec(), b"gzip, br".to_vec()),
        (b"Accept-Encoding".to_vec(), b"deflate".to_vec()),
        (b"x-trace".to_vec(), b"t1".to_vec()),
        (b"grpc-accept-encoding".to_vec(), b"gzip".to_vec()),
    ];
    strip_re_derived(&mut head);
    assert_eq!(
        head,
        [
            (b"x-trace".to_vec(), b"t1".to_vec()),
            (b"grpc-accept-encoding".to_vec(), b"gzip".to_vec()),
        ]
    );
}
