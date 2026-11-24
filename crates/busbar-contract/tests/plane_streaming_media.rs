// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::abi::plane::{check::check_tail, PlaneTail, INGRESS_RESPONSE_STREAM};

#[test]
fn streaming_media_counts_require_a_pointer() {
    let tail = PlaneTail {
        ingress: INGRESS_RESPONSE_STREAM,
        streaming_content_types_len: 1,
        ..PlaneTail::EMPTY
    };
    assert_eq!(
        check_tail(&tail).unwrap_err().field,
        "tail.streaming_content_types"
    );
}
