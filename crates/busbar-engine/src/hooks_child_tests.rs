// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What a hook's child call hears of its answer.

use std::sync::Arc;

use busbar_plugin_sdk::secure::SecureVec;

use super::{ChildCapture, Respond};

#[test]
fn an_answer_cut_short_leaves_the_child_call_no_status() {
    let mut out = ChildCapture {
        status: 200,
        body: SecureVec::from(&b"{\"half\":"[..]),
        limit: 64,
        over: false,
        gone: Arc::default(),
    };
    out.cut();
    assert_eq!(out.status, 0, "no status is an unavailable child call");
}
