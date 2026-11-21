// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! An unmounted plane claims no path by URL shape, proved on the real binary: an admitted caller
//! (a minted data key) posts a body over the cap to `/<plane key>` of each plane that mounts a
//! path. Nothing mounted that path, so it is a residual path: the body limit refuses it with 413,
//! in the widely-understood error envelope, and never answers it as a plane (no `jsonrpc`).
//!
//! The 413 is only reachable through admission (an unverified caller gets the one 401 before the
//! body is read, `e2e_unauthenticated.rs`), so this test boots the node and presents a valid key.

#![cfg(unix)]
#![cfg(linked_section_pools)]

mod common;
mod e2e_support;

use busbar_contract::json::{self, json, JsonValueTrait};
use e2e_support::{chat_answer, llm, post_json, Scripted, BODY_CAP};

/// The registry keys of the planes the default binary links that mount a path of their own (the
/// fallback plane mounts nothing).
const MOUNTING: [&str; 4] = ["mcp", "a2a", "decisions", "streaming"];

#[test]
fn an_unmounted_plane_claims_no_path_by_url_shape() {
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let node = llm("residual-envelope", &upstream, None).boot();
    let key = node.mint(&json!({ "name": "residual-envelope", "allowed_pools": ["*"] }));
    let body = vec![b'x'; BODY_CAP + 1];

    for plane in MOUNTING {
        let path = format!("/{plane}");
        let reply = post_json(node.data, &path, &key.token, &body);
        assert_eq!(
            reply.status,
            413,
            "{path}: {}\nlog:\n{}",
            reply.text(),
            node.log()
        );
        let v = json::parse_value(&reply.body).expect("the refusal is JSON");
        assert!(
            v.get("jsonrpc").is_none(),
            "nothing mounted the `{plane}` plane, so `{path}` is a residual path and must not be \
             answered as a plane; got {v}"
        );
        assert!(
            json::pointer(&v, "/error/message").is_some(),
            "the residual plane answers the widely-understood envelope on `{path}`; got {v}"
        );
    }
    assert_eq!(
        upstream.posts(""),
        0,
        "an over-cap request never reaches a provider"
    );
}
