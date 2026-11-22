// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! An unmounted plane claims no path by URL shape, proved on the real binary with an admitted
//! caller (a minted data key) posting a body over the cap.
//!
//! Route match comes before the body gate: the body limit belongs to a matched route, and a
//! request that matches no route is refused from its headers alone, its body never read (D3310).
//! So the 413 is proved where a route reads a body (the llm plane's `/v1/chat/completions`, the
//! one plane this node mounts), and each `/<plane key>` of a plane that mounts a path elsewhere is
//! a residual path here: it answers 404. Both refusals use the widely-understood error envelope,
//! and the residual path is never answered as a plane (no `jsonrpc`).
//!
//! Only an admitted caller reaches either gate (an unverified caller gets the one 401 before the
//! body is read, `e2e_unauthenticated.rs`), so this test boots the node and presents a valid key.

#![cfg(unix)]
#![cfg(linked_section_pools)]

mod common;
mod e2e_support;

use busbar_contract::json::{self, json, JsonValueTrait};
use e2e_support::{chat_answer, llm, post_json, Scripted, BODY_CAP};

/// The registry keys of the planes the default binary links that mount a path of their own (the
/// fallback plane mounts nothing). This node mounts none of them.
const MOUNTING: [&str; 4] = ["mcp", "a2a", "decisions", "streaming"];

/// The route the node mounts that reads a body after admission.
const ROUTED: &str = "/v1/chat/completions";

#[test]
fn an_unmounted_plane_claims_no_path_by_url_shape() {
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let node = llm("residual-envelope", &upstream, None).boot();
    let key = node.mint(&json!({ "name": "residual-envelope", "allowed_pools": ["*"] }));
    let body = vec![b'x'; BODY_CAP + 1];

    let reply = post_json(node.data, ROUTED, &key.token, &body);
    assert_eq!(
        reply.status,
        413,
        "{ROUTED}: {}\nlog:\n{}",
        reply.text(),
        node.log()
    );
    let v = json::parse_value(&reply.body).expect("the refusal is JSON");
    assert!(
        json::pointer(&v, "/error/message").is_some(),
        "the body limit answers the widely-understood envelope on `{ROUTED}`; got {v}"
    );

    for plane in MOUNTING {
        let path = format!("/{plane}");
        let reply = post_json(node.data, &path, &key.token, &body);
        assert_eq!(
            reply.status,
            404,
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
