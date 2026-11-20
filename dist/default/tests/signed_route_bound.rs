// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! BOUNDARY-AUDIT F-2 (D6): a signed route is served once core config binds it to its auth
//! instance (`<term>.routes.<id>.auth_instances`), whatever the data chain is. Under the
//! anonymous profile (`auth.chain: [anonymous]`) the llm plane's signed webhook route, bound to a
//! `webhook-signature` instance, is mounted: a correctly signed delivery is served, an unsigned
//! one gets the one 401, and a replayed one gets the same 401. Anonymous never stands in for a
//! signature, and the plane never sees an unverified byte.

#![cfg(unix)]
#![cfg(all(
    linked_section_pools,
    linked_section_tools,
    linked_section_agents,
    linked_section_decisions,
    linked_section_streams
))]

mod common;
mod e2e_support;

use base64::Engine as _;
use e2e_support::{chat_answer, llm_with, send, Node, Reply, Scripted, WEBHOOK_SIGNATURE_IMAGE};

/// The secret the sender and the deployment share (32 bytes, `whsec_` + base64 in config).
const SECRET: [u8; 32] = *b"signed-route-bound-secret-32byte";
const SECRET_ENV: &str = "SIGNED_ROUTE_BOUND_SECRET";

const WEBHOOK: &str = "/v1/llm/webhooks/openai";
const EVENT: &[u8] =
    br#"{"id":"evt_bound_1","object":"event","type":"response.completed","created_at":1,"data":{"id":"resp_bound_1"}}"#;

/// The llm plane's id for its signed webhook route, the key the operator binds it by.
const WEBHOOK_ROUTE: u32 = 11;

/// An anonymous-profile node whose signed route is bound to the `bound-signer` instance.
fn boot(tag: &str, upstream: &Scripted) -> Node {
    let b64 = base64::engine::general_purpose::STANDARD;
    let routes =
        format!(
        "  webhooks: {{ openai_responses: true }}\n  routes:\n    \"{WEBHOOK_ROUTE}\": {{ auth_instances: [bound-signer] }}\n"
    );
    llm_with(tag, upstream, None, &routes)
        .chain("[anonymous]")
        .staged_image("auth", WEBHOOK_SIGNATURE_IMAGE)
        .identity(
            "bound-signer",
            &format!(
                "{{ module: webhook-signature, settings: {{ variant: standard-webhooks, \
                 signing_secret: {{ env: {SECRET_ENV} }} }} }}"
            ),
        )
        .env(SECRET_ENV, &format!("whsec_{}", b64.encode(SECRET)))
        .boot()
}

/// The three Standard Webhooks headers of a delivery of `signed` made now.
fn signature_headers(id: &str, signed: &[u8]) -> [(&'static str, String); 3] {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("a clock after 1970")
        .as_secs()
        .to_string();
    let key = busbar_contract::crypto::HmacSha256Key::new(&SECRET).expect("an HMAC key");
    let dot = ".".as_bytes();
    let mac = key.sign_parts(&[id.as_bytes(), dot, now.as_bytes(), dot, signed]);
    let b64 = base64::engine::general_purpose::STANDARD;
    [
        ("webhook-id", id.to_owned()),
        ("webhook-timestamp", now),
        ("webhook-signature", format!("v1,{}", b64.encode(mac))),
    ]
}

fn deliver(node: &Node, headers: &[(&'static str, String)], body: &[u8]) -> Reply {
    let mut sent = vec![("Content-Type", "application/json")];
    sent.extend(headers.iter().map(|(name, value)| (*name, value.as_str())));
    send(node.data, "POST", WEBHOOK, &sent, body)
}

#[test]
fn signed_route_bound_under_an_anonymous_chain_is_served_and_verified() {
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let node = boot("signed-bound-anon", &upstream);

    // Bound + [anonymous]: the route is mounted and a correct signature is served.
    let headers = signature_headers("msg_bound_once", EVENT);
    let signed = deliver(&node, &headers, EVENT);
    assert!(
        signed.status != 401 && signed.status != 403 && signed.status != 404,
        "a signed delivery on a bound route under [anonymous]: answered {} {}",
        signed.status,
        signed.text()
    );

    // Unsigned: anonymous never stands in for the signature; the one 401.
    let unsigned = deliver(&node, &[], EVENT);
    assert!(
        unsigned.is_the_unverified_answer(),
        "an unsigned delivery: answered {} {}",
        unsigned.status,
        unsigned.text()
    );

    // Replay of the admitted message: the same 401.
    let replayed = deliver(&node, &headers, EVENT);
    assert!(
        replayed.is_the_unverified_answer(),
        "the same message delivered again: answered {} {}",
        replayed.status,
        replayed.text()
    );
    assert_eq!(
        (replayed.status, &replayed.body, replayed.header_names()),
        (unsigned.status, &unsigned.body, unsigned.header_names()),
        "a replay is told exactly what an unsigned sender is told"
    );
    assert_eq!(upstream.posts(""), 0, "no delivery reached a provider");
}
