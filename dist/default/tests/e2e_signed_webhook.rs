// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A signed webhook (`POST /v1/llm/webhooks/openai`, Standard Webhooks: HMAC-SHA256 over
//! `id.timestamp.body` in `webhook-id`, `webhook-timestamp`, `webhook-signature`). The sender
//! holds no key: its signature admits it. A delivery whose body is not the one that was signed is
//! refused, and is told exactly what a sender with no signature is told.
//!
//! The plane knows nothing of auth: it declares the route signed-ingress and names no header and
//! no verifier. The operator binds the route to its verifier in core config
//! (`pools.routes.<id>.auth_instances`); a signed route no configuration binds is not served.

#![cfg(unix)]
#![cfg(all(
    linked_section_pools,
    linked_section_tools,
    linked_section_agents,
    linked_section_decisions,
    linked_section_streams
))]

use crate::e2e_support;

use base64::Engine as _;
use e2e_support::{chat_answer, llm_with, send, Node, Reply, Scripted, WEBHOOK_SIGNATURE_IMAGE};

/// The secret the sender and the deployment share: 32 bytes, written as the sender's console
/// shows it (`whsec_` and its base64).
const SECRET: [u8; 32] = *b"e2e-standard-webhooks-secret-32b";
const SECRET_ENV: &str = "E2E_WEBHOOK_SECRET";

const WEBHOOK: &str = "/v1/llm/webhooks/openai";
const EVENT: &[u8] =
    br#"{"id":"evt_e2e_1","object":"event","type":"response.completed","created_at":1,"data":{"id":"resp_e2e_1"}}"#;

/// The llm plane's id for the webhook route (its describe: `id::WEBHOOK`), the key the operator
/// binds it by.
const WEBHOOK_ROUTE: u32 = 11;

/// The operator's binding of the webhook route to the `openai-webhooks` verifier (in the llm
/// plane's `pools:` block).
fn bound_routes() -> String {
    format!("  routes:\n    \"{WEBHOOK_ROUTE}\": {{ auth_instances: [openai-webhooks] }}\n")
}

/// A node with the verifier configured; `bound`: the operator binds the webhook route to it.
fn node(tag: &str, upstream: &Scripted, bound: bool) -> Node {
    let b64 = base64::engine::general_purpose::STANDARD;
    let routes = if bound { bound_routes() } else { String::new() };
    llm_with(tag, upstream, None, &routes)
        .staged_image("auth", WEBHOOK_SIGNATURE_IMAGE)
        .identity(
            "openai-webhooks",
            &format!(
                "{{ module: webhook-signature, settings: {{ variant: standard-webhooks, \
                 signing_secret: {{ env: {SECRET_ENV} }} }} }}"
            ),
        )
        .env(SECRET_ENV, &format!("whsec_{}", b64.encode(SECRET)))
        .boot()
}

fn boot(tag: &str, upstream: &Scripted) -> Node {
    node(tag, upstream, true)
}

/// The three headers of a delivery of `signed` made now, under the shared secret.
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

/// Deliver `body` under `headers`.
fn deliver(node: &Node, headers: &[(&'static str, String)], body: &[u8]) -> Reply {
    let mut sent = vec![("Content-Type", "application/json")];
    sent.extend(headers.iter().map(|(name, value)| (*name, value.as_str())));
    send(node.data, "POST", WEBHOOK, &sent, body)
}

#[test]
fn a_delivery_signed_by_the_shared_secret_is_admitted() {
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let node = boot("webhook-valid", &upstream);

    let reply = deliver(&node, &signature_headers("msg_e2e_valid", EVENT), EVENT);

    assert!(
        reply.status != 401 && reply.status != 403,
        "a correctly signed delivery: answered {} {}",
        reply.status,
        reply.text()
    );
    assert_eq!(
        reply.header("www-authenticate"),
        None,
        "an admitted sender is not challenged"
    );
}

#[test]
fn a_delivery_whose_body_is_not_the_one_signed_is_refused() {
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let node = boot("webhook-modified", &upstream);
    // One byte of the signed body differs: the event names another response.
    let modified: Vec<u8> = String::from_utf8_lossy(EVENT)
        .replace("resp_e2e_1", "resp_e2e_2")
        .into_bytes();
    assert_eq!(modified.len(), EVENT.len());

    let reply = deliver(
        &node,
        &signature_headers("msg_e2e_modified", EVENT),
        &modified,
    );

    assert!(
        reply.is_the_unverified_answer(),
        "a delivery whose body was changed after signing: answered {} {}",
        reply.status,
        reply.text()
    );
    // It is told what a sender with no signature at all is told, and nothing about why, save
    // RFC 6750 §3.1's `invalid_token`: a credential was presented and rejected.
    let unsigned = deliver(&node, &[], &modified);
    assert_eq!(
        (reply.status, &reply.body, reply.header_names()),
        (unsigned.status, &unsigned.body, unsigned.header_names()),
        "a bad signature is told something no signature is not"
    );
    assert_eq!(
        (
            reply.header("www-authenticate"),
            unsigned.header("www-authenticate")
        ),
        (Some("Bearer error=\"invalid_token\""), Some("Bearer")),
        "the challenge says only whether a credential was presented and rejected"
    );
    // The same node admits the same sender when the body is the one it signed.
    let honest = deliver(&node, &signature_headers("msg_e2e_honest", EVENT), EVENT);
    assert!(
        honest.status != 401 && honest.status != 403,
        "the route is served to a correct signature on this node: answered {} {}",
        honest.status,
        honest.text()
    );
}

/// Secure default: a verifier is configured but no operator binds the signed route to it, so the
/// route is not mounted. A correctly signed delivery is answered exactly as a request to no route.
#[test]
fn a_signed_ingress_route_no_config_binds_is_not_served() {
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let node = node("webhook-unbound", &upstream, false);

    let reply = deliver(&node, &signature_headers("msg_e2e_unbound", EVENT), EVENT);
    let mut sent = vec![("Content-Type", "application/json")];
    let headers = signature_headers("msg_e2e_nowhere", EVENT);
    sent.extend(headers.iter().map(|(name, value)| (*name, value.as_str())));
    let nowhere = send(node.data, "POST", "/v1/llm/webhooks/nowhere", &sent, EVENT);

    assert_eq!(
        (reply.status, &reply.body, reply.header_names()),
        (nowhere.status, &nowhere.body, nowhere.header_names()),
        "an unbound signed route is answered as no route: {} {}",
        reply.status,
        reply.text()
    );
    assert!(
        node.log().contains(&format!("route 'llm/{WEBHOOK_ROUTE}'")),
        "the boot says the signed route is not served"
    );
    assert_eq!(upstream.posts(""), 0, "nothing reached a provider");
}

/// One message is admitted once: a second delivery of the same signed message (same
/// `webhook-id`) is refused with the one 401. A signed delivery opens no unit and spends nothing
/// upstream.
#[test]
fn a_replayed_delivery_is_refused_and_no_delivery_spends() {
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let node = boot("webhook-replay", &upstream);
    let headers = signature_headers("msg_e2e_replay", EVENT);

    let first = deliver(&node, &headers, EVENT);
    assert!(
        first.status != 401 && first.status != 403,
        "the first delivery is admitted: answered {} {}",
        first.status,
        first.text()
    );
    let again = deliver(&node, &headers, EVENT);
    assert!(
        again.is_the_unverified_answer(),
        "the same message delivered again: answered {} {}",
        again.status,
        again.text()
    );
    assert_eq!(
        upstream.posts(""),
        0,
        "a signed delivery is never billed upstream"
    );
}

/// OWED-095 P095-19 E:47 (cut-root/TESTS.tsv:130), SECURITY (LEDGER S-R34). The 1.5.5
/// identity provider `twilio` (`module: webhook-signature`, its 1.5.5 settings as written:
/// variant, origin and an `{env: …}` signing secret) resolves to the separately installed
/// webhook-signature image, dropped in as an operator installs it: the node boots on it with no
/// unresolved module, and the signed route the operator binds to it (1.6.0 binds a verifier per
/// route, `pools.routes.<id>.auth_instances`, where 1.5.5 named it in `auth.chain`) is served
/// guarded by it: the boot names no unserved route, and an unsigned delivery gets the one 401
/// and spends nothing upstream. (An unverified caller is told the one 401 on every route and on
/// none, `auth::core_answer`, so the route's being served is read from the boot, not from a
/// comparison with an unrouted path.)
#[test]
fn a_chain_naming_the_webhook_signature_plugin_resolves_to_the_linked_row() {
    const TWILIO_SECRET_ENV: &str = "E2E_TWILIO_SIGNING_SECRET";
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let routes = format!("  routes:\n    \"{WEBHOOK_ROUTE}\": {{ auth_instances: [twilio] }}\n");
    let node = llm_with("webhook-signature-row", &upstream, None, &routes)
        .staged_image("auth", WEBHOOK_SIGNATURE_IMAGE)
        .identity(
            "twilio",
            &format!(
                "{{ module: webhook-signature, settings: {{ variant: twilio, \
                 origin: \"wss://edge.example.com\", signing_secret: {{ env: {TWILIO_SECRET_ENV} }} }} }}"
            ),
        )
        .env(TWILIO_SECRET_ENV, "test-webhook-dropped-in-signing-secret")
        .boot();
    let log = node.log();
    assert!(
        !log.contains("no plugin matching") && !log.contains("was not loaded"),
        "the webhook-signature module resolves to the dropped-in row:\n{log}"
    );
    assert!(
        !log.contains(&format!("route 'llm/{WEBHOOK_ROUTE}'")),
        "the bound signed route is served:\n{log}"
    );

    let unsigned = deliver(&node, &[], EVENT);
    assert!(
        unsigned.is_the_unverified_answer(),
        "an unsigned delivery on the route the dropped-in verifier guards: answered {} {}",
        unsigned.status,
        unsigned.text()
    );
    assert_eq!(upstream.posts(""), 0, "nothing reached a provider");
}

/// A node with the verifier bound to the route and the receiver's own switch set to `receiving`
/// (`pools: { webhooks: { openai_responses: <receiving> } }`).
fn receiver(tag: &str, upstream: &Scripted, receiving: bool) -> Node {
    let b64 = base64::engine::general_purpose::STANDARD;
    let block = format!(
        "{}  webhooks: {{ openai_responses: {receiving} }}\n",
        bound_routes()
    );
    llm_with(tag, upstream, None, &block)
        .staged_image("auth", WEBHOOK_SIGNATURE_IMAGE)
        .identity(
            "openai-webhooks",
            &format!(
                "{{ module: webhook-signature, settings: {{ variant: standard-webhooks, \
                 signing_secret: {{ env: {SECRET_ENV} }} }} }}"
            ),
        )
        .env(SECRET_ENV, &format!("whsec_{}", b64.encode(SECRET)))
        .boot()
}

/// CHANGELOG 1.6.0 (the OpenAI Responses webhook receiver): a verified delivery is acknowledged
/// `200 {"received":true,"response_id":"resp_…","type":"response.completed"}` and bills nothing; a
/// signed body that is not a Responses event is a `400`.
#[test]
fn a_verified_delivery_is_acknowledged_and_a_signed_non_event_is_a_400() {
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let node = receiver("webhook-receiving", &upstream, true);

    let reply = deliver(&node, &signature_headers("msg_e2e_ack", EVENT), EVENT);
    assert_eq!(reply.status, 200, "{}", reply.text());
    assert_eq!(
        reply.text(),
        r#"{"received":true,"response_id":"resp_e2e_1","type":"response.completed"}"#
    );

    let not_an_event: &[u8] = br#"{"hello":"world"}"#;
    let refused = deliver(
        &node,
        &signature_headers("msg_e2e_not_event", not_an_event),
        not_an_event,
    );
    assert_eq!(refused.status, 400, "{}", refused.text());
    assert_eq!(upstream.posts(""), 0, "a delivery bills and spends nothing");
}

/// The receiver is off by default: a signed delivery to a node whose `webhooks:` block does not
/// switch it on is not acknowledged.
#[test]
fn a_signed_delivery_is_not_acknowledged_where_the_receiver_is_not_switched_on() {
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let node = receiver("webhook-receiver-off", &upstream, false);

    let reply = deliver(&node, &signature_headers("msg_e2e_off", EVENT), EVENT);
    assert_ne!(reply.status, 200, "{}", reply.text());
    assert!(!reply.text().contains("\"received\""), "{}", reply.text());
    assert_eq!(upstream.posts(""), 0);
}
