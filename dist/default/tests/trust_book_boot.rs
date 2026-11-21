// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! TRUST-BOOT: the booted binary's native trust book is the one the admin verbs decide in. An agent's card the
//! A2A plane sighted is refused by the native trust check (its `connect` report states the book's verdict) until
//! the operator approves its current fingerprint through `POST /api/v1/admin/agents/{name}/approve`; the same
//! check then admits it. A fingerprint that is not the current sighting is refused (409) and changes nothing, a
//! card that moved from its approval is refused again, and a revoke through `POST /api/v1/admin/trust/revoke`
//! ends the admission. Every fact here crossed a socket of the real binary.

#![cfg(unix)]
#![cfg(linked_section_agents)]

mod common;
mod e2e_support;

use busbar_contract::json::{json, JsonValueTrait as _, Value};
use e2e_support::{bearer, send, Deployment, Node, Reply, Scripted};

/// The registered agent.
const AGENT: &str = "billing";

fn card(version: &str) -> Value {
    json!({
        "name": "billing agent",
        "version": version,
        "protocolVersion": "1.0",
        "url": "http://agent.invalid/a2a",
    })
}

/// A node registering [`AGENT`] at the far end `agent`, over plaintext loopback.
fn boot(agent: &Scripted) -> Node {
    Deployment::new("trust-book-boot")
        .section(&format!(
            "agents:\n  insecure_transport: {{ accept: plaintext, reason: \"loopback test agent\" }}\n  \
             format: 2\n  agents:\n    {AGENT}:\n      url: \"{}\"\n      pin: unpinned\n      \
             allow_private: true\n",
            agent.url("/a2a")
        ))
        .boot()
}

/// `connect`: the card's fingerprint and the native trust check's word for it.
fn connect(node: &Node) -> (String, String) {
    let reply = node.operator(
        "POST",
        &format!("/api/v1/admin/agents/{AGENT}/connect"),
        None,
    );
    assert_eq!(reply.status, 200, "connect reports: {}", reply.text());
    let report = reply.json();
    let field = |name: &str| {
        report[name]
            .as_str()
            .unwrap_or_else(|| panic!("the report states `{name}`: {report}"))
            .to_owned()
    };
    (field("fingerprint"), field("state"))
}

fn approve(node: &Node, fingerprint: &str) -> (u16, Value) {
    let reply = node.operator(
        "POST",
        &format!("/api/v1/admin/agents/{AGENT}/approve"),
        Some(&json!({ "fingerprint": fingerprint })),
    );
    let body = busbar_contract::json::parse_value(&reply.body).unwrap_or_default();
    (reply.status, body)
}

#[test]
fn trust_book_boot_the_admin_verbs_and_the_native_trust_check_share_one_book() {
    let agent = Scripted::start(200, &card("1"));
    let node = boot(&agent);

    // Unapproved: the native check refuses the card it sighted.
    let (first, state) = connect(&node);
    assert_eq!(first.len(), 64, "a fingerprint is 64 hex digits: {first}");
    assert_eq!(state, "pending", "an unapproved card is refused");

    // A fingerprint that is not the current sighting is refused and approves nothing.
    let stale = "0".repeat(64);
    let (status, body) = approve(&node, &stale);
    assert_eq!(status, 409, "a stale fingerprint is refused: {body}");
    assert_eq!(
        connect(&node).1,
        "pending",
        "the refused approval changed nothing"
    );

    // Approving the current fingerprint admits the same card.
    let (status, body) = approve(&node, &first);
    assert_eq!(status, 200, "the current fingerprint is approved: {body}");
    assert_eq!(body["state"], "approved", "{body}");
    let key = body["key"]
        .as_str()
        .unwrap_or_else(|| panic!("the approval names its trust key: {body}"))
        .to_owned();
    assert_eq!(connect(&node), (first.clone(), "approved".to_owned()));

    // The card moves from its approval: refused again, and the old fingerprint is now stale.
    agent.set(200, &card("2"));
    let (second, state) = connect(&node);
    assert_ne!(second, first, "a changed card has another fingerprint");
    assert_eq!(
        state, "changed",
        "a card that moved from its approval is refused"
    );
    let (status, body) = approve(&node, &first);
    assert_eq!(status, 409, "the old fingerprint is stale now: {body}");
    assert_eq!(connect(&node).1, "changed");

    // The operator approves what the card is now, then revokes it: the revoke ends the admission.
    let (status, body) = approve(&node, &second);
    assert_eq!(status, 200, "the new fingerprint is approved: {body}");
    assert_eq!(connect(&node), (second.clone(), "approved".to_owned()));
    let revoked = node.operator(
        "POST",
        "/api/v1/admin/trust/revoke",
        Some(&json!({ "key": key, "expected_digest": format!("sha256:{second}") })),
    );
    assert_eq!(revoked.status, 200, "revoked: {}", revoked.text());
    assert_eq!(connect(&node).1, "pending", "a revoked card is refused");
}

/// A bearer no one issued as an admin token.
const WRONG_TOKEN: &str = "trust-book-boot-wrong-admin-token";

/// One admin `POST` holding `credential` as its bearer, or no `Authorization` at all.
fn posted_as(node: &Node, path: &str, credential: Option<&str>, body: &str) -> Reply {
    let authorization = credential.map(bearer);
    let mut headers = vec![("Content-Type", "application/json")];
    if let Some(authorization) = &authorization {
        headers.push(("Authorization", authorization.as_str()));
    }
    send(node.admin, "POST", path, &headers, body.as_bytes())
}

/// SECURITY-OWED row 37 (cut-root TESTS.tsv:628, PROOF-093 G:173): each agent trust verb, `connect` served by
/// the A2A plane image and `approve` by core over the same book, refuses a caller holding no admin token or the
/// wrong one with the admin `401` envelope and its Bearer challenge, echoes nothing of the card, and decides
/// nothing: the card stays pending until the operator's own token approves the very fingerprint the refused
/// callers presented.
#[test]
fn the_agent_trust_verbs_refuse_a_caller_holding_no_admin_token_or_the_wrong_one() {
    let agent = Scripted::start(200, &card("1"));
    let node = boot(&agent);

    // The operator's connect sights the card, so a refused approve holds a fingerprint it could approve.
    let (fingerprint, state) = connect(&node);
    assert_eq!(state, "pending", "an unapproved card is refused");
    let approving = json!({ "fingerprint": fingerprint }).to_string();

    for (verb, body) in [("connect", ""), ("approve", approving.as_str())] {
        let path = format!("/api/v1/admin/agents/{AGENT}/{verb}");
        for (caller, credential) in [
            ("no admin token", None),
            ("the wrong admin token", Some(WRONG_TOKEN)),
        ] {
            let refused = posted_as(&node, &path, credential, body);
            assert_eq!(
                refused.status,
                401,
                "POST {path} [{caller}] is refused: {}",
                refused.text()
            );
            assert!(
                refused
                    .header("www-authenticate")
                    .is_some_and(|challenge| challenge
                        .get(..6)
                        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("bearer"))),
                "POST {path} [{caller}]: the Bearer challenge: {:?}",
                refused.header("www-authenticate")
            );
            assert!(
                refused.text().contains(r#""code":"unauthorized""#),
                "POST {path} [{caller}]: the admin error envelope's `unauthorized`: {}",
                refused.text()
            );
            assert!(
                !refused.text().contains(&fingerprint),
                "POST {path} [{caller}]: the refusal echoes nothing of the card: {}",
                refused.text()
            );
            assert_eq!(
                connect(&node),
                (fingerprint.clone(), "pending".to_owned()),
                "POST {path} [{caller}]: the refused verb decided nothing"
            );
        }
    }

    // The control: the operator's own token approves the fingerprint the refused callers held.
    let (status, body) = approve(&node, &fingerprint);
    assert_eq!(status, 200, "the operator approves: {body}");
    assert_eq!(connect(&node), (fingerprint, "approved".to_owned()));
}
