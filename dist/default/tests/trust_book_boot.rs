// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! TRUST-BOOT: the booted binary's native trust book is the one the admin verbs decide in. An agent
//! pinned to the operator's out-of-band root (`pin: jws_issuer_key`, the root under
//! `trust.agents.<agent>.root`, `docs/configuration.md` "trust") has its card verified and sighted by
//! `connect`; the native trust check refuses it (`pending`) until the operator approves its current
//! fingerprint through `POST /api/v1/admin/agents/{name}/approve`, and the same check then admits it.
//! A fingerprint that is not the current sighting is refused (409) and changes nothing, a card that
//! moved from its approval is quarantined (the documented states: pending | approved | quarantined |
//! suspended | error), and a revoke through `POST /api/v1/admin/trust/revoke` ends the admission.
//! An `unpinned` agent is registrable and never approvable (`docs/a2a.md`): its `connect` reports
//! `pending`, its approve is refused, and the book is left as it was. Every fact here crossed a socket
//! of the real binary.

#![cfg(unix)]
#![cfg(linked_section_agents)]

mod common;
mod e2e_support;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use busbar_contract::crypto::ed25519::SigningKey;
use busbar_contract::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Value};
use e2e_support::{bearer, send, Deployment, Node, Reply, Scripted};

/// The registered agent pinned to the operator's root.
const AGENT: &str = "billing";
/// The registered agent with no root.
const UNPINNED: &str = "ledger";
/// The DER head of an Ed25519 SubjectPublicKeyInfo (RFC 8410): the root is the SPKI, base64.
const SPKI_HEAD: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// The operator's out-of-band signing key for [`AGENT`]'s cards.
fn root_key() -> SigningKey {
    SigningKey::from_seed(&[1; 32]).expect("an Ed25519 seed")
}

/// The operator's out-of-band root: the key's SubjectPublicKeyInfo, base64.
fn root() -> String {
    STANDARD.encode([&SPKI_HEAD[..], &root_key().verifying_key().to_bytes()[..]].concat())
}

/// The agent's card at `version`, unsigned.
fn card(version: &str) -> Value {
    json!({
        "name": "billing agent",
        "description": "settles invoices",
        "version": version,
        "protocolVersion": "1.0",
        "capabilities": {},
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["text/plain"],
        "skills": [],
        "supportedInterfaces": [
            { "url": "http://agent.invalid/a2a", "protocolBinding": "JSONRPC", "protocolVersion": "1.0" }
        ],
    })
}

/// The agent's card at `version`, signed by the root (A2A v1.0 AgentCardSignature: a detached JWS,
/// `EdDSA`, over the card's canonical JSON without its `signatures` member).
fn signed_card(version: &str) -> Value {
    let mut card = card(version);
    // A built object keeps its members in key order (the JSON facade's `sort_keys`): the compact
    // text is the card's canonical (RFC 8785) form, every member here being ASCII text, an array
    // or an object.
    let payload = card.to_string();
    let protected =
        URL_SAFE_NO_PAD.encode(json!({ "alg": "EdDSA", "kid": "billing-1" }).to_string());
    let input = format!("{protected}.{}", URL_SAFE_NO_PAD.encode(payload.as_bytes()));
    let signature = URL_SAFE_NO_PAD.encode(root_key().sign(input.as_bytes()));
    card["signatures"] = json!([{ "protected": protected, "signature": signature }]);
    card
}

/// A node registering [`AGENT`] at the far end `agent`, pinned by `jws_issuer_key` to [`root`], and
/// [`UNPINNED`] at the far end `unpinned` with no root, over plaintext loopback, in the documented
/// format-2 form (the pin word in the plane section, the root under `trust.agents`).
fn boot(agent: &Scripted, unpinned: &Scripted) -> Node {
    Deployment::new("trust-book-boot")
        .section(&format!(
            "agents:\n  format: 2\n  \
             insecure_transport: {{ accept: plaintext, reason: \"loopback test agent\" }}\n  \
             agents:\n    {AGENT}:\n      url: \"{}\"\n      pin: jws_issuer_key\n      \
             allow_private: true\n    {UNPINNED}:\n      url: \"{}\"\n      pin: unpinned\n      \
             allow_private: true\n\
             trust:\n  agents:\n    {AGENT}:\n      \
             root: {{ mechanism: jws_issuer_key, key: \"{root}\" }}\n",
            agent.url("/a2a"),
            unpinned.url("/a2a"),
            root = root(),
        ))
        .boot()
}

/// `connect` of `member`: the card's fingerprint and the native trust check's word for it.
fn connect(node: &Node, member: &str) -> (String, String) {
    let reply = node.operator(
        "POST",
        &format!("/api/v1/admin/agents/{member}/connect"),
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

fn approve(node: &Node, member: &str, fingerprint: &str) -> (u16, Value) {
    let reply = node.operator(
        "POST",
        &format!("/api/v1/admin/agents/{member}/approve"),
        Some(&json!({ "fingerprint": fingerprint })),
    );
    let body = busbar_contract::json::parse_value(&reply.body).unwrap_or_default();
    (reply.status, body)
}

/// The whole trust book, as `GET /api/v1/admin/trust` reads it.
fn book(node: &Node) -> Value {
    let reply = node.operator("GET", "/api/v1/admin/trust", None);
    assert_eq!(reply.status, 200, "the trust book reads: {}", reply.text());
    reply.json()
}

#[test]
fn trust_book_boot_the_admin_verbs_and_the_native_trust_check_share_one_book() {
    let agent = Scripted::start(200, &signed_card("1"));
    let unpinned = Scripted::start(200, &card("1"));
    let node = boot(&agent, &unpinned);

    // Verified against the root, unapproved: the native check refuses the card it sighted.
    let (first, state) = connect(&node, AGENT);
    assert_eq!(first.len(), 64, "a fingerprint is 64 hex digits: {first}");
    assert_eq!(state, "pending", "an unapproved card is refused");

    // A fingerprint that is not the current sighting is refused and approves nothing.
    let stale = "0".repeat(64);
    let (status, body) = approve(&node, AGENT, &stale);
    assert_eq!(status, 409, "a stale fingerprint is refused: {body}");
    assert_eq!(
        connect(&node, AGENT).1,
        "pending",
        "the refused approval changed nothing"
    );

    // Approving the current fingerprint admits the same card.
    let (status, body) = approve(&node, AGENT, &first);
    assert_eq!(status, 200, "the current fingerprint is approved: {body}");
    assert_eq!(body["state"], "approved", "{body}");
    let key = body["key"]
        .as_str()
        .unwrap_or_else(|| panic!("the approval names its trust key: {body}"))
        .to_owned();
    assert_eq!(
        connect(&node, AGENT),
        (first.clone(), "approved".to_owned())
    );

    // The card moves from its approval (still signed by the root): quarantined, and the old
    // fingerprint is now stale.
    agent.set(200, &signed_card("2"));
    let (second, state) = connect(&node, AGENT);
    assert_ne!(second, first, "a changed card has another fingerprint");
    assert_eq!(
        state, "quarantined",
        "a card that moved from its approval is quarantined"
    );
    let (status, body) = approve(&node, AGENT, &first);
    assert_eq!(status, 409, "the old fingerprint is stale now: {body}");
    assert_eq!(connect(&node, AGENT).1, "quarantined");

    // The operator approves what the card is now, then revokes it: the revoke ends the admission.
    let (status, body) = approve(&node, AGENT, &second);
    assert_eq!(status, 200, "the new fingerprint is approved: {body}");
    assert_eq!(
        connect(&node, AGENT),
        (second.clone(), "approved".to_owned())
    );
    let revoked = node.operator(
        "POST",
        "/api/v1/admin/trust/revoke",
        Some(&json!({ "key": key, "expected_digest": format!("sha256:{second}") })),
    );
    assert_eq!(revoked.status, 200, "revoked: {}", revoked.text());
    assert_eq!(
        connect(&node, AGENT).1,
        "pending",
        "a revoked card is refused"
    );
}

#[test]
fn trust_book_boot_an_unpinned_agent_is_registrable_and_never_approvable() {
    let agent = Scripted::start(200, &signed_card("1"));
    let unpinned = Scripted::start(200, &card("1"));
    let node = boot(&agent, &unpinned);
    let before = book(&node);

    // Registered and reachable, but with no root there is nothing to approve: pending.
    let (fingerprint, state) = connect(&node, UNPINNED);
    assert_eq!(state, "pending", "an unpinned agent reports pending");

    // Its approve is refused, at the fingerprint its connect reported and at any other.
    let other = "0".repeat(64);
    for offered in [fingerprint.as_str(), other.as_str()] {
        let (status, body) = approve(&node, UNPINNED, offered);
        assert!(
            (400..500).contains(&status),
            "an unpinned agent is never approved ({offered}): {status} {body}"
        );
    }
    assert_eq!(
        connect(&node, UNPINNED).1,
        "pending",
        "the refused approval changed nothing"
    );

    // The book is unchanged: no key of the unpinned agent was sighted or approved.
    let after = book(&node);
    assert_eq!(
        after, before,
        "an unpinned agent's connect and approve leave the book as it was"
    );
    // The book is paged like every admin list (`{items, next_cursor}`): a configured member is
    // listed, but nothing of the unpinned agent is sighted, approved or held at an item.
    let keys = after["items"]
        .as_array()
        .unwrap_or_else(|| panic!("the book lists its keys: {after}"));
    assert!(
        keys.iter()
            .filter(|row| row["counterparty"] == UNPINNED)
            .all(|row| row["item"].is_null() && row["seen"].is_null() && row["approved"].is_null()),
        "the book holds no sighted or approved key of an unpinned agent: {after}"
    );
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
    let agent = Scripted::start(200, &signed_card("1"));
    let unpinned = Scripted::start(200, &card("1"));
    let node = boot(&agent, &unpinned);

    // The operator's connect sights the card, so a refused approve holds a fingerprint it could approve.
    let (fingerprint, state) = connect(&node, AGENT);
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
                connect(&node, AGENT),
                (fingerprint.clone(), "pending".to_owned()),
                "POST {path} [{caller}]: the refused verb decided nothing"
            );
        }
    }

    // The control: the operator's own token approves the fingerprint the refused callers held.
    let (status, body) = approve(&node, AGENT, &fingerprint);
    assert_eq!(status, 200, "the operator approves: {body}");
    assert_eq!(connect(&node, AGENT), (fingerprint, "approved".to_owned()));
}

/// R305 DIAGNOSTIC PROBE (removed with the fix): which trust keys the book lists after both agents connect.
#[test]
fn r305_probe_which_keys_the_book_lists_after_connect() {
    let agent = Scripted::start(200, &signed_card("1"));
    let unpinned = Scripted::start(200, &card("1"));
    let node = boot(&agent, &unpinned);
    let a = connect(&node, AGENT).1;
    let u = connect(&node, UNPINNED).1;
    let listed = book(&node);
    let keys: Vec<String> = listed["items"]
        .as_array()
        .map(|rows| {
            rows.iter()
                .map(|row| row["key"].as_str().unwrap_or("?").to_owned())
                .collect()
        })
        .unwrap_or_default();
    panic!("P305 {a}/{u} n={} keys: {}", keys.len(), keys.join(" "));
}
