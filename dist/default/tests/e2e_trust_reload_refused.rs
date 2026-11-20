// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! TRUST-RELOAD-STAGE: a reload that is refused changes nothing in the trust book, even when it is refused
//! late, after its plane instances' trust approvals were read and judged. One trust book serves every
//! generation (A2T-RELOAD), so a candidate admits its approvals into a staged copy and the book takes them
//! only when that candidate is published.
//!
//! The refused reload here carries a new item approval under `trust.agents.billing` and a failover pool
//! naming an agent no registration defines: the plane is opened and its trust admitted, and the generation is
//! refused after that, when the seat's pools are judged against its registrations.
//! `GET /api/v1/admin/trust` must answer exactly what it answered before. The same approval in a reload that
//! is accepted is then in the book at once. Every fact here crossed a socket of the real binary.

#![cfg(unix)]
#![cfg(linked_section_agents)]

mod common;
mod e2e_support;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use busbar_contract::crypto::ed25519::SigningKey;
use busbar_contract::json::{JsonContainerTrait as _, JsonValueTrait as _, Value};
use e2e_support::{Deployment, Node};

/// The registered agent.
const AGENT: &str = "billing";
/// The plane section's head as the deployment writes it, and with a pool naming an agent never registered.
const POOL_FROM: &str = "agents:\n  format: 2\n";
const POOL_TO: &str =
    "agents:\n  format: 2\n  pools:\n    team:\n      members: [billing, ghost]\n";
/// The item the refused reload approves.
const ITEM: &str = "settle";
/// The DER head of an Ed25519 SubjectPublicKeyInfo (RFC 8410): the root key is the SPKI, base64.
const SPKI_HEAD: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// The operator's out-of-band root for `k`: its SubjectPublicKeyInfo, base64.
fn root_of(k: &SigningKey) -> String {
    STANDARD.encode([&SPKI_HEAD[..], &k.verifying_key().to_bytes()[..]].concat())
}

/// The `trust.agents.billing.root` line as the deployment writes it.
fn root_line(root: &str) -> String {
    format!("      root: {{ mechanism: jws_issuer_key, key: \"{root}\" }}\n")
}

/// A node registering [`AGENT`] (never dialled here), pinned to `root` by `jws_issuer_key`, in the
/// documented format-2 form.
fn boot(root: &str) -> Node {
    Deployment::new("trust-reload-refused")
        .section(&format!(
            "agents:\n  format: 2\n  \
             insecure_transport: {{ accept: plaintext, reason: \"loopback test agent\" }}\n  \
             agents:\n    {AGENT}:\n      url: \"http://127.0.0.1:{port}/a2a\"\n      \
             allow_private: true\n      pin: jws_issuer_key\n\
             trust:\n  agents:\n    {AGENT}:\n{line}",
            port = e2e_support::closed_port(),
            line = root_line(root),
        ))
        .boot()
}

/// The trust book as `GET /api/v1/admin/trust` lists it: its `keys`, as text.
fn trust_keys(node: &Node) -> String {
    let reply = node.operator("GET", "/api/v1/admin/trust", None);
    assert_eq!(reply.status, 200, "GET /trust: {}", reply.text());
    let listed = reply.json();
    assert!(
        listed["keys"].as_array().is_some(),
        "GET /trust lists its keys: {listed}"
    );
    listed["keys"].to_string()
}

/// Whether `keys` (the [`trust_keys`] text) lists a key for [`ITEM`] at [`AGENT`].
fn lists_item(keys: &str) -> bool {
    let keys: Value = busbar_contract::json::parse_value(keys.as_bytes()).expect("keys parse");
    let suffix = format!("/{AGENT}/{ITEM}");
    keys.as_array().is_some_and(|rows| {
        rows.iter().any(|row| {
            row["key"]
                .as_str()
                .is_some_and(|key| key.ends_with(&suffix))
        })
    })
}

/// Rewrite the node's `config.yaml`: `edit` applied to its text.
fn rewrite(node: &Node, edit: impl FnOnce(String) -> String) {
    let path = node.config_path();
    let text = std::fs::read_to_string(&path).expect("read config.yaml");
    let edited = edit(text.clone());
    assert_ne!(edited, text, "the edit changes the configuration");
    std::fs::write(&path, edited).expect("write config.yaml");
}

#[test]
fn e2e_trust_reload_refused_late_leaves_the_trust_book_as_it_was() {
    let root = root_of(&SigningKey::from_seed(&[3; 32]).expect("an Ed25519 seed"));
    let node = boot(&root);
    let before = trust_keys(&node);
    assert!(
        !lists_item(&before),
        "nothing approves `{ITEM}` at boot: {before}"
    );

    // A new item approval, and a pool with a member no registration defines: the plane is admitted with the new
    // approval, and the generation is refused when its seat is composed.
    let approval = format!(
        "{}      items: {{ {ITEM}: \"sha256:{}\" }}\n",
        root_line(&root),
        "a".repeat(64)
    );
    rewrite(&node, |text| {
        text.replace(&root_line(&root), &approval)
            .replace(POOL_FROM, POOL_TO)
    });
    let refused = node.operator("POST", "/api/v1/admin/config/reload", None);
    assert!(
        refused.status >= 400,
        "the reload is refused: {} {}",
        refused.status,
        refused.text()
    );
    assert!(
        refused.text().contains("names no registration"),
        "refused for the pool, after the plane's trust admission: {}",
        refused.text()
    );
    assert_eq!(
        trust_keys(&node),
        before,
        "a refused reload leaves the trust book byte-identical"
    );

    // The same approval in a reload that is accepted is in the book at once.
    rewrite(&node, |text| text.replace(POOL_TO, POOL_FROM));
    let reloaded = node.operator("POST", "/api/v1/admin/config/reload", None);
    assert!(
        reloaded.status < 300,
        "the reload is accepted: {} {}",
        reloaded.status,
        reloaded.text()
    );
    let after = trust_keys(&node);
    assert!(
        lists_item(&after),
        "the published reload's approval is in the trust book: {after}"
    );
}
