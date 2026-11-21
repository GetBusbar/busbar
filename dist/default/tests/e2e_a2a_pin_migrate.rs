// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A stamped config that still carries the retired inline A2A pin object is migrated, never refused
//! (RULES A6; docs/configuration.md "trust": "A 1.5.5 configuration that carried an inline
//! `pin: {mechanism, key}` is moved here by the upgrade").
//!
//! The `agents:` section below is the older shape (no `format`, the operator's out-of-band root
//! inline in `pin`). The plane's own `open` converts it and hands the root back as its trust
//! approval; core files that approval at `trust.agents.<agent>`, admits the counterparty with it, and
//! writes the documented form back (`format: 2`, `pin: jws_issuer_key`, the root under
//! `trust.agents`). The root is carried byte for byte: the pin is never dropped or loosened.
//!
//! Every fact here crossed the real binary (its boot) and the file it rewrote.

#![cfg(unix)]
#![cfg(linked_section_agents)]

mod common;
mod e2e_support;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use busbar_contract::crypto::ed25519::SigningKey;
use busbar_contract::yaml::{self, Value, ValueExt};
use e2e_support::Deployment;

/// The registered agent.
const AGENT: &str = "billing";
/// The DER head of an Ed25519 SubjectPublicKeyInfo (RFC 8410): the pin key is the SPKI, base64.
const SPKI_HEAD: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// The operator's out-of-band root: an Ed25519 SubjectPublicKeyInfo, base64.
fn root() -> String {
    let key = SigningKey::from_seed(&[11; 32]).expect("an Ed25519 seed");
    STANDARD.encode([&SPKI_HEAD[..], &key.verifying_key().to_bytes()[..]].concat())
}

#[test]
fn e2e_a2a_pin_migrate_a_stamped_inline_pin_object_boots_and_is_moved_to_trust() {
    let root = root();
    let port = common::boot::free_port();
    let node = Deployment::new("a2a-pin-migrate")
        .section(&format!(
            "agents:\n  insecure_transport: {{ accept: plaintext, reason: \"loopback test agent\" }}\n  \
             agents:\n    {AGENT}:\n      url: \"http://127.0.0.1:{port}/a2a\"\n      \
             allow_private: true\n      reverify_ttl: 0s\n      \
             pin: {{ mechanism: jws_issuer_key, key: \"{root}\" }}\n",
        ))
        .boot();

    let written = std::fs::read_to_string(node.config_path()).expect("config.yaml reads");
    let doc: Value = yaml::from_str(&written).expect("the written config parses");
    let section = doc.at("agents");
    assert_eq!(
        section.at("format").as_u64(),
        Some(2),
        "the section is written in the current format:\n{written}"
    );
    let agent = section.at("agents").at(AGENT);
    assert_eq!(
        agent.at("pin").as_str(),
        Some("jws_issuer_key"),
        "the section states the pin mechanism word only:\n{written}"
    );
    assert_eq!(
        agent.at("url").as_str(),
        Some(format!("http://127.0.0.1:{port}/a2a").as_str()),
        "the registration keeps its address:\n{written}"
    );
    let approval = doc.at("trust").at("agents").at(AGENT).at("root");
    assert_eq!(
        approval.at("mechanism").as_str(),
        Some("jws_issuer_key"),
        "the root is approved under trust.agents:\n{written}"
    );
    assert_eq!(
        approval.at("key").as_str(),
        Some(root.as_str()),
        "the operator's root is carried byte for byte:\n{written}"
    );
    assert_eq!(
        written.matches(root.as_str()).count(),
        1,
        "the root lives under trust only, never inline in the section:\n{written}"
    );
    assert!(
        written.starts_with("config_version: 1\n"),
        "the stamp is kept:\n{written}"
    );
}
