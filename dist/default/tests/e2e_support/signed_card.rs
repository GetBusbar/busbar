// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

// shared by several test binaries; each uses a subset
#![allow(dead_code)]

//! A pinned A2A agent for the end-to-end tests: an Ed25519 root the operator holds out of band, and
//! an agent card signed by it (A2A v1.0 AgentCardSignature). An `unpinned` agent is never sighted
//! and never approvable (`docs/a2a.md` "What Busbar verifies"), so a test that connects and
//! approves an agent registers it `pin: jws_issuer_key` and serves the card signed here.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use busbar_contract::crypto::ed25519::SigningKey;
use busbar_contract::json::{json, Value};

/// The DER head of an Ed25519 SubjectPublicKeyInfo (RFC 8410): the pin key is the SPKI, base64.
const SPKI_HEAD: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// The signing key of `seed`.
pub fn key(seed: u8) -> SigningKey {
    SigningKey::from_seed(&[seed; 32]).expect("an Ed25519 seed")
}

/// The operator's out-of-band root for `k`: its SubjectPublicKeyInfo, base64.
pub fn root_of(k: &SigningKey) -> String {
    STANDARD.encode([&SPKI_HEAD[..], &k.verifying_key().to_bytes()[..]].concat())
}

/// `card` with a detached JWS (`EdDSA`, over the card's canonical JSON without its `signatures`
/// member) by `signer` added as its `signatures`.
pub fn sign_card(mut card: Value, signer: &SigningKey) -> Value {
    // A built object keeps its members in key order (the JSON facade's `sort_keys`): the compact
    // text is the card's canonical (RFC 8785) form, every member being ASCII text, an array or an
    // object.
    let payload = card.to_string();
    let protected = URL_SAFE_NO_PAD.encode(json!({ "alg": "EdDSA", "kid": "e2e-1" }).to_string());
    let input = format!("{protected}.{}", URL_SAFE_NO_PAD.encode(payload.as_bytes()));
    let signature = URL_SAFE_NO_PAD.encode(signer.sign(input.as_bytes()));
    card["signatures"] = json!([{ "protected": protected, "signature": signature }]);
    card
}

/// The registration lines that pin `agent` to `root` (`docs/configuration.md` "trust"): the pin
/// word for the plane section's agent entry, and the `trust:` section naming the root.
pub fn trust_section(agent: &str, root: &str) -> String {
    format!(
        "trust:\n  agents:\n    {agent}:\n      \
         root: {{ mechanism: jws_issuer_key, key: \"{root}\" }}\n"
    )
}
