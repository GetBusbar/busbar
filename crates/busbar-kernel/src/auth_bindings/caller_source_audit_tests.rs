// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! BYOK-MODEL rule 8, audit half (A1-A3): the unit row of a Caller-source unit states `source=caller`;
//! the fingerprint is HMAC-SHA-256 truncated to 128 bits under the derived key, with its generation.

use super::*;
use busbar_contract::redacted::Secret;

const VALUE: &[u8] = b"sk-caller-one-0123456789";

fn keyed(generation: &str) -> FingerprintKey {
    FingerprintKey::new(Secret::new([7u8; 32]), generation)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn a1_the_row_states_source_caller_with_no_key_and_no_fingerprint() {
    let row = audit_resource(41, None, VALUE);
    assert!(row.contains("source=caller"), "{row}");
    assert!(!row.contains("fp="), "no key, no fingerprint: {row}");
    assert!(!row.contains("sk-"), "never the value: {row}");
}

#[test]
fn a2_the_fingerprint_is_hmac_sha256_truncated_to_128_bits_with_its_generation() {
    let key = keyed("g-0042");
    let row = audit_resource(41, Some(&key), VALUE);
    let mac = busbar_contract::crypto::hmac_sha256(&[7u8; 32], VALUE).expect("hmac");
    let expected = format!("fp=c_{}", hex(&mac[..16]));
    assert!(row.contains("source=caller"), "{row}");
    assert!(row.contains(&expected), "{row} lacks {expected}");
    assert!(
        row.contains("keygen=g-0042"),
        "the generation is stated: {row}"
    );
    assert!(!row.contains("sk-"), "never the value: {row}");
    assert_eq!(
        key.fingerprint(VALUE).as_deref(),
        Some(&*format!("c_{}", hex(&mac[..16]))),
    );
}

#[test]
fn a2_another_generation_is_stated_as_another_generation() {
    let one = audit_resource(1, Some(&keyed("g-1")), VALUE);
    let two = audit_resource(1, Some(&keyed("g-2")), VALUE);
    assert!(
        one.contains("keygen=g-1") && two.contains("keygen=g-2"),
        "{one} {two}"
    );
}

#[test]
fn a3_a_unit_is_audited_once() {
    let one = AdmittedHead::new(http::HeaderMap::new());
    let again = one.clone();
    assert!(one.first_audit());
    assert!(
        !again.first_audit(),
        "a second attempt of one unit says nothing"
    );
    assert!(AdmittedHead::new(http::HeaderMap::new()).first_audit());
}
