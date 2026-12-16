// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The issuer store's rc1 layout (issuer/shared.rs): its stored names, its cell envelope and retired cells, its
//! digests, and the sweep's judgement of a client's bucket.

use std::time::SystemTime;

use super::shared::{atomic, body, digest, kind, lapse, tombstone, Bucket, Cell, Swap};

#[test]
fn the_stored_names_are_rc1s() {
    assert_eq!(atomic("bucket"), "\u{1}oauth_as\u{1}bucket.atomic.v1");
    assert_eq!(atomic("ix.tok"), "\u{1}oauth_as\u{1}ix.tok.atomic.v1");
    assert_eq!(kind("session"), "\u{1}oauth_as\u{1}session");
    assert_eq!(
        digest("a"),
        "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"
    );
}

#[test]
fn a_cell_is_written_in_rc1s_field_order() {
    let cell = Cell {
        v: 2,
        b: 0u8,
        at: 5,
        id: "x".to_owned(),
        e: "y".to_owned(),
    };
    let text = busbar_plugin_sdk::json::to_string(&cell).unwrap_or_default();
    assert_eq!(text, r#"{"v":2,"b":0,"at":5,"id":"x","e":"y"}"#);
}

#[test]
fn a_retired_cell_is_a_dash_and_a_32_digit_nonce() {
    let retired = tombstone().unwrap_or_default();
    assert_eq!(retired.len(), 33);
    assert!(body(&retired).is_ok_and(|live| live.is_none()));
    assert!(body(b"-short").is_err());
    assert!(body(b"").is_err());
    assert!(body(b"{}").is_ok_and(|live| live == Some(b"{}".as_slice())));
}

#[test]
fn a_bucket_holding_nothing_retires_and_an_empty_one_changes_nothing() {
    let mut empty = Bucket::default();
    let swept = lapse(&mut empty, 0, SystemTime::now());
    assert!(matches!(swept, Swap::Retire(0, false)));
}

#[test]
fn issuer_refuses_without_at_rest_key_even_with_issuer_signing_key() {
    let der = super::sign::Es256Key::generate_pkcs8().expect("es256 key");
    let b64 = busbar_plugin_sdk::codec::base64_encode(&der);
    let doc = format!(
        "config_version: 1\n\
         public_url: \"http://127.0.0.1:8080\"\n\
         store: {{module: memory}}\n\
         auth: {{chain: [anonymous]}}\n\
         issuer:\n  signing_key: \"{b64}\"\n"
    );
    let settled = busbar_config::load::read(&doc).expect("config parses");
    let refusals = super::judge(&settled);
    assert!(
        refusals
            .iter()
            .any(|r| r.contains("auth.signing_key") && r.contains("at-rest key")),
        "issuer without auth.signing_key must fail closed even when issuer.signing_key is set: {refusals:?}"
    );
}
