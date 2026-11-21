// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! #436 WipeProof rows: a mint or rotate answer carries a once-shown secret (the key's token, the
//! issued AWS secret access key), so it is built straight into wiped custody and no copy of the secret
//! is left in freed memory once the answer is dropped. Linux only (A23); the test binary runs on
//! jemalloc with freed pages kept mapped (lib.rs, `.cargo/config.toml`).

use axum::http::StatusCode;
use busbar_contract::canary_scan::WipeProof;
use busbar_contract::json::json;
use busbar_contract::secure::SecureVec;

use super::{answer_response, secret_key_answer, IssuedAnswer};

/// The key's fields as the answer shows them; no secret among them. A serde_json tree, as the
/// mint and rotate handlers build it, so its numbers carry serde_json's own token.
fn view() -> serde_json::Value {
    serde_json::json!({
        "id": "vk_wipe",
        "name": "wipe-proof",
        "state": "active",
        "expires_at": 1_900_000_000_u64,
        "group_provisioned": false,
        "credentials": []
    })
}

#[test]
fn a_mint_or_rotate_answer_leaves_no_copy_of_its_token() {
    let view = view();
    let proof = WipeProof::text();
    {
        let token = proof.text_payload();
        let answer = secret_key_answer(&view, token.as_str(), None).expect("an answer");
        assert!(answer.len() > token.as_str().len());
    }
    proof.assert_absent("the mint/rotate answer's token");
}

#[test]
fn a_mint_answer_leaves_no_copy_of_its_issued_secret() {
    let view = view();
    let proof = WipeProof::text();
    {
        let secret = proof.text_payload();
        let issued = IssuedAnswer {
            kind: "aws-sigv4",
            public_id: "AKIAWIPEPROOF0000001",
            secret: secret.as_str(),
        };
        let answer =
            secret_key_answer(&view, "bb_live_not_the_canary", Some(issued)).expect("an answer");
        assert!(answer.len() > secret.as_str().len());
    }
    proof.assert_absent("the mint answer's issued secret");
}

#[test]
fn a_key_answer_sent_as_a_response_leaves_no_copy_once_the_response_is_dropped() {
    let proof = WipeProof::text();
    {
        let token = proof.text_payload();
        let mut answer = SecureVec::new();
        answer.extend_from_slice(token.as_str().as_bytes());
        let response = answer_response(StatusCode::CREATED, &answer);
        assert_eq!(response.status(), StatusCode::CREATED);
    }
    proof.assert_absent("the key answer's response body");
}

/// The answer reads as the view with the secrets beside it, whatever bytes they hold.
#[test]
fn a_key_answer_is_the_view_with_its_secrets_escaped() {
    let view = view();
    let issued = IssuedAnswer {
        kind: "aws-sigv4",
        public_id: "AKIA0000",
        secret: "s/e\"c\\r\u{1}t",
    };
    let answer = secret_key_answer(&view, "tok\"en\n", Some(issued)).expect("an answer");
    let read = busbar_contract::json::parse_value(answer.as_slice()).expect("JSON");
    let want = json!({
        "id": "vk_wipe",
        "name": "wipe-proof",
        "state": "active",
        "expires_at": 1_900_000_000_u64,
        "group_provisioned": false,
        "credentials": [],
        "token": "tok\"en\n",
        "issued": [{"kind": "aws-sigv4", "public_id": "AKIA0000", "secret": "s/e\"c\\r\u{1}t"}]
    });
    assert_eq!(read, want);
    let bare = secret_key_answer(&serde_json::json!({}), "t", None).expect("an answer");
    assert_eq!(bare.as_slice(), br#"{"token":"t"}"#);
    assert!(secret_key_answer(&serde_json::json!([]), "t", None).is_none());
}
