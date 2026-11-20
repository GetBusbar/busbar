// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The one 401 in a route's own dialect (CF8-DECISIONS-AUTHSHAPE): a route whose plane declares it
//! renders every refusal there (D_REFUSAL_ENVELOPE) answers an unverified caller core's 401 in that
//! plane's error envelope; a route whose plane declares none answers core's own bytes. On both, a
//! caller with no credential and one with a credential nobody issued receive the same status and
//! the same body bytes, and the challenge core writes: nothing tells them which check failed.
//! Every fact asserted crossed a socket of the real binary.

#![cfg(unix)]

mod common;
mod e2e_support;

use e2e_support::{bearer, send, Reply};

/// A credential nobody issued.
const NOT_ISSUED: &str = "bbk_not_a_key_anyone_issued";

/// The two unverified callers: no credential, and one nobody issued.
const CALLERS: [(&str, Option<&str>); 2] = [
    ("no credential", None),
    ("a credential nobody issued", Some(NOT_ISSUED)),
];

/// One JSON POST as `credential` presents it (none: no `Authorization` field).
fn post(port: u16, path: &str, credential: Option<&str>, body: &[u8]) -> Reply {
    let authorization = credential.map(bearer);
    let mut headers = vec![("Content-Type", "application/json")];
    if let Some(authorization) = &authorization {
        headers.push(("Authorization", authorization.as_str()));
    }
    send(port, "POST", path, &headers, body)
}

#[cfg(linked_section_decisions)]
mod decisions {
    use super::{post, CALLERS};
    use crate::common;
    use crate::e2e_support::{Deployment, Scripted};
    use busbar_contract::json::json;

    /// The jev dialect's authentication refusal (TypeSafe OpenAPI 0.2.0 error envelope), carrying
    /// core's own words for the 401.
    const JEV_UNVERIFIED: &[u8] =
        br#"{"detail":{"error_type":"authentication_error","message":"authentication required"}}"#;

    /// A decisions request on the jev route.
    const DECIDE: &[u8] = br#"{"model":"jev-1","state":{"amount":7}}"#;

    #[test]
    fn a_decisions_route_answers_the_one_401_in_the_jev_envelope() {
        let upstream = Scripted::start(200, &json!({"request_id": "never", "answers": {}}));
        let decisions = common::boot::free_port();
        // This date is the release of this synthetic relay fixture, not a provider model.
        let node = Deployment::new("unverified-jev")
            .decisions_provider("typesafe", "jev", &upstream.url("/"))
            .section(&format!(
                "decisions:\n  ingress: {{ listen: \"127.0.0.1:{decisions}\" }}\n  \
                 insecure_transport: {{ accept: plaintext, reason: \"loopback test upstream\" }}\n  \
                 catalog:\n    jev-1:\n      \
                 description: \"Busbar Decisions unverified test fixture (not a provider model)\"\n      \
                 release_date: \"2026-11-09\"\n  \
                 models:\n    jev-1:\n      provider: typesafe\n  \
                 rate_card:\n    jev-1: {{ units: {{ decision: 1, request: 0, input_tokens: 0, output_tokens: 0 }} }}\n"
            ))
            .boot();

        let mut seen = Vec::new();
        for (caller, credential) in CALLERS {
            let routed = post(decisions, "/v1/systemone", credential, DECIDE);
            // The same caller on no route at all: core's own answer, which a route without a
            // renderer also gives.
            let unrouted = post(node.data, "/no/such/path", credential, b"{}");
            assert!(
                unrouted.is_the_unverified_answer(),
                "[{caller}] no route: core's own bytes: {} {}",
                unrouted.status,
                unrouted.text()
            );
            assert_eq!(routed.status, 401, "[{caller}]: {}", routed.text());
            assert_eq!(
                routed.body,
                JEV_UNVERIFIED,
                "[{caller}] the jev route answers its dialect's authentication_error: {}",
                routed.text()
            );
            assert_eq!(
                routed.header("content-type"),
                Some("application/json"),
                "[{caller}]"
            );
            let challenge = routed.header("www-authenticate");
            assert!(
                challenge.is_some_and(|value| value.starts_with("Bearer")),
                "[{caller}] a 401 carries core's challenge: {challenge:?}"
            );
            assert_eq!(
                challenge,
                unrouted.header("www-authenticate"),
                "[{caller}] the challenge is core's, whoever writes the body"
            );
            seen.push((caller, routed));
        }
        let (first_caller, first) = &seen[0];
        for (caller, reply) in &seen[1..] {
            assert_eq!(
                (reply.status, &reply.body),
                (first.status, &first.body),
                "{caller} is told something {first_caller} is not"
            );
            assert_eq!(
                reply.header_names(),
                first.header_names(),
                "{caller} is told something {first_caller} is not: a header"
            );
        }
        assert_eq!(
            upstream.posts(""),
            0,
            "nothing an unverified caller sent reached the provider"
        );
    }
}

#[cfg(linked_section_pools)]
mod llm {
    use super::{post, CALLERS};
    use crate::e2e_support::{chat_answer, llm, Scripted, CHAT};

    #[test]
    fn an_llm_route_answers_the_one_401_in_core_bytes() {
        let upstream = Scripted::start(200, &chat_answer(1, 1));
        let node = llm("unverified-llm", &upstream, None).boot();
        for (caller, credential) in CALLERS {
            let reply = post(node.data, "/v1/chat/completions", credential, CHAT);
            assert!(
                reply.is_the_unverified_answer(),
                "[{caller}] an LLM route keeps core's bytes: {} {:?} {}",
                reply.status,
                reply.header("content-type"),
                reply.text()
            );
        }
        assert_eq!(upstream.posts(""), 0, "nothing reached the provider");
    }
}
