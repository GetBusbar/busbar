// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ONE LISTING PATH, MORE THAN ONE PLANE (card CM-15): TypeSafe's published OpenAPI 0.2.0 defines
//! `GET /v1/models` answering `ModelMetadataList` (`{"models":[{name, description,
//! release_date}]}`, all three members required), and the LLM plane answers the same path with
//! the OpenAI envelope (`{"object":"list","data":[...]}`). Both planes declare the path as a
//! listing; core lists, per declaring plane, the members of that plane's own walk kind the key may
//! see, and picks the plane that renders by kinds alone. Through the real binary:
//!
//! - a key granted only a decisions model reads the decisions listing, in the jev shape;
//! - a key granted only an LLM pool reads the OpenAI envelope, byte for byte what a node whose
//!   decisions plane lists nothing answers it;
//! - a key granted both reads the OpenAI envelope, listing both.

#![cfg(unix)]
#![cfg(all(linked_section_pools, linked_section_decisions))]

use crate::common;
use crate::e2e_support;

use busbar_contract::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Value};
use e2e_support::{bearer, chat_answer, send, Deployment, Node, Reply, Scripted};

/// The LLM pool and the model it routes.
const POOL: &str = "listed-pool";
const MODEL: &str = "listed-model";
/// The decisions model, and its catalog entry. This date is the release of this synthetic relay
/// fixture, not a provider model.
const DECISION: &str = "jev-1";
const DESCRIPTION: &str = "Busbar Decisions listing test fixture (not a provider model)";
const RELEASE_DATE: &str = "2026-11-09";

/// The LLM plane's block: one pool over one keyless loopback provider, priced.
fn pools_section() -> String {
    format!(
        "pools:\n  models:\n    {MODEL}:\n      provider: mock\n  \
         {POOL}:\n    members:\n      - {{ model: {MODEL} }}\n  \
         insecure_transport: {{ accept: plaintext, reason: \"loopback scripted upstream\" }}\n  \
         rate_card:\n{}  fees: {{ per_request: 0 }}\n",
        common::llm_card::lane(MODEL, 1, 1)
    )
}

/// The decisions plane's block: one jev model with its catalog entry.
fn decisions_section() -> String {
    format!(
        "decisions:\n  \
         insecure_transport: {{ accept: plaintext, reason: \"loopback test upstream\" }}\n  \
         catalog:\n    {DECISION}:\n      \
         description: \"{DESCRIPTION}\"\n      \
         release_date: \"{RELEASE_DATE}\"\n  \
         models:\n    {DECISION}:\n      provider: typesafe\n  \
         rate_card:\n    {DECISION}: {{ units: {{ decision: 1, request: 0, input_tokens: 0, output_tokens: 0 }} }}\n"
    )
}

/// A node serving the LLM pool, and the decisions model when `decisions` is set.
fn node(tag: &str, upstream: &Scripted, decisions: bool) -> Node {
    let mut deployment = Deployment::new(tag)
        .keyless_provider("mock", "openai", &upstream.url(""))
        .section(&pools_section());
    if decisions {
        deployment = deployment
            .decisions_provider("typesafe", "jev", &upstream.url("/"))
            .section(&decisions_section());
    }
    deployment.boot()
}

/// One `GET /v1/models` carrying this bearer, answered 200 in JSON.
fn models(node: &Node, token: &str) -> Reply {
    let authorization = bearer(token);
    let reply = send(
        node.data,
        "GET",
        "/v1/models",
        &[("Authorization", authorization.as_str())],
        &[],
    );
    assert_eq!(reply.status, 200, "GET /v1/models lists: {}", reply.text());
    assert!(
        reply
            .header("content-type")
            .is_some_and(|value| value.starts_with("application/json")),
        "GET /v1/models answers JSON: {:?}",
        reply.headers
    );
    reply
}

/// TypeSafe OpenAPI 0.2.0 `ModelMetadataList`: an object whose required `models` is an array of
/// `ModelMetadata`, each an object whose required `name`, `description` and `release_date` are
/// strings (the release date `YYYY-MM-DD`). Returns the listed names.
fn model_metadata_list(body: &Value) -> Vec<String> {
    let models = body["models"]
        .as_array()
        .unwrap_or_else(|| panic!("ModelMetadataList requires `models`, an array: {body}"));
    models
        .iter()
        .map(|model| {
            assert!(model.is_object(), "a ModelMetadata is an object: {model}");
            for member in ["name", "description", "release_date"] {
                assert!(
                    model[member].is_str(),
                    "ModelMetadata requires `{member}`, a string: {model}"
                );
            }
            let date = model["release_date"].as_str().unwrap_or_default();
            let digits = |range: std::ops::Range<usize>| {
                date.get(range)
                    .is_some_and(|part| part.bytes().all(|b| b.is_ascii_digit()))
            };
            assert!(
                date.len() == 10
                    && digits(0..4)
                    && date.as_bytes()[4] == b'-'
                    && digits(5..7)
                    && date.as_bytes()[7] == b'-'
                    && digits(8..10),
                "release_date is formatted YYYY-MM-DD: {model}"
            );
            model["name"].as_str().unwrap_or_default().to_owned()
        })
        .collect()
}

/// The `id`s of an OpenAI listing (`{"object":"list","data":[{"id",...}]}`).
fn openai_ids(body: &Value) -> Vec<String> {
    assert_eq!(
        body["object"].as_str(),
        Some("list"),
        "an OpenAI listing: {body}"
    );
    assert!(
        body.get("models").is_none(),
        "an OpenAI listing carries no `models`: {body}"
    );
    body["data"]
        .as_array()
        .unwrap_or_else(|| panic!("an OpenAI listing has `data`: {body}"))
        .iter()
        .map(|entry| {
            entry["id"]
                .as_str()
                .unwrap_or_else(|| panic!("every listed model has an `id`: {body}"))
                .to_owned()
        })
        .collect()
}

/// The proofs, named under the target so a run filtered by `e2e_decisions_models` selects them.
mod e2e_decisions_models {
    use super::*;

    #[test]
    fn a_key_granted_only_a_decisions_model_reads_the_jev_model_metadata_list() {
        let upstream = Scripted::start(200, &chat_answer(1, 1));
        let node = node("models-decisions", &upstream, true);
        let key = node.mint(&json!({ "name": "decisions-only", "allowed_decisions": [DECISION] }));

        let reply = models(&node, &key.token);
        let body = reply.json();
        assert_eq!(
            model_metadata_list(&body),
            vec![DECISION.to_owned()],
            "the key lists its one decisions model: {body}"
        );
        assert_eq!(
            body,
            json!({ "models": [{
                "name": DECISION,
                "description": DESCRIPTION,
                "release_date": RELEASE_DATE,
            }] }),
            "the model's catalog entry, nothing else"
        );
        assert_eq!(upstream.posts(""), 0, "a listing reaches no far end");
    }

    #[test]
    fn a_key_granted_only_an_llm_pool_reads_the_openai_envelope_as_before() {
        let upstream = Scripted::start(200, &chat_answer(1, 1));
        let both = node("models-llm-both", &upstream, true);
        let alone = node("models-llm-alone", &upstream, false);
        let grant = json!({ "name": "llm-only", "allowed_pools": [POOL] });
        let with_decisions = models(&both, &both.mint(&grant).token);
        let without = models(&alone, &alone.mint(&grant).token);

        let ids = openai_ids(&with_decisions.json());
        assert!(
            ids.iter().any(|id| id == POOL),
            "the key lists its granted pool: {ids:?}"
        );
        assert!(
            !ids.iter().any(|id| id == DECISION),
            "the key lists no decisions model it was not granted: {ids:?}"
        );
        assert_eq!(
            with_decisions.text(),
            without.text(),
            "a second plane declaring the path changes nothing an LLM-only key reads"
        );
    }

    #[test]
    fn a_key_granted_both_reads_the_openai_envelope_listing_both() {
        let upstream = Scripted::start(200, &chat_answer(1, 1));
        let node = node("models-both", &upstream, true);
        let key = node.mint(&json!({
            "name": "both",
            "allowed_pools": [POOL],
            "allowed_decisions": [DECISION],
        }));

        let ids = openai_ids(&models(&node, &key.token).json());
        for name in [POOL, DECISION] {
            assert!(
                ids.iter().any(|id| id == name),
                "the key lists `{name}`: {ids:?}"
            );
        }
    }
}
