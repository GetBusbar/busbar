// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! CF8-LLM-MODEL-OPTIONAL, SECURITY + MONEY, on the real binary: the OpenAI specification makes the
//! body's `model` optional on `POST /v1/moderations`, `/v1/images/generations` and `/v1/responses`. The
//! llm plane's `pools.default_models` (plane-llm docs/configuration.md) names, per operation, the model
//! or pool such a request is routed to, exactly as if the body had named it. What crosses the socket:
//!
//! - unset, a model-less moderation is the 400 `Missing required parameter: 'model'.` and the
//!   provider is never dialled (deny by default; no model is invented);
//! - set, a key granted the default's pool is served; a key NOT granted it gets the same 403 a body
//!   naming that pool gets, and the provider is never dialled (a default never widens a grant);
//! - set, a model-less image generation is billed exactly as the same request naming the default
//!   (the rate card's `images` rate times the far end's image count, nothing more).
//!
//! A scripted provider on loopback plays the far end.

#![cfg(unix)]
#![cfg(all(
    linked_section_pools,
    linked_section_tools,
    linked_section_agents,
    linked_section_decisions,
    linked_section_streams
))]

mod common;
mod e2e_support;

use std::time::Instant;

use busbar_contract::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Value};
use e2e_support::{post_json, Deployment, Node, Scripted, WAIT};

/// The moderation model, and the pool over it the default names.
const MOD_MODEL: &str = "mod-model";
const MOD_POOL: &str = "mod-pool";
/// The image model, and the pool over it the default names.
const IMG_MODEL: &str = "img-model";
const IMG_POOL: &str = "img-pool";
/// A pool over another model: what the ungranted key holds instead.
const OTHER_MODEL: &str = "other-model";
const OTHER_POOL: &str = "other-pool";

/// The `images` rate of the image model, in micro-units per image.
const IMAGE_RATE: u128 = 5000;
/// How many images the scripted far end answers with.
const IMAGES: u128 = 2;

/// The open classes the llm plane declares beside its token classes (a present rate card is
/// complete: BUSBAR-3118); every one is priced explicitly, `images` at `images` and the rest at 0.
const OPEN_CLASSES: &[&str] = &[
    "search_units",
    "classifications",
    "web_fetch_requests",
    "unitemized_tokens",
    "images",
    "audio_ms",
    "guardrail_automated_reasoning_policies",
    "guardrail_automated_reasoning_policy_units",
    "guardrail_content_policy_image_units",
    "guardrail_content_policy_units",
    "guardrail_contextual_grounding_policy_units",
    "guardrail_sensitive_information_policy_free_units",
    "guardrail_sensitive_information_policy_units",
    "guardrail_topic_policy_units",
    "guardrail_word_policy_units",
    "cache_write_30m",
    "cache_write_12h",
    "code_execution_requests",
    "image_tool_uncached_text_input_tokens",
    "image_tool_cached_text_input_tokens",
    "image_tool_text_input_cache_unknown_tokens",
    "image_tool_uncached_image_input_tokens",
    "image_tool_cached_image_input_tokens",
    "image_tool_image_input_cache_unknown_tokens",
    "image_tool_uncached_input_tokens",
    "image_tool_cached_input_tokens",
    "image_tool_input_cache_unknown_tokens",
    "image_tool_text_output_tokens",
    "image_tool_image_output_tokens",
    "image_tool_output_tokens",
    "image_generation_completed_calls",
    "code_interpreter_completed_calls",
    "hosted_shell_completed_calls",
    "characters",
    "interactions_flex_input_tokens",
    "interactions_flex_output_tokens",
    "interactions_flex_cache_read_tokens",
    "interactions_priority_input_tokens",
    "interactions_priority_output_tokens",
    "interactions_priority_cache_read_tokens",
];

/// One `rate_card:` entry: every token class free, `images` at `images`, every other open class 0.
fn rate_entry(model: &str, images: u128) -> String {
    let units: Vec<String> = OPEN_CLASSES
        .iter()
        .map(|class| {
            if *class == "images" {
                format!("{class}: {images}")
            } else {
                format!("{class}: 0")
            }
        })
        .collect();
    format!(
        "  {model}: {{ units: {{ input: 0, output: 0, cache_read: 0, cache_write: 0, {} }} }}\n",
        units.join(", ")
    )
}

/// The deployment: one keyless OpenAI provider at `upstream`, the three models each in its own pool,
/// every model priced, and `defaults` (the lines under `default_models:`, or none).
fn deployment(tag: &str, upstream: &Scripted, defaults: Option<&str>) -> Node {
    // One `pools:` block, the llm plane's root term: its models, its pools, its plaintext
    // acceptance, its rate card and its fees (a stamped document has no root `models:`, `llm:` or
    // `rate_card:`).
    let mut pools = format!(
        "pools:\n  models:\n    {MOD_MODEL}:\n      provider: mock\n    {IMG_MODEL}:\n      \
         provider: mock\n    {OTHER_MODEL}:\n      provider: mock\n  \
         {MOD_POOL}:\n    members:\n      - {{ model: {MOD_MODEL} }}\n  \
         {IMG_POOL}:\n    members:\n      - {{ model: {IMG_MODEL} }}\n  \
         {OTHER_POOL}:\n    members:\n      - {{ model: {OTHER_MODEL} }}\n  \
         insecure_transport: {{ accept: plaintext, reason: \"loopback scripted upstream\" }}\n  \
         rate_card:\n  {}  {}  {}  fees: {{ per_request: 0 }}\n",
        rate_entry(MOD_MODEL, 0),
        rate_entry(IMG_MODEL, IMAGE_RATE),
        rate_entry(OTHER_MODEL, 0)
    );
    if let Some(defaults) = defaults {
        pools.push_str(&format!("  default_models:\n{defaults}"));
    }
    Deployment::new(tag)
        .keyless_provider("mock", "openai", &upstream.url(""))
        .section(&pools)
        .boot()
}

fn moderation_answer() -> Value {
    json!({
        "id": "modr-1",
        "model": "omni-moderation-latest",
        "results": [{ "flagged": false, "categories": { "violence": false },
                      "category_scores": { "violence": 0.01 } }]
    })
}

/// A decimal integer written as a JSON number or as a string.
fn exact(value: &Value) -> Option<u128> {
    value
        .as_u64()
        .map(u128::from)
        .or_else(|| value.as_str().and_then(|s| s.parse().ok()))
}

/// The key's usage row once it carries `requests` calls (filed on the flush interval).
fn filed(node: &Node, key: &str, requests: u128) -> Value {
    let deadline = Instant::now() + WAIT;
    loop {
        let reply = node.operator("GET", "/api/v1/admin/usage", None);
        assert_eq!(reply.status, 200, "the usage read: {}", reply.text());
        let usage = reply.json();
        let row = usage["by_key"]
            .as_array()
            .and_then(|rows| rows.iter().find(|row| row["id"] == key))
            .cloned();
        if row.as_ref().and_then(|row| exact(&row["requests"])) == Some(requests) {
            return row.expect("the key's row");
        }
        assert!(
            Instant::now() < deadline,
            "the engine never filed {requests} request(s) for the key: {usage}"
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

#[test]
fn e2e_default_models_unset_keeps_the_missing_model_refusal_and_dials_nothing() {
    let upstream = Scripted::start(200, &moderation_answer());
    let node = deployment("default-models-unset", &upstream, None);
    let key = node.mint(&json!({ "name": "unset", "allowed_pools": ["*"] }));
    let reply = post_json(
        node.data,
        "/v1/moderations",
        &key.token,
        json!({ "input": "is this fine?" }).to_string().as_bytes(),
    );
    assert_eq!(reply.status, 400, "{}", reply.text());
    assert_eq!(
        reply.json()["error"]["message"],
        "Missing required parameter: 'model'.",
        "{}",
        reply.text()
    );
    assert_eq!(
        upstream.posts("moderations"),
        0,
        "nothing reached the provider"
    );
}

#[test]
fn e2e_default_models_route_a_granted_key_and_refuse_an_ungranted_one_403() {
    let upstream = Scripted::start(200, &moderation_answer());
    let node = deployment(
        "default-models-grant",
        &upstream,
        Some(&format!("    moderations: {MOD_POOL}\n")),
    );
    let granted = node.mint(&json!({ "name": "granted", "allowed_pools": [MOD_POOL] }));
    let ungranted = node.mint(&json!({ "name": "ungranted", "allowed_pools": [OTHER_POOL] }));
    let model_less = json!({ "input": "is this fine?" }).to_string();

    let served = post_json(
        node.data,
        "/v1/moderations",
        &granted.token,
        model_less.as_bytes(),
    );
    assert_eq!(
        served.status,
        200,
        "the granted key is served: {}",
        served.text()
    );
    assert_eq!(
        served.json()["results"][0]["flagged"],
        false,
        "{}",
        served.text()
    );
    assert_eq!(upstream.posts("moderations"), 1);

    let refused = post_json(
        node.data,
        "/v1/moderations",
        &ungranted.token,
        model_less.as_bytes(),
    );
    assert_eq!(
        refused.status,
        403,
        "a key not granted the default's pool is refused: {}",
        refused.text()
    );
    // The same answer the body naming the default's pool gets: a default never widens a grant.
    let named = post_json(
        node.data,
        "/v1/moderations",
        &ungranted.token,
        json!({ "model": MOD_POOL, "input": "is this fine?" })
            .to_string()
            .as_bytes(),
    );
    assert_eq!(named.status, 403, "{}", named.text());
    assert_eq!(
        upstream.posts("moderations"),
        1,
        "an ungranted request reached the provider"
    );
}

#[test]
fn e2e_default_models_bill_a_model_less_image_exactly_as_the_named_one() {
    // A dall-e answer of [`IMAGES`] images and no usage object: it bills per image.
    let upstream = Scripted::start(
        200,
        &json!({ "created": 1_700_000_000u64,
                 "data": [{ "url": "https://images.example/0" }, { "url": "https://images.example/1" }] }),
    );
    let node = deployment(
        "default-models-images",
        &upstream,
        Some(&format!("    images_generations: {IMG_POOL}\n")),
    );
    let model_less = node.mint(&json!({ "name": "model-less", "allowed_pools": [IMG_POOL] }));
    let named = node.mint(&json!({ "name": "named", "allowed_pools": [IMG_POOL] }));

    for (key, body) in [
        (&model_less, json!({ "prompt": "a lighthouse", "n": 2 })),
        (
            &named,
            json!({ "model": IMG_POOL, "prompt": "a lighthouse", "n": 2 }),
        ),
    ] {
        let reply = post_json(
            node.data,
            "/v1/images/generations",
            &key.token,
            body.to_string().as_bytes(),
        );
        assert_eq!(reply.status, 200, "{body}: {}", reply.text());
    }
    assert_eq!(upstream.posts("images/generations"), 2);
    for key in [&model_less, &named] {
        let row = filed(&node, key.id.as_str(), 1);
        assert_eq!(
            exact(&row["spend_micros"]),
            Some(IMAGES * IMAGE_RATE),
            "billed at the image model's exact rate: {row}"
        );
    }
}
