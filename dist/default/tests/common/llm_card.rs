// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

// shared by several test binaries; each uses a subset
#![allow(dead_code)]

//! One lane of the llm plane's card (`pools.rate_card.<model>`), complete: every class the linked
//! plane declares priced at the exact figure a 1.5.5 card billed it at. A present card silent on a
//! declared class refuses boot (BUSBAR-3118), so a test that prices a model writes its lane here.

use std::fmt::Display;

/// The classes the linked llm plane declares beside its four token classes and its request fee
/// (plane-llm `OPEN_CLASSES` then its Interactions tier classes), in its order.
pub const OPEN_CLASSES: [&str; 40] = [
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

/// The cache-write classes partitioned by time to live: 1.5.5 billed every cache write at the
/// lane's write rate, so they price at it.
const TTL_WRITES: [&str; 2] = ["cache_write_30m", "cache_write_12h"];

/// The `units` of a lane priced per token at `input` and `output` micro-units, as 1.5.5 billed a
/// card naming only those two: `cache_read` at 0, every cache write (`cache_write` and its TTL
/// partitions) at the input rate (1.5.5's write rate when the lane named none), every other declared
/// class at 0. Flow YAML (`{ input: .., .. }`), the figures exactly as given.
pub fn units(input: impl Display, output: impl Display) -> String {
    let mut out =
        format!("{{ input: {input}, output: {output}, cache_read: 0, cache_write: {input}");
    for class in OPEN_CLASSES {
        if TTL_WRITES.contains(&class) {
            out.push_str(&format!(", {class}: {input}"));
        } else {
            out.push_str(&format!(", {class}: 0"));
        }
    }
    out.push_str(" }");
    out
}

/// [`units`] as a JSON object's text, for a test that writes its deployment as JSON.
pub fn units_json(input: impl Display, output: impl Display) -> String {
    let mut out = format!(
        "{{\"input\": {input}, \"output\": {output}, \"cache_read\": 0, \"cache_write\": {input}"
    );
    for class in OPEN_CLASSES {
        if TTL_WRITES.contains(&class) {
            out.push_str(&format!(", \"{class}\": {input}"));
        } else {
            out.push_str(&format!(", \"{class}\": 0"));
        }
    }
    out.push('}');
    out
}

/// One `pools.rate_card` entry (indented four spaces, inside the `pools:` block): `model` priced
/// as [`units`].
pub fn lane(model: &str, input: impl Display, output: impl Display) -> String {
    format!("    {model}: {{ units: {} }}\n", units(input, output))
}
