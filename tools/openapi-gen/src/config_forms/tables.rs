// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Input tables owned by the kernel and contract, rather than admin readback DTOs.
use serde_json::{json, Map, Value};

fn reference(name: &str) -> Value {
    json!({"$ref": format!("#/$defs/{name}")})
}

fn nullable(value: Value) -> Value {
    json!({"anyOf": [value, {"type": "null"}], "default": null})
}

fn unsigned(maximum: u64) -> Value {
    json!({"type":"integer", "minimum":0, "maximum":maximum,
        "x-busbar-integer-token":"unsigned"})
}

fn defaulted(mut value: Value, default: Value) -> Value {
    value["default"] = default;
    value
}

fn object(properties: Value, required: &[&str]) -> Value {
    json!({"type":"object", "properties":properties, "required":required,
        "additionalProperties":false})
}

pub(super) fn definitions() -> Map<String, Value> {
    let string = json!({"type":"string"});
    let strings = json!({"type":"array", "items":{"type":"string"}});
    let u64_value = unsigned(u64::MAX);
    let mut defs = Map::new();
    defs.insert(
        "ProviderHealth".into(),
        object(
            json!({
                "mode":{"type":"string","enum":["none","dead","active"],"default":"none"},
                "interval_secs":nullable(u64_value.clone()),
                "timeout_secs":nullable(u64_value.clone())
            }),
            &[],
        ),
    );
    defs.insert(
        "UpstreamCredentials".into(),
        json!({"type":"string","enum":["own","passthrough"]}),
    );
    for (name, deployment) in [
        ("ProviderDeployment", true),
        ("ProviderCatalogEntry", false),
    ] {
        let mut properties = Map::new();
        for name in [
            "protocol",
            "base_url",
            "path",
            "path_base",
            "token_url",
            "scope",
            "subject",
        ] {
            properties.insert(
                name.into(),
                if !deployment && matches!(name, "protocol" | "base_url") {
                    string.clone()
                } else {
                    nullable(string.clone())
                },
            );
        }
        properties.insert("auth".into(), nullable(json!({"type":"string",
            "x-busbar-runtime-validation":"Must name an outbound style declared by an admitted auth plugin."})));
        properties.insert("health".into(), nullable(reference("ProviderHealth")));
        let error_map = json!({"type":"object","additionalProperties":{"type":"string"}});
        properties.insert(
            "error_map".into(),
            if deployment {
                nullable(error_map)
            } else {
                defaulted(error_map, json!({}))
            },
        );
        properties.insert(
            "allow_metadata_hosts".into(),
            if deployment {
                nullable(strings.clone())
            } else {
                defaulted(strings.clone(), json!([]))
            },
        );
        if deployment {
            properties.insert("api_key".into(), reference("SecretRef"));
            properties.insert(
                "allow_private".into(),
                json!({"type":"boolean","default":false}),
            );
            properties.insert(
                "insecure_transport".into(),
                nullable(reference("InsecureTransport")),
            );
        }
        let mut schema = object(
            Value::Object(properties),
            if deployment {
                &["api_key"]
            } else {
                &["protocol", "base_url"]
            },
        );
        schema["additionalProperties"] = json!(true);
        schema["x-busbar-opaque-options"] = json!({"owner":"speaking-plane", "validation":"Additional keys are validated against the loaded plane's provider-key descriptor and protocol capabilities; this schema does not enumerate protocol options."});
        schema["x-busbar-runtime-validation"] = json!([
            "Loaded auth styles and plane descriptors",
            "Provider/catalog resolution and credential trust scope",
            "Destination and protocol capability validation"
        ]);
        defs.insert(name.into(), schema);
    }
    for words in set_plane_words() {
        member_set_definitions(&mut defs, &words);
    }
    defs
}

/// The pointer a plane declares when its member sets sit directly in its block.
const DIRECT_SET_PATH: &str = "/*";

/// The words of every admitted plane whose member sets sit directly in its block, in plane order.
/// Core names no plane: the member-set tables below exist once per declaring plane, named from its
/// words.
fn set_plane_words() -> impl Iterator<Item = busbar_contract::member_set::MemberSetWords> {
    busbar_kernel::plane_driver::registry::plane_decls()
        .iter()
        .filter(|decl| {
            decl.member_set_paths.contains(&DIRECT_SET_PATH) && !decl.config_section.is_empty()
        })
        .map(|decl| decl.words)
}

/// A declared word as a schema component name part: `member set` -> `MemberSet`.
fn pascal(word: &str) -> String {
    let mut out = String::new();
    for piece in word.split(|c: char| !c.is_alphanumeric()) {
        let mut chars = piece.chars();
        if let Some(first) = chars.next() {
            out.extend(first.to_uppercase());
            out.push_str(chars.as_str());
        }
    }
    out
}

/// A declared word as a document key: `member set` -> `member_set`.
fn snake(word: &str) -> String {
    word.split(|c: char| !c.is_alphanumeric())
        .filter(|piece| !piece.is_empty())
        .collect::<Vec<_>>()
        .join("_")
}

/// The member registration and member-set tables of ONE declaring plane, every component and key
/// named from its declared words (`<Set><Part>`, `<Member>`, `<Sets>`).
pub(super) fn member_set_definitions(
    defs: &mut Map<String, Value>,
    words: &busbar_contract::member_set::MemberSetWords,
) {
    let set = pascal(words.set);
    let part = |suffix: &str| format!("{set}{suffix}");
    let member_key = snake(words.member);
    let string = json!({"type":"string"});
    let strings = json!({"type":"array", "items":{"type":"string"}});
    let boolean = json!({"type":"boolean"});
    let u64_value = unsigned(u64::MAX);
    let usize_value = unsigned(usize::MAX as u64);
    let u32_value = unsigned(u64::from(u32::MAX));
    let mut registration = Map::new();
    registration.insert("provider".into(), string.clone());
    registration.insert("resource".into(), nullable(json!({"type":"string","minLength":1,"maxLength":128,"pattern":"^[^\\u0000-\\u001F\\u007F-\\u009F]+$","description":"Opaque selected-rate identity; canonical host validation also limits it to 128 UTF-8 bytes."})));
    registration.insert("max_requests".into(), json!({"type":"integer","minimum":i64::MIN,"maximum":i64::MAX,"default":-1,"x-busbar-integer-token":"signed"}));
    registration.insert("max_concurrent".into(), nullable(usize_value.clone()));
    registration.insert("default_max_tokens".into(), nullable(u32_value.clone()));
    registration.insert(format!("upstream_{member_key}"), nullable(string.clone()));
    registration.insert("attempt_timeout_ms".into(), nullable(u64_value.clone()));
    registration.insert("reasoning".into(), nullable(boolean.clone()));
    registration.insert("prompt_caching".into(), nullable(boolean.clone()));
    let mut entry = object(Value::Object(registration), &["provider"]);
    entry["x-busbar-runtime-validation"] = json!([
        "Provider and protocol resolution",
        "Positive concurrency/token limits and supported semaphore capacity"
    ]);
    defs.insert(pascal(words.member), entry);
    let mut rich = Map::new();
    rich.insert(member_key.clone(), string.clone());
    rich.insert("weight".into(), defaulted(u32_value.clone(), json!(1)));
    rich.insert("context_max".into(), nullable(usize_value.clone()));
    rich.insert("tier".into(), nullable(string.clone()));
    rich.insert("attempt_timeout_ms".into(), nullable(u64_value.clone()));
    rich.insert("reasoning".into(), nullable(boolean));
    rich.insert("tags".into(), defaulted(strings.clone(), json!([])));
    defs.insert(
        part("RichMember"),
        object(Value::Object(rich), &[member_key.as_str()]),
    );
    defs.insert(
        part("Member"),
        json!({"oneOf":[string,reference(&part("RichMember"))]}),
    );
    defs.insert(
        part("BreakerTrip"),
        object(
            json!({
                "mode":{"type":"string","enum":["error_rate","consecutive"],"default":"error_rate"},
                "window_secs":defaulted(u64_value.clone(),json!(30)),
                "threshold":{"type":"number","default":0.5},
                "min_requests":defaulted(usize_value.clone(),json!(5)),
                "consecutive_n":defaulted(u32_value.clone(),json!(3))
            }),
            &[],
        ),
    );
    defs.insert(
        part("Breaker"),
        object(
            json!({
                "base_cooldown_secs":defaulted(u64_value.clone(),json!(15)),
                "max_cooldown_secs":defaulted(u64_value.clone(),json!(120)),
                "trip":nullable(reference(&part("BreakerTrip")))
            }),
            &[],
        ),
    );
    defs.insert(
        part("Failover"),
        object(
            json!({
                "timeout_secs":defaulted(u64_value.clone(),json!(120)),
                "exclusions":nullable(strings.clone()),
                "max_hops":defaulted(usize_value,json!(3))
            }),
            &[],
        ),
    );
    let nonempty = json!({"type":"string","pattern":"\\S"});
    // The fallback key is core's one kind word on every plane, never the plane's set noun: the
    // same constant the reader takes (`config::sets::FALLBACK_KEY`).
    let fallback_key = busbar_kernel::config::sets::FALLBACK_KEY;
    let mut fallback = Map::new();
    fallback.insert(fallback_key.into(), nonempty.clone());
    defs.insert(
        part("OnExhausted"),
        json!({"oneOf":[
            {"type":"string","enum":["reject","least_bad"]},
            object(Value::Object(fallback), &[fallback_key]),
            object(json!({"queue":object(json!({"max_ms":u64_value}), &["max_ms"])}), &["queue"])
        ]}),
    );
    defs.insert(
        part("Affinity"),
        object(
            json!({
                "mode":{"type":"string","enum":["session"],"default":"session"},
                "header_name":nullable(string.clone())
            }),
            &[],
        ),
    );
    let hook = json!({"oneOf":[nonempty,object(json!({"strategy":nonempty}), &["strategy"])]});
    let mut hooks = json!({"type":"array","items":hook,
        "contains":{"anyOf":[{"type":"object"},{"enum":["weighted","cheapest","fastest","least_busy","usage"]}]},
        "minContains":0,"maxContains":1});
    hooks = nullable(hooks);
    let mut definition = object(
        json!({
            "members":defaulted(json!({"type":"array","items":reference(&part("Member"))}),json!([])),
            "breaker":nullable(reference(&part("Breaker"))),
            "failover":nullable(reference(&part("Failover"))),
            "on_exhausted":nullable(reference(&part("OnExhausted"))),
            "affinity":nullable(reference(&part("Affinity"))),
            "hooks":hooks,
            "upstream_credentials":nullable(reference("UpstreamCredentials")),
            "weights":defaulted(json!({"type":"object","additionalProperties":u32_value}),json!({})),
            "tier":nullable(string),
            "attempt_timeout_ms":nullable(unsigned(u64::MAX)),
            "repeatable":defaulted(strings.clone(),json!([]))
        }),
        &[],
    );
    definition["x-busbar-runtime-validation"] = json!([
        "Member/hook/fallback references, admitted modules and trust scope",
        "Breaker, timeout and queue constraints including resolved failover budget",
        "Plane-specific member interchangeability and repeatable operation validation"
    ]);
    defs.insert(set.clone(), definition.clone());
    // split_section deliberately deserializes each entry through the YAML Value tree. Its sequence
    // and map visitors normalize null to empty; direct JSON deserialization of one set does not.
    // Keep that document grammar distinct rather than weakening the direct set input schema.
    let mut document_member = defs[&part("RichMember")].clone();
    document_member["properties"]["tags"] = nullable(defaulted(strings.clone(), json!([])));
    defs.insert(part("DocumentRichMember"), document_member);
    defs.insert(
        part("DocumentMember"),
        json!({"oneOf":[
        {"type":"string"},reference(&part("DocumentRichMember"))]}),
    );
    for field in ["members", "weights", "repeatable"] {
        let mut value = definition["properties"][field].take();
        if field == "members" {
            value["items"] = reference(&part("DocumentMember"));
        }
        definition["properties"][field] = nullable(value);
    }
    defs.insert(part("Document"), nullable(definition));
    let sets = pascal(words.sets);
    let validation = format!(
        "{sets}Cfg requires a registered owning plane; reserved hooks are attached before per-{set_word} hooks, and per-{set_word} upstream_credentials replaces the section default (own when absent).",
        set_word = words.set
    );
    defs.insert(
        sets,
        json!({"type":"object","properties":{
        "hooks":nullable(defaulted(strings,json!([]))),
        "upstream_credentials":reference("UpstreamCredentials")
    },"additionalProperties":reference(&part("Document")),
        "x-busbar-reserved-keys":["hooks","upstream_credentials"],
        "x-busbar-runtime-validation":validation}),
    );
}

#[cfg(test)]
#[path = "tables_tests.rs"]
mod tests;
