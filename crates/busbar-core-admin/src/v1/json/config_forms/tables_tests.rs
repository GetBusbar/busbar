// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use serde::de::DeserializeOwned;
use serde_json::{json, Value};

fn agrees<T: DeserializeOwned>(name: &str, cases: &[Value]) {
    let mut schema = super::super::schema_document();
    // Retain the full definition graph, without inheriting a document-root shape.
    let mut definitions = schema["$defs"].take();
    // The member-set tables exist once per admitted declaring plane; this crate's tests link no
    // plane, so the llm plane's tables are generated here from its declared words, as an admitted
    // llm plane has them generated.
    super::member_set_definitions(
        definitions
            .as_object_mut()
            .expect("the schema document has $defs"),
        &LLM.words,
    );
    schema = json!({"$schema":"https://json-schema.org/draft/2020-12/schema",
        "x-busbar-settings-profile":"integer-token-v1", "$defs":definitions,
        "$ref":format!("#/$defs/{name}")});
    let validator = super::super::validator(&schema);
    for case in cases {
        let actual = serde_json::from_value::<T>(case.clone()).is_ok();
        assert_eq!(validator.is_valid(case), actual, "{name}: {case}");
    }
}

#[test]
fn provider_tables_match_owned_input_deserializers() {
    use busbar_kernel::config::providers::{ProviderDef, ProviderDeploy};
    agrees::<ProviderDeploy>(
        "ProviderDeployment",
        &[
            json!({"api_key":"none"}),
            json!({}),
            json!({"api_key":null}),
            json!({"api_key":{"env":"PROVIDER_KEY"},"base_url":null,"error_map":null,
            "allow_metadata_hosts":null,"health":null}),
            json!({"api_key":"none","future-plane-option":{"opaque":[1,null,true]}}),
            json!({"api_key":"none","health":{"mode":"active","interval_secs":0}}),
            json!({"api_key":"none","health":{"mode":"wrong"}}),
            json!({"api_key":"none","health":{"interval_secs":1.0}}),
            json!({"api_key":"none","health":{"unknown":true}}),
            json!({"api_key":"none","error_map":{"429":"busy"}}),
            json!({"api_key":"none","error_map":{"429":429}}),
        ],
    );
    agrees::<ProviderDef>(
        "ProviderCatalogEntry",
        &[
            json!({"protocol":"opaque","base_url":"http://localhost"}),
            json!({"protocol":"opaque"}),
            json!({"base_url":"http://localhost"}),
            json!({"protocol":null,"base_url":"http://localhost"}),
            json!({"protocol":"opaque","base_url":"http://localhost","error_map":null}),
            json!({"protocol":"opaque","base_url":"http://localhost","allow_metadata_hosts":null}),
            json!({"protocol":"opaque","base_url":"http://localhost","health":null,
            "future-plane-option":{"value":true}}),
        ],
    );
}

/// One model entry read by the one member reader (`config::member_sets::read_members`), as a serde
/// type. Only core's member keys are judged here: the plane's own (`default_max_tokens`, `reasoning`,
/// `prompt_caching`, `upstream_model`) are its schema's and its check's, so no case states one.
struct OneModel;

impl<'de> serde::Deserialize<'de> for OneModel {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use busbar_contract::yaml::Value;
        let entry = busbar_contract::yaml::untyped(deserializer)?;
        let models = Value::Map(vec![(Value::from("m"), entry)]);
        let block = Value::Map(vec![(Value::from("models"), models)]);
        busbar_kernel::config::member_sets::read_members(&block, &LLM, &|_: &str| false)
            .map(|_| OneModel)
            .map_err(|why| serde::de::Error::custom(why.join("; ")))
    }
}

#[test]
fn model_table_preserves_nullable_defaults_and_integer_tokens() {
    agrees::<OneModel>(
        "Model",
        &[
            json!({"provider":"p"}),
            json!({}),
            json!({"provider":"p","max_requests":null}),
            json!({"provider":"p","max_requests":-1}),
            json!({"provider":"p","max_requests":i64::MIN}),
            json!({"provider":"p","max_requests":u64::MAX}),
            json!({"provider":"p","max_requests":1.0}),
            json!({"provider":"p","max_concurrent":null}),
            json!({"provider":"p","max_concurrent":0}),
            json!({"provider":"p","max_concurrent":-1}),
            json!({"provider":"p","attempt_timeout_ms":u64::MAX}),
            json!({"provider":"p","unexpected":true}),
        ],
    );
}

/// The llm plane's member-set facts, as its describe states them: what the `Pool` and `PoolMember`
/// tables are generated for.
const LLM: busbar_kernel::config::member_sets::MemberSetDecl<'static> =
    busbar_kernel::config::member_sets::MemberSetDecl {
        instance: "llm",
        root_term: "pools",
        member_paths: &["/models/*"],
        set_paths: &["/*"],
        scope_kinds: &["pool"],
        words: busbar_contract::member_set::MemberSetWords {
            set: "pool",
            sets: "pools",
            member: "model",
            members: "models",
        },
        want_keys: &["context_max"],
    };

/// One member set entry read by the one reader (`config::member_sets::read_sets`) in the llm plane's
/// words, as a serde type: null reads as an empty set (the document grammar), any other entry that
/// is no mapping is refused.
struct OneSet;

impl<'de> serde::Deserialize<'de> for OneSet {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use busbar_contract::yaml::{Value, ValueExt as _};
        let mut entry = busbar_contract::yaml::untyped(deserializer)?;
        if entry.is_null() {
            entry = Value::Map(Vec::new());
        }
        let Some(pairs) = entry.as_mapping_mut() else {
            return Err(serde::de::Error::custom("a member set is a mapping"));
        };
        if !pairs.iter().any(|(key, _)| key.as_str() == Some("members")) {
            pairs.push((Value::from("members"), Value::Null));
        }
        let block = Value::Map(vec![(Value::from("s"), entry)]);
        busbar_kernel::config::member_sets::read_sets(&block, &LLM, &|key: &str| key == "reasoning")
            .map(|_| OneSet)
            .map_err(|why| serde::de::Error::custom(why.join("; ")))
    }
}

/// One member of a set read by the one reader in the llm plane's words, as a serde type.
struct OneMember;

impl<'de> serde::Deserialize<'de> for OneMember {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use busbar_contract::yaml::Value;
        let member = busbar_contract::yaml::untyped(deserializer)?;
        let set = Value::Map(vec![(Value::from("members"), Value::Array(vec![member]))]);
        let block = Value::Map(vec![(Value::from("s"), set)]);
        busbar_kernel::config::member_sets::read_sets(&block, &LLM, &|key: &str| key == "reasoning")
            .map(|_| OneMember)
            .map_err(|why| serde::de::Error::custom(why.join("; ")))
    }
}

#[test]
fn pool_table_preserves_shorthand_reserved_keys_and_custom_serde() {
    // The one reader reads a set through the YAML value tree, so it is held to the document grammar.
    agrees::<OneMember>(
        "PoolDocumentMember",
        &[
            json!("a"),
            json!(""),
            json!({"model":"a"}),
            json!({}),
            json!(null),
            json!({"model":"a","weight":0,"tags":[]}),
            json!({"model":"a","weight":1.0}),
            json!({"model":"a","weight":u64::from(u32::MAX)+1}),
            json!({"model":"a","tags":null}),
            json!({"model":"a","cost_per_mtok":1}),
        ],
    );
    agrees::<OneSet>(
        "PoolDocument",
        &[
            json!({}),
            json!({"members":["a",{"model":"b","tier":null}]}),
            json!({"members":null}),
            json!({"weights":null}),
            json!({"hooks":null,"breaker":null,"upstream_credentials":null}),
            json!({"hooks":["weighted","gate"]}),
            json!({"hooks":[{"strategy":"custom"},"gate"]}),
            json!({"hooks":[{"strategy":"custom","extra":true}]}),
            json!({"hooks":["weighted","cheapest"]}),
            json!({"hooks":["weighted",{"strategy":"custom"}]}),
            json!({"hooks":["  "]}),
            json!({"hooks":[{"strategy":""}]}),
            json!({"breaker":{"trip":{"threshold":2.0}}}),
            json!({"failover":{"timeout_secs":0,"max_hops":0}}),
            json!({"affinity":{"mode":"sticky"}}),
            json!({"on_exhausted":"least_bad"}),
            json!({"on_exhausted":{"fallback_set":"cold"}}),
            json!({"on_exhausted":{"fallback_set":" "}}),
            json!({"on_exhausted":{"queue":{"max_ms":0}}}),
            json!({"on_exhausted":{"queue":{"max_ms":1.0}}}),
            json!({"on_exhausted":{"fallback_set":"cold","queue":{"max_ms":1}}}),
            json!({"policy":"weighted"}),
        ],
    );
    // PoolsCfg adds a runtime plane-registry lookup. Its grammar is owned by split_section,
    // which is callable without installing a plane and owns reserved-key extraction.
    #[derive(serde::Deserialize)]
    struct PoolsInput(
        #[serde(deserialize_with = "pools_input")] busbar_contract::section::Section<OneSet>,
    );
    fn pools_input<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<busbar_contract::section::Section<OneSet>, D::Error> {
        busbar_contract::section::split_section(deserializer, "pools", "pool", |_, _| Ok(()))
    }
    agrees::<PoolsInput>(
        "Pools",
        &[
            json!({}),
            json!({"hooks":[],"upstream_credentials":"own","p":{"members":["a"]}}),
            json!({"hooks":null}),
            json!({"hooks":{"members":["a"]}}),
            json!({"upstream_credentials":null}),
            json!({"upstream_credentials":{"members":["a"]}}),
            json!({"p":null}),
            json!({"p":{"members":null,"weights":null,"repeatable":null}}),
            json!({"p":{"members":[{"model":"a","tags":null}]}}),
            json!({"p":{"members":[null]}}),
            json!({"p":{"members":[]}}),
        ],
    );
    // The empty section decodes to no registrations and no reserved keys.
    let PoolsInput(section) = serde_json::from_value(json!({})).unwrap();
    assert!(section.entries.is_empty());
    assert!(section.hooks.is_empty());
}

/// The member-set fallback reference is ONE key on every plane, named by ONE constant
/// (`config::sets::FALLBACK_KEY`): the served schema and the serde reader accept and refuse the
/// same `on_exhausted` documents, and the key is never derived from the plane's set noun.
#[test]
fn on_exhausted_fallback_key_is_the_shared_constant_in_schema_and_reader() {
    use busbar_kernel::config::sets::FALLBACK_KEY;
    let noun_key = format!("fallback_{}", LLM.words.set);
    assert_ne!(
        noun_key, FALLBACK_KEY,
        "this test needs a plane whose set noun is not core's kind word"
    );
    let on = |body: Value| json!({ "on_exhausted": body });
    agrees::<OneSet>(
        "PoolDocument",
        &[
            on(json!({ FALLBACK_KEY: "cold" })),
            on(json!({ FALLBACK_KEY: "" })),
            on(json!({ FALLBACK_KEY: " " })),
            on(json!({ FALLBACK_KEY: 7 })),
            on(json!({ FALLBACK_KEY: null })),
            on(json!({ FALLBACK_KEY: "cold", "queue": {"max_ms": 1} })),
            on(json!({ FALLBACK_KEY: "cold", "other": true })),
            on(json!({ noun_key.as_str(): "cold" })),
            on(json!({ "fallback": "cold" })),
            on(json!({})),
            on(json!("cold")),
        ],
    );
    // The reader takes the constant and refuses the noun-derived spelling.
    assert!(serde_json::from_value::<OneSet>(on(json!({ FALLBACK_KEY: "cold" }))).is_ok());
    assert!(serde_json::from_value::<OneSet>(on(json!({ noun_key.as_str(): "cold" }))).is_err());

    // The generated table names the constant whatever noun the plane declares for its sets.
    for set in ["pool", "route", "group"] {
        let words = busbar_contract::member_set::MemberSetWords { set, ..LLM.words };
        let mut defs = serde_json::Map::new();
        super::member_set_definitions(&mut defs, &words);
        let on_exhausted = defs
            .iter()
            .find(|(name, _)| name.ends_with("OnExhausted"))
            .map(|(_, table)| table.to_string())
            .expect("the member-set tables include OnExhausted");
        assert!(
            on_exhausted.contains(&format!("\"{FALLBACK_KEY}\"")),
            "{set}: {on_exhausted}"
        );
        assert!(
            !on_exhausted.contains(&format!("\"fallback_{set}\"")),
            "{set}: the fallback key must not follow the set noun: {on_exhausted}"
        );
    }
}
