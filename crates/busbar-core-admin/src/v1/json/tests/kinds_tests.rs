// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ADMIN-API-1.6 §5: the kind-generic discovery surface's pure parts.

use super::*;
use busbar_contract::json::json;

#[test]
fn discovery_categories_preserve_names_and_order() {
    assert_eq!(
        CATEGORIES,
        [
            "plane",
            "auth",
            "store",
            "secret",
            "export",
            "hook",
            "transport",
            "core"
        ]
    );
    for (kind, expected) in [
        (Kind::Plane, "plane"),
        (Kind::Transport, "transport"),
        (Kind::Auth, "auth"),
        (Kind::Store, "store"),
        (Kind::Secret, "secret"),
        (Kind::Hook, "hook"),
        (Kind::Export, "export"),
    ] {
        assert_eq!(category_of(kind), expected);
        assert!(CATEGORIES.contains(&expected));
    }
    assert!(!CATEGORIES.contains(&"unknown"));
    assert!(KindCode::ALL.iter().all(|kind| kind.word() != "core"));
}

#[cfg(feature = "openapi-schema")]
#[test]
fn discovery_category_schemas_match_runtime_categories() {
    let expected = json!([
        "plane",
        "auth",
        "store",
        "secret",
        "export",
        "hook",
        "transport",
        "core"
    ]);
    let parameters: Vec<Value> = doc::query(&["category"]);
    assert_eq!(parameters.len(), 1);
    assert_eq!(parameters[0]["schema"]["enum"], expected);
    assert_eq!(parameters[0]["schema"]["type"], "string");

    let schema = <doc::KindsPage as schemars::JsonSchema>::json_schema(
        &mut schemars::SchemaGenerator::default(),
    );
    let bytes = busbar_contract::json::to_vec(&schema).expect("encode discovery schema");
    let schema: Value = busbar_contract::json::parse(&bytes).expect("parse discovery schema");
    assert_eq!(
        schema["properties"]["items"]["items"]["properties"]["category"]["enum"],
        expected
    );
    assert_eq!(json!(CATEGORIES), expected);
}

#[test]
fn links_from_schema_refs() {
    let schema = json!({
        "type": "object",
        "properties": {
            "upstream_auth": {"type": "string", "x-busbar-ref": "auth"},
            "sinks": {"type": "array", "items": {"type": "string"}, "x-busbar-ref": "export"},
            "nested": {"type": "object", "properties": {
                "store": {"type": "string", "x-busbar-ref": "store"},
                "label": {"type": "string"}
            }},
            "routes": {"type": "array", "items": {"type": "object", "properties": {
                "via": {"type": "string", "x-busbar-ref": "transport"}
            }}},
            "odd": {"type": "string", "x-busbar-ref": "not-a-category"}
        }
    });
    let config = json!({
        "upstream_auth": "corp",
        "sinks": ["metrics", "audit-log"],
        "nested": {"store": "store", "label": "corp"},
        "routes": [{"via": "edge"}, {"via": "edge-2"}],
        "odd": "ignored"
    });
    let found = links(&schema, &config);
    let pairs: Vec<(String, String)> = found
        .iter()
        .map(|link| {
            (
                link["kind"].as_str().unwrap().to_owned(),
                link["id"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    let want: Vec<(String, String)> = [
        ("auth", "corp"),
        ("export", "metrics"),
        ("export", "audit-log"),
        ("store", "store"),
        ("transport", "edge"),
        ("transport", "edge-2"),
    ]
    .iter()
    .map(|(k, i)| ((*k).to_owned(), (*i).to_owned()))
    .collect();
    let mut sorted_found = pairs.clone();
    sorted_found.sort();
    let mut sorted_want = want.clone();
    sorted_want.sort();
    assert_eq!(
        sorted_found, sorted_want,
        "every annotated position, and only those, is a link"
    );
    assert!(
        links(&json!({"type": "object"}), &config).is_empty(),
        "no annotation, no link: core never guesses one from a value"
    );
}

#[test]
fn core_instances_are_the_reserved_ids() {
    let served: Vec<&str> = CORE_SECTIONS.iter().map(|(id, _)| *id).collect();
    assert_eq!(
        served,
        busbar_kernel::config_validate::CORE_INSTANCES.to_vec(),
        "the core instances served are exactly the ids validate reserves"
    );
}

#[test]
fn plane_kind_ids_match_the_kind_grammar() {
    for key in ["models", "class-parent-plane", "TOOLS", "9lives", "agents"] {
        let kind = plane_kind(key);
        assert!(
            super::super::views::is_id(&kind),
            "{key} folds to {kind}, a kind id"
        );
    }
    assert_eq!(plane_kind("models"), "models");
    assert_eq!(plane_kind("class-parent-plane"), "class_parent_plane");
}

static FACTS_PLANE: busbar_kernel::plane_driver::registry::PlaneDeclaration =
    busbar_kernel::plane_driver::registry::PlaneDeclaration {
        key: "facts-plane",
        fallback: false,
        config_section: "examples",
        scope_kinds: &["example"],
        subject_noun: "example",
        admin_noun: "example",
        audit_kind: "example",
        signing_domain: None,
        signing_kid_prefix: None,
        owned_config_sections: &["example_extras"],
        billable_classes: &[busbar_kernel::plane_driver::registry::BillableClass {
            class: "calls",
            family: "count",
        }],
        class_parents: &[],
        fee_units: &["per_request"],
        metric_families: &[],
        served_op_classes: &[],
        record_attributes: &[],
        record_kinds: &["note"],
        required_config_sections: &[],
        trust_keys: &[],
        caller_credential_refusal: None,
        metric_labels: &[],
        member_paths: &[],
        member_set_paths: &[],
        words: busbar_contract::member_set::MemberSetWords::CORE,
        want_keys: &[],
    };

#[test]
fn runtime_plane_facts_match_the_declaration() {
    let facts = plane_facts(&FACTS_PLANE);
    assert_eq!(facts["plane"], "facts-plane");
    assert_eq!(facts["config_section"], "examples");
    assert_eq!(facts["owned_config_sections"], json!(["example_extras"]));
    assert_eq!(facts["scope_kinds"], json!(["example"]));
    assert_eq!(
        facts["billable_classes"],
        json!([{"class": "calls", "family": "count"}])
    );
    assert_eq!(facts["fee_units"], json!(["per_request"]));
    assert_eq!(facts["record_kinds"], json!(["note"]));
    assert_eq!(facts["signing"], json!(false));
    assert_eq!(facts["fallback"], json!(false));
}

/// A plane declaring two classes and, through [`install_unit_sums`], one sum over them. Its key is
/// this test's alone, so no other test's sum lands on its row.
///
/// [`install_unit_sums`]: busbar_kernel::governance::units::install_unit_sums
static SUMS_PLANE: busbar_kernel::plane_driver::registry::PlaneDeclaration =
    busbar_kernel::plane_driver::registry::PlaneDeclaration {
        key: "kinds-units-sums-plane",
        fallback: false,
        config_section: "examples",
        scope_kinds: &["example"],
        subject_noun: "example",
        admin_noun: "example",
        audit_kind: "example",
        signing_domain: None,
        signing_kid_prefix: None,
        owned_config_sections: &[],
        billable_classes: &[
            busbar_kernel::plane_driver::registry::BillableClass {
                class: "widgets",
                family: "count",
            },
            busbar_kernel::plane_driver::registry::BillableClass {
                class: "gadgets",
                family: "count",
            },
        ],
        class_parents: &[],
        fee_units: &[],
        metric_families: &[],
        served_op_classes: &[],
        record_attributes: &[],
        record_kinds: &[],
        required_config_sections: &[],
        trust_keys: &[],
        caller_credential_refusal: None,
        metric_labels: &[],
        member_paths: &[],
        member_set_paths: &[],
        words: busbar_contract::member_set::MemberSetWords::CORE,
        want_keys: &[],
    };

/// GENERIC-UNITS: a plane's facts list the sums it declared, with their member classes, and one
/// flat `units` list of every name its rate card, limits and budgets accept: its classes, then
/// its sums. A sum another plane declared is not on this row.
#[test]
fn plane_facts_list_the_plane_sums_and_its_units() {
    busbar_kernel::governance::units::install_unit_sums(vec![
        busbar_kernel::governance::units::UnitSum {
            name: "widget_points".into(),
            plane: SUMS_PLANE.key.into(),
            fallback: false,
            classes: vec![Box::<str>::from("widgets"), Box::<str>::from("gadgets")].into(),
        },
        busbar_kernel::governance::units::UnitSum {
            name: "kinds_units_elsewhere".into(),
            plane: "kinds-units-other-plane".into(),
            fallback: false,
            classes: vec![Box::<str>::from("widgets")].into(),
        },
    ])
    .expect("the test's sums install");
    let facts = plane_facts(&SUMS_PLANE);
    assert_eq!(
        facts["billable_classes"],
        json!([
            {"class": "widgets", "family": "count"},
            {"class": "gadgets", "family": "count"}
        ])
    );
    assert_eq!(
        facts["unit_sums"],
        json!([{"name": "widget_points", "classes": ["widgets", "gadgets"]}])
    );
    assert_eq!(
        facts["units"],
        json!(["widgets", "gadgets", "widget_points"])
    );
}

/// GENERIC-UNITS: a plane that declared no sum lists none, and its `units` are its classes that
/// are not fee units.
#[test]
fn plane_facts_without_a_sum_list_its_classes_as_units() {
    let facts = plane_facts(&FACTS_PLANE);
    assert_eq!(facts["unit_sums"], json!([]));
    assert_eq!(facts["units"], json!(["calls"]));
}

/// D110: a plane kind's `/kinds` row names its plane by the registry key, exactly as declared: the
/// row's `kind` is the key folded to the kind grammar, which a client cannot fold back.
#[test]
fn a_plane_kind_row_carries_its_registry_key() {
    for configured in [false, true] {
        let mut row = Map::new();
        plane_row_members(&mut row, &FACTS_PLANE, configured);
        assert_eq!(
            row.get(&"plane").and_then(|v| v.as_str()),
            Some("facts-plane"),
            "the row serves the plane's registry key, not its folded kind"
        );
    }
    assert_eq!(
        plane_kind(FACTS_PLANE.key),
        "facts_plane",
        "the kind id is the folded key, so the key needs its own member"
    );
}

// DD-5: a plane instance's describe serves the words a provider entry's `protocol` names it by, as
// the plane's own image stated them (its D_PROVIDER_PROTOCOL items, in describe order). The lists below are
// the planes' own describe lists (plane-decisions `tail::DIALECTS`, plane-streaming `DIALECTS`, the
// LLM plane's codec dialects): core names none of them.
const DECISIONS_WORDS: [&str; 4] = ["jev", "nanojev", "beta-decisions", "openai-decisions"];
const STREAMING_WORDS: [&str; 5] = [
    "openai-realtime",
    "gemini-live",
    "delta-media-streams",
    "openai",
    "gemini",
];
const LLM_WORDS: [&str; 3] = ["anthropic", "openai", "gemini"];

fn stated(words: &[&str]) -> Vec<Box<str>> {
    words.iter().map(|w| Box::<str>::from(*w)).collect()
}

#[test]
fn provider_protocols_serve_the_decisions_plane_words_on_its_instance() {
    let decisions = stated(&DECISIONS_WORDS);
    let models = stated(&LLM_WORDS);
    let seats = [
        ("models", models.as_slice()),
        ("decisions", decisions.as_slice()),
    ];
    assert_eq!(
        plane_protocols("decisions", seats.iter().copied(), &[]),
        DECISIONS_WORDS,
        "the decisions instance serves exactly its image's words, in describe order"
    );
    assert!(
        !plane_protocols("models", seats.iter().copied(), &[]).contains(&"jev"),
        "a word is served only on the plane that stated it"
    );
}

#[test]
fn provider_protocols_a_word_two_planes_state_appears_on_both() {
    let models = stated(&LLM_WORDS);
    let streams = stated(&STREAMING_WORDS);
    let seats = [
        ("models", models.as_slice()),
        ("streams", streams.as_slice()),
    ];
    let on_models = plane_protocols("models", seats.iter().copied(), &[]);
    let on_streams = plane_protocols("streams", seats.iter().copied(), &[]);
    for word in ["openai", "gemini"] {
        assert!(
            on_models.contains(&word),
            "{word} is on models: {on_models:?}"
        );
        assert!(
            on_streams.contains(&word),
            "{word} is on streams: {on_streams:?}"
        );
    }
    assert_eq!(on_streams, STREAMING_WORDS);
}

#[test]
fn provider_protocols_each_word_once_door_words_after_the_image() {
    let image = stated(&["openai", "anthropic"]);
    let seats = [("models", image.as_slice()), ("models", image.as_slice())];
    assert_eq!(
        plane_protocols("models", seats.iter().copied(), &["anthropic", "bedrock"]),
        ["openai", "anthropic", "bedrock"]
    );
    let none: Vec<Box<str>> = Vec::new();
    let silent = [("tools", none.as_slice())];
    assert!(
        plane_protocols("tools", silent.iter().copied(), &[]).is_empty(),
        "an image that states no word serves an empty list"
    );
}

#[test]
fn core_instances_omit_plane_provider_members() {
    let core = Instance {
        category: "core",
        kind: "core".to_owned(),
        id: "routing".to_owned(),
        module: None,
        config: Value::from(Map::new()),
        plane: None,
    };
    let mut members = Map::new();
    add_provider_members(&mut members, &[], &core);
    assert!(members.get(&"provider_protocols").is_none());
    assert!(members.get(&"provider_schema").is_none());
    assert!(
        plane_protocols("models", std::iter::empty(), &[]).is_empty(),
        "with no plane loaded no word is served"
    );
}

#[test]
fn provider_schema_serves_only_the_selected_instances_declaration() {
    let schema =
        r#"{"type":"object","properties":{"mode":{"enum":["auto","manual"]}},"required":["mode"]}"#;
    let seats = [
        ("first", Some("{}")),
        ("silent", None),
        ("second", Some(schema)),
    ];
    assert_eq!(
        plane_provider_schema("second", seats.into_iter()),
        Some(
            json!({"type":"object","properties":{"mode":{"enum":["auto","manual"]}},"required":["mode"]})
        )
    );
    assert_eq!(
        plane_provider_schema("first", seats.into_iter()),
        Some(json!({}))
    );
    assert!(plane_provider_schema("silent", seats.into_iter()).is_none());
    assert!(plane_provider_schema("unseated", seats.into_iter()).is_none());
}

#[cfg(feature = "openapi-schema")]
#[test]
fn describe_documents_the_provider_schema_as_an_optional_object() {
    let schema = <doc::Describe as schemars::JsonSchema>::json_schema(
        &mut schemars::SchemaGenerator::default(),
    );
    let schema = schema.as_value();
    assert_eq!(schema["properties"]["provider_schema"]["type"], "object");
    assert!(!schema["required"]
        .as_array()
        .expect("required describe members")
        .iter()
        .any(|member| member == "provider_schema"));
}

#[cfg(feature = "openapi-schema")]
#[test]
fn provider_deployment_schema_publishes_operator_consent_grammar() {
    let mut schema = super::super::config_forms::schema_document();
    schema["$ref"] = "#/$defs/ProviderDeployment".into();
    let properties = &schema["$defs"]["ProviderDeployment"]["properties"];
    assert_eq!(properties["allow_private"]["type"], "boolean");
    assert_eq!(
        properties["insecure_transport"]["anyOf"][0]["$ref"],
        "#/$defs/InsecureTransport"
    );
    let validator = super::super::config_forms::validator(&schema);
    for case in [
        r#"{"api_key":"none","allow_private":true}"#,
        r#"{"api_key":"none","allow_private":false}"#,
        r#"{"api_key":"none","insecure_transport":null}"#,
        r#"{"api_key":"none","insecure_transport":{"accept":"plaintext","reason":"local service"}}"#,
        r#"{"api_key":"none","insecure_transport":{"accept":["plaintext","unverified_tls"],"reason":"test lab"}}"#,
    ] {
        // Read as the validator reads a document (the type is the validator's own).
        let case = busbar_contract::json::parse_foreign(case.as_bytes()).expect("a JSON case");
        assert!(validator.is_valid(&case), "valid operator consent: {case}");
    }
    for case in [
        r#"{"api_key":"none","allow_private":"yes"}"#,
        r#"{"api_key":"none","allow_private":null}"#,
        r#"{"api_key":"none","insecure_transport":true}"#,
        r#"{"api_key":"none","insecure_transport":{"accept":"anything"}}"#,
        r#"{"api_key":"none","insecure_transport":{"reason":"missing acceptance"}}"#,
        r#"{"api_key":"none","insecure_transport":{"accept":"plaintext","reason":42}}"#,
    ] {
        let case = busbar_contract::json::parse_foreign(case.as_bytes()).expect("a JSON case");
        assert!(
            !validator.is_valid(&case),
            "invalid operator consent: {case}"
        );
    }
    let catalog = &schema["$defs"]["ProviderCatalogEntry"]["properties"];
    assert!(catalog.get("allow_private").is_none());
    assert!(catalog.get("insecure_transport").is_none());
}

/// The `core/routing` member view is named by the routing (fallback) plane's declared words, never
/// core's literal: the llm plane's image keeps `pools`, `Pool members` and the `pool` field; with
/// no plane admitted, core's kind words name a still-valid view.
#[test]
fn the_routing_view_reads_the_fallback_plane_s_words() {
    // The fixture replaces the process-wide plane registry. Confine both publications to a
    // child so parallel schema and configuration tests cannot observe either fixture.
    const CHILD: &str = "BUSBAR_ROUTING_VIEW_PLANE_WORDS";
    if std::env::var_os(CHILD).is_none() {
        let full = concat!(
            module_path!(),
            "::the_routing_view_reads_the_fallback_plane_s_words"
        );
        let (_, name) = full.split_once("::").unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success()
                && stdout
                    .lines()
                    .any(|line| line.starts_with("test result: ok. 1 passed;")),
            "{name} did not pass in the child:\n{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    use busbar_kernel::test_hooks::member_sets::{bind, Described};
    bind(&[]);
    let core = views::validate(&routing_descriptor()).expect("core's words make a valid view");
    assert_eq!(core.view, "member_sets");
    bind(&[Described {
        key: "routing-words",
        fallback: true,
        root_term: "pools",
        words: busbar_contract::member_set::MemberSetWords {
            set: "pool",
            sets: "pools",
            member: "model",
            members: "models",
        },
        scope_kinds: &["pool"],
        member_paths: &["/models/*"],
        member_set_paths: &["/*"],
    }]);
    let descriptor = routing_descriptor();
    assert!(views::validate(&descriptor).is_ok(), "{descriptor}");
    assert_eq!(descriptor["view"], "pools");
    assert_eq!(descriptor["title"], "Pool members");
    assert_eq!(descriptor["fields"][0]["name"], "pool");
    assert_eq!(descriptor["fields"][0]["label"], "Pool");
    assert_eq!(descriptor["default_sort"], "pool");
    assert_eq!(descriptor["filters"], json!(["pool", "member"]));
}

fn view_window(cursor: Option<String>) -> super::super::cursor::Window {
    let mut query = HashMap::from([("limit".into(), "2".into())]);
    if let Some(cursor) = cursor {
        query.insert("cursor".into(), cursor);
    }
    super::super::cursor::window(&query, "view.core.process.nodes", "filter", 200)
        .ok()
        .expect("cursor is well formed and belongs to the view")
}

#[tokio::test]
async fn view_continuation_only_pages_the_same_ordered_projection() {
    let op = "view.core.process.nodes";
    let fields = json!([{"name": "node"}]);
    let rows = vec![json!(["b"]), json!(["b"]), json!(["d"]), json!(["e"])];
    let first = view_page(&fields, rows.clone(), &view_window(None), op, "filter").unwrap();
    assert_eq!(first.items, rows[..2]);
    let cursor = first.next_cursor.unwrap();
    let second = view_page(
        &fields,
        rows.clone(),
        &view_window(Some(cursor.clone())),
        op,
        "filter",
    )
    .unwrap();
    assert_eq!(second.items, rows[2..]);
    assert!(second.next_cursor.is_none());

    let mut inserted = rows.clone();
    inserted.insert(0, json!(["a"]));
    let mut deleted = rows.clone();
    deleted.remove(0);
    let mut reordered = rows.clone();
    reordered.swap(1, 2);
    let changed_fields = json!([{"name": "different"}]);
    for (fields, current) in [
        (&fields, inserted),
        (&fields, deleted),
        (&fields, reordered),
        (&changed_fields, rows),
    ] {
        let expired = view_page(
            fields,
            current.clone(),
            &view_window(Some(cursor.clone())),
            op,
            "filter",
        )
        .err()
        .expect("changed views must not resume from the old position");
        assert_eq!(expired.status(), StatusCode::GONE);
        let bytes = axum::body::to_bytes(expired.into_body(), 16 * 1024)
            .await
            .unwrap();
        use busbar_contract::json::JsonValueTrait as _;
        let error = busbar_contract::json::parse_value(&bytes).unwrap();
        let restart = error["error"]["details"]["oldest_available"]
            .as_str()
            .expect("the expired response includes a restart cursor");
        let restarted = view_page(
            fields,
            current.clone(),
            &view_window(Some(restart.to_owned())),
            op,
            "filter",
        )
        .unwrap();
        assert_eq!(restarted.items, current[..2]);
    }
}

#[test]
fn legacy_view_ordinal_requires_a_restart() {
    let op = "view.core.process.nodes";
    let legacy = super::super::cursor::encode(op, "filter", "00000000000000000001");
    let expired = view_page(
        &json!([{"name": "node"}]),
        vec![json!(["a"]), json!(["b"]), json!(["c"])],
        &view_window(Some(legacy)),
        op,
        "filter",
    )
    .err()
    .expect("old position-only cursors cannot establish snapshot identity");
    assert_eq!(expired.status(), StatusCode::GONE);
}
