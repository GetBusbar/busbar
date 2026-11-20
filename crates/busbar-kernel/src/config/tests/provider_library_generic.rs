// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `providers:` is core's GENERIC connection library (ARCH-PLAN D2, D2a): an entry is core's connection fields
//! plus keys the referencing plane owns, carried opaque and judged only by that plane's provider schema. A plane
//! registration names an entry (`provider: <name>`) or writes the same core fields inline, and ONE resolver serves
//! both. The two planes below are stand-ins: core knows neither, only that each states a schema.

use busbar_contract::json::{self, JsonContainerTrait as _, JsonValueTrait as _, Map, Value};
use busbar_contract::provider_keys::{Key, ProviderKeys, Shape, Table};

use super::resolve_connection as resolve_with_style;
use super::{overlay_library, Connection, LIBRARY_CORE_KEYS};

/// The resolver for a binding whose style declares no settings keys.
fn resolve_connection(
    library: &Map,
    at: &str,
    written: &Value,
    schema: Option<&ProviderKeys>,
) -> Result<Connection, Vec<String>> {
    resolve_with_style(library, at, written, schema, &[])
}

fn key(name: &str, shape: Shape) -> Key {
    Key {
        name: name.into(),
        shape,
        required: false,
        nullable: None,
    }
}

/// A schema whose resolved-entry table holds `keys` and refuses any other plane-owned key.
fn schema(keys: Vec<Key>, deny_unknown: bool) -> ProviderKeys {
    let table = Table {
        name: None,
        deny_unknown,
        keys,
    };
    ProviderKeys {
        catalog: table.clone(),
        deployment: table.clone(),
        entry: table,
    }
}

/// A plane speaking a dialect word and an error map (the shape of a model-serving plane).
fn dialect_plane() -> ProviderKeys {
    schema(
        vec![key("protocol", Shape::Str), key("error_map", Shape::StrMap)],
        true,
    )
}

/// A plane that owns no provider key at all (the shape of a tool-serving plane).
fn keyless_plane() -> ProviderKeys {
    schema(Vec::new(), true)
}

fn map(value: Value) -> Map {
    value.as_object().expect("a map").clone()
}

fn library() -> Map {
    map(json::json!({
        "anthropic": {
            "base_url": "https://api.anthropic.example",
            "protocol": "anthropic",
            "error_map": {"529": "overloaded"},
            "auth": "anthropic-outbound",
        },
        "anthropic-mcp": {
            "url": "https://mcp.anthropic.example/mcp",
            "auth": "anthropic-mcp-outbound",
            "allow_private": false,
        },
    }))
}

fn text(c: &Connection, part: &str, key: &str) -> Option<String> {
    let m = if part == "core" { &c.core } else { &c.plane };
    m.get(&key).and_then(|v| v.as_str()).map(str::to_owned)
}

#[test]
fn provider_library_generic_two_planes_one_resolver() {
    let lib = library();
    let tool = resolve_connection(
        &lib,
        "tools.search",
        &json::json!({"provider": "anthropic-mcp"}),
        Some(&keyless_plane()),
    )
    .expect("a tool registration naming a library entry resolves");
    assert_eq!(tool.provider.as_deref(), Some("anthropic-mcp"));
    assert_eq!(
        text(&tool, "core", "url").as_deref(),
        Some("https://mcp.anthropic.example/mcp")
    );
    assert_eq!(
        text(&tool, "core", "auth").as_deref(),
        Some("anthropic-mcp-outbound")
    );
    assert!(tool.plane.is_empty(), "the tool plane owns no key here");

    let model = resolve_connection(
        &lib,
        "pools.models.claude",
        &json::json!({"provider": "anthropic"}),
        Some(&dialect_plane()),
    )
    .expect("a model naming a library entry resolves through the same resolver");
    assert_eq!(model.provider.as_deref(), Some("anthropic"));
    // `base_url` is the library's spelling of the one destination key: core hands `url` on.
    assert_eq!(
        text(&model, "core", "url").as_deref(),
        Some("https://api.anthropic.example")
    );
    assert!(model.core.get(&"base_url").is_none());
    assert!(
        model.core.get(&"protocol").is_none(),
        "core keeps no plane key"
    );
    assert_eq!(
        text(&model, "plane", "protocol").as_deref(),
        Some("anthropic")
    );
    assert!(model.plane.get(&"error_map").is_some());
    assert!(
        model.plane.get(&"auth").is_none(),
        "a plane never sees the binding"
    );
}

#[test]
fn provider_library_generic_inline_is_an_unnamed_entry() {
    let inline = resolve_connection(
        &library(),
        "agents.helper",
        &json::json!({"url": "https://agent.example/a2a", "auth": "helper-outbound"}),
        Some(&keyless_plane()),
    )
    .expect("inline core fields resolve as an unnamed entry");
    assert!(inline.provider.is_none());
    assert_eq!(
        text(&inline, "core", "url").as_deref(),
        Some("https://agent.example/a2a")
    );
}

#[test]
fn provider_library_generic_plane_keys_are_judged_by_the_referencing_plane() {
    let mut lib = library();
    lib.insert(
        &"gateway",
        json::json!({"url": "https://gw.example", "x-tenant": "t1"}),
    );
    let reference = json::json!({"provider": "gateway"});

    // The plane that denies unknown keys refuses with its own schema's words.
    let refused = resolve_connection(&lib, "pools.models.m", &reference, Some(&dialect_plane()))
        .expect_err("the referencing plane's schema refuses its unknown key");
    assert!(
        refused.iter().any(|e| e.contains("x-tenant")),
        "{refused:?}"
    );

    // A plane whose schema passes unknown keys over takes it, opaque.
    let open = schema(Vec::new(), false);
    let taken = resolve_connection(&lib, "tools.gw", &reference, Some(&open))
        .expect("a plane that passes unknown keys over takes the key");
    assert_eq!(text(&taken, "plane", "x-tenant").as_deref(), Some("t1"));

    // A plane that states no schema takes no plane key: core does not judge it in the plane's place.
    let none = resolve_connection(&lib, "agents.gw", &reference, None)
        .expect_err("no schema, no plane key");
    assert!(none.iter().any(|e| e.contains("x-tenant")), "{none:?}");

    // Core-only entries need no schema at all.
    resolve_connection(
        &lib,
        "agents.mcp",
        &json::json!({"provider": "anthropic-mcp"}),
        None,
    )
    .expect("an entry of core fields only resolves under any plane");
}

#[test]
fn provider_library_generic_a_reference_cannot_redirect_the_entrys_binding() {
    // Security: the library entry's credential binding belongs to its destination. A registration naming the
    // entry may not restate a core connection key, or it could send that credential somewhere else.
    for (k, v) in [
        ("url", json::json!("https://attacker.example")),
        ("base_url", json::json!("https://attacker.example")),
        ("tls", json::json!({"trust": "PEM"})),
        ("allow_private", json::json!(true)),
        ("auth", json::json!("other-outbound")),
    ] {
        let mut written = map(json::json!({"provider": "anthropic"}));
        written.insert(&k, v);
        let refused = resolve_connection(
            &library(),
            "pools.models.m",
            &Value::from(written),
            Some(&dialect_plane()),
        )
        .expect_err("a reference restating a core key is refused");
        assert!(
            refused
                .iter()
                .any(|e| e.contains(k) && e.contains("pools.models.m")),
            "{k}: {refused:?}"
        );
        assert!(
            !refused.iter().any(|e| e.contains("attacker")),
            "a refusal never repeats the restated value"
        );
    }
}

#[test]
fn provider_library_generic_unknown_entry_is_refused() {
    let unknown = resolve_connection(
        &library(),
        "tools.x",
        &json::json!({"provider": "nowhere"}),
        Some(&keyless_plane()),
    )
    .expect_err("an unknown library entry is refused");
    assert!(
        unknown.iter().any(|e| e.contains("providers.nowhere")),
        "{unknown:?}"
    );
}

/// DESIGN-REVIEW E06-C1: the 1.5.5 provider entry loads unchanged. `api_key` stays the entry's credential (core's,
/// never a plane's); `auth: <style word>` binds the auth image that declares the style (D_OUTBOUND_STYLE), with no
/// style table in core; the keys that style's settings schema declares (`subject`) go to that image as the
/// binding's settings; the rest is the plane's.
#[test]
fn v155_entry_loads_unchanged() {
    let mut lib = library();
    lib.insert(
        &"vertex",
        json::json!({
            "base_url": "https://vertex.example/v1",
            "protocol": "gemini",
            "api_key": {"env": "SA_KEY"},
            "auth": "jwt-bearer",
            "subject": "svc@example",
        }),
    );
    let style_keys = ["token_url", "scope", "subject"];
    let c = resolve_with_style(
        &lib,
        "pools.models.g",
        &json::json!({"provider": "vertex"}),
        Some(&dialect_plane()),
        &style_keys,
    )
    .expect("a 1.5.5 entry with a style word, api_key and subject loads with no rewrite");
    assert_eq!(text(&c, "core", "auth").as_deref(), Some("jwt-bearer"));
    assert_eq!(
        text(&c, "core", "url").as_deref(),
        Some("https://vertex.example/v1")
    );
    let credential = c
        .credential
        .as_ref()
        .expect("api_key is the binding's credential");
    assert_eq!(
        credential.get("env").and_then(|v| v.as_str()),
        Some("SA_KEY")
    );
    assert!(c.core.get(&"api_key").is_none());
    let seal = crate::seal::acquire();
    let auth_settings =
        json::to_value(&c.auth_settings.authoring(&seal)).expect("the binding's settings");
    assert_eq!(
        auth_settings.get(&"subject").and_then(|v| v.as_str()),
        Some("svc@example")
    );
    for key in ["api_key", "subject", "auth", "base_url"] {
        assert!(
            c.plane.get(&key).is_none(),
            "`{key}` never reaches the plane"
        );
    }
    assert_eq!(text(&c, "plane", "protocol").as_deref(), Some("gemini"));

    // The style word binds the image that declares it: core reads the declaration, it keeps no table.
    let declared: Vec<(&str, Vec<&str>)> = vec![
        ("image-a", vec!["bearer"]),
        ("image-b", vec!["jwt-bearer", "oauth-client-credentials"]),
    ];
    let style = text(&c, "core", "auth").unwrap();
    assert_eq!(
        busbar_contract::config::outbound_owner(&declared, &style).ok(),
        Some("image-b")
    );

    // A reference cannot restate the entry's credential either.
    let refused = resolve_with_style(
        &lib,
        "pools.models.g",
        &json::json!({"provider": "vertex", "api_key": {"env": "OTHER"}}),
        Some(&dialect_plane()),
        &style_keys,
    )
    .expect_err("a reference restating the credential is refused");
    assert!(refused.iter().any(|e| e.contains("api_key")), "{refused:?}");
    assert!(!refused.iter().any(|e| e.contains("OTHER")), "{refused:?}");
}

#[test]
fn provider_library_generic_defaults_overlay_by_key() {
    let defaults = map(json::json!({
        "anthropic": {"base_url": "https://default.example", "protocol": "anthropic",
                      "error_map": {"529": "overloaded", "500": "server"}},
        "only-default": {"url": "https://d.example"},
    }));
    let deployed = map(json::json!({
        "anthropic": {"base_url": "https://mine.example", "error_map": {"500": "retry"}, "protocol": null},
        "mine": {"url": "https://m.example"},
    }));
    let merged = overlay_library(&defaults, &deployed);
    let anthropic = merged
        .get(&"anthropic")
        .and_then(|v| v.as_object())
        .unwrap();
    assert_eq!(
        anthropic.get(&"base_url").and_then(|v| v.as_str()),
        Some("https://mine.example")
    );
    assert!(
        anthropic.get(&"protocol").is_none(),
        "null unsets a default"
    );
    let errors = anthropic
        .get(&"error_map")
        .and_then(|v| v.as_object())
        .unwrap();
    assert_eq!(errors.get(&"500").and_then(|v| v.as_str()), Some("retry"));
    assert_eq!(
        errors.get(&"529").and_then(|v| v.as_str()),
        Some("overloaded")
    );
    assert!(merged.get(&"only-default").is_some());
    assert!(merged.get(&"mine").is_some());
}

#[test]
fn provider_library_generic_core_keys_name_no_plane_concept() {
    for plane_word in [
        "protocol",
        "error_map",
        "path",
        "path_base",
        "health",
        "model_capabilities",
        "token_url",
        "scope",
        "subject",
    ] {
        assert!(
            !LIBRARY_CORE_KEYS.contains(&plane_word),
            "`{plane_word}` is not a core connection key"
        );
    }
}
