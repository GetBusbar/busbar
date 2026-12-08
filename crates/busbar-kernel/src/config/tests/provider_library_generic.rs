// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `providers:` is core's GENERIC connection library (ARCH-PLAN D2, D2a; DESIGN-REFINE PROVIDERS): an entry is
//! core's connection fields plus keys a plane owns, carried opaque. The entry's `protocol` names the owning plane
//! (the admitted plane declaring that dialect word), whose provider schema judges every plane-owned key, and only
//! that plane's registrations may reference it. A registration names an entry (`provider: <name>`) or writes the
//! same keys inline, and ONE resolver serves both. The planes below are stand-ins: core knows none of them, only
//! the words each declares and the schema each states.

use busbar_contract::json::{self, JsonContainerTrait as _, JsonValueTrait as _, Map, Value};
use busbar_contract::provider_keys::{Key, ProviderKeys, Shape, Table};

use super::resolve_connection as resolve_full;
use super::{
    catalog_from_str, judge_catalog_file, judge_library, overlay_library,
    refuse_shared_protocol_words, Connection, Library, LibraryPlane, Referrer, LIBRARY_CORE_KEYS,
};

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

/// A model-serving plane's schema: an error map, a request path and a path base.
fn model_schema() -> ProviderKeys {
    schema(
        vec![
            key("error_map", Shape::StrMap),
            key("path", Shape::Str),
            key("path_base", Shape::Str),
        ],
        true,
    )
}

/// A tool-serving plane's schema: it owns no provider key at all.
fn tool_schema() -> ProviderKeys {
    schema(Vec::new(), true)
}

/// The stand-in planes: `pools` speaks two words, `tools` exactly one.
struct Planes {
    models: ProviderKeys,
    tools: ProviderKeys,
}

impl Planes {
    fn new() -> Self {
        Self {
            models: model_schema(),
            tools: tool_schema(),
        }
    }

    fn admitted(&self) -> [LibraryPlane<'_>; 2] {
        [
            LibraryPlane {
                block: "pools",
                protocols: &["anthropic", "openai"],
                schema: Some(&self.models),
            },
            LibraryPlane {
                block: "tools",
                protocols: &["mcp"],
                schema: Some(&self.tools),
            },
        ]
    }
}

fn map(value: Value) -> Map {
    value.as_object().expect("a map").clone()
}

/// The catalog file: facts only.
fn shipped() -> Map {
    map(json::json!({
        "anthropic": {
            "base_url": "https://api.example.com",
            "protocol": "anthropic",
            "error_map": {"529": "overloaded"},
        },
        "example-b": {"protocol": "mcp", "url": "https://tools.example.com/mcp"},
        "typesafe": {"protocol": "jev", "base_url": "https://typesafe.example", "stray": 1},
    }))
}

/// The operator's document: the entries it deploys, each with its binding.
fn deployed() -> Map {
    map(json::json!({
        "anthropic": {"auth": "example-outbound"},
        "example-b": {"auth": "example-b-outbound", "allow_private": false},
    }))
}

/// Resolve `written` at `at` in `block`, among the stand-in planes, with no auth style keys.
fn resolve_in(
    library: &Library<'_>,
    planes: &Planes,
    block: &str,
    at: &str,
    written: &Value,
) -> Result<Connection, Vec<String>> {
    let admitted = planes.admitted();
    let plane = *admitted
        .iter()
        .find(|p| p.block == block)
        .expect("a stand-in block");
    let referrer = Referrer {
        registration_default: None,
        plane,
        admitted: &admitted,
    };
    resolve_full(library, at, written, Some(&referrer), &[])
}

fn text(c: &Connection, part: &str, key: &str) -> Option<String> {
    let m = if part == "core" { &c.core } else { &c.plane };
    m.get(&key).and_then(|v| v.as_str()).map(str::to_owned)
}

#[test]
fn provider_library_generic_two_planes_one_resolver() {
    let (shipped, deployed, planes) = (shipped(), deployed(), Planes::new());
    let lib = Library {
        shipped: &shipped,
        deployed: &deployed,
    };
    let tool = resolve_in(
        &lib,
        &planes,
        "tools",
        "tools.search",
        &json::json!({"provider": "example-b"}),
    )
    .expect("a tool registration naming a library entry resolves");
    assert_eq!(tool.provider.as_deref(), Some("example-b"));
    assert_eq!(tool.protocol.as_deref(), Some("mcp"));
    assert_eq!(
        text(&tool, "core", "url").as_deref(),
        Some("https://tools.example.com/mcp")
    );
    assert_eq!(
        text(&tool, "core", "auth").as_deref(),
        Some("example-b-outbound")
    );
    assert!(tool.plane.is_empty(), "the tool plane owns no key here");

    let model = resolve_in(
        &lib,
        &planes,
        "pools",
        "pools.models.claude",
        &json::json!({"provider": "anthropic"}),
    )
    .expect("a model naming a library entry resolves through the same resolver");
    assert_eq!(model.provider.as_deref(), Some("anthropic"));
    // `base_url` is the library's spelling of the one destination key: core hands `url` on.
    assert_eq!(
        text(&model, "core", "url").as_deref(),
        Some("https://api.example.com")
    );
    assert!(model.core.get(&"base_url").is_none());
    // `protocol` is read by core (it names the owning plane) and handed over as the dialect, in neither map.
    assert_eq!(model.protocol.as_deref(), Some("anthropic"));
    assert!(model.core.get(&"protocol").is_none());
    assert!(model.plane.get(&"protocol").is_none());
    assert!(model.plane.get(&"error_map").is_some());
    assert!(
        model.plane.get(&"auth").is_none(),
        "a plane never sees the binding"
    );
}

#[test]
fn provider_library_generic_inline_is_an_unnamed_entry() {
    let (shipped, deployed, planes) = (shipped(), deployed(), Planes::new());
    let lib = Library {
        shipped: &shipped,
        deployed: &deployed,
    };
    let inline = resolve_in(
        &lib,
        &planes,
        "tools",
        "tools.helper",
        &json::json!({"url": "https://agent.example/mcp", "auth": "helper-outbound"}),
    )
    .expect("inline core fields resolve as an unnamed entry");
    assert!(inline.provider.is_none());
    assert_eq!(inline.protocol.as_deref(), Some("mcp"));
    assert_eq!(
        text(&inline, "core", "url").as_deref(),
        Some("https://agent.example/mcp")
    );
}

#[test]
fn an_entry_is_owned_by_the_plane_declaring_its_protocol() {
    let shipped = shipped();
    let planes = Planes::new();
    let deployed = map(json::json!({
        "gateway": {"protocol": "openai", "url": "https://gw.example", "x-tenant": "t1"},
        "anthropic": {"api_key": {"env": "K"}},
    }));
    let lib = Library {
        shipped: &shipped,
        deployed: &deployed,
    };
    let reference = json::json!({"provider": "gateway"});

    // The owning plane's schema refuses a key it does not own, in its own words, at the reference ...
    let refused = resolve_in(&lib, &planes, "pools", "pools.models.m", &reference)
        .expect_err("the owning plane's schema refuses its unknown key");
    assert!(
        refused.iter().any(|e| e.contains("x-tenant")),
        "{refused:?}"
    );
    // ... and at load, though nothing references it: a deployed entry is judged by the plane owning it.
    let at_load = judge_library(&lib, &planes.admitted(), &[], &[])
        .expect_err("a deployed entry is judged by its owner at load");
    assert!(
        at_load
            .iter()
            .any(|e| e.contains("providers.gateway") && e.contains("x-tenant")),
        "{at_load:?}"
    );
    assert!(!at_load.iter().any(|e| e.contains("gw.example")));

    // An entry whose keys its owner accepts loads, and resolves to its owner's word.
    let fine = map(json::json!({"anthropic": {"api_key": {"env": "K"}}}));
    let lib = Library {
        shipped: &shipped,
        deployed: &fine,
    };
    assert_eq!(
        judge_library(&lib, &planes.admitted(), &[], &[]),
        Ok(Vec::new())
    );
    let c = resolve_in(
        &lib,
        &planes,
        "pools",
        "pools.models.m",
        &json::json!({"provider": "anthropic"}),
    )
    .expect("the owner's registration resolves");
    assert_eq!(c.protocol.as_deref(), Some("anthropic"));
    assert!(c.plane.get(&"error_map").is_some());

    // A plane that states no schema owns no key: core does not judge one in its place.
    let admitted = [LibraryPlane {
        block: "pools",
        protocols: &["openai"],
        schema: None,
    }];
    let lib = Library {
        shipped: &shipped,
        deployed: &deployed,
    };
    let none = judge_library(&lib, &admitted, &[], &[]).expect_err("no schema, no plane key");
    assert!(none.iter().any(|e| e.contains("x-tenant")), "{none:?}");
}

#[test]
fn a_cross_plane_reference_is_refused_naming_both() {
    let (shipped, deployed, planes) = (shipped(), deployed(), Planes::new());
    let lib = Library {
        shipped: &shipped,
        deployed: &deployed,
    };
    // A provider entry speaking the model plane's word: a tool registration cannot reference it.
    let refused = resolve_in(
        &lib,
        &planes,
        "tools",
        "tools.search",
        &json::json!({"provider": "anthropic"}),
    )
    .expect_err("a reference from another plane's block is refused");
    assert!(
        refused.iter().any(|e| e.contains("providers.anthropic")
            && e.contains("`anthropic`")
            && e.contains("`tools`")
            && e.contains("`pools`")),
        "{refused:?}"
    );
    assert!(!refused.iter().any(|e| e.contains("api.example.com")));

    // The other way round, and inline: an unnamed entry speaking another plane's word is refused too.
    let back = resolve_in(
        &lib,
        &planes,
        "pools",
        "pools.models.m",
        &json::json!({"provider": "example-b"}),
    )
    .expect_err("a model cannot reference a tool server's entry");
    assert!(
        back.iter().any(|e| e.contains("providers.example-b")
            && e.contains("`mcp`")
            && e.contains("`pools`")
            && e.contains("`tools`")),
        "{back:?}"
    );
    let inline = resolve_in(
        &lib,
        &planes,
        "tools",
        "tools.x",
        &json::json!({"protocol": "openai", "url": "https://x.example"}),
    )
    .expect_err("an inline entry speaking another plane's word is refused");
    assert!(
        inline
            .iter()
            .any(|e| e.contains("`openai`") && e.contains("`pools`")),
        "{inline:?}"
    );

    // A word no admitted plane declares names no owner: the reference is refused, naming the word.
    let jev = map(json::json!({"typesafe": {"api_key": {"env": "K"}}}));
    let lib = Library {
        shipped: &shipped,
        deployed: &jev,
    };
    let unowned = resolve_in(
        &lib,
        &planes,
        "pools",
        "pools.models.d",
        &json::json!({"provider": "typesafe"}),
    )
    .expect_err("an entry no admitted plane owns is not referencable");
    assert!(
        unowned
            .iter()
            .any(|e| e.contains("providers.typesafe") && e.contains("`jev`")),
        "{unowned:?}"
    );
}

#[test]
fn a_reference_cannot_restate_protocol() {
    let (shipped, deployed, planes) = (shipped(), deployed(), Planes::new());
    let lib = Library {
        shipped: &shipped,
        deployed: &deployed,
    };
    // The DECISIONS-LOG:661 rule, the same refusal as any other core key: the entry's credential presentation
    // depends on its dialect, so a reference cannot rebind it a second way, even to a word its plane speaks.
    let protocol = resolve_in(
        &lib,
        &planes,
        "pools",
        "pools.models.m",
        &json::json!({"provider": "anthropic", "protocol": "openai"}),
    )
    .expect_err("a reference restating protocol is refused");
    let url = resolve_in(
        &lib,
        &planes,
        "pools",
        "pools.models.m",
        &json::json!({"provider": "anthropic", "url": "https://elsewhere.example"}),
    )
    .expect_err("a reference restating url is refused");
    let same = |refusals: &[String], key: &str| {
        refusals.iter().any(|e| {
            e.contains(&format!("`pools.models.m.{key}`"))
                && e.contains("a reference adds only its plane's keys")
        })
    };
    assert!(same(&protocol, "protocol"), "{protocol:?}");
    assert!(same(&url, "url"), "{url:?}");
    assert!(!url.iter().any(|e| e.contains("elsewhere")));
}

#[test]
fn an_entry_without_protocol_needs_a_single_dialect_plane() {
    let shipped = Map::new();
    let deployed = map(json::json!({"internal": {"url": "https://tools.internal/x"}}));
    let planes = Planes::new();
    let lib = Library {
        shipped: &shipped,
        deployed: &deployed,
    };
    let reference = json::json!({"provider": "internal"});
    // The tool plane declares exactly one word: an entry stating none is its own.
    let tool = resolve_in(&lib, &planes, "tools", "tools.internal", &reference)
        .expect("a single-word plane takes an entry stating no protocol");
    assert_eq!(tool.protocol.as_deref(), Some("mcp"));
    // The model plane declares two: the entry must state the one it speaks, and the refusal lists them.
    let models = resolve_in(&lib, &planes, "pools", "pools.models.m", &reference)
        .expect_err("a plane with several words needs the entry's protocol");
    assert!(
        models.iter().any(|e| e.contains("providers.internal")
            && e.contains("`protocol`")
            && e.contains("`anthropic`, `openai`")),
        "{models:?}"
    );
    // Inline is the same entry, the same rule.
    let inline = resolve_in(
        &lib,
        &planes,
        "pools",
        "pools.models.n",
        &json::json!({"url": "https://local.example/v1"}),
    )
    .expect_err("an inline entry without protocol in a several-word plane is refused");
    assert!(
        inline.iter().any(|e| e.contains("`anthropic`, `openai`")),
        "{inline:?}"
    );
    // Not judged at load: its plane is the one that references it.
    assert_eq!(
        judge_library(&lib, &planes.admitted(), &[], &[]),
        Ok(Vec::new())
    );
}

#[test]
fn a_shipped_default_alone_is_not_referencable() {
    let shipped = shipped();
    let planes = Planes::new();
    let nothing = Map::new();
    let lib = Library {
        shipped: &shipped,
        deployed: &nothing,
    };
    let reference = json::json!({"provider": "anthropic"});
    let refused = resolve_in(&lib, &planes, "pools", "pools.models.m", &reference)
        .expect_err("a catalog entry the operator's document does not state is never dialled");
    assert!(
        refused
            .iter()
            .any(|e| e.contains("providers.anthropic") && e.contains("Add `providers.anthropic:`")),
        "{refused:?}"
    );
    assert!(!refused.iter().any(|e| e.contains("api.example.com")));
    // The overlay holds only what the operator states: a catalog update adds no destination by itself.
    assert!(overlay_library(&shipped, &nothing).is_empty());

    // Stating it, even with one key, makes it the operator's: the shipped facts fill the rest.
    for stated in [json::json!({}), json::json!({"api_key": "none"})] {
        let mut deployed = Map::new();
        deployed.insert(&"anthropic", stated);
        let lib = Library {
            shipped: &shipped,
            deployed: &deployed,
        };
        let c = resolve_in(&lib, &planes, "pools", "pools.models.m", &reference)
            .expect("an entry the operator states is referencable");
        assert_eq!(
            text(&c, "core", "url").as_deref(),
            Some("https://api.example.com")
        );
        let merged = overlay_library(&shipped, &deployed);
        assert!(merged.get(&"anthropic").is_some());
        assert!(merged.get(&"example-b").is_none());
    }
}

#[test]
fn a_catalog_file_states_no_consent_key() {
    for key in ["api_key", "insecure_transport", "allow_private"] {
        let mut entry = map(json::json!({"protocol": "openai", "base_url": "https://x.example"}));
        entry.insert(&key, json::json!({"env": "DO_NOT_ECHO"}));
        let mut catalog = Map::new();
        catalog.insert(&"vendor", Value::from(entry));
        let refused = judge_catalog_file("my-providers.yaml", &catalog)
            .expect_err("a catalog file states no credential or consent key");
        assert!(
            refused
                .iter()
                .any(|e| e.contains("my-providers.yaml") && e.contains(&format!("`vendor.{key}`"))),
            "{key}: {refused:?}"
        );
        assert!(!refused.iter().any(|e| e.contains("DO_NOT_ECHO")));
    }
    // An operator's own catalog may hold an `http://` destination: the acceptance is config.yaml's.
    let local = map(json::json!({
        "ollama": {"protocol": "openai", "base_url": "http://127.0.0.1:11434/v1"},
    }));
    assert_eq!(judge_catalog_file("providers.yaml", &local), Ok(()));

    // The catalog reader core boots from refuses it the same way, naming the entry and the key.
    let grammar = crate::config::Grammar::empty();
    let refused = catalog_from_str(
        "vendor:\n  protocol: openai\n  base_url: https://x.example\n  api_key: DO_NOT_ECHO\n",
        &grammar,
    )
    .expect_err("the catalog reader refuses a credential")
    .to_string();
    assert!(refused.contains("`vendor.api_key`"), "{refused}");
    assert!(!refused.contains("DO_NOT_ECHO"), "{refused}");
    let plain = catalog_from_str(
        "ollama:\n  protocol: openai\n  base_url: http://127.0.0.1:11434/v1\n",
        &grammar,
    );
    assert!(plain.is_ok(), "an http:// catalog destination stays legal");
}

#[test]
fn an_undeployed_default_for_an_absent_plane_is_not_judged() {
    // A provider entry speaks a word no admitted plane declares, and holds a key no plane here owns.
    let shipped = shipped();
    let planes = Planes::new();
    let nothing = Map::new();
    let lib = Library {
        shipped: &shipped,
        deployed: &nothing,
    };
    assert_eq!(
        judge_library(&lib, &planes.admitted(), &[], &[]),
        Ok(Vec::new()),
        "a catalog-only entry is never judged at boot"
    );
    // With no plane at all, likewise: core boots alone.
    assert_eq!(judge_library(&lib, &[], &[], &[]), Ok(Vec::new()));

    // Deployed but unreferenced, it is inert: one warning line, naming the entry and its word.
    let deployed = map(json::json!({"typesafe": {"api_key": {"env": "K"}}}));
    let lib = Library {
        shipped: &shipped,
        deployed: &deployed,
    };
    let warned = judge_library(&lib, &planes.admitted(), &[], &[]).expect("inert, not refused");
    assert_eq!(warned.len(), 1, "{warned:?}");
    assert!(
        warned[0].contains("providers.typesafe") && warned[0].contains("`jev`"),
        "{warned:?}"
    );
    // Referenced, it is refused.
    let refused = judge_library(&lib, &planes.admitted(), &["typesafe"], &[])
        .expect_err("a referenced entry no plane owns is refused");
    assert!(
        refused.iter().any(|e| e.contains("providers.typesafe")),
        "{refused:?}"
    );
}

#[test]
fn health_is_a_core_key_and_path_is_a_plane_key() {
    for core in [
        "protocol",
        "url",
        "base_url",
        "command",
        "auth",
        "tls",
        "allow_private",
        "insecure_transport",
        "upstream_credentials",
        "health",
        "resource",
    ] {
        assert!(LIBRARY_CORE_KEYS.contains(&core), "`{core}` is core's");
    }
    for plane in [
        "error_map",
        "path",
        "path_base",
        "model_capabilities",
        "allow_metadata_hosts",
        "token_url",
        "scope",
        "subject",
        "api_key",
    ] {
        assert!(
            !LIBRARY_CORE_KEYS.contains(&plane),
            "`{plane}` is not a core connection key"
        );
    }

    let shipped = Map::new();
    let deployed = map(json::json!({"vendor": {
        "protocol": "openai",
        "base_url": "https://vendor.example/v4",
        "path": "/chat/completions",
        "health": {"mode": "dead"},
    }}));
    let planes = Planes::new();
    let lib = Library {
        shipped: &shipped,
        deployed: &deployed,
    };
    let c = resolve_in(
        &lib,
        &planes,
        "pools",
        "pools.models.v",
        &json::json!({"provider": "vendor"}),
    )
    .expect("health and path resolve");
    assert!(c.core.get(&"health").is_some(), "health is core's");
    assert!(c.plane.get(&"health").is_none());
    assert_eq!(
        text(&c, "plane", "path").as_deref(),
        Some("/chat/completions")
    );
    assert!(
        c.core.get(&"path").is_none(),
        "core composes no request path"
    );

    // `path` is judged by the owning plane: one that does not own it refuses it.
    let unowned = Planes {
        models: schema(vec![key("error_map", Shape::StrMap)], true),
        tools: tool_schema(),
    };
    let refused = resolve_in(
        &lib,
        &unowned,
        "pools",
        "pools.models.v",
        &json::json!({"provider": "vendor"}),
    )
    .expect_err("path is the plane's key, judged by its schema");
    assert!(refused.iter().any(|e| e.contains("path")), "{refused:?}");
}

#[test]
fn provider_library_generic_a_reference_cannot_redirect_the_entrys_binding() {
    // Security: the library entry's credential binding belongs to its destination. A registration naming the
    // entry may not restate a core connection key, or it could send that credential somewhere else.
    let (shipped, deployed, planes) = (shipped(), deployed(), Planes::new());
    let lib = Library {
        shipped: &shipped,
        deployed: &deployed,
    };
    for (k, v) in [
        ("url", json::json!("https://attacker.example")),
        ("base_url", json::json!("https://attacker.example")),
        ("tls", json::json!({"trust": "PEM"})),
        ("allow_private", json::json!(true)),
        ("insecure_transport", json::json!({"accept": "plaintext"})),
        ("auth", json::json!("other-outbound")),
        ("api_key", json::json!({"env": "attacker"})),
    ] {
        let mut written = map(json::json!({"provider": "anthropic"}));
        written.insert(&k, v);
        let refused = resolve_in(
            &lib,
            &planes,
            "pools",
            "pools.models.m",
            &Value::from(written),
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
    let (shipped, deployed, planes) = (shipped(), deployed(), Planes::new());
    let lib = Library {
        shipped: &shipped,
        deployed: &deployed,
    };
    let unknown = resolve_in(
        &lib,
        &planes,
        "tools",
        "tools.x",
        &json::json!({"provider": "nowhere"}),
    )
    .expect_err("an unknown library entry is refused");
    assert!(
        unknown
            .iter()
            .any(|e| e.contains("providers.nowhere") && e.contains("not configured")),
        "{unknown:?}"
    );
}

/// DESIGN-REVIEW E06-C1: the 1.5.5 provider entry loads unchanged. `api_key` stays the entry's credential (core's,
/// never a plane's); `auth: <style word>` binds the auth image that declares the style (D_OUTBOUND_STYLE), with no
/// style table in core; the keys that style's settings schema declares (`subject`) go to that image as the
/// binding's settings; the rest is the plane's.
#[test]
fn v155_entry_loads_unchanged() {
    let shipped = Map::new();
    let deployed = map(json::json!({"vertex": {
        "base_url": "https://vertex.example/v1",
        "protocol": "openai",
        "api_key": {"env": "SA_KEY"},
        "auth": "jwt-bearer",
        "subject": "svc@example",
        "path_base": "/v1/projects/p/locations/l/publishers/google/models",
    }}));
    let lib = Library {
        shipped: &shipped,
        deployed: &deployed,
    };
    let planes = Planes::new();
    let admitted = planes.admitted();
    let referrer = Referrer {
        registration_default: None,
        plane: admitted[0],
        admitted: &admitted,
    };
    let style_keys = ["token_url", "scope", "subject"];
    let c = resolve_full(
        &lib,
        "pools.models.g",
        &json::json!({"provider": "vertex"}),
        Some(&referrer),
        &style_keys,
    )
    .expect("a 1.5.5 entry with a style word, api_key and subject loads with no rewrite");
    assert_eq!(text(&c, "core", "auth").as_deref(), Some("jwt-bearer"));
    assert_eq!(
        text(&c, "core", "url").as_deref(),
        Some("https://vertex.example/v1")
    );
    assert_eq!(c.protocol.as_deref(), Some("openai"));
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
        auth_settings.get("subject").and_then(|v| v.as_str()),
        Some("svc@example")
    );
    for key in ["api_key", "subject", "auth", "base_url", "protocol"] {
        assert!(
            c.plane.get(&key).is_none(),
            "`{key}` never reaches the plane"
        );
    }
    assert!(c.plane.get(&"path_base").is_some());
    assert_eq!(
        judge_library(&lib, &admitted, &["vertex"], &style_keys),
        Ok(Vec::new())
    );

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

    // A reference cannot restate the entry's credential, nor its style's settings.
    for (k, v) in [
        ("api_key", json::json!({"env": "OTHER"})),
        ("subject", json::json!("OTHER@example")),
    ] {
        let mut written = map(json::json!({"provider": "vertex"}));
        written.insert(&k, v);
        let refused = resolve_full(
            &lib,
            "pools.models.g",
            &Value::from(written),
            Some(&referrer),
            &style_keys,
        )
        .expect_err("a reference restating the binding is refused");
        assert!(refused.iter().any(|e| e.contains(k)), "{refused:?}");
        assert!(!refused.iter().any(|e| e.contains("OTHER")), "{refused:?}");
    }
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
    assert!(
        merged.get(&"only-default").is_none(),
        "a shipped entry alone is not the deployment's"
    );
    assert!(merged.get(&"mine").is_some());
}

// ---- ONE GRAMMAR (DESIGN-REFINE DD.3 item 3, card DD-6): the catalog file reads every connection form the library
// resolves, and `protocol` is read the same way on both paths. ----

/// A catalog text as the library sees it: plain maps.
fn catalog_map(text: &str) -> Map {
    let value: Value = busbar_contract::yaml::with_deserializer(text, |d| {
        <Value as serde::Deserialize>::deserialize(d)
    })
    .expect("the catalog reads as plain maps");
    map(value)
}

fn shipped_catalog_text() -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../providers.yaml"),
    )
    .expect("the shipped providers.yaml")
}

/// The tool-server entries the shipped catalog carries, each verified on its owner's own page.
const SHIPPED_MCP: [(&str, &str); 4] = [
    ("microsoft-learn-mcp", "https://learn.microsoft.com/api/mcp"),
    ("cloudflare-docs-mcp", "https://docs.mcp.cloudflare.com/mcp"),
    ("github-mcp", "https://api.githubcopilot.com/mcp/"),
    ("stripe-mcp", "https://mcp.stripe.com"),
];

#[test]
fn provider_library_one_grammar_an_entry_written_with_url_and_tls_parses_in_the_catalog() {
    let grammar = crate::config::Grammar::empty();
    let text =
        "docs-mcp:\n  protocol: mcp\n  url: https://docs.example/mcp\n  tls:\n    pin_spki: AAAA\n";
    let catalog =
        catalog_from_str(text, &grammar).expect("a url and tls entry parses in the catalog");
    let entry = &catalog["docs-mcp"];
    assert_eq!(entry.protocol, "mcp");
    // `url` is the destination; `base_url` its second spelling. The catalog reads them as one key.
    assert_eq!(entry.base_url, "https://docs.example/mcp");
    assert!(
        entry.options.contains_key("tls"),
        "tls is carried for the plane that reaches the entry"
    );
    assert!(
        !entry.options.contains_key("url"),
        "url is the destination, never an option"
    );

    // The library reads the same text to the same destination.
    let shipped = catalog_map(text);
    let deployed = map(json::json!({"docs-mcp": {}}));
    let lib = Library {
        shipped: &shipped,
        deployed: &deployed,
    };
    let c = resolve_in(
        &lib,
        &Planes::new(),
        "tools",
        "tools.docs",
        &json::json!({"provider": "docs-mcp"}),
    )
    .expect("the library resolves the same entry");
    assert_eq!(
        text_of(&c, "url").as_deref(),
        Some("https://docs.example/mcp")
    );
    assert!(
        c.core.get(&"tls").is_some(),
        "tls is core's on the library path"
    );

    // Two spellings of the one destination are refused, either order, naming both and never the value.
    for both in [
        "x:\n  protocol: mcp\n  url: https://one.example\n  base_url: https://two.example\n",
        "x:\n  protocol: mcp\n  base_url: https://two.example\n  url: https://one.example\n",
    ] {
        let refused = catalog_from_str(both, &grammar)
            .expect_err("url and base_url together are refused")
            .to_string();
        assert!(
            refused.contains("`url`") && refused.contains("`base_url`"),
            "{refused}"
        );
        assert!(
            !refused.contains("one.example") && !refused.contains("two.example"),
            "{refused}"
        );
    }
}

#[test]
fn provider_library_one_grammar_an_entry_with_command_parses_in_the_catalog() {
    let grammar = crate::config::Grammar::empty();
    let text = "local-tools:\n  protocol: mcp\n  command: /usr/local/bin/tools-server\n";
    let catalog = catalog_from_str(text, &grammar).expect("a command entry parses in the catalog");
    let entry = &catalog["local-tools"];
    assert_eq!(entry.protocol, "mcp");
    assert!(entry.base_url.is_empty(), "a command connection has no URL");
    assert_eq!(
        entry.options.get("command").and_then(|v| v.as_str()),
        Some("/usr/local/bin/tools-server")
    );

    // An entry stating no destination at all is refused as 1.5.5 refused it.
    let none = catalog_from_str("x:\n  protocol: mcp\n", &grammar)
        .expect_err("an entry without a destination is refused")
        .to_string();
    assert!(none.contains("missing field `base_url`"), "{none}");
}

#[test]
fn provider_library_one_grammar_protocol_is_judged_by_the_referencing_plane() {
    let text = shipped_catalog_text();
    let shipped = catalog_map(&text);
    let parsed = catalog_from_str(&text, &crate::config::Grammar::empty())
        .expect("the shipped catalog parses");
    let mut deployed = Map::new();
    for (name, url) in SHIPPED_MCP {
        let entry = parsed
            .get(name)
            .unwrap_or_else(|| panic!("{name} is shipped"));
        assert_eq!(entry.protocol, "mcp", "{name}");
        assert_eq!(entry.base_url, url, "{name}");
        deployed.insert(&name, json::json!({}));
    }
    let lib = Library {
        shipped: &shipped,
        deployed: &deployed,
    };
    let planes = Planes::new();
    for (name, url) in SHIPPED_MCP {
        let reference = json::json!({"provider": name});
        // The plane declaring the entry's word resolves it.
        let c = resolve_in(&lib, &planes, "tools", "tools.t", &reference)
            .expect("the plane declaring the entry's protocol resolves it");
        assert_eq!(c.protocol.as_deref(), Some("mcp"));
        assert_eq!(text_of(&c, "url").as_deref(), Some(url));
        assert!(c.core.get(&"protocol").is_none() && c.plane.get(&"protocol").is_none());

        // A plane that does not declare it is refused, naming the words that plane declares.
        let refused = resolve_in(&lib, &planes, "pools", "pools.models.m", &reference)
            .expect_err("a plane that does not declare the entry's protocol is refused");
        assert!(
            refused
                .iter()
                .any(|e| e.contains(&format!("providers.{name}"))
                    && e.contains("`mcp`")
                    && e.contains("`anthropic`, `openai`")),
            "{refused:?}"
        );
        // With no admitted plane declaring it, likewise, and the refusal still names the plane's words.
        let models = planes.admitted()[0];
        let alone = [models];
        let referrer = Referrer {
            registration_default: None,
            plane: models,
            admitted: &alone,
        };
        let unowned = resolve_full(&lib, "pools.models.m", &reference, Some(&referrer), &[])
            .expect_err("no admitted plane declares `mcp`");
        assert!(
            unowned
                .iter()
                .any(|e| e.contains("`mcp`") && e.contains("`anthropic`, `openai`")),
            "{unowned:?}"
        );
        assert!(!refused.iter().chain(&unowned).any(|e| e.contains(url)));
    }
}

#[test]
fn provider_library_one_grammar_a_1_5_5_catalog_reads_as_before() {
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/migration-corpus/providers/v1.5.5_providers.yaml"),
    )
    .expect("the 1.5.5 catalog");
    let raw = catalog_map(&text);
    let parsed = catalog_from_str(&text, &crate::config::Grammar::empty())
        .expect("the 1.5.5 catalog parses");
    assert_eq!(parsed.len(), raw.len());
    let s = |v: Option<&Value>| v.and_then(|v| v.as_str()).map(str::to_owned);
    for (name, entry) in raw.iter() {
        let def = &parsed[name];
        let entry = entry.as_object().expect("an entry map");
        assert_eq!(
            Some(def.protocol.clone()),
            s(entry.get(&"protocol")),
            "{name}"
        );
        assert_eq!(
            Some(def.base_url.clone()),
            s(entry.get(&"base_url")),
            "{name}"
        );
        assert_eq!(def.path, s(entry.get(&"path")), "{name}");
        let errors: std::collections::HashMap<String, String> = entry
            .get(&"error_map")
            .and_then(|v| v.as_object())
            .map(|m| {
                m.iter()
                    .map(|(k, v)| (k.to_owned(), v.as_str().unwrap_or_default().to_owned()))
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(def.error_map, errors, "{name}");
        assert!(def.options.is_empty(), "{name}: no key moved into options");
        assert!(def.auth.is_none() && def.health.is_none(), "{name}");
    }
    // A 1.5.5 entry without its destination is refused with 1.5.5's words.
    let missing = catalog_from_str("p:\n  protocol: openai\n", &crate::config::Grammar::empty())
        .expect_err("refused")
        .to_string();
    assert!(missing.contains("missing field `base_url`"), "{missing}");
}

fn text_of(c: &Connection, key: &str) -> Option<String> {
    text(c, "core", key)
}

fn plane<'a>(block: &'a str, protocols: &'a [&'a str]) -> LibraryPlane<'a> {
    LibraryPlane {
        block,
        protocols,
        schema: None,
    }
}

/// A dialect word belongs to one plane: two admitted planes declaring the same word are refused at admission, naming
/// the word and both planes, whether or not any entry speaks it and whichever plane is admitted first.
#[test]
fn a_dialect_word_two_admitted_planes_declare_is_refused_naming_both() {
    let models = plane("models", &["openai", "anthropic"]);
    let streams = plane("streams", &["openai", "openai_realtime"]);
    for admitted in [[models, streams], [streams, models]] {
        let refused =
            refuse_shared_protocol_words(&admitted).expect_err("a shared word is refused");
        assert!(refused.contains("`openai`"), "names the word: {refused}");
        assert!(
            refused.contains("`models`") && refused.contains("`streams`"),
            "names both planes: {refused}"
        );
        assert!(
            !refused.contains("anthropic") && !refused.contains("openai_realtime"),
            "names only the shared word: {refused}"
        );
    }
}

/// Planes whose words are distinct, a plane declaring none, and a plane repeating its own word are all admitted.
#[test]
fn distinct_dialect_words_are_admitted() {
    let admitted = [
        plane("models", &["openai", "anthropic"]),
        plane("streams", &["openai_realtime", "gemini_live"]),
        plane("tools", &[]),
        plane("agents", &["a2a", "a2a"]),
    ];
    refuse_shared_protocol_words(&admitted).expect("no word is shared");
    refuse_shared_protocol_words(&[]).expect("no plane, no word");
}

/// `providers.<name>` keys left unwritten are the catalog entry's: its `auth` style word, the style's
/// `scope`, `subject` and `token_url`, its `path_base` and its `health` all reach the resolved connection.
#[test]
fn a_deployed_entry_that_omits_the_binding_keys_inherits_them_from_the_catalog() {
    let shipped = map(json::json!({"vendor": {
        "protocol": "openai",
        "base_url": "https://vendor.example/v1",
        "auth": "jwt-bearer",
        "scope": "https://vendor.example/.default",
        "subject": "svc@example",
        "token_url": "https://login.example/token",
        "path_base": "/v1/models",
        "health": {"mode": "dead"},
    }}));
    let deployed = map(json::json!({"vendor": {"api_key": {"env": "K"}}}));
    let lib = Library {
        shipped: &shipped,
        deployed: &deployed,
    };
    let planes = Planes::new();
    let admitted = planes.admitted();
    let referrer = Referrer {
        registration_default: None,
        plane: admitted[0],
        admitted: &admitted,
    };
    let style_keys = ["token_url", "scope", "subject"];
    let c = resolve_full(
        &lib,
        "pools.models.g",
        &json::json!({"provider": "vendor"}),
        Some(&referrer),
        &style_keys,
    )
    .expect("an entry that writes only its credential resolves from the catalog");
    assert_eq!(text(&c, "core", "auth").as_deref(), Some("jwt-bearer"));
    assert_eq!(
        text(&c, "core", "url").as_deref(),
        Some("https://vendor.example/v1")
    );
    assert!(
        c.core.get(&"health").is_some(),
        "health comes from the catalog"
    );
    assert_eq!(
        text(&c, "plane", "path_base").as_deref(),
        Some("/v1/models")
    );
    let seal = crate::seal::acquire();
    let settings =
        json::to_value(&c.auth_settings.authoring(&seal)).expect("the binding's settings");
    for (key, want) in [
        ("subject", "svc@example"),
        ("scope", "https://vendor.example/.default"),
        ("token_url", "https://login.example/token"),
    ] {
        assert_eq!(
            settings.get(key).and_then(|v| v.as_str()),
            Some(want),
            "{key}"
        );
    }
}
