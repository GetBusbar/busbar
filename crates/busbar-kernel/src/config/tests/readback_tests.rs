// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use std::collections::BTreeSet;

#[test]
fn named_secret_readback_uses_selected_module_even_when_name_collides() {
    const CHILD: &str = "BUSBAR_SECRET_READBACK_MODULE_CHILD";
    const WITNESS: &str = "selected secret module projection verified";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "config::readback::tests::named_secret_readback_uses_selected_module_even_when_name_collides",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains(WITNESS));
        return;
    }
    struct Projection;
    impl crate::config::settings_public::PublicSettings for Projection {
        fn public(&self, module: &str) -> BTreeSet<String> {
            match module {
                "selected-source" => BTreeSet::from(["visible".to_string()]),
                "other-source" => BTreeSet::from(["opaque".to_string()]),
                _ => BTreeSet::new(),
            }
        }
    }
    static PROJECTION: Projection = Projection;
    crate::config::settings_public::install(&PROJECTION);
    let deploy = crate::config::deploy_from_deserializer(
        json!({
            "providers":{}, "auth":{"chain":[],"admin_auth":[]},
            "store":{"module":"fixture-store"},
            "secrets":{
                "friendly-name":{"module":"selected-source","settings":{"visible":true,"opaque":"PRIVATE_SENTINEL"}},
                "other-source":{"module":"selected-source","settings":{"visible":true,"opaque":"COLLISION_SENTINEL"}}
            }
        }),
        &crate::config::Grammar::empty(),
    )
    .unwrap();
    let config = crate::config::resolve(&deploy, &Default::default()).unwrap();
    let view = ConfiguredView::from_root(&config, &deploy.plugins);
    for name in ["friendly-name", "other-source"] {
        assert_eq!(view.sections["secrets"][name]["module"], "selected-source");
        assert_eq!(
            view.sections["secrets"][name]["settings_public"],
            json!({"visible":true})
        );
    }
    let encoded = serde_json::to_string(&view).unwrap();
    assert!(!encoded.contains("PRIVATE_SENTINEL"));
    assert!(!encoded.contains("COLLISION_SENTINEL"));
    println!("{WITNESS}");
}

#[test]
fn opaque_settings_are_never_copied_and_public_references_stay_hidden() {
    let settings = json!({
        "timeout": 42,
        "opaque": "RAW_SENTINEL",
        "token": "TOKEN_SENTINEL",
        "reference": {"module": "vault", "settings": {"text": "REF_SENTINEL"}},
        // A shorthand its admitted owner declared (db6f4149aa: core declares none itself).
        "nested": [{"lookup": "ENV_SENTINEL"}],
    });
    let public: BTreeSet<_> = ["timeout", "token", "reference", "nested"]
        .into_iter()
        .map(str::to_string)
        .collect();
    let view = plugin_view_with(
        "example",
        &crate::config::secret::test_settings(settings.as_object().unwrap()),
        &public,
        &crate::config::secret::fixture_sources(),
    );
    assert_eq!(view["settings_public"], json!({"timeout": 42}));
    let encoded = serde_json::to_string(&view).unwrap();
    for sentinel in [
        "RAW_SENTINEL",
        "TOKEN_SENTINEL",
        "REF_SENTINEL",
        "ENV_SENTINEL",
    ] {
        assert!(!encoded.contains(sentinel));
    }
    assert_eq!(view["settings_keys"].as_array().unwrap().len(), 5);
}

#[test]
fn absent_public_schema_discloses_only_keys() {
    let settings = json!({"url": "URL_SENTINEL", "enabled": true});
    let view = plugin_view_with(
        "unknown",
        &crate::config::secret::test_settings(settings.as_object().unwrap()),
        &BTreeSet::new(),
        &crate::config::secret::fixture_sources(),
    );
    assert_eq!(view["settings_public"], json!({}));
    assert!(!format!("{view:?}").contains("URL_SENTINEL"));
}

#[test]
fn tls_is_presence_only_including_secret_reference_settings() {
    let tls = super::super::TlsCfg {
        cert: super::super::SecretRef::template(
            "CERT_SENTINEL",
            &crate::config::secret::fixture_sources(),
        )
        .unwrap(),
        key: super::super::SecretRef::template(
            "KEY_SENTINEL",
            &crate::config::secret::fixture_sources(),
        )
        .unwrap(),
        client_ca: None,
        client_auth: Default::default(),
    };
    let view = tls_view(Some(&tls));
    assert_eq!(view["present"], true);
    assert_eq!(view["client_ca"]["present"], false);
    let encoded = serde_json::to_string(&view).unwrap();
    assert!(!encoded.contains("SENTINEL"));
}
#[test]
fn public_role_readback_preserves_grant_tristate_without_raw_json() {
    let mut bindings: super::super::RoleBindings = serde_json::from_value(json!({
        "identity": {
            "unbounded": {"admin_scope":"read-only", "verbs":["get_info"]},
            "denied": {"allowed_pools":[], "group":"team"},
            "specific": {"allowed_pools":["primary"], "verbs":"*", "allowed_tools":["search"]}
        }
    }))
    .unwrap();
    let view = role_bindings_view(&bindings);
    assert_eq!(view["identity"]["unbounded"]["allowed_pools"], Value::Null);
    assert_eq!(view["identity"]["denied"]["allowed_pools"], json!([]));
    assert_eq!(
        view["identity"]["specific"]["allowed_pools"],
        json!(["primary"])
    );
    assert_eq!(
        view["identity"]["specific"]["allowed_tools"],
        json!(["search"])
    );
    assert_eq!(view["identity"]["specific"]["verbs"], "*");
    bindings
        .get_mut("identity")
        .unwrap()
        .get_mut("specific")
        .unwrap()
        .verbs = Some(busbar_contract::json::json!({"opaque":"VERB_SECRET_CANARY"}));
    assert!(!role_bindings_view(&bindings)
        .to_string()
        .contains("VERB_SECRET_CANARY"));
}

#[test]
fn public_pool_readback_exposes_typed_routing_without_opaque_tags() {
    let pool = crate::tests::read_pool(&json!({
        "members":[{"model":"m", "weight":3,"context_max":4096,"attempt_timeout_ms":50,"reasoning":true,"tags":["TAG_SECRET_CANARY"]}],
        "weights":{"m":7}, "tier":"small", "attempt_timeout_ms":100,
        "hooks":[{"strategy":"fastest"},"guard"],
        "repeatable":["search"],"upstream_credentials":"own",
        "breaker":{"base_cooldown_secs":4,"max_cooldown_secs":8,"trip":{"mode":"consecutive","consecutive_n":2}},
        "failover":{"timeout_secs":2,"max_hops":1,"exclusions":["spare"]},
        "on_exhausted":{"queue":{"max_ms":100}},
        "affinity":{"mode":"session","header_name":"x-session-id"}
    }).to_string()).unwrap();
    let view = member_set_view(&pool, crate::tests::LLM_SETS.words);
    assert_eq!(view["members"][0]["weight"], 3);
    assert_eq!(
        view["members"][0]["tags"],
        json!({"count":1,"values":"hidden"})
    );
    assert_eq!(view["weights"]["m"], 7);
    assert_eq!(view["ordering_strategy"], "fastest");
    assert_eq!(view["ordering_explicit"], true);
    assert_eq!(view["gates"], json!(["guard"]));
    assert_eq!(view["breaker"]["trip"]["consecutive_n"], 2);
    assert_eq!(view["on_exhausted"]["queue"]["max_ms"], 100);
    assert!(!view.to_string().contains("TAG_SECRET_CANARY"));
}

/// docs/admin-api.md: a member set's readback carries its authored `hooks:` list in written order
/// and spelling, beside (not replaced by) the resolved ordering and gates.
#[test]
fn member_set_readback_keeps_the_authored_hooks_list_verbatim() {
    let implicit = crate::tests::read_pool(
        &json!({"hooks":["guard", {"strategy":"fastest"}, "audit"]}).to_string(),
    )
    .unwrap();
    let view = member_set_view(&implicit, crate::tests::LLM_SETS.words);
    assert_eq!(
        view["hooks"],
        json!(["guard", {"strategy":"fastest"}, "audit"])
    );
    assert_eq!(view["ordering_strategy"], "fastest");
    assert_eq!(view["ordering_explicit"], true);
    assert_eq!(view["gates"], json!(["guard", "audit"]));

    let bare = crate::tests::read_pool(&json!({"hooks":["audit", "fastest"]}).to_string()).unwrap();
    let view = member_set_view(&bare, crate::tests::LLM_SETS.words);
    assert_eq!(view["hooks"], json!(["audit", "fastest"]));
    assert_eq!(view["gates"], json!(["audit"]));

    let unwritten = crate::tests::read_pool(&json!({}).to_string()).unwrap();
    let view = member_set_view(&unwritten, crate::tests::LLM_SETS.words);
    assert_eq!(view["hooks"], Value::Null);
    assert_eq!(view["ordering_explicit"], false);
}

#[test]
fn public_catalog_readback_keeps_urls_references_and_options_hidden() {
    let def = super::super::ProviderDef {
        authored: Default::default(),
        protocol: "dialect".into(),
        base_url: "https://BASE_SECRET_CANARY".into(),
        error_map: std::collections::HashMap::from([("429".into(), "ERROR_SECRET_CANARY".into())]),
        health: Some(super::super::HealthCfg {
            mode: super::super::HealthMode::Dead,
            interval_secs: Some(10),
            timeout_secs: Some(3),
        }),
        path: Some("PATH_SECRET_CANARY".into()),
        path_base: None,
        token_url: Some("https://TOKEN_SECRET_CANARY".into()),
        scope: Some("SCOPE_SECRET_CANARY".into()),
        subject: Some("SUBJECT_SECRET_CANARY".into()),
        auth: Some(super::super::ProviderAuth::named("credential-style")),
        allow_metadata_hosts: vec!["169.254.169.254".into()],
        options: serde_json::Map::from_iter([(
            "opaque".into(),
            json!({"literal":"OPTION_SECRET_CANARY"}),
        )]),
    };
    let view = catalog_provider_view(&def);
    assert_eq!(view["protocol"], "dialect");
    assert_eq!(view["auth_style"], "credential-style");
    assert_eq!(view["health_config"]["mode"], "dead");
    assert_eq!(view["health_config"]["interval_secs"], 10);
    assert_eq!(view["base_url"]["present"], true);
    assert_eq!(view["path_base"]["present"], false);
    assert_eq!(view["opaque_keys"], json!(["opaque"]));
    assert!(!view.to_string().contains("SECRET_CANARY"));
}

#[test]
fn command_only_connections_report_no_base_url_in_both_views() {
    let grammar = crate::config::Grammar::empty();
    let catalog = crate::config::providers::catalog_from_str(
        "local:\n  protocol: mcp\n  command: /usr/local/bin/tools-server\n\nremote:\n  protocol: mcp\n  url: https://example.test/mcp\n",
        &grammar,
    )
    .unwrap();
    let deploy = crate::config::deploy_from_deserializer(
        json!({"providers": {}, "auth": {"chain": [], "admin_auth": []}}),
        &grammar,
    )
    .unwrap();
    let mut root = crate::config::resolve(&deploy, &Default::default()).unwrap();
    let settings: crate::config::ProviderDeploy =
        serde_json::from_value(json!({"api_key": "none"})).unwrap();
    for (name, def) in &catalog {
        root.providers.insert(
            name.clone(),
            crate::config::ResolvedProvider::merge(def, &settings),
        );
    }
    let view = ConfiguredView::from_root(&root, &deploy.plugins);
    for (name, expected) in [("local", false), ("remote", true)] {
        assert_eq!(
            catalog_provider_view(&catalog[name])["base_url"],
            presence(expected)
        );
        assert_eq!(
            view.sections["providers"][name]["base_url"],
            presence(expected)
        );
    }
}

/// Designer 2 on N3, point 5: the effective-config read-back shows `plugins.breakers` as resolved,
/// so an operator sees the cooldown that is running: each written block as written, the cell
/// configuration it resolved to (merged over its kind's default), and every kind's default (what an
/// instance no block names runs).
#[test]
fn the_effective_readback_shows_each_plugin_breaker_as_resolved() {
    use busbar_contract::plugin::Kind;
    use busbar_kernel_breaker::cfg::plugin_cell_cfg;
    let deploy = crate::config::deploy_from_yaml_str(
        "providers: {}\nstore:\n  module: sqlite\n  settings: { db_path: /var/lib/busbar/busbar.db }\n\
         plugins:\n  breakers:\n    store: { max_cooldown_secs: 60 }\n",
        &crate::config::Grammar::empty(),
    )
    .expect("the document parses");
    let root = crate::config::resolve(&deploy, &Default::default()).expect("resolves");
    let view = ConfiguredView::from_root(&root, &deploy.plugins);
    let breakers = &view.sections["plugins"]["breakers"];
    let store = plugin_cell_cfg(Kind::Store);
    assert_eq!(
        breakers["instances"][Kind::Store.root()],
        json!({
            "kind": "store",
            "written": {"base_cooldown_secs": null, "max_cooldown_secs": 60, "consecutive_n": null},
            "resolved": {
                "base_cooldown_secs": store.base_cooldown_secs,
                "max_cooldown_secs": 60,
                "consecutive_n": store.trip.consecutive_n,
            },
        }),
        "{breakers}"
    );
    assert_eq!(store.base_cooldown_secs, 2, "a store's kind default base");
    for kind in Kind::ALL {
        let default = plugin_cell_cfg(kind);
        assert_eq!(
            breakers["kind_defaults"][kind.to_string().as_str()],
            json!({
                "base_cooldown_secs": default.base_cooldown_secs,
                "max_cooldown_secs": default.max_cooldown_secs,
                "consecutive_n": default.trip.consecutive_n,
            }),
            "{kind}: {breakers}"
        );
    }
    assert_eq!(
        breakers["instances"]
            .as_object()
            .map(|instances| instances.len()),
        Some(1),
        "only a written block is listed: {breakers}"
    );
}
