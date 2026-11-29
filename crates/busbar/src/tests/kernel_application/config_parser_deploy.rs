// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::yaml;
use busbar_kernel::config::*;
use std::collections::HashMap;

pub(crate) fn base_deploy() -> DeployCfg {
    DeployCfg {
        declared: Default::default(),
        config_version: None,
        listen: DEFAULT_LISTEN_ADDR.into(),
        listen_explicit: false,
        document_source_fingerprints: None,
        operator_overlay_names: Vec::new(),
        grammar: busbar_kernel::config::GrammarField::bound(busbar_kernel::config::Grammar::empty()),

        issuer: None,
        public_url: None,
        log: None,
        tls: None,
        admin_listen: DEFAULT_ADMIN_LISTEN_ADDR.into(),
        admin_tls: None,
        admin_require_mtls: true,
        listen_insecure_transport: None,
        admin_listen_insecure_transport: None,
        inert_listener_acceptances: Vec::new(),
        config: Default::default(),
        providers_file: None,
        auth: None,
        identity_providers: Default::default(),
        providers: HashMap::new(),
        hooks: Default::default(),
        groups: Default::default(),
        plane_rate_cards: Default::default(),
        plane_fees: Default::default(),
        plane_expected_units: Default::default(),
        plane_insecure_transport: Default::default(),
        plane_routes: Default::default(),
        plane_reserved: Default::default(),
        plane_registration_hooks: Default::default(),
        pricing: Default::default(),
        instance_sections: Default::default(),
        backend_section: None,
        store: None,
        secrets: Default::default(),
        advanced: AdvancedCfg::default(),
        shutdown: Default::default(),
        node: Default::default(),
        client_address: Default::default(),
        outbound: Default::default(),
        carried: Vec::new(),
        plugins: Default::default(),
        security: None,
        limits: LimitsCfg::default(),
        export: Default::default(),
        health: HealthDefaultsCfg::default(),
        routing: RoutingCfg::default(),
        telemetry: Default::default(),
        records: Default::default(),
        audit: Default::default(),
        trust: Default::default(),
    }
}

#[test]
fn admin_require_mtls_defaults_on_and_the_retired_key_loud_fails() {
    crate::dist_root_install::install();
    let deploy: DeployCfg = yaml::from_str("providers: {}\n").expect("parses");
    assert!(
        deploy.admin_require_mtls,
        "an OMITTED admin_require_mtls must default to the SAFE posture (guard ON)"
    );

    let err = yaml::from_str::<DeployCfg>("admin_insecure: true\nproviders: {}\n")
        .expect_err("the retired admin_insecure key must be rejected at parse");
    let current = err.to_string();
    assert_eq!(
        busbar_kernel::config::augment_config_error(&current),
        current,
        "the current parser must not reinterpret historical keys"
    );
    assert!(
        current.contains("unknown field `admin_insecure`"),
        "the current parser rejects the retired field without interpreting it: {current}"
    );
}

#[test]
fn test_identity_provider_definition_is_referenced_by_name_from_both_planes() {
    crate::dist_root_install::install();
    let op = crate::root::test_plugins::bind_operator();
    let deploy: DeployCfg = parse_deploy_text(&format!(
        "identity-providers:\n  \
           corp-ad: {{ module: ad, max_admin_scope: full, settings: {{ server: \"https://corp.example.com\" }} }}\n  \
           {op}: {{ module: {op}, token: {{ env: BUSBAR_T_AD_TOKEN }} }}\n\
         auth:\n  chain: [keys, corp-ad]\n  admin_auth: [{op}, corp-ad]\n\
         providers: {{}}\n",
    ))
    .expect("the 1.5.3 identity-providers grammar parses");

    let mut errors = Vec::new();
    let auth = busbar_kernel::config::resolve_auth(
        deploy.auth.as_ref().expect("auth block"),
        &deploy.identity_providers,
        &mut errors,
    );
    assert!(errors.is_empty(), "{errors:?}");

    assert_eq!(auth.chain[0], AuthChainEntry::bare(KEYS_MODULE));

    let data = &auth.chain[1];
    let admin = &auth.admin_auth[1];
    assert_eq!(data.name, "corp-ad");
    assert_eq!(data.module, "ad");
    assert_eq!(data.max_admin_scope.as_deref(), Some("full"));
    assert_eq!(
        serde_json::to_value(data.settings.authoring(&busbar_kernel::seal::acquire()))
            .unwrap()
            .get("server")
            .and_then(|v| v.as_str()),
        Some("https://corp.example.com")
    );
    assert_eq!(
        data, admin,
        "one definition, referenced twice — never two independently-drifting copies"
    );

    assert_eq!(
        auth.admin_auth[0].token,
        Some(crate::distribution::config_validation_application::source_fill("BUSBAR_T_AD_TOKEN"))
    );
}

#[test]
fn test_max_admin_scope_default_is_most_restrictive_except_the_operator_credential() {
    crate::dist_root_install::install();
    let op = crate::root::test_plugins::bind_operator();
    let deploy: DeployCfg = yaml::from_str(&format!(
        "identity-providers:\n  corp-ad: {{ module: ad }}\n  {op}: {{ module: {op} }}\n\
         auth:\n  chain: [corp-ad]\n  admin_auth: [{op}, corp-ad]\n\
         providers: {{}}\n",
    ))
    .expect("parses");
    let mut errors = Vec::new();
    let auth = busbar_kernel::config::resolve_auth(
        deploy.auth.as_ref().expect("auth block"),
        &deploy.identity_providers,
        &mut errors,
    );
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(
        auth.chain[0].max_admin_scope.as_deref(),
        Some(busbar_kernel::config::DEFAULT_MAX_ADMIN_SCOPE),
        "an external IdP with no declared ceiling gets the MOST RESTRICTIVE default"
    );
    assert_eq!(
        auth.admin_auth[0].max_admin_scope, None,
        "the operator credential is EXEMPT (full by definition)"
    );
}

#[test]
fn test_dangling_identity_provider_reference_is_an_error() {
    crate::dist_root_install::install();
    let deploy: DeployCfg =
        yaml::from_str("auth: { chain: [keys, ghost] }\nproviders: {}\n").expect("parses");
    let mut errors = Vec::new();
    let _ = busbar_kernel::config::resolve_auth(
        deploy.auth.as_ref().expect("auth block"),
        &deploy.identity_providers,
        &mut errors,
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("ghost") && e.contains("identity-providers")),
        "a dangling chain reference must name the provider + the definition map; got {errors:?}"
    );
}

#[test]
fn test_token_on_a_non_operator_provider_is_an_error() {
    crate::dist_root_install::install();
    crate::root::test_plugins::bind_operator();
    let deploy: DeployCfg = parse_deploy_text(
        "identity-providers:\n  corp-ad: { module: ad, token: { env: X } }\n\
         auth: { chain: [corp-ad] }\nproviders: {}\n",
    )
    .expect("parses");
    let mut errors = Vec::new();
    let _ = busbar_kernel::config::resolve_auth(
        deploy.auth.as_ref().expect("auth block"),
        &deploy.identity_providers,
        &mut errors,
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("token") && e.contains("corp-ad")),
        "a token on a non-operator provider must be rejected; got {errors:?}"
    );
}

/// `text` read as the boot reads config.yaml and resolved against the linked provider planes (a
/// provider plane holds `pools:`, ROOT-TERM-CUT): every refusal of the read or the resolve.
fn read_and_resolve(text: &str) -> Result<busbar_kernel::config::ResolvedConfig, Vec<String>> {
    let deploy = parse_deploy_text(text).map_err(|e| vec![e])?;
    busbar_kernel::config::resolve_with_provider_planes(
        &deploy,
        &HashMap::new(),
        &crate::distribution::config_validation_application::linked_provider_planes(),
    )
}

/// The refusal of `text`, every line of it.
fn refusal_of(text: &str) -> String {
    match read_and_resolve(text) {
        Ok(_) => panic!("`{text}` must be refused"),
        Err(errors) => errors.join("\n"),
    }
}

/// Each plane block's section `hooks:` list as the configuration carries it to the plane (the list
/// the plane's seat attaches to its every walk), in instance order.
fn section_hooks(cfg: &busbar_kernel::config::RootCfg) -> Vec<Vec<String>> {
    cfg.instance_sections()
        .values()
        .filter_map(|block| busbar_contract::yaml::ValueExt::get(block, "hooks").cloned())
        .map(|listed| yaml::from_value(listed).expect("a list of hook names"))
        .collect()
}

/// The pool `name` of a provider plane's block as the provider catalog holds it (core's group grammar).
fn catalog_pool(
    resolved: &busbar_kernel::config::ResolvedConfig,
    name: &str,
) -> busbar_kernel::config::member_sets::MemberSetCfg {
    resolved
        .catalogs
        .values()
        .find_map(|plan| {
            plan.select(name)
                .and_then(|key| plan.member_sets().get(key))
        })
        .map(|pool| pool.config.clone())
        .unwrap_or_else(|| panic!("the catalog holds pool `{name}`"))
}

#[test]
fn test_pools_reserved_hooks_key() {
    crate::dist_root_install::install();

    let doc = crate::distribution::config_validation_application::Doc::new()
        .section(
            "hooks",
            serde_json::json!({ "pii": { "module": "h", "kind": "gate" } }),
        )
        .block("hooks", serde_json::json!(["pii"]))
        .pool(
            "fast",
            serde_json::json!({ "members": [], "hooks": ["cheapest", "pii"] }),
        );
    let groups = doc.groups();
    assert!(groups.contains_key("fast"));
    assert!(!groups.contains_key("hooks"));
    assert_eq!(groups["fast"].gates, ["pii".to_string()]);
    // ROOT-TERM-CUT: the block's `hooks:` is the llm plane's section hooks (attached to every
    // walk of that plane), kept exactly as written; core's every-walk attach is the admin
    // overlay's alone.
    let cfg = doc.cfg();
    assert_eq!(
        section_hooks(&cfg),
        [vec!["pii".to_string()]],
        "the block's `hooks:` attaches to every pool"
    );
    assert!(cfg.global_hooks.is_empty(), "{:?}", cfg.global_hooks);

    let e = refusal_of("providers: {}\npools:\n  hooks:\n    members: []\n");
    assert!(e.contains("reserved") || e.contains("all-pools"), "{e}");
}

#[test]
fn test_pools_reserved_name_refusal_is_the_coded_sentence() {
    let e = refusal_of("providers: {}\npools:\n  hooks:\n    members: []\n");
    assert!(
        e.contains(&busbar_contract::section::reserved_name("pool", "hooks", "pools").to_string()),
        "{e}"
    );
}

#[test]
fn test_pools_credential_mode_refusal_is_byte_identical_to_1_5_5() {
    let e = refusal_of("providers: {}\npools:\n  upstream_credentials: borrowed\n");
    assert!(
        e.contains(
            "the reserved `pools.upstream_credentials:` all-pools default must be `own` or \
             `passthrough`: unknown variant `borrowed`, expected `own` or `passthrough`"
        ),
        "{e}"
    );
}

#[test]
fn additive_hook_lists_dedupe_at_first_position() {
    crate::dist_root_install::install();

    let section = vec!["audit".to_string(), "pii".to_string()];
    let entity = vec![
        "cheapest".to_string(),
        "pii".to_string(),
        "audit".to_string(),
    ];
    assert_eq!(
        busbar_kernel::config::combine_hook_refs(&section, &entity),
        ["audit", "pii", "cheapest"],
        "a name in both lists fires ONCE, at its FIRST (section) position"
    );

    let entity_only = busbar_kernel::config::entity_only_hook_refs(&section, &entity);
    assert_eq!(entity_only, ["cheapest"]);
    let mut rebuilt = section.clone();
    rebuilt.extend(entity_only);
    assert_eq!(
        rebuilt,
        busbar_kernel::config::combine_hook_refs(&section, &entity)
    );

    let resolved = read_and_resolve(
        "hooks:\n  audit: { module: h, kind: gate }\n\
         pools:\n  hooks: [audit]\n  fast:\n    members: []\n    hooks: [cheapest, audit]\n\
         providers: {}\n",
    )
    .expect("resolves");
    assert_eq!(section_hooks(&resolved.config), [vec!["audit".to_string()]]);
    assert!(resolved.config.global_hooks.is_empty());
    let fast = catalog_pool(&resolved, "fast");
    assert!(
        fast.gates.is_empty(),
        "the pool's duplicate reference is deduped away, so `audit` fires exactly once: {:?}",
        fast.gates
    );

    let resolved = read_and_resolve(
        "hooks:\n  audit: { module: h, kind: gate }\n  pii: { module: h, kind: gate }\n\
         pools:\n  hooks: [audit]\n  fast:\n    members: []\n    hooks: [pii]\n\
         providers: {}\n",
    )
    .expect("resolves");
    assert_eq!(catalog_pool(&resolved, "fast").gates, ["pii"]);
}

#[test]
fn pools_reserved_section_keys_are_frozen() {
    crate::dist_root_install::install();
    assert_eq!(
        busbar_contract::section::RESERVED_SECTION_KEYS,
        ["hooks", "upstream_credentials", "usage_observations"],
        "the `pools:` reserved-key set is CLOSED. A new all-scope knob must go under a reserved \
         `defaults:` sub-key, never a new top-level reserved word — adding one would turn a \
         legal pool NAME into a boot failure."
    );

    for reserved in busbar_contract::section::RESERVED_SECTION_KEYS {
        let msg = refusal_of(&format!(
            "providers: {{}}\npools:\n  {reserved}:\n    members: [ {{ model: a }} ]\n"
        ));
        // The coded BUSBAR-3101 sentence (`docs/configuration.md`, "Reserved names") names the
        // word and says it is reserved in `pools:`.
        assert!(
            msg.contains(&busbar_contract::section::reserved_name_refusal(
                "pools", "pool", reserved
            )),
            "the error must name the reserved word and say it is reserved; got: {msg}"
        );
    }
}

#[test]
fn pools_upstream_credentials_is_a_scalar_override() {
    crate::dist_root_install::install();
    let resolved = read_and_resolve(
        "pools:\n  upstream_credentials: own\n\
         \x20 fast:\n    members: []\n    upstream_credentials: passthrough\n\
         \x20 cold:\n    members: []\n\
         providers: {}\n",
    )
    .expect("resolves");
    // ROOT-TERM-CUT: the all-pools default is a word of a provider plane's block, read by the catalog
    // for each member it serves; no core field holds it.
    let block_default: Vec<busbar_kernel::auth::UpstreamCreds> = resolved
        .config
        .instance_sections()
        .values()
        .filter_map(|block| {
            busbar_contract::yaml::ValueExt::get(block, "upstream_credentials").cloned()
        })
        .map(|written| yaml::from_value(written).expect("a credential mode"))
        .collect();
    assert_eq!(block_default, [busbar_kernel::auth::UpstreamCreds::Own]);
    assert_eq!(
        catalog_pool(&resolved, "fast").upstream_credentials,
        Some(busbar_kernel::auth::UpstreamCreds::Passthrough),
        "a pool's own value REPLACES the all-pools default"
    );
    assert_eq!(
        catalog_pool(&resolved, "cold").upstream_credentials,
        None,
        "a pool that sets nothing INHERITS (None = defer to the section default)"
    );

    // Nothing written: a member's credential mode is the built-in default, `own`.
    assert!(resolve(&base_deploy(), &HashMap::new()).is_ok());
    assert_eq!(
        busbar_kernel::auth::UpstreamCreds::default(),
        busbar_kernel::auth::UpstreamCreds::Own
    );
}
#[test]
/// IF §8.2 (01149013b8, superseding the 1.5.3 module-keyed freeze): a `secrets:` entry is a named
/// instance that names its image in `module:`; the 1.5.5 module-keyed shape reaches 1.6.0 only
/// through the upgrade (busbar-migrate secret_instances), and the reader refuses it pointing there.
fn secrets_block_is_instance_keyed_and_the_module_keyed_shape_points_at_the_upgrade() {
    crate::dist_root_install::install();
    let deploy: DeployCfg = yaml::from_str(
        "secrets:\n  my-vault:\n    module: vault\n    \
         settings: { address: \"https://vault.internal\" }\n\
         providers: {}\n",
    )
    .expect("a named secret instance parses");
    let vault = deploy
        .secrets
        .get("my-vault")
        .expect("keyed by the INSTANCE name");
    assert_eq!(vault.module, "vault", "the instance names its image");
    assert_eq!(
        serde_json::to_value(vault.settings.authoring(&busbar_kernel::seal::acquire()))
            .unwrap()
            .get("address")
            .and_then(|v| v.as_str()),
        Some("https://vault.internal")
    );

    let err = yaml::from_str::<DeployCfg>(
        "secrets:\n  vault:\n    settings: { address: \"https://vault.internal\" }\n\
         providers: {}\n",
    )
    .expect_err("the 1.5.5 module-keyed shape is converted by the upgrade, never read as is");
    let text = err.to_string();
    assert!(
        text.contains("missing field `module`")
            && text.contains("1.6.0 upgrade")
            && text.contains("docs/migration-1.6"),
        "{text}"
    );
}

#[test]
fn test_auth_policy_block_parses_and_resolves() {
    crate::dist_root_install::install();
    use busbar_kernel::config::BindingMode;

    let deploy: DeployCfg = busbar_kernel::config::deploy_from_yaml_str(
        "auth:\n  \
           chain: [keys]\n  \
           policy:\n    \
             self_mint: true\n    \
             binding_modes: [time-bound, user-bound, both]\n    \
             max_ttl: \"90d\"\n    \
             mint_ceilings:\n      \
               app-admin:\n        \
                 max_ttl: \"7d\"\n        \
                 allowed_pools: [growth, ops]\n        \
                 binding_modes: [time-bound]\n\
         providers: {}\n",
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the 1.6.0 auth.policy grammar parses");

    let mut errors = Vec::new();
    let auth = busbar_kernel::config::resolve_auth(
        deploy.auth.as_ref().expect("auth block"),
        &deploy.identity_providers,
        &mut errors,
    );
    assert!(errors.is_empty(), "{errors:?}");

    let p = &auth.policy;
    assert_eq!(p.self_mint, Some(true));
    assert_eq!(
        p.binding_modes.as_deref(),
        Some(
            &[
                BindingMode::TimeBound,
                BindingMode::UserBound,
                BindingMode::Both
            ][..]
        )
    );
    assert_eq!(p.max_ttl.as_deref(), Some("90d"));

    let ceiling = p
        .mint_ceilings
        .get("app-admin")
        .expect("app-admin ceiling present");
    assert_eq!(ceiling.max_ttl.as_deref(), Some("7d"));

    assert_eq!(
        ceiling.plane_grants.get("allowed_pools").map(Vec::as_slice),
        Some(&["growth".to_string(), "ops".to_string()][..])
    );
    assert_eq!(
        ceiling.binding_modes.as_deref(),
        Some(&[BindingMode::TimeBound][..])
    );
}

#[test]
fn test_auth_policy_absent_is_default() {
    crate::dist_root_install::install();
    let deploy: DeployCfg = yaml::from_str("auth:\n  chain: [keys]\nproviders: {}\n")
        .expect("an auth block with no policy parses");
    let mut errors = Vec::new();
    let auth = busbar_kernel::config::resolve_auth(
        deploy.auth.as_ref().expect("auth block"),
        &deploy.identity_providers,
        &mut errors,
    );
    assert!(errors.is_empty(), "{errors:?}");
    let p = &auth.policy;
    assert_eq!(p.self_mint, None);
    assert!(p.binding_modes.is_none());
    assert!(p.max_ttl.is_none());
    assert!(p.mint_ceilings.is_empty());
    assert_eq!(p, &busbar_kernel::config::AuthPolicyCfg::default());
}

#[test]
fn test_auth_policy_ceiling_allowed_pools_three_state() {
    crate::dist_root_install::install();
    let deploy: DeployCfg = busbar_kernel::config::deploy_from_yaml_str(
        "auth:\n  \
           policy:\n    \
             mint_ceilings:\n      \
               all-pools: { max_ttl: \"1h\" }\n      \
               no-pools: { allowed_pools: [] }\n      \
               some-pools: { allowed_pools: [a, b] }\n\
         providers: {}\n",
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("three-state allowed_pools parses");
    let policy = &deploy.auth.expect("auth").policy;
    assert!(
        !policy.mint_ceilings["all-pools"]
            .plane_grants
            .contains_key("allowed_pools"),
        "omitted allowed_pools = no list stated"
    );
    assert_eq!(
        policy.mint_ceilings["no-pools"]
            .plane_grants
            .get("allowed_pools")
            .map(Vec::as_slice),
        Some(&[][..]),
        "explicit [] = the empty set (no pools)"
    );
    assert_eq!(
        policy.mint_ceilings["some-pools"]
            .plane_grants
            .get("allowed_pools")
            .map(Vec::len),
        Some(2)
    );
}

#[test]
fn test_a_dropped_in_export_folds_into_an_export_instance() {
    crate::dist_root_install::install();
    // the reference export is a dropped-in export image, not a linked one: it resolves only under the read that
    // holds the admitted images, as the boot's `resolve_export_in` is given it.
    let directory =
        crate::root::test_plugins::scratch("dropped-in-export-folds-into-an-export-instance");
    let module = crate::root::test_plugins::stage_dropped_in(
        &directory,
        "export",
        "BUSBAR_TEST_REF_EXPORT_CDYLIB",
    );
    let plugins = crate::root::test_plugins::trusted_config(&directory);
    let process = crate::root::boot::images::process().expect("the process plugin resources");
    let images = crate::root::boot::images::fixture(&process, &plugins)
        .expect("the dropped-in export image is admitted and described");
    let defs: busbar_kernel::config::ExportDefs = yaml::from_str(&format!(
        "traces:\n  module: {module}\n  settings: {{ url: \"http://localhost:4318/v1/traces\" }}\n"
    ))
    .expect("a dropped-in export instance parses");
    let mut errors = Vec::new();
    let export = busbar_kernel::config::resolve_export_in(
        &defs,
        &mut errors,
        busbar_kernel::config::ExportRead(Some(std::sync::Arc::new(images))),
    );
    assert!(errors.is_empty(), "{errors:?}");
    let folded: Vec<_> = export
        .plugins
        .iter()
        .map(|p| {
            (
                p.name.as_str(),
                p.def.module.as_str(),
                serde_json::to_value(p.def.settings.authoring(&busbar_kernel::seal::acquire()))
                    .unwrap()
                    .get("url")
                    .cloned(),
            )
        })
        .collect();
    assert_eq!(
        folded,
        vec![(
            "traces",
            module.as_str(),
            Some(serde_json::json!("http://localhost:4318/v1/traces"))
        )]
    );
}

/// A 1.5.5 pool named `tier`, `work` or `breaker` (words core reserves inside a pool, never at the
/// top of the block in 1.5.5) is still a pool of a provider plane's block: that plane reads every key
/// but `models`, `limits` and core's section words as a pool, and core's group walk must find it
/// too, or a pool 1.5.5 served stops routing. Core's three section words stay refused by name.
#[test]
fn root_pools_named_after_a_reserved_sub_key_load_as_in_1_5_5() {
    crate::dist_root_install::install();
    let doc = crate::distribution::config_validation_application::Doc::new()
        .model("m", serde_json::json!({ "provider": "p" }))
        .pool("tier", serde_json::json!({ "members": [{ "model": "m" }] }))
        .pool("work", serde_json::json!({ "members": [{ "model": "m" }] }))
        .pool(
            "breaker",
            serde_json::json!({ "members": [{ "model": "m" }] }),
        );
    let groups = doc.groups();
    let names: Vec<&String> = groups.keys().collect();
    assert_eq!(
        names,
        ["breaker", "tier", "work"],
        "a pool named `tier`, `work` or `breaker` is a pool, as in 1.5.5"
    );
    for word in busbar_contract::section::RESERVED_SECTION_KEYS {
        let e = refusal_of(&format!(
            "providers: {{}}\npools:\n  {word}:\n    members: []\n"
        ));
        assert!(
            e.contains(&busbar_contract::section::reserved_name_refusal(
                "pools", "pool", word
            )),
            "{word}: {e}"
        );
    }
}

/// A deployment document carrying `body` under the given prelude, parsed as the boot does.
fn parse_deploy_text(text: &str) -> Result<DeployCfg, String> {
    crate::dist_root_install::install();
    busbar_kernel::config::deploy_from_yaml_str(text, &crate::root::boot::axis_test_grammar())
        .map_err(|e| e.to_string())
}

#[test]
fn config_refuses_the_removed_plugin_rate_cards_key() {
    let err = parse_deploy_text(
        "plugin_rate_cards:\n  store:\n    primary:\n      input: 1\n\
         providers: {}\n",
    )
    .expect_err("`plugin_rate_cards` is no longer a config key");
    assert!(err.contains("plugin_rate_cards"), "{err}");
}

#[test]
fn config_refuses_the_removed_auth_policy_default_ttl_key() {
    let err = parse_deploy_text(
        "auth:\n  chain: [keys]\n  policy:\n    default_ttl: \"1h\"\n\
         providers: {}\n",
    )
    .expect_err("`auth.policy.default_ttl` is no longer a config key");
    assert!(err.contains("default_ttl"), "{err}");
}

#[test]
fn config_refuses_the_removed_auth_policy_max_outstanding_tickets_key() {
    let err = parse_deploy_text(
        "auth:\n  chain: [keys]\n  policy:\n    max_outstanding_tickets_per_key: 8\n\
         providers: {}\n",
    )
    .expect_err("`auth.policy.max_outstanding_tickets_per_key` is no longer a config key");
    assert!(err.contains("max_outstanding_tickets_per_key"), "{err}");
}

#[test]
fn settings_body_refuses_the_removed_plugin_rate_cards_key() {
    let err = busbar_contract::yaml::from_str::<busbar_kernel::config::overlay::RootSettings>(
        "plugin_rate_cards: {}\n",
    )
    .expect_err("`PUT /config/settings` takes no `plugin_rate_cards`");
    assert!(err.to_string().contains("plugin_rate_cards"), "{err}");
}

#[test]
fn a_1_5_5_shaped_config_with_key_ttl_still_parses() {
    let deploy = parse_deploy_text(
        "auth:\n  chain: [keys]\n  key_ttl: \"30d\"\n\
         providers: {}\n",
    )
    .expect("a 1.5.5-shaped config parses");
    assert_eq!(
        deploy.auth.as_ref().and_then(|a| a.key_ttl.as_deref()),
        Some("30d")
    );
}
