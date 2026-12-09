// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_contract::yaml::ValueExt;

#[test]
fn require_if_match_belongs_directly_to_auth_and_survives_resolution() {
    for (yaml, expected) in [
        ("{}", None),
        ("require_if_match: true", Some(true)),
        ("require_if_match: false", Some(false)),
        ("require_if_match: null", None),
    ] {
        let auth: AuthDeployCfg = busbar_contract::yaml::from_str(yaml).unwrap();
        assert_eq!(auth.require_if_match, expected, "{yaml}");
        let mut errors = Vec::new();
        let resolved = resolve_auth(&auth, &IdentityProviders::new(), &mut errors);
        assert_eq!(resolved.require_if_match, expected, "{yaml}");
    }
    for yaml in [
        "policy: {require_if_match: true}",
        "require_if_match: true\npolicy: {require_if_match: false}",
        "require_if_match: 1",
        "require_if_match: 'true'",
    ] {
        assert!(
            busbar_contract::yaml::from_str::<AuthDeployCfg>(yaml).is_err(),
            "{yaml}"
        );
    }
}

#[test]
fn new_pool_strategy_is_structured_and_does_not_rebind_a_bare_hook() {
    let named = crate::tests::read_pool("hooks: [operator-order]").unwrap();
    assert_eq!(named.policy, MemberSetPolicy::Weighted);
    assert!(!named.base_named);
    assert_eq!(named.gates, vec!["operator-order"]);

    let strategy =
        crate::tests::read_pool("hooks: [{strategy: operator-order}, compliance]").unwrap();
    assert_eq!(strategy.policy.native_name(), Some("operator-order"));
    assert!(strategy.base_named);
    assert_eq!(strategy.gates, vec!["compliance"]);
    assert!(!is_reserved_hook_name("operator-order"));
}

#[test]
fn structured_pool_strategy_keeps_the_existing_single_base_rule() {
    for yaml in [
        "hooks: [{strategy: operator-order}, fastest]",
        "hooks: [{strategy: operator-order}, {strategy: other-order}]",
        "hooks: [{strategy: ''}]",
        "hooks: [{strategy: operator-order, typo: true}]",
    ] {
        assert!(crate::tests::read_pool(yaml).is_err(), "{yaml}");
    }
    let weighted = crate::tests::read_pool("hooks: [{strategy: weighted}]").unwrap();
    assert_eq!(weighted.policy, MemberSetPolicy::Weighted);
    assert!(weighted.base_named);
}

const CATALOG_PROTOCOL: &str = "proto-a";

fn provider_def(protocol: &str, base_url: &str) -> ProviderDef {
    ProviderDef {
        authored: Default::default(),
        protocol: protocol.to_string(),
        base_url: base_url.to_string(),
        error_map: HashMap::new(),
        health: None,
        path: None,
        path_base: None,
        token_url: None,
        scope: None,
        subject: None,
        auth: None,
        allow_metadata_hosts: Vec::new(),
        options: Default::default(),
    }
}

fn provider_deploy(env_var: &str) -> ProviderDeploy {
    ProviderDeploy {
        authored: Default::default(),
        api_key: crate::config::secret::descriptor_reference(env_var),
        protocol: None,
        base_url: None,
        error_map: None,
        path: None,
        path_base: None,
        token_url: None,
        scope: None,
        subject: None,
        auth: None,
        allow_metadata_hosts: None,
        health: None,
        insecure_transport: None,
        options: Default::default(),
    }
}

pub(crate) fn base_deploy() -> DeployCfg {
    DeployCfg {
        declared: Default::default(),
        config_version: None,
        listen: DEFAULT_LISTEN_ADDR.into(),
        listen_explicit: false,
        document_source_fingerprints: None,
        operator_overlay_names: Vec::new(),
        grammar: crate::config::GrammarField::bound(crate::config::Grammar::empty()),

        issuer: None,
        public_url: None,
        tls: None,
        admin_listen: DEFAULT_ADMIN_LISTEN_ADDR.into(),
        admin_tls: None,
        admin_require_mtls: true,
        listen_insecure_transport: None,
        admin_listen_insecure_transport: None,
        inert_listener_acceptances: Vec::new(),
        config: Default::default(),
        providers_file: None,
        log: None,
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
fn current_reader_rejects_retired_auth_and_stage_forms() {
    let err = busbar_contract::yaml::from_str::<crate::config::DeployCfg>(
        "providers: {}\nauth:\n  mode: none\n",
    )
    .map_err(crate::config::augment_config_error)
    .expect_err("retired auth mode");
    assert!(err.contains("mode"), "{err}");
    for old in ["route", "attempt", "completion"] {
        let yaml = format!("kind: tap\nmodule: p\nphase: [{old}]\n");
        let err = busbar_contract::yaml::from_str::<HookCfg>(&yaml)
            .map_err(crate::config::augment_config_error)
            .expect_err("retired stage");
        assert!(err.contains(old), "{err}");
    }
    assert_eq!(
        crate::config::augment_config_error("current reader error"),
        "current reader error"
    );
}

#[test]
fn hook_cfg_round_trips_for_overlay_persistence() {
    let src = serde_json::json!({
        "kind": "gate",
        "module": "test-hook",
        "prompt": "rw",
        "user": "ro",
        "priority": 7,
        "on_error": "reject",
        "global": true,
        "timeout_ms": 25
    });
    let cfg: HookCfg = serde_json::from_value(src).expect("HookCfg deserializes");

    let once =
        serde_json::to_value(cfg.authoring(&crate::seal::acquire())).expect("HookCfg serializes");
    let cfg2: HookCfg = serde_json::from_value(once.clone()).expect("re-deserializes");
    let twice =
        serde_json::to_value(cfg2.authoring(&crate::seal::acquire())).expect("re-serializes");
    assert_eq!(once, twice, "HookCfg round-trips stably");

    assert_eq!(once["kind"], "gate");
    assert_eq!(once["prompt"], "rw");
    assert_eq!(once["user"], "ro");
    assert_eq!(once["on_error"], "reject");
}

#[test]
fn test_removed_auth_keys_are_rejected_at_parse() {
    for (yaml, removed_key) in [
        ("mode: token", "mode"),
        ("token: \"sk-bb-legacy\"", "token"),
        ("client_tokens: [\"sk-bb-legacy\"]", "client_tokens"),
        ("modules:\n  sso:\n    allowed_groups: [eng]", "modules"),
        ("upstream_credentials: passthrough", "upstream_credentials"),
        ("methods:\n  example:\n    issuer: https://idp", "methods"),
    ] {
        let err = busbar_contract::yaml::from_str::<crate::config::AuthDeployCfg>(yaml)
            .expect_err("a removed auth key must be rejected at parse");
        let msg = err.to_string();
        assert!(
            msg.contains("unknown field") && msg.contains(removed_key),
            "expected an unknown-field error naming `{removed_key}`; got: {msg}"
        );
        assert!(
            !msg.contains("sk-bb-legacy"),
            "the parse error must not leak the configured token value; got: {msg}"
        );
    }
}

#[test]
fn test_health_typo_rejected_at_parse() {
    let bad = "default_probe_interval_sec: 5";
    let err = busbar_contract::yaml::from_str::<crate::config::HealthDefaultsCfg>(bad)
        .expect_err("a typo under health: must be rejected at parse (deny_unknown_fields)");
    let msg = err.to_string();
    assert!(
        msg.contains("unknown field") && msg.contains("default_probe_interval_sec"),
        "the error names the offending key: {msg}"
    );
}

#[test]
fn test_tls_typo_and_removed_keys_rejected_at_parse() {
    let bad = "cert: { module: fixture-source, settings: { slot: /c.pem } }\nkey: { module: fixture-source, settings: { slot: /k.pem } }\nclient_c: { module: fixture-source, settings: { slot: /ca.pem } }";
    let err = busbar_contract::yaml::from_str::<TlsCfg>(bad)
        .expect_err("a typo under tls: must be rejected at parse (deny_unknown_fields)");
    let msg = err.to_string();
    assert!(
        msg.contains("unknown field") && msg.contains("client_c"),
        "expected an unknown-field error naming the typo; got: {msg}"
    );

    let legacy = "cert_file: /c.pem\nkey_file: /k.pem";
    let err = busbar_contract::yaml::from_str::<TlsCfg>(legacy)
        .expect_err("the removed cert_file/key_file keys must be rejected");
    assert!(err.to_string().contains("unknown field"), "{err}");

    let good = "cert: { module: fixture-source, settings: { slot: /c.pem } }\nkey: { module: fixture-source, settings: { slot: TLS_KEY_PEM } }\nclient_ca: { module: fixture-source, settings: { slot: /ca.pem } }";
    let cfg =
        busbar_contract::yaml::from_str::<TlsCfg>(good).expect("well-formed tls config parses");
    assert_eq!(
        cfg.cert,
        crate::config::secret::descriptor_reference("/c.pem")
    );
    assert_eq!(
        cfg.key,
        crate::config::secret::descriptor_reference("TLS_KEY_PEM")
    );
    assert_eq!(
        cfg.client_ca.as_ref(),
        Some(&crate::config::secret::descriptor_reference("/ca.pem"))
    );
}

#[test]
fn test_removed_key_aliases_are_rejected() {
    for (yaml, alias) in [
        ("mode: consecutive\nwindow_s: 42", "window_s"),
        ("mode: consecutive\nn: 7", "n"),
    ] {
        let err = busbar_contract::yaml::from_str::<BreakerTripConfig>(yaml)
            .expect_err("a removed trip alias must be rejected");
        let msg = err.to_string();
        assert!(
            msg.contains("unknown field") && msg.contains(alias),
            "expected an unknown-field error naming `{alias}`; got: {msg}"
        );
    }
    let new: BreakerTripConfig =
        busbar_contract::yaml::from_str("mode: consecutive\nwindow_secs: 42\nconsecutive_n: 7")
            .expect("canonical trip keys parse");
    assert_eq!(new.window_secs, 42);
    assert_eq!(new.consecutive_n, 7);

    for (yaml, alias) in [("deadline_secs: 30", "deadline_secs"), ("cap: 5", "cap")] {
        let err = busbar_contract::yaml::from_str::<FailoverCfg>(yaml)
            .expect_err("a removed failover alias must be rejected");
        let msg = err.to_string();
        assert!(
            msg.contains("unknown field") && msg.contains(alias),
            "expected an unknown-field error naming `{alias}`; got: {msg}"
        );
    }
    let new: FailoverCfg = busbar_contract::yaml::from_str("timeout_secs: 30\nmax_hops: 5")
        .expect("canonical failover keys");
    assert_eq!(new.timeout_secs, 30);
    assert_eq!(new.max_hops, 5);
}

#[test]
fn current_reader_rejects_retired_observability_fields() {
    for key in ["observability", "metrics"] {
        let yaml = format!("{key}: {{}}\nproviders: {{}}\n");
        let err = busbar_contract::yaml::from_str::<DeployCfg>(&yaml)
            .map_err(crate::config::augment_config_error)
            .expect_err("retired root field");
        assert!(err.contains("unknown field") && err.contains(key), "{err}");
    }
}

/// The pre-release `limits.migration_index_bytes`, `limits.migration_value_bytes`,
/// `limits.datagram_line_memory_bytes`, `advanced.shutdown` and `advanced.governance` keys were
/// removed before 1.6.0 shipped (fixed values replace them): a config that sets one is refused as an
/// unknown key, never silently ignored.
#[test]
fn removed_pre_release_limits_and_drain_keys_are_refused_as_unknown() {
    for (document, key) in [
        (
            "limits:\n  migration_index_bytes: 1048576\n",
            "migration_index_bytes",
        ),
        (
            "limits:\n  migration_value_bytes: 1048576\n",
            "migration_value_bytes",
        ),
        (
            "limits:\n  datagram_line_memory_bytes: 4096\n",
            "datagram_line_memory_bytes",
        ),
        (
            "limits:\n  datagram_line_memory_bytes: null\n",
            "datagram_line_memory_bytes",
        ),
        (
            "advanced:\n  shutdown:\n    drain_timeout: 30s\n",
            "drain_timeout",
        ),
        (
            "advanced:\n  governance:\n    max_pending_checkpoints: 7\n",
            "governance",
        ),
    ] {
        let yaml = format!("providers: {{}}\n{document}");
        let err = deploy_from_yaml_str(&yaml, &crate::config::Grammar::empty())
            .expect_err("a removed pre-release key must be refused");
        let msg = err.to_string();
        assert!(
            msg.contains("unknown field") && msg.contains(key),
            "expected an unknown-field error naming `{key}`; got: {msg}"
        );
    }
}

#[test]
fn test_emit_server_timing_moved_to_advanced_response_headers() {
    let err = busbar_contract::yaml::from_str::<DeployCfg>(
        "observability:\n  emit_server_timing: true\nproviders: {}\n",
    )
    .expect_err("the removed observability block must be rejected");
    let msg = err.to_string();
    assert!(
        msg.contains("unknown field") && msg.contains("observability"),
        "{msg}"
    );
}

#[test]
fn test_response_headers_cfg_defaults_and_parses() {
    let default = ResponseHeadersCfg::default();
    assert!(!default.server_timing, "server_timing defaults OFF");

    let cfg: ResponseHeadersCfg =
        busbar_contract::yaml::from_str("server_timing: true").expect("the toggle parses");
    assert!(cfg.server_timing);

    // `route_policy` is kept (owner, UD-34): the opt-in `x-busbar-route-policy` /
    // `x-busbar-route-target` headers, default OFF (a fingerprint, as in 1.5.5).
    assert!(!default.route_policy, "route_policy defaults OFF");
    let cfg: ResponseHeadersCfg =
        busbar_contract::yaml::from_str("route_policy: true").expect("the kept toggle parses");
    assert!(cfg.route_policy);
    assert!(
        !cfg.server_timing,
        "setting one toggle leaves the other OFF"
    );

    let err =
        busbar_contract::yaml::from_str::<ResponseHeadersCfg>("server_timing: true\ntypo_field: 1")
            .expect_err("a typo'd field must be rejected, not silently ignored");
    assert!(err.to_string().contains("unknown field"));
}

/// The standard security headers (testssl.sh: `HSTS not offered`, `security_headers --`) are ON by
/// default, unlike the fingerprinting toggles: HSTS `max-age=31536000` with neither
/// `includeSubDomains` nor `preload`, and `X-Content-Type-Options: nosniff`. Every part is the
/// operator's to change, and each header can be switched off.
#[test]
fn security_response_headers_default_on_and_are_configurable() {
    let default = serde_json::to_value(ResponseHeadersCfg::default()).expect("serializes");
    assert_eq!(
        default["strict_transport_security"],
        serde_json::json!({
            "enabled": true,
            "max_age": 31_536_000_u64,
            "include_subdomains": false,
            "preload": false,
        }),
        "{default}"
    );
    assert_eq!(default["content_type_options"], serde_json::json!(true));

    let cfg: ResponseHeadersCfg = busbar_contract::yaml::from_str(
        "strict_transport_security:\n  max_age: 600\n  include_subdomains: true\n  preload: true\n\
         content_type_options: false\n",
    )
    .expect("the security header keys parse");
    let cfg = serde_json::to_value(cfg).expect("serializes");
    assert_eq!(
        cfg["strict_transport_security"],
        serde_json::json!({
            "enabled": true,
            "max_age": 600,
            "include_subdomains": true,
            "preload": true,
        }),
        "{cfg}"
    );
    assert_eq!(cfg["content_type_options"], serde_json::json!(false));

    let off: ResponseHeadersCfg =
        busbar_contract::yaml::from_str("strict_transport_security: { enabled: false }")
            .expect("HSTS can be switched off");
    let off = serde_json::to_value(off).expect("serializes");
    assert_eq!(
        off["strict_transport_security"]["enabled"],
        serde_json::json!(false)
    );
    assert_eq!(
        off["strict_transport_security"]["max_age"],
        serde_json::json!(31_536_000_u64),
        "an unstated part keeps its default"
    );

    let err = busbar_contract::yaml::from_str::<ResponseHeadersCfg>(
        "strict_transport_security: { max_age: 1, typo: true }",
    )
    .expect_err("a typo'd HSTS key is refused");
    assert!(err.to_string().contains("unknown field"), "{err}");
}

#[test]
fn test_config_without_pools_parses() {
    let yaml = r#"
listen: "0.0.0.0:8080"
providers:
  acme:
    api_key: { module: fixture-source, settings: { slot: ACME_KEY } }
pools:
  models:
    widget:
      provider: acme
      max_concurrent: 10
"#;
    let deploy = deploy_from_yaml_str(yaml, &crate::tests::pools_grammar(crate::tests::LLM))
        .expect("config without pools must parse");
    let block = crate::tests::pools_block(&deploy);
    assert_eq!(
        block.as_mapping().map(|m| m.len()),
        Some(1),
        "the block holds its members and no pool: {block:?}"
    );
    assert_eq!(
        crate::tests::pools_model(&deploy, "widget").max_concurrent,
        Some(10)
    );
    assert_eq!(
        deploy.providers["acme"].api_key,
        crate::config::secret::descriptor_reference("ACME_KEY")
    );
}

#[test]
fn test_provider_path_override_resolves() {
    let mut defs = HashMap::new();
    let mut def = provider_def("acme", "https://api.example.com/api/paas/v4");
    def.path = Some("/chat/completions".to_string());
    defs.insert("example-payg".to_string(), def);

    let mut dep = provider_deploy("EXAMPLE_KEY");

    dep.health = Some(HealthCfg {
        mode: HealthMode::Dead,
        interval_secs: Some(5),
        timeout_secs: None,
    });
    let mut deploy = base_deploy();
    deploy.providers.insert("example-payg".to_string(), dep);

    let cfg = resolve(&deploy, &defs).expect("resolve");
    assert_eq!(
        cfg.providers["example-payg"].path.as_deref(),
        Some("/chat/completions"),
        "catalog path override must resolve into ProviderCfg"
    );

    assert_eq!(
        cfg.providers["example-payg"]
            .health
            .as_ref()
            .map(|h| h.mode),
        Some(HealthMode::Dead),
        "config.yaml provider health must resolve into ProviderCfg"
    );

    assert_eq!(
        cfg.providers["example-payg"].api_key,
        crate::config::secret::descriptor_reference("EXAMPLE_KEY")
    );
}

/// Loopback is the literal address the admin listener binds (127.0.0.0/8 or `::1` with a port), never a
/// host name: the binder resolves a name through the system resolver when it binds, so `localhost` binds
/// wherever the host's resolver points it and its spelling proves nothing.
#[test]
fn bind_is_loopback_classification() {
    assert!(bind_is_loopback("127.0.0.1:8081"));
    assert!(bind_is_loopback("[::1]:8081"));
    assert!(bind_is_loopback("127.0.0.2:80"));
    assert!(bind_is_loopback("127.255.255.254:8081"));

    assert!(!bind_is_loopback("localhost:8081"));
    assert!(!bind_is_loopback("LocalHost:8081"));
    assert!(!bind_is_loopback("LOCALHOST:8081"));
    assert!(!bind_is_loopback("[localhost]:8081"));
    assert!(!bind_is_loopback("localhost"));
    assert!(!bind_is_loopback("127.0.0.1.nip.io:8081"));
    assert!(!bind_is_loopback("127.0.0.1"));
    assert!(!bind_is_loopback("::1"));
    assert!(!bind_is_loopback(""));
    assert!(!bind_is_loopback("0.0.0.0:8081"));
    assert!(!bind_is_loopback("\x310.0.0.5:8081"));
    assert!(!bind_is_loopback("[::]:8081"));
    assert!(!bind_is_loopback("admin.internal:8081"));
}

/// An admin listener named `localhost` is not loopback: without `admin_tls.client_ca` it is refused as
/// network-exposed (BUSBAR-3130) exactly like `0.0.0.0`, and the waiver and mTLS still lift it.
#[test]
fn admin_listen_on_a_loopback_name_is_exposed_without_mtls() {
    fn build(
        admin_listen: &str,
        client_ca: Option<&str>,
        require_mtls: bool,
    ) -> Result<RootCfg, Vec<String>> {
        let mut defs = HashMap::new();
        defs.insert(
            "p".to_string(),
            provider_def("acme", "https://api.example.com/v1"),
        );
        let mut deploy = base_deploy();
        deploy
            .providers
            .insert("p".to_string(), provider_deploy("P_KEY"));
        deploy.admin_listen = admin_listen.to_string();
        deploy.admin_tls = client_ca.map(|ca| TlsCfg {
            cert: crate::config::secret::descriptor_reference("cert.pem"),
            key: crate::config::secret::descriptor_reference("key.pem"),
            client_ca: Some(crate::config::secret::descriptor_reference(ca)),
            client_auth: Default::default(),
        });
        deploy.admin_require_mtls = require_mtls;
        resolve(&deploy, &defs)
    }

    for name in ["localhost:8081", "LocalHost:8081", "[localhost]:8081"] {
        let err = build(name, None, true)
            .expect_err("an admin listener bound by name without mTLS must refuse to boot");
        assert!(
            err.iter().any(|e| e.starts_with("BUSBAR-3130")
                && e.contains(&format!("admin_listen '{name}' is network-exposed"))),
            "{name}: {err:?}"
        );
        assert!(build(name, Some("client-ca.pem"), true).is_ok(), "{name}");
        assert!(build(name, None, false).is_ok(), "{name}");
    }
    assert!(build("127.0.0.1:8081", None, true).is_ok());
    assert!(build("[::1]:8081", None, true).is_ok());
}

#[test]
fn admin_plane_boot_guard() {
    fn build(
        admin_listen: &str,
        client_ca: Option<&str>,

        require_mtls: bool,
    ) -> Result<RootCfg, Vec<String>> {
        let mut defs = HashMap::new();
        defs.insert(
            "p".to_string(),
            provider_def("acme", "https://api.example.com/v1"),
        );
        let mut deploy = base_deploy();
        deploy
            .providers
            .insert("p".to_string(), provider_deploy("P_KEY"));
        deploy.admin_listen = admin_listen.to_string();
        deploy.admin_tls = client_ca.map(|ca| TlsCfg {
            cert: crate::config::secret::descriptor_reference("cert.pem"),
            key: crate::config::secret::descriptor_reference("key.pem"),
            client_ca: Some(crate::config::secret::descriptor_reference(ca)),
            client_auth: Default::default(),
        });
        deploy.admin_require_mtls = require_mtls;
        resolve(&deploy, &defs)
    }

    assert!(
        build(DEFAULT_ADMIN_LISTEN_ADDR, None, true).is_ok(),
        "the default loopback admin_listen must resolve"
    );

    assert!(build("127.0.0.1:8081", None, true).is_ok());
    assert!(build("[::1]:8081", None, true).is_ok());
    assert!(
        build("localhost:8081", None, true).is_err(),
        "a host name is never loopback: localhost is judged exposed"
    );

    let err = build("0.0.0.0:8081", None, true)
        .expect_err("exposed admin without mTLS must refuse to boot");
    let joined = err.join("\n");
    assert!(joined.contains("admin_listen"), "guard message: {joined}");
    assert!(joined.contains("mTLS"), "guard message: {joined}");
    assert!(
        joined.contains("admin_require_mtls: false"),
        "the guard must name the 1.5.3 waiver spelling (not the retired `admin_insecure`): {joined}"
    );

    assert!(build("0.0.0.0:8081", Some("client-ca.pem"), true).is_ok());

    assert!(build("0.0.0.0:8081", None, false).is_ok());
}

/// `client_auth` is `required` unless the operator writes `optional`; any other word is refused.
#[test]
fn tls_client_auth_parses_required_by_default_and_optional_on_request() {
    let base = "cert: { module: fixture-source, settings: { slot: /c.pem } }\nkey: { module: fixture-source, settings: { slot: /k.pem } }\nclient_ca: { module: fixture-source, settings: { slot: /ca.pem } }\n";
    let parse = |extra: &str| busbar_contract::yaml::from_str::<TlsCfg>(&format!("{base}{extra}"));
    let mode = |extra: &str| {
        let cfg = parse(extra).unwrap_or_else(|e| panic!("`{extra}` parses: {e}"));
        format!("{cfg:?}")
    };
    assert!(mode("").contains("client_auth: Required"));
    assert!(mode("client_auth: required").contains("client_auth: Required"));
    assert!(mode("client_auth: optional").contains("client_auth: Optional"));
    assert!(parse("client_auth: sometimes").is_err());
}

/// An admin listener is judged mTLS by whether it REQUIRES a client certificate. `optional` lets an
/// anonymous client through, so it does not satisfy `admin_require_mtls`: a network-exposed admin
/// plane with it is refused exactly as one with no `client_ca`, and the explicit waiver still lifts it.
#[test]
fn an_admin_listener_with_optional_client_auth_is_not_mtls() {
    fn build(
        admin_listen: &str,
        client_auth: &str,
        require_mtls: bool,
    ) -> Result<RootCfg, Vec<String>> {
        let mut defs = HashMap::new();
        defs.insert(
            "p".to_string(),
            provider_def("acme", "https://api.example.com/v1"),
        );
        let mut deploy = base_deploy();
        deploy
            .providers
            .insert("p".to_string(), provider_deploy("P_KEY"));
        deploy.admin_listen = admin_listen.to_string();
        deploy.admin_tls = Some(
            busbar_contract::yaml::from_str::<TlsCfg>(&format!(
                "cert: {{ module: fixture-source, settings: {{ slot: cert.pem }} }}\n\
                 key: {{ module: fixture-source, settings: {{ slot: key.pem }} }}\n\
                 client_ca: {{ module: fixture-source, settings: {{ slot: ca.pem }} }}\n\
                 client_auth: {client_auth}\n"
            ))
            .expect("the admin tls block parses"),
        );
        deploy.admin_require_mtls = require_mtls;
        resolve(&deploy, &defs)
    }

    assert!(build("0.0.0.0:8081", "required", true).is_ok());
    let err = build("0.0.0.0:8081", "optional", true)
        .expect_err("optional client auth is not mTLS on an exposed admin plane");
    assert!(
        err.iter()
            .any(|e| e.starts_with("BUSBAR-3130") && e.contains("optional")),
        "{err:?}"
    );
    assert!(build("0.0.0.0:8081", "optional", false).is_ok());
    assert!(build("127.0.0.1:8081", "optional", true).is_ok());
}

/// `client_auth: optional` with no `client_ca` is refused at config validation, for the data-plane
/// `tls:` and for `admin_tls:` alike.
#[test]
fn optional_client_auth_without_a_client_ca_is_refused_by_config_validation() {
    let tls = || {
        busbar_contract::yaml::from_str::<TlsCfg>(
            "cert: { module: fixture-source, settings: { slot: cert.pem } }\n\
             key: { module: fixture-source, settings: { slot: key.pem } }\n\
             client_auth: optional\n",
        )
        .expect("the tls block parses")
    };
    let mut defs = HashMap::new();
    defs.insert(
        "p".to_string(),
        provider_def("acme", "https://api.example.com/v1"),
    );
    for admin in [false, true] {
        let mut deploy = base_deploy();
        deploy
            .providers
            .insert("p".to_string(), provider_deploy("P_KEY"));
        if admin {
            deploy.admin_tls = Some(tls());
        } else {
            deploy.tls = Some(tls());
        }
        let err = resolve(&deploy, &defs).expect_err("optional without client_ca is refused");
        let joined = err.join("\n");
        assert!(
            joined.contains("client_auth") && joined.contains("client_ca"),
            "admin={admin}: {joined}"
        );
    }
}
#[test]
fn with_no_plane_registered_pools_and_every_plane_section_refuse_cleanly() {
    if std::env::var_os("BUSBAR_CONFIG_EMPTY_REGISTRY_CHILD").is_none() {
        let current = std::thread::current();
        let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args(["--exact", current.name().expect("test name"), "--nocapture"])
            .env("BUSBAR_CONFIG_EMPTY_REGISTRY_CHILD", "1")
            .output()
            .expect("run the configuration reader with no planes installed");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success()
                && stdout.contains("test result: ok. 1 passed; 0 failed; 0 ignored;"),
            "empty-registry reader assertions failed: {}\n{stdout}\n{stderr}",
            output.status
        );
        return;
    }
    // ROOT-TERM-CUT (DESIGN-REFINE G2): `pools:` is a plane's root term, no core section, so
    // it reaches the plane that states it and, like every plane section, a section no admitted plane
    // answers to is refused by name (WP1-GAP-plane-sections r3 §2.2 rule 3).
    let pools = "providers: {}\npools:\n  fast:\n    members: [m]\n";
    let deploy = deploy_from_yaml_str(pools, &crate::tests::pools_grammar(crate::tests::LLM))
        .expect("the pools: block parses for the plane that states it");
    assert!(crate::tests::pools_block(&deploy).get("fast").is_some());
    let grammar = crate::config::Grammar::empty();
    for (text, key) in [(pools, "pools"), ("tools:\n  x: 1\n", "tools")] {
        let message = deploy_from_yaml_str(text, &grammar)
            .expect_err(
                "a plane section with no plane registered is refused, not silently accepted",
            )
            .to_string();
        assert!(
            message.contains(&format!("unknown field `{key}`"))
                && message.contains("no admitted plane answers to it"),
            "the refusal must name the section no plane answers to; got: {message}"
        );
    }
}

#[test]
fn test_interpolation_reads_replaced_and_removed_values() {
    const NAME: &str = "BUSBAR_T_INTERPOLATE_REPLACEMENT";
    struct Restore(Option<std::ffi::OsString>);
    impl Drop for Restore {
        fn drop(&mut self) {
            if let Some(value) = &self.0 {
                std::env::set_var(NAME, value);
            } else {
                std::env::remove_var(NAME);
            }
        }
    }
    let _restore = Restore(std::env::var_os(NAME));
    let input = format!("tok: \"${{{NAME}}}\"");
    std::env::set_var(NAME, "first-value");
    assert_eq!(interpolate_env(&input).unwrap(), "tok: \"first-value\"");
    std::env::set_var(NAME, "second-value");
    assert_eq!(interpolate_env(&input).unwrap(), "tok: \"second-value\"");
    std::env::remove_var(NAME);
    let error = interpolate_env(&input).expect_err("a removed variable cannot reuse its old value");
    assert!(error.to_string().contains(NAME), "{error}");
}

#[test]
fn test_pool_policy_strategies_parse() {
    for (name, expected) in [
        ("cheapest", MemberSetPolicy::Cheapest),
        ("fastest", MemberSetPolicy::Fastest),
        ("least_busy", MemberSetPolicy::LeastBusy),
        ("usage", MemberSetPolicy::Usage),
        ("weighted", MemberSetPolicy::Weighted),
    ] {
        let yaml = format!("hooks: [{name}]\nmembers: []\n");
        let pool = crate::tests::read_pool(&yaml).expect("strategy name must parse");
        assert_eq!(pool.policy, expected, "{name} must parse to its strategy");
        assert!(
            pool.gates.is_empty(),
            "a strategy-only list references no hooks"
        );
        assert!(pool.base_named, "a named strategy names the base");
    }

    let absent = crate::tests::read_pool("members: []\n").expect("absent parses");
    assert_eq!(absent.policy, MemberSetPolicy::Weighted);
    assert!(absent.gates.is_empty());
    assert!(!absent.base_named, "an absent hooks: did not name the base");
}

#[test]
fn test_pool_retired_keys_rejected() {
    for (yaml, key) in [
        ("policy: cheapest\nmembers: []\n", "policy"),
        ("hook: smart-router\nmembers: []\n", "hook"),
        ("route: cheapest\nmembers: []\n", "route"),
        ("members: []\npolicy:\n  socket: /s\n", "policy"),
    ] {
        let e =
            crate::tests::read_pool(yaml).expect_err("a retired pool key must be a parse error");
        let msg = e.to_string();
        assert!(
            msg.contains("unknown field") && msg.contains(key),
            "expected unknown-field naming `{key}`; got: {msg}"
        );
    }

    let e = crate::tests::read_pool("hooks: [cheapest]\npolicy: fastest\nmembers: []\n")
        .expect_err("a retired key alongside hooks: must error");
    assert!(e.to_string().contains("unknown field"), "{e}");
}

#[test]
fn test_pool_hooks_list_desugars() {
    let pool = crate::tests::read_pool("hooks: [cheapest, pii]\nmembers: []\n")
        .expect("hooks list must parse");
    assert_eq!(pool.policy, MemberSetPolicy::Cheapest);
    assert!(pool.base_named, "a named strategy sets base_named");
    assert_eq!(pool.gates, vec!["pii".to_string()]);

    let g = crate::tests::read_pool("hooks: [pii]\nmembers: []\n").expect("name-only list parses");
    assert_eq!(g.policy, MemberSetPolicy::Weighted);
    assert_eq!(g.gates, vec!["pii".to_string()]);
    assert!(
        !g.base_named,
        "a name-only pool did not name its base ordering"
    );

    let multi = crate::tests::read_pool("hooks: [cheapest, pii, dlp]\nmembers: []\n")
        .expect("multi-name list parses");
    assert_eq!(multi.policy, MemberSetPolicy::Cheapest);
    assert_eq!(multi.gates, vec!["pii".to_string(), "dlp".to_string()]);
}

#[test]
fn test_pool_hooks_two_strategies_error() {
    let e = crate::tests::read_pool("hooks: [cheapest, fastest]\nmembers: []\n")
        .expect_err("two strategies must error");
    assert!(
        e.to_string().contains("more than one ordering strategy"),
        "{e}"
    );
}

#[test]
fn test_pool_hooks_bare_name_is_a_reference() {
    let pool = crate::tests::read_pool("hooks: [pii-guard]\nmembers: []\n")
        .expect("a bare hook name is a reference, not an error");
    assert_eq!(pool.gates, vec!["pii-guard".to_string()]);
    assert_eq!(pool.policy, MemberSetPolicy::Weighted);
    assert!(!pool.base_named);
}

#[test]
fn test_hook_definition_unknown_key_rejected() {
    let e = busbar_contract::yaml::from_str::<crate::config::HookDefCfg>(
        "{ module: busbar-phi, url: \"https://a/\" }",
    )
    .expect_err("a stray url key on a hook definition must error");
    assert!(e.to_string().contains("unknown field"), "{e}");
}

#[test]
fn test_pool_member_model_key_and_removed_keys() {
    let m = crate::tests::read_pool_member("model: widget\nweight: 3\ntier: large\ntags: [opus]\n")
        .expect("member with model: parses");
    assert_eq!(m.name, "widget");
    assert_eq!(m.weight, 3);
    assert_eq!(m.tier.as_deref(), Some("large"));
    assert_eq!(m.tags, ["opus"]);

    // `target` is refused before any key is read: the mapping names no entry.
    let msg = crate::tests::read_pool_member("target: widget\n")
        .expect_err("a removed member key must be rejected")
        .to_string();
    assert!(
        msg.contains("a model names no entry: write `name` or `model`"),
        "expected the names-no-entry refusal for `target`; got: {msg}"
    );

    let msg = crate::tests::read_pool_member("model: widget\ncost_per_mtok: 15\n")
        .expect_err("a removed member key must be rejected")
        .to_string();
    assert!(
        msg.contains("unknown field") && msg.contains("cost_per_mtok"),
        "expected unknown-field naming `cost_per_mtok`; got: {msg}"
    );
}

#[test]
fn test_hook_access_grants_parse() {
    let hook: HookCfg =
        busbar_contract::yaml::from_str("kind: gate\nmodule: p\nprompt: rw\nuser: ro\n")
            .expect("grants must parse");
    assert_eq!(hook.prompt, PromptAccess::Rw);
    assert!(hook.prompt.sends_prompt() && hook.prompt.can_rewrite());
    assert_eq!(hook.user, UserAccess::Ro);
    assert!(hook.user.sends_user());

    let bare: HookCfg =
        busbar_contract::yaml::from_str("kind: tap\nmodule: p\n").expect("bare hook must parse");
    assert_eq!(bare.prompt, PromptAccess::No, "prompt defaults to no");
    assert_eq!(bare.user, UserAccess::No, "user defaults to no");
    assert!(!bare.prompt.sends_prompt());
}

#[test]
fn test_interpolate_env_simple() {
    let input = "https://${BUSBAR_T_SIMPLE_HOST}/api";
    std::env::set_var("BUSBAR_T_SIMPLE_HOST", "example.com");
    let result = interpolate_env(input).unwrap();
    assert_eq!(result, "https://example.com/api");
    std::env::remove_var("BUSBAR_T_SIMPLE_HOST");
}

#[test]
fn test_interpolate_env_multiple() {
    let input = "${BUSBAR_T_MULTI_PROTO}://${BUSBAR_T_MULTI_USER}@${BUSBAR_T_MULTI_HOST}:${BUSBAR_T_MULTI_PORT}/";
    std::env::set_var("BUSBAR_T_MULTI_PROTO", "https");
    std::env::set_var("BUSBAR_T_MULTI_USER", "admin");
    std::env::set_var("BUSBAR_T_MULTI_HOST", "localhost");
    std::env::set_var("BUSBAR_T_MULTI_PORT", "8080");
    let result = interpolate_env(input).unwrap();
    assert_eq!(result, "https://admin@localhost:8080/");
    std::env::remove_var("BUSBAR_T_MULTI_PROTO");
    std::env::remove_var("BUSBAR_T_MULTI_USER");
    std::env::remove_var("BUSBAR_T_MULTI_HOST");
    std::env::remove_var("BUSBAR_T_MULTI_PORT");
}

#[test]
fn test_interpolate_env_unset_fails() {
    let input = "https://${UNSET_VAR}/api";
    let result = interpolate_env(input);
    assert!(result.is_err());
    assert_eq!(result.unwrap_err(), "unset environment variable: UNSET_VAR");
}

#[test]
fn test_interpolate_env_empty_var() {
    let input = "${}";
    let result = interpolate_env(input);
    assert!(result.is_err());
    assert_eq!(result.unwrap_err(), "empty variable name in ${}");
}

#[test]
fn test_interpolate_env_lenient_collects_unset() {
    use crate::config::{interpolate_env_with, EnvSubst};
    let input =
        "a: \"${BB_LENIENT_UNSET_A}\"\nb: \"${BB_LENIENT_UNSET_A}\"\nc: \"${BB_LENIENT_UNSET_B}\"";
    let mut unset = Vec::new();
    let out = interpolate_env_with(input, EnvSubst::Lenient, &mut unset).unwrap();
    assert!(out.contains("\"BB_LENIENT_UNSET_A\""));
    assert!(out.contains("\"BB_LENIENT_UNSET_B\""));
    assert_eq!(unset, vec!["BB_LENIENT_UNSET_A", "BB_LENIENT_UNSET_B"]);
    let mut sink = Vec::new();
    assert!(interpolate_env_with(input, EnvSubst::Strict, &mut sink).is_err());
    assert!(sink.is_empty());
}

#[test]
fn test_interpolate_env_no_vars() {
    let input = "plain-text-no-vars";
    let result = interpolate_env(input).unwrap();
    assert_eq!(result, "plain-text-no-vars");
}

#[test]
fn test_interpolate_env_rejects_newline_yaml_injection() {
    std::env::set_var("BUSBAR_T_INJECT_NL", "real-tok\"\n    - \"injected-tok");
    let input = "allowed:\n    - \"${BUSBAR_T_INJECT_NL}\"";
    let result = interpolate_env(input);
    std::env::remove_var("BUSBAR_T_INJECT_NL");
    assert!(
        result.is_err(),
        "an env value with a newline must be rejected to prevent YAML injection"
    );
    let err = result.unwrap_err();
    assert!(
        err.contains("control character") && err.contains("BUSBAR_T_INJECT_NL"),
        "error must name the offending variable and the control-character reason, got: {err}"
    );
}

#[test]
fn test_interpolate_env_rejects_carriage_return() {
    std::env::set_var("BUSBAR_T_INJECT_CR", "tok\r- injected");
    let result = interpolate_env("x: \"${BUSBAR_T_INJECT_CR}\"");
    std::env::remove_var("BUSBAR_T_INJECT_CR");
    assert!(
        result.is_err(),
        "an env value with a carriage return must be rejected"
    );
}

#[test]
fn test_interpolate_env_allows_ordinary_values_with_punctuation() {
    std::env::set_var("BUSBAR_T_OK_TOK", "sk-bb-aB3#9/x.y@z:1234567890abcdef");
    let result = interpolate_env("token: \"${BUSBAR_T_OK_TOK}\"").unwrap();
    std::env::remove_var("BUSBAR_T_OK_TOK");
    assert_eq!(result, "token: \"sk-bb-aB3#9/x.y@z:1234567890abcdef\"");
}

#[test]
fn test_env_injection_cannot_widen_auth_chain() {
    std::env::set_var(
        "BUSBAR_T_CHAIN_INJECT",
        "https://api.example.com\"\n    - smuggled-module",
    );
    let yaml = "auth:\n  chain:\n    - ad:\n        settings:\n          server: \"${BUSBAR_T_CHAIN_INJECT}\"";
    let result = interpolate_env(yaml);
    std::env::remove_var("BUSBAR_T_CHAIN_INJECT");
    assert!(
        result.is_err(),
        "newline injection into an auth chain entry must be rejected at interpolation, not parsed"
    );
}

#[test]
fn test_interpolate_env_multi_occurrence_names_only_the_true_culprit() {
    std::env::set_var("BUSBAR_T_GOOD_VAR", "hello");
    std::env::set_var("BUSBAR_T_BAD_VAR", "hi\", c: \"extra");
    let yaml = "obj: {a: \"${BUSBAR_T_GOOD_VAR}\", b: \"${BUSBAR_T_BAD_VAR}\"}";
    let result = interpolate_env(yaml);
    std::env::remove_var("BUSBAR_T_GOOD_VAR");
    std::env::remove_var("BUSBAR_T_BAD_VAR");
    let err = result.expect_err("the flow-mapping comma/quote breakout must be rejected");
    assert!(
        err.contains("BUSBAR_T_BAD_VAR"),
        "the error must name the actual culprit: {err}"
    );
    assert!(
        !err.contains("BUSBAR_T_GOOD_VAR"),
        "the error must NOT name the innocent co-occurring variable: {err}"
    );
}

#[test]
fn structural_shapes_match_compares_tagged_nodes_by_tag_and_inner_shape() {
    use busbar_contract::yaml::Value;

    // ciborium's Value carries a tag as a number, so each named tag maps to a distinct number.
    const MYTAG: u64 = 1;
    const TAG_A: u64 = 2;
    const TAG_B: u64 = 3;
    const T: u64 = 4;
    let tagged_str =
        |tag: u64, inner: &str| Value::Tag(tag, Box::new(Value::Text(inner.to_string())));

    assert!(structural_shapes_match(
        &tagged_str(MYTAG, "a"),
        &tagged_str(MYTAG, "b"),
        0
    ));

    assert!(!structural_shapes_match(
        &tagged_str(TAG_A, "x"),
        &tagged_str(TAG_B, "x"),
        0
    ));

    assert!(!structural_shapes_match(
        &tagged_str(MYTAG, "x"),
        &Value::Text("x".to_string()),
        0
    ));

    let map = vec![(Value::Text("k".into()), Value::Text("v".into()))];
    let tagged_map = Value::Tag(T, Box::new(Value::Map(map)));
    let tagged_seq = Value::Tag(T, Box::new(Value::Array(vec![Value::Text("v".into())])));
    assert!(!structural_shapes_match(&tagged_map, &tagged_seq, 0));
}

#[test]
fn structural_shapes_match_recurses_into_sequence_elements_with_increasing_depth() {
    let seq_a = busbar_contract::yaml::Value::Array(vec![busbar_contract::yaml::Value::Text(
        "a".to_string(),
    )]);
    let seq_b = busbar_contract::yaml::Value::Array(vec![busbar_contract::yaml::Value::Text(
        "b".to_string(),
    )]);
    assert!(structural_shapes_match(&seq_a, &seq_b, 0));
}

#[test]
fn structural_shapes_match_depth_cap_is_a_real_limit_not_an_exact_match() {
    let a = busbar_contract::yaml::Value::Text("x".to_string());
    let b = busbar_contract::yaml::Value::Text("y".to_string());
    assert!(
        structural_shapes_match(&a, &b, MAX_STRUCTURAL_COMPARE_DEPTH),
        "at the boundary itself, comparison must still proceed"
    );
    assert!(
        !structural_shapes_match(&a, &b, MAX_STRUCTURAL_COMPARE_DEPTH + 1),
        "one past the cap must fail closed, even for two values that would otherwise match"
    );
}

#[test]
fn structural_placeholder_is_unique_per_occurrence_index() {
    let p0 = structural_placeholder(0);
    let p1 = structural_placeholder(1);
    assert_ne!(p0, p1);
    assert!(!p0.is_empty());
    assert!(p0.contains('0'));
    assert!(p1.contains('1'));
}

#[test]
fn mapping_key_repr_distinguishes_non_string_keys() {
    let n1 = busbar_contract::yaml::Value::from(1u64);
    let n2 = busbar_contract::yaml::Value::from(2u64);
    let s = busbar_contract::yaml::Value::Text("1".to_string());
    assert_ne!(mapping_key_repr(&n1), mapping_key_repr(&n2));

    assert_eq!(mapping_key_repr(&s), "1");
}

#[test]
fn test_interpolate_env_unclosed_brace_fails() {
    let result = interpolate_env("prefix-${BUSBAR_T_UNCLOSED_UNSET");
    assert!(result.is_err(), "unclosed token must error");
    let err = result.unwrap_err();
    assert!(
        err.contains("unclosed"),
        "error must mention 'unclosed', got: {err}"
    );
    assert!(
        !err.contains("unset environment variable"),
        "must not misreport as an unset-variable error, got: {err}"
    );

    std::env::set_var("BUSBAR_T_UNCLOSED_SET", "leaked-value");
    let result2 = interpolate_env("https://${BUSBAR_T_UNCLOSED_SET/api");
    std::env::remove_var("BUSBAR_T_UNCLOSED_SET");
    assert!(
        result2.is_err(),
        "unclosed token must error even when the var is set"
    );
    let err2 = result2.unwrap_err();
    assert!(
        err2.contains("unclosed"),
        "error must mention 'unclosed', got: {err2}"
    );
}

#[test]
fn test_structural_injection_widens_client_tokens_array_end_to_end() {
    let var = "BUSBAR_T_STRUCT_CLIENT_TOKENS";
    let payload = "real-tok\", \"injected-tok";
    std::env::set_var(var, payload);

    let template = format!(
        "providers: {{}}\nidentity-providers: {{ tokens: {{ module: tokens, settings: {{ client_tokens: [\"${{{var}}}\"] }} }} }}\n"
    );

    let unguarded_spliced = template.replace(&format!("${{{var}}}"), payload);
    let deploy: DeployCfg = busbar_contract::yaml::from_str(&unguarded_spliced)
        .expect("unguarded splice must parse and deserialize");
    let written = serde_json::to_value(
        deploy.identity_providers["tokens"]
            .settings
            .authoring(&crate::seal::acquire()),
    )
    .unwrap();
    let client_tokens = written
        .get("client_tokens")
        .and_then(|v| v.as_array())
        .expect("client_tokens must deserialize as a JSON array");
    assert_eq!(
        client_tokens.len(),
        2,
        "sanity: an UNGUARDED splice really does widen client_tokens to a second, attacker-chosen \
         entry through full real deserialization — this is the vulnerability the fix must close, \
         not a mechanism-only artifact"
    );

    let result = interpolate_env(&template);
    std::env::remove_var(var);
    assert!(
        result.is_err(),
        "interpolate_env must reject a value that would widen client_tokens via flow-sequence \
         injection, got: {:?}",
        result
    );
    let err = result.unwrap_err();
    assert!(
        err.contains(var),
        "the error should name the offending variable, got: {err}"
    );
}

#[test]
fn test_structural_injection_adds_sibling_settings_key_end_to_end() {
    let var = "BUSBAR_T_STRUCT_SETTINGS_KEY";

    let payload = "https://api.example.com\", \"evil_key\": \"evil_val";
    std::env::set_var(var, payload);

    let template = format!(
        "providers: {{}}\nidentity-providers: {{ ad: {{ module: ad, settings: {{ server: \"${{{var}}}\" }} }} }}\n"
    );

    let unguarded_spliced = template.replace(&format!("${{{var}}}"), payload);
    let deploy: DeployCfg = busbar_contract::yaml::from_str(&unguarded_spliced)
        .expect("unguarded splice must parse and deserialize");
    let settings = &deploy.identity_providers["ad"].settings;
    assert_eq!(
        serde_json::to_value(settings.authoring(&crate::seal::acquire()))
            .unwrap()
            .get("evil_key")
            .and_then(|v| v.as_str()),
        Some("evil_val"),
        "sanity: an UNGUARDED splice really does inject a sibling settings key through full real \
         deserialization"
    );

    let result = interpolate_env(&template);
    std::env::remove_var(var);
    assert!(
        result.is_err(),
        "interpolate_env must reject a value that would inject a sibling settings key, got: {:?}",
        result
    );
    assert!(
        result.unwrap_err().contains(var),
        "the error should name the offending variable"
    );
}

#[test]
fn test_plugins_trust_allow_unsigned_injection_already_fails_via_deny_unknown_fields() {
    let var = "BUSBAR_T_PLUGINS_TRUST_PIN";
    let redirect_via_unknown_field =
        "real-dir\", \"trust\": {\"allow_unsigned\": true}, \"ignore\": \"";
    std::env::set_var(var, redirect_via_unknown_field);
    let template = format!("providers: {{}}\nplugins: {{ enabled: true, dir: \"${{{var}}}\" }}\n");
    let spliced = template.replace(&format!("${{{var}}}"), redirect_via_unknown_field);
    let result: Result<DeployCfg, _> = busbar_contract::yaml::from_str(&spliced);
    std::env::remove_var(var);
    assert!(
        result.is_err(),
        "an `ignore:`-redirect injection of plugins.trust.allow_unsigned must be rejected by \
         PluginsCfg's deny_unknown_fields, but it deserialized: {:?}",
        result.ok()
    );

    let var2 = "BUSBAR_T_PLUGINS_TRUST_PIN_DUP";
    let redirect_via_duplicate_key =
        "real-dir\", \"trust\": {\"allow_unsigned\": true}, \"dir\": \"";
    std::env::set_var(var2, redirect_via_duplicate_key);
    let template2 =
        format!("providers: {{}}\nplugins: {{ enabled: true, dir: \"${{{var2}}}\" }}\n");
    let spliced2 = template2.replace(&format!("${{{var2}}}"), redirect_via_duplicate_key);
    let result2: Result<busbar_contract::yaml::Value, _> =
        busbar_contract::yaml::from_str(&spliced2);
    std::env::remove_var(var2);
    assert!(
        result2.is_err(),
        "an dir-reuse redirect must be rejected as a duplicate key at the Value layer, got: {:?}",
        result2.ok()
    );
    assert!(
        result2.unwrap_err().to_string().contains("duplicate"),
        "the rejection should be the duplicate-key error"
    );
}

#[test]
fn test_structural_check_allows_real_world_special_char_values() {
    let cases: &[(&str, &str)] = &[
        (
            "BUSBAR_T_FENCE_DIRECTORY",
            "cn=busbar,ou=svc,dc=corp,dc=com",
        ),
        (
            "BUSBAR_T_FENCE_JSON",
            "{\"role\":\"svc\",\"scopes\":[\"a\",\"b\"]}",
        ),
        ("BUSBAR_T_FENCE_WINPATH", "C:\\ProgramData\\busbar\\secrets"),
        ("BUSBAR_T_FENCE_URL", "https://host/v1?a=1&b=2"),
    ];
    for (var, value) in cases {
        std::env::set_var(var, value);
        let input = format!("token: '${{{var}}}'");
        let result = interpolate_env(&input);
        std::env::remove_var(var);
        assert!(
            result.is_ok(),
            "legitimate value for {var} must not be rejected as a structural injection: {:?}",
            result
        );
        let expanded = result.unwrap();
        assert_eq!(expanded, format!("token: '{value}'"));
        let parsed: busbar_contract::yaml::Value =
            busbar_contract::yaml::from_str(&expanded).unwrap();
        assert_eq!(parsed.at("token").as_str(), Some(*value));
    }
}

#[test]
fn test_structural_check_allows_numeric_scalar_type_inference_change() {
    let var = "BUSBAR_T_FENCE_PORT";
    std::env::set_var(var, "8080");
    let input = format!("providers: {{}}\nlisten: \"x\"\nadvanced: {{}}\nport: ${{{var}}}\n");
    let result = interpolate_env(&input);
    std::env::remove_var(var);
    let expanded =
        result.expect("a real numeric value must not be rejected as a structural mismatch");
    let doc: busbar_contract::yaml::Value = busbar_contract::yaml::from_str(&expanded).unwrap();
    assert_eq!(
        doc.get("port").and_then(|v| v.as_i64()),
        Some(8080),
        "port must deserialize as a real integer, not get rejected or stringified"
    );
}

#[test]
fn test_anchor_alias_static_usage_not_affected_by_interpolation() {
    let var = "BUSBAR_T_ANCHOR_STATIC";
    std::env::set_var(var, "plain-value-no-special-chars");
    let input = format!("defaults: &shared orig\nfoo: \"${{{var}}}\"\nbar: *shared\n");
    let result = interpolate_env(&input);
    std::env::remove_var(var);
    assert!(
        result.is_ok(),
        "a static anchor/alias unrelated to the interpolated value must not be flagged: {:?}",
        result
    );
    let doc: busbar_contract::yaml::Value =
        busbar_contract::yaml::from_str(&result.unwrap()).unwrap();
    assert_eq!(doc.get("bar").and_then(|v| v.as_str()), Some("orig"));
}

#[test]
fn test_anchor_redefinition_injection_is_caught_end_to_end() {
    let var = "BUSBAR_T_ANCHOR_INJECT";
    let payload = "x\", b: &shared {hijacked: true}, c: \"y";
    std::env::set_var(var, payload);
    let template =
        format!("defaults: &shared orig-scalar\nfoo: {{ a: \"${{{var}}}\" }}\nbar: *shared\n");

    let unguarded_spliced = template.replace(&format!("${{{var}}}"), payload);
    let doc: busbar_contract::yaml::Value =
        busbar_contract::yaml::from_str(&unguarded_spliced).expect("unguarded splice parses");
    assert!(
        doc.get("bar").map(|v| v.is_mapping()).unwrap_or(false),
        "sanity: the unguarded anchor-redefinition attack really does turn `bar` into a mapping"
    );

    let result = interpolate_env(&template);
    std::env::remove_var(var);
    assert!(
        result.is_err(),
        "an anchor-redefinition injection must be rejected by the structural check: {:?}",
        result
    );
}

#[test]
fn test_structural_check_does_not_overflow_on_deeply_nested_config() {
    let var = "BUSBAR_T_DEEP_NEST";
    std::env::set_var(var, "leaf-value");
    let depth = 300;
    let mut input = String::new();
    for i in 0..depth {
        input.push_str(&"  ".repeat(i));
        input.push_str("a:\n");
    }
    input.push_str(&"  ".repeat(depth));
    input.push_str(&format!("b: \"${{{var}}}\"\n"));

    let result = interpolate_env(&input);
    std::env::remove_var(var);
    let error = result.expect_err("a document beyond the YAML recursion limit fails closed");
    assert!(
        error.contains(var) && error.contains("refusing to proceed"),
        "{error}"
    );
    assert!(
        !error.contains("leaf-value"),
        "expanded values must not enter the refusal"
    );
}

#[test]
fn test_resolve_provider_from_def() {
    let mut defs = HashMap::new();
    let mut def = provider_def(CATALOG_PROTOCOL, "https://api.example.com/api/model-1");
    def.error_map
        .insert("1113".to_string(), "billing".to_string());
    def.error_map
        .insert("1302".to_string(), "rate_limit".to_string());
    defs.insert("example".to_string(), def);

    let mut deploy = base_deploy();
    deploy
        .providers
        .insert("example".to_string(), provider_deploy("EXAMPLE_KEY"));

    let result = resolve(&deploy, &defs).expect("resolve should succeed");

    let provider_cfg = result
        .providers
        .get("example")
        .expect("example should be in resolved providers");
    assert_eq!(provider_cfg.protocol(), CATALOG_PROTOCOL);
    assert_eq!(provider_cfg.base_url, "https://api.example.com/api/model-1");
    assert_eq!(
        provider_cfg.api_key,
        crate::config::secret::descriptor_reference("EXAMPLE_KEY")
    );
    assert_eq!(error_class(provider_cfg, "1113"), Some("billing"));
    assert_eq!(error_class(provider_cfg, "1302"), Some("rate_limit"));
}

fn error_class<'a>(p: &'a ResolvedProvider, code: &str) -> Option<&'a str> {
    p.error_map()
        .find(|(c, _)| *c == code)
        .map(|(_, class)| class)
}

#[test]
fn test_provider_inline_key_and_removed_env_key_rejected() {
    let yaml = r#"
providers:
  myprov:
    api_key: "sk-inline-not-a-ref"
"#;
    assert!(
        busbar_contract::yaml::from_str::<DeployCfg>(yaml).is_err(),
        "an inline literal api_key must be rejected at parse"
    );

    let yaml = r#"
providers:
  myprov:
    api_key_env: MYPROV_KEY
"#;
    let err = busbar_contract::yaml::from_str::<DeployCfg>(yaml)
        .expect_err("the removed api_key_env key must be rejected");
    let msg = err.to_string();
    assert!(msg.contains("missing field `api_key`"), "{msg}");
}

#[test]
fn an_inline_literal_refusal_names_its_config_position() {
    for (literal, line) in [
        ("sk-live-0123456789abcdef", 4),
        ("\"sk-live-0123456789abcdef\"", 4),
        ("483920175534", 4),
        ("true", 4),
    ] {
        let yaml =
            format!("store: {{module: memory}}\nproviders:\n  myprov:\n    api_key: {literal}\n");
        let err = deploy_from_yaml_str(&yaml, &crate::config::Grammar::empty())
            .expect_err("an inline literal secret is refused")
            .to_string();
        let value = literal.trim_matches('"');
        assert!(
            !err.contains(value),
            "the refusal must not echo the value `{value}`: {err}"
        );
        assert!(
            err.contains("REFERENCE") && err.contains("inline literal"),
            "the refusal names the rule: {err}"
        );
        assert!(
            err.contains("providers.myprov.api_key"),
            "the refusal names the key path: {err}"
        );
        assert!(
            err.contains(&format!("at line {line} ")),
            "the refusal names the line: {err}"
        );
    }
}

#[test]
fn test_resolve_unknown_provider_error() {
    let defs = HashMap::new();
    let mut deploy = base_deploy();
    deploy
        .providers
        .insert("nope".to_string(), provider_deploy("NOPE_KEY"));

    let result = resolve(&deploy, &defs);
    assert!(result.is_err());
    let errs = result.unwrap_err();
    assert_eq!(errs.len(), 1);
    assert!(errs[0].contains("nope"));
    assert!(errs[0].contains("not found in providers.yaml"));
}

#[test]
fn test_resolve_override_wins() {
    let mut defs = HashMap::new();
    defs.insert(
        "custom".to_string(),
        provider_def(CATALOG_PROTOCOL, "https://default.example.com"),
    );

    let mut override_error_map = HashMap::new();
    override_error_map.insert("9999".to_string(), "client_error".to_string());
    let mut dep = provider_deploy("CUSTOM_KEY");
    dep.protocol = Some("acme".to_string());
    dep.base_url = Some("https://override.example.com".to_string());
    dep.error_map = Some(override_error_map);

    let mut deploy = base_deploy();
    deploy.providers.insert("custom".to_string(), dep);

    let result = resolve(&deploy, &defs).expect("resolve should succeed");

    let provider_cfg = result
        .providers
        .get("custom")
        .expect("custom should be in resolved providers");
    assert_eq!(
        provider_cfg.protocol(),
        "acme",
        "protocol override should win"
    );
    assert_eq!(
        provider_cfg.base_url, "https://override.example.com",
        "base_url override should win"
    );
    assert_eq!(
        provider_cfg.api_key,
        crate::config::secret::descriptor_reference("CUSTOM_KEY")
    );
    assert_eq!(error_class(provider_cfg, "9999"), Some("client_error"));
}

#[test]
fn test_resolve_empty_error_map_allowed_in_def() {
    let mut defs = HashMap::new();
    defs.insert(
        "minimal".to_string(),
        provider_def(CATALOG_PROTOCOL, "https://api.example.com"),
    );
    let mut deploy = base_deploy();
    deploy
        .providers
        .insert("minimal".to_string(), provider_deploy("MINIMAL_KEY"));

    let result = resolve(&deploy, &defs).expect("resolve should succeed");
    let provider_cfg = result
        .providers
        .get("minimal")
        .expect("minimal should exist");
    assert_eq!(provider_cfg.error_map().count(), 0);
}

#[test]
fn test_on_exhausted_parses_keywords_and_fallback_pool() {
    let r: OnExhaustedCfg = busbar_contract::yaml::from_str("reject").expect("reject parses");
    assert_eq!(r, OnExhaustedCfg::Reject);
    assert_eq!(r.to_runtime(), OnExhausted::Status503);

    let l: OnExhaustedCfg = busbar_contract::yaml::from_str("least_bad").expect("least_bad parses");
    assert_eq!(l, OnExhaustedCfg::LeastBad);
    assert_eq!(l.to_runtime(), OnExhausted::LeastBad);

    let f: OnExhaustedCfg =
        busbar_contract::yaml::from_str("fallback_set: drain").expect("structured fallback parses");
    assert_eq!(f, OnExhaustedCfg::FallbackMemberSet("drain".to_string()));
    assert_eq!(
        f.to_runtime(),
        OnExhausted::FallbackMemberSet("drain".to_string())
    );

    let pool = crate::tests::read_pool("members: []\non_exhausted: { fallback_set: cold }\n")
        .expect("pool with structured on_exhausted parses");
    assert_eq!(
        pool.on_exhausted,
        Some(OnExhaustedCfg::FallbackMemberSet("cold".to_string()))
    );
}

#[test]
fn test_on_exhausted_rejects_unknown_and_legacy_string_form() {
    let err = busbar_contract::yaml::from_str::<OnExhaustedCfg>("invalid_mode")
        .expect_err("unknown keyword must error");
    let msg = err.to_string();
    assert!(msg.contains("unknown on_exhausted keyword"), "{msg}");
    assert!(msg.contains("invalid_mode"), "{msg}");
    assert!(
        msg.contains("fallback_set"),
        "the error must teach the structured form: {msg}"
    );

    let err = busbar_contract::yaml::from_str::<OnExhaustedCfg>("\"fallback_pool:drain\"")
        .expect_err("the retired string form must error");
    assert!(
        err.to_string().contains("unknown on_exhausted keyword"),
        "{err}"
    );

    let err = busbar_contract::yaml::from_str::<OnExhaustedCfg>("fallback_set: \"\"")
        .expect_err("an empty fallback pool name must error");
    assert!(err.to_string().contains("non-empty"), "{err}");

    assert!(busbar_contract::yaml::from_str::<OnExhaustedCfg>("fallback_pols: x").is_err());
}

#[test]
fn test_config_parsing_queue_unknown_inner_key_fails() {
    let result: Result<OnExhaustedCfg, _> =
        busbar_contract::yaml::from_str("{ queue: { max_millis: 250 } }");
    assert!(
        result.is_err(),
        "an unknown queue inner key must fail parsing"
    );

    let ok: OnExhaustedCfg = busbar_contract::yaml::from_str("{ queue: { max_ms: 250 } }")
        .expect("the spelled key parses");
    assert_eq!(ok, OnExhaustedCfg::Queue { max_ms: 250 });
    assert_eq!(ok.to_runtime(), OnExhausted::Queue { max_ms: 250 });
}

#[test]
fn the_total_deadline_the_stream_rides_defaults_to_five_minutes() {
    assert_eq!(DEFAULT_UPSTREAM_REQUEST_TIMEOUT_SECS, 300);
}

#[test]
fn breaker_cfg_default_matches_serde_default_fns() {
    let d = BreakerCfg::default();
    assert_eq!(
        d.base_cooldown_secs,
        default_cooldown(),
        "base_cooldown_secs default diverged from default_cooldown()"
    );
    assert_eq!(
        d.max_cooldown_secs,
        default_max_cooldown(),
        "max_cooldown_secs default diverged from default_max_cooldown()"
    );
}

#[test]
fn breaker_trip_default_matches_an_empty_config_object() {
    let parsed: BreakerTripConfig = busbar_contract::yaml::from_str("{}").unwrap();
    assert_eq!(BreakerTripConfig::default(), parsed);
    let parsed_breaker: BreakerCfg = busbar_contract::yaml::from_str("trip: {}").unwrap();
    assert_eq!(BreakerCfg::default(), parsed_breaker);
}

#[test]
fn test_debug_of_full_config_never_shows_resolved_secrets() {
    std::env::set_var("BUSBAR_T_DEBUG_SECRET", "SECRET-resolved-value-zzz");
    let auth = crate::config::AuthDeployCfg {
        require_if_match: None,
        signing_key: Some(crate::config::secret::descriptor_reference(
            "BUSBAR_T_DEBUG_SECRET",
        )),
        signing_keys_verify_only: Vec::new(),
        chain: vec![KEYS_MODULE.to_string()],
        admin_auth: vec![crate::config::operator_provider().to_string()],
        role_bindings: RoleBindings::new(),
        key_ttl: None,
        policy: Default::default(),
        login_limits: Default::default(),
        verdict_cache: Default::default(),
        outbound: Default::default(),
        one_time_tokens: Default::default(),
        unknown_key_refresh_s: 30,
    };
    let mut deploy = base_deploy();
    deploy.auth = Some(auth);

    deploy.identity_providers.insert(
        crate::config::operator_provider().to_string(),
        crate::config::IdentityProviderCfg {
            module: crate::config::operator_provider().to_string(),
            max_admin_scope: None,
            token: Some(crate::config::secret::descriptor_reference(
                "BUSBAR_T_DEBUG_SECRET",
            )),
            browser_login: None,
            settings: serde_json::Map::new().into(),
            insecure_transport: None,
            private_reach: None,
            provisioning: None,
            issued_kinds: None,
        },
    );
    deploy.tls = Some(TlsCfg {
        cert: crate::config::secret::descriptor_reference("/run/secrets/cert.pem"),
        key: crate::config::secret::descriptor_reference("BUSBAR_T_DEBUG_SECRET"),
        client_ca: None,
        client_auth: Default::default(),
    });
    deploy
        .providers
        .insert("p".to_string(), provider_deploy("BUSBAR_T_DEBUG_SECRET"));

    let dbg = format!("{deploy:?}");
    std::env::remove_var("BUSBAR_T_DEBUG_SECRET");
    assert!(
        !dbg.contains("SECRET-resolved-value-zzz"),
        "DeployCfg Debug must never contain a resolved secret value: {dbg}"
    );
    // Since 3e5b860ca5 a reference's settings print as key NAMES only (`Settings { keys: [..] }`):
    // Debug identifies the reference by its source module and setting keys, never a setting value.
    assert!(
        dbg.contains(r#"module: "fixture-source", settings: Settings { keys: ["slot"], .. }"#),
        "DeployCfg Debug should still identify the secret REFERENCE (module and setting keys): {dbg}"
    );
    assert!(
        !dbg.contains("BUSBAR_T_DEBUG_SECRET"),
        "DeployCfg Debug must not print a reference's setting values: {dbg}"
    );
}

#[test]
fn test_limits_absent_block_yields_historical_defaults() {
    let yaml = r#"
listen: "0.0.0.0:8080"
providers:
  acme:
    api_key: { module: fixture-source, settings: { slot: ACME_KEY } }
pools:
  models:
    widget:
      provider: acme
      max_concurrent: 10
"#;
    let deploy = deploy_from_yaml_str(yaml, &crate::tests::pools_grammar(crate::tests::LLM))
        .expect("config without a limits block must parse");
    let l = LimitsResolved::from_sections(
        &deploy.limits,
        &deploy.advanced,
        &deploy.outbound,
        &crate::config::resolve_export(&deploy.export, &mut Vec::new()),
        &deploy.health,
        &deploy.routing,
    );
    assert_eq!(
        l.upstream_request_timeout_secs,
        DEFAULT_UPSTREAM_REQUEST_TIMEOUT_SECS
    );
    assert_eq!(l.request_body_max_bytes, DEFAULT_REQUEST_BODY_MAX_BYTES);
    assert_eq!(l.idle_conns_per_host, DEFAULT_IDLE_CONNS_PER_HOST);
    assert_eq!(l.idle_conn_timeout_secs, DEFAULT_IDLE_CONN_TIMEOUT_SECS);
    assert_eq!(
        l.idle_conn_timeout_secs, 300,
        "default must be the explicit 5-minute warm-set retention (not reqwest's implicit 90s)"
    );
    assert_eq!(l.max_inbound_concurrent, DEFAULT_MAX_INBOUND_CONCURRENT);
    assert_eq!(
        l.max_inbound_concurrent, 8192,
        "default must be the bounded admission cap (the only global bound on buffered request memory)"
    );
    assert_eq!(l.hard_down_cooldown_secs, DEFAULT_HARD_DOWN_COOLDOWN_SECS);
    assert_eq!(
        l.upstream_error_body_max_bytes,
        DEFAULT_UPSTREAM_ERROR_BODY_MAX_BYTES
    );

    assert_eq!(
        DEFAULT_UPSTREAM_ERROR_BODY_MAX_BYTES, 262_144,
        "256 * 1024 = 256KiB, not 256 + 1024"
    );
    assert_eq!(
        l.tls_handshake_timeout_secs,
        DEFAULT_TLS_HANDSHAKE_TIMEOUT_SECS
    );
    assert_eq!(
        l.max_honored_retry_after_secs,
        DEFAULT_MAX_HONORED_RETRY_AFTER_SECS
    );
    assert_eq!(l.key_gauge_limit, DEFAULT_KEY_GAUGE_LIMIT);
    assert_eq!(l.usage_flush_interval_ms, DEFAULT_USAGE_FLUSH_INTERVAL_MS);
    assert_eq!(l.default_probe_interval_secs, DEFAULT_PROBE_INTERVAL_SECS);
    assert_eq!(l.default_probe_timeout_secs, DEFAULT_PROBE_TIMEOUT_SECS);
    assert_eq!(l.default_policy_timeout_ms, DEFAULT_POLICY_TIMEOUT_MS);
}

#[test]
fn test_limits_resolved_default_matches_from_sections_defaults() {
    let a = LimitsResolved::default();
    let b = LimitsResolved::from_sections(
        &LimitsCfg::default(),
        &AdvancedCfg::default(),
        &OutboundCfg::default(),
        &ExportCfg::default(),
        &HealthDefaultsCfg::default(),
        &RoutingCfg::default(),
    );
    assert_eq!(a.request_body_max_bytes, b.request_body_max_bytes);
    assert_eq!(
        a.upstream_request_timeout_secs,
        b.upstream_request_timeout_secs
    );
    assert_eq!(a.usage_flush_interval_ms, b.usage_flush_interval_ms);
    assert_eq!(a.default_policy_timeout_ms, b.default_policy_timeout_ms);
    assert_eq!(a.key_gauge_limit, b.key_gauge_limit);
}

#[test]
fn test_request_body_size_couples_ingress_and_translate() {
    let d = LimitsResolved::default();
    assert_eq!(d.request_body_max_bytes, DEFAULT_REQUEST_BODY_MAX_BYTES);

    let yaml = r#"
listen: "0.0.0.0:8080"
providers:
  acme:
    api_key: { module: fixture-source, settings: { slot: ACME_KEY } }
pools:
  models:
    widget:
      provider: acme
      max_concurrent: 10
limits:
  request_body_max_bytes: 5242880
"#;
    let deploy =
        deploy_from_yaml_str(yaml, &crate::tests::pools_grammar(crate::tests::LLM)).expect("parse");
    let l = LimitsResolved::from_sections(
        &deploy.limits,
        &AdvancedCfg::default(),
        &OutboundCfg::default(),
        &ExportCfg::default(),
        &HealthDefaultsCfg::default(),
        &RoutingCfg::default(),
    );
    assert_eq!(l.request_body_max_bytes, 5 * 1024 * 1024);
}

#[test]
fn test_secret_ref_shorthand_uses_only_its_admitted_owner() {
    use crate::config::secret::{fixture_authored, fixture_sources};
    let sources = fixture_sources();
    for (word, owner, other) in [
        ("lookup", "first-source", "second-source"),
        ("artifact", "second-source", "first-source"),
    ] {
        let reference = fixture_authored(&format!("{word}: private-descriptor")).unwrap();
        assert_eq!(
            reference,
            sources.get(word).unwrap().reference("private-descriptor")
        );
        assert_eq!(reference.source_module(), Some(owner));
        assert_eq!(
            serde_json::to_value(
                reference
                    .source()
                    .unwrap()
                    .settings
                    .authoring(&crate::seal::acquire())
            )
            .unwrap(),
            serde_json::json!({"slot":"private-descriptor"})
        );
        assert_ne!(reference.source_module(), Some(other));
        assert_eq!(reference.describe(), format!("secret module '{owner}'"));
    }
}

#[test]
fn test_secret_ref_canonical_form_parses() {
    let v: SecretRef = busbar_contract::yaml::from_str(
        "module: independent-source\nsettings:\n  slot: descriptor\n",
    )
    .expect("canonical form parses");
    assert_eq!(v.source_module(), Some("independent-source"));
    assert_eq!(
        serde_json::to_value(
            v.source()
                .unwrap()
                .settings
                .authoring(&crate::seal::acquire())
        )
        .unwrap(),
        serde_json::json!({"slot":"descriptor"})
    );
    assert!(!v.is_none(), "a canonical source is not keyless");
    assert_eq!(v.describe(), "secret module 'independent-source'");
    let bare: SecretRef = busbar_contract::yaml::from_str("module: independent-source")
        .expect("settings default empty");
    assert!(bare.source().unwrap().settings.is_empty());
}

#[test]
fn test_secret_ref_malformed_shapes_rejected() {
    use crate::config::secret::fixture_authored;
    for text in [
        "module: first-source\nlookup: FOO",
        "lookup: FOO\nartifact: /p",
        "lookup: FOO\nsettings: {a: 1}",
    ] {
        let err = fixture_authored(text).expect_err("mixed reference forms refuse");
        assert!(
            err.to_string().contains("unknown reference member"),
            "{err}"
        );
    }
    let err =
        fixture_authored("unadmitted: private-descriptor").expect_err("unknown shorthand refuses");
    let msg = err.to_string();
    assert!(
        msg.contains("is a secret shorthand") && msg.contains("unadmitted"),
        "{msg}"
    );
    let err = fixture_authored("lookup: ''").expect_err("empty shorthand refuses");
    assert!(err.to_string().contains("non-empty"), "{err}");
    let err = fixture_authored("module: ''").expect_err("empty module refuses");
    assert!(err.to_string().contains("nonempty"), "{err}");
    let err = fixture_authored("{}").expect_err("empty map refuses");
    assert!(err.to_string().contains("needs a nonempty module"), "{err}");
    assert!(fixture_authored("\"sk-raw-secret\"").is_err());
}

#[test]
fn test_secret_ref_text_resolution_and_unknown_source_fail_closed() {
    use crate::config::secret::{fixed_reference, fixed_value, SecretResolver};
    let reference = fixed_reference("trim-source");
    assert_eq!(
        fixed_value("trim-source", b"file-secret\n")
            .resolve_string_at_config(
                &reference,
                &busbar_contract::config_time::ConfigScope::config_time()
            )
            .unwrap(),
        busbar_contract::redacted::Secret::new("file-secret".to_string())
    );
    let err = SecretResolver::builtins_only()
        .resolve(&fixed_reference("unknown-source"))
        .unwrap_err();
    assert!(
        err.contains("unknown-source") && err.contains("fail-closed"),
        "{err}"
    );
}

#[test]
fn test_inline_auth_chain_entry_is_rejected() {
    let err = busbar_contract::yaml::from_str::<crate::config::AuthDeployCfg>(
        "chain:\n  - ad: { settings: { server: \"https://api.example.com\" } }\n",
    )
    .expect_err("the retired inline chain entry must be rejected");
    assert!(
        err.to_string().contains("string"),
        "the error should say a chain entry is a bare NAME; got: {err}"
    );
}

#[test]
fn test_identity_provider_typo_rejected_at_parse() {
    let err = busbar_contract::yaml::from_str::<crate::config::IdentityProviders>(
        "ad: { module: ad, max_admin_scop: full }\n",
    )
    .expect_err("a typo'd definition key must error");
    assert!(err.to_string().contains("unknown field"), "{err}");
}

#[test]
fn on_error_cfg_as_name_unwraps_both_variants() {
    assert_eq!(OnErrorCfg::Terminal("fail".to_string()).as_name(), "fail");
    assert_eq!(OnErrorCfg::Hook("my-hook".to_string()).as_name(), "my-hook");
}

#[test]
fn serde_default_fns_return_their_documented_constants() {
    assert_eq!(default_min_requests(), 5);
    assert_eq!(default_max_cooldown(), 120);
    assert_eq!(default_failover_timeout(), 120);
    assert_eq!(default_max_hops(), 3);
    assert_eq!(default_listen(), "0.0.0.0:8080");
    assert_eq!(default_max_keys_per_principal(), 0);

    assert!(!default_response_headers_server_timing());
}

#[test]
fn an_omitted_provider_protocol_names_no_dialect_in_the_kernel() {
    let p: ProviderCfg =
        busbar_contract::yaml::from_str("base_url: https://x.example\napi_key: { module: fixture-source, settings: { slot: K } }\nerror_map: {}\n")
            .expect("a provider entry with no protocol parses");
    assert_eq!(
        p.protocol, "",
        "an omitted `protocol:` is left to the plane, never filled with a kernel-chosen dialect"
    );
}

#[test]
fn warn_invalid_floors_warns_only_on_a_non_empty_malformed_floor() {
    use std::sync::{Arc, Mutex};

    struct CapturingSubscriber(Arc<Mutex<Vec<String>>>);
    impl tracing::Subscriber for CapturingSubscriber {
        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            if *event.metadata().level() == tracing::Level::WARN {
                self.0
                    .lock()
                    .unwrap()
                    .push(event.metadata().name().to_string());
            }
        }
        fn enter(&self, _span: &tracing::span::Id) {}
        fn exit(&self, _span: &tracing::span::Id) {}
    }

    let run = |floor: &str| -> usize {
        let events: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let sub = CapturingSubscriber(events.clone());
        let mut cfg = PluginsCfg::default();
        cfg.min_versions.insert("p".to_string(), floor.to_string());
        tracing::subscriber::with_default(sub, || {
            cfg.warn_invalid_floors();
        });
        let n = events.lock().unwrap().len();
        n
    };

    assert_eq!(run(""), 0, "an omitted floor (empty string) must not warn");
    assert_eq!(run("1.2.3"), 0, "a well-formed floor must not warn");
    assert_eq!(
        run("v1.2.3"),
        1,
        "a malformed (leading-'v') floor must warn exactly once"
    );
}

#[test]
fn test_auth_role_bindings_nested_map_parses() {
    let yaml = r#"
chain: [keys, ad]
role_bindings:
  ad:
    platform:
      allowed_pools: [smart, overflow]
      group: eng
      admin_scope: read-only
    contractors:
      allowed_pools: []
    everyone: {}
"#;
    let auth: crate::config::AuthDeployCfg =
        busbar_contract::yaml::from_str(yaml).expect("role_bindings parse");

    assert_eq!(auth.chain, ["keys", "ad"]);

    let ad = auth.role_bindings.get("ad").expect("ad provider bindings");
    let platform = ad.get("platform").expect("platform role");
    assert_eq!(
        platform.plane_grants.get("allowed_pools"),
        Some(&vec!["smart".to_string(), "overflow".to_string()])
    );
    assert_eq!(platform.group.as_deref(), Some("eng"));
    assert_eq!(platform.admin_scope.as_deref(), Some("read-only"));

    assert_eq!(
        ad["contractors"].plane_grants.get("allowed_pools"),
        Some(&Vec::new())
    );
    assert_eq!(
        ad["everyone"].plane_grants.get("allowed_pools"),
        None,
        "omitted = no list stated"
    );

    assert_eq!(
        auth.admin_auth,
        crate::config::default_admin_auth_names(),
        "an omitted admin_auth is the default admin chain"
    );
}

#[test]
fn test_group_limits_each_metric_parses() {
    let yaml = r#"
parent: root
limits:
  - { requests: 500, per: minute }
  - { tokens: 100000, per: hour }
  - { budget: 1000000, per: month }
  - { concurrent: 5 }
  - { requests: 9, per: total }
  - { budget: 7, per: day }
"#;
    let g: GroupCfg = busbar_contract::yaml::from_str(yaml).expect("group parses");
    assert_eq!(g.parent.as_deref(), Some("root"));
    assert!(g.enabled, "enabled defaults to true");
    use crate::config::groups::{LimitMetric, LimitWindow};
    let expect = [
        (LimitMetric::Requests, 500, Some(LimitWindow::Minute)),
        (
            LimitMetric::Unit("tokens"),
            100_000,
            Some(LimitWindow::Hour),
        ),
        (LimitMetric::Budget, 1_000_000, Some(LimitWindow::Month)),
        (LimitMetric::Concurrent, 5, None),
        (LimitMetric::Requests, 9, Some(LimitWindow::Total)),
        (LimitMetric::Budget, 7, Some(LimitWindow::Day)),
    ];
    assert_eq!(g.limits.len(), expect.len(), "order preserved");
    for (i, (metric, amount, per)) in expect.into_iter().enumerate() {
        assert_eq!(g.limits[i].metric, metric, "limit {i}");
        assert_eq!(g.limits[i].amount, amount, "limit {i}");
        assert_eq!(g.limits[i].per, per, "limit {i}");
    }

    let frozen: GroupCfg =
        busbar_contract::yaml::from_str("enabled: false\nlimits: []\n").expect("parses");
    assert!(!frozen.enabled);
}

#[test]
fn test_group_limits_malformed_rejected() {
    use crate::config::groups::LimitCfg;

    let err = busbar_contract::yaml::from_str::<LimitCfg>("{ concurrent: 5, per: minute }")
        .expect_err("concurrent + per must error");
    assert!(err.to_string().contains("takes NO `per:`"), "{err}");

    let err = busbar_contract::yaml::from_str::<LimitCfg>("{ requests: 5 }")
        .expect_err("a windowed metric without per must error");
    assert!(
        err.to_string().contains("requires a `per:` window"),
        "{err}"
    );

    let err =
        busbar_contract::yaml::from_str::<LimitCfg>("{ requests: 5, tokens: 2, per: minute }")
            .expect_err("two metric keys must error");
    assert!(err.to_string().contains("exactly ONE metric key"), "{err}");

    let err = busbar_contract::yaml::from_str::<LimitCfg>("{ requests: 5, per: fortnight }")
        .expect_err("an unknown window must error");
    assert!(err.to_string().contains("unknown variant"), "{err}");

    let err = busbar_contract::yaml::from_str::<LimitCfg>("{ reqs: 5, per: minute }")
        .expect_err("an unknown metric key must error");
    assert!(err.to_string().contains("unknown field"), "{err}");

    let err = busbar_contract::yaml::from_str::<LimitCfg>("{ per: minute }")
        .expect_err("a limit with no metric must error");
    assert!(err.to_string().contains("exactly one metric key"), "{err}");

    let err = busbar_contract::yaml::from_str::<GroupCfg>("limitz: []")
        .expect_err("a typo'd group key must error");
    assert!(err.to_string().contains("unknown field"), "{err}");
}

/// Register a stand-in plane declaring the scope kind `pool`: a limit names its member set under a
/// kind an admitted plane declares, and a refusal says that plane's member-set noun
/// (`pool`, spelled here). Replaces the process's plane list (one process per test).
fn bind_pool_plane() {
    use crate::test_hooks::member_sets::{bind, Described};
    bind(&[Described {
        key: "limit-pool-plane",
        fallback: false,
        root_term: "limit-pool-plane",
        words: busbar_contract::member_set::MemberSetWords {
            set: "pool",
            sets: "pools",
            member: "member",
            members: "members",
        },
        scope_kinds: &["pool"],
        member_paths: &[],
        member_set_paths: &[],
    }]);
}

#[test]
fn test_group_limit_pool_qualifier() {
    crate::tests::bind_llm_plane();
    use crate::config::groups::LimitCfg;
    bind_pool_plane();

    let l: LimitCfg =
        busbar_contract::yaml::from_str("{ budget: 5000, per: month, pool: frontier }")
            .expect("pool-qualified budget parses");
    assert_eq!(l.scope.as_ref().map(|s| s.value.as_str()), Some("frontier"));

    let plain: LimitCfg =
        busbar_contract::yaml::from_str("{ tokens: 9, per: day }").expect("parses");
    for orig in [&l, &plain] {
        let yaml = busbar_contract::yaml::to_string(orig).expect("serializes");
        let back: LimitCfg = busbar_contract::yaml::from_str(&yaml).expect("reparses");
        assert_eq!(&back, orig, "round-trip must be exact: {yaml}");
    }

    let err = busbar_contract::yaml::from_str::<LimitCfg>("{ concurrent: 5, pool: frontier }")
        .expect_err("concurrent + pool must error");
    assert!(err.to_string().contains("takes NO `pool:`"), "{err}");

    let err =
        busbar_contract::yaml::from_str::<LimitCfg>("{ budget: 5, per: month, pool: a, pool: b }")
            .expect_err("a duplicate pool key must error");
    assert!(err.to_string().contains("duplicate"), "{err}");
}

#[test]
fn test_group_limit_on_exhaust_qualifier() {
    crate::tests::bind_llm_plane();
    use crate::config::groups::{LimitCfg, OnExhaust};
    bind_pool_plane();

    let l: LimitCfg = busbar_contract::yaml::from_str(
        "{ budget: 5000, per: month, pool: frontier, on_exhaust: downgrade, downgrade_to: value }",
    )
    .expect("a full downgrade limit parses");
    assert_eq!(l.on_exhaust, Some(OnExhaust::Downgrade));
    assert_eq!(
        l.downgrade_to.as_ref().map(|s| s.value.as_str()),
        Some("value")
    );
    let yaml = busbar_contract::yaml::to_string(&l).expect("serializes");
    let back: LimitCfg = busbar_contract::yaml::from_str(&yaml).expect("reparses");
    assert_eq!(back, l, "overlay round-trip must be exact: {yaml}");

    let b: LimitCfg =
        busbar_contract::yaml::from_str("{ budget: 5, per: month, pool: p, on_exhaust: block }")
            .expect("explicit block parses");
    let byaml = busbar_contract::yaml::to_string(&b).expect("serializes");
    assert_eq!(
        busbar_contract::yaml::from_str::<LimitCfg>(&byaml).expect("reparses"),
        b
    );

    for (yaml, needle) in [
        (
            "{ budget: 5, per: month, pool: p, on_exhaust: downgrade }",
            "requires `downgrade_to",
        ),
        (
            "{ budget: 5, per: month, pool: p, downgrade_to: q }",
            "only makes sense with",
        ),
        (
            "{ requests: 5, per: month, pool: p, on_exhaust: downgrade, downgrade_to: q }",
            "BUDGET-exhaustion",
        ),
        (
            "{ budget: 5, per: month, on_exhaust: downgrade, downgrade_to: q }",
            "requires a `pool:` scope",
        ),
        (
            "{ budget: 5, per: month, pool: p, on_exhaust: downgrade, downgrade_to: p }",
            "DIFFERENT pool",
        ),
    ] {
        let err = busbar_contract::yaml::from_str::<LimitCfg>(yaml).expect_err(yaml);
        assert!(err.to_string().contains(needle), "{yaml}: {err}");
    }
}

#[test]
fn test_removed_top_level_blocks_rejected() {
    for (block, key) in [
        ("governance:\n  store: memory\n", "governance"),
        ("group_map:\n  eng:\n    group: eng\n", "group_map"),
        ("admin_auth: [admin-tokens]\n", "admin_auth"),
    ] {
        let yaml = format!("providers: {{}}\n{block}");
        let err = busbar_contract::yaml::from_str::<DeployCfg>(&yaml)
            .expect_err("a removed top-level block must be rejected");
        let msg = err.to_string();
        assert!(
            msg.contains("unknown field") && msg.contains(key),
            "expected unknown-field naming `{key}`; got: {msg}"
        );
    }
}

#[test]
fn test_new_top_level_blocks_parse() {
    let yaml = r#"
providers: {}
store:
  module: acme-durable
  settings:
    db_path: /var/lib/busbar/gov.db
    busy_timeout_ms: 250
pools:
  rate_card:
    widget:
      units: { input: 3, output: 15, cache_read: 0 }
  fees: { per_request: 2 }
groups:
  eng:
    limits:
      - { requests: 500, per: minute }
  eng-batch:
    parent: eng
    limits:
      - { budget: 1000, per: month }
advanced:
  rate_sweep_interval: 64
  usage_flush_interval_ms: 5
"#;
    let deploy = deploy_from_yaml_str(yaml, &crate::tests::pools_grammar(crate::tests::LLM))
        .expect("new top-level blocks parse");
    let store = deploy.store.as_ref().expect("store block");
    assert_eq!(store.module, "acme-durable");

    assert_eq!(
        serde_json::to_value(store.settings.authoring(&crate::seal::acquire()))
            .unwrap()
            .get("db_path")
            .and_then(|v| v.as_str()),
        Some("/var/lib/busbar/gov.db")
    );
    assert_eq!(
        serde_json::to_value(store.settings.authoring(&crate::seal::acquire()))
            .unwrap()
            .get("busy_timeout_ms")
            .and_then(|v| v.as_i64()),
        Some(250)
    );
    // The plane's card and fee ride in its `pools:` block; core lifts both off it. A lane
    // prices each unit under `units.<class>`; a 1.5.5 tier billed at 0 when omitted is written at 0,
    // as the upgrade writes it (busbar-migrate moves.rs lane_units).
    let rc = &deploy.plane_rate_cards[crate::tests::LLM];
    let widget = rc.get("widget").expect("widget rate entry");
    let micros = |m: u64| busbar_kernel_ledger::cost::UnitRate::from_whole_micros(m).unwrap();
    assert_eq!(widget.units["input"], micros(3));
    assert_eq!(widget.units["output"], micros(15));
    assert_eq!(
        widget.units["cache_read"],
        micros(0),
        "omitted tier prices at 0"
    );

    // Routing reads each unit's price off the card: the mean of input and output is 9.0.
    let routing =
        crate::cost::CostBasis::resolve_parts(Some(rc), 0, &std::collections::BTreeMap::new());
    let price = |class: &str| routing.routing_price("widget", class).expect("priced");
    assert_eq!((price("input") + price("output")) / 2.0, 9.0);
    assert_eq!(deploy.plane_fees[crate::tests::LLM].per_request, 2);
    assert_eq!(deploy.groups.len(), 2);
    assert_eq!(deploy.groups["eng-batch"].parent.as_deref(), Some("eng"));
    assert!(
        deploy.advanced.rate_sweep_interval.is_some(),
        "the removed key is accepted"
    );
    assert_eq!(deploy.advanced.usage_flush_interval_ms, 5);

    let bare: DeployCfg =
        busbar_contract::yaml::from_str("providers: {}\n").expect("bare deploy parses");
    assert!(bare.store.is_none());
    assert!(bare.plane_rate_cards.is_empty());
    assert!(
        bare.plane_fees.is_empty(),
        "no block, no fee: per_request_fee defaults to 0"
    );
    assert!(bare.groups.is_empty());
    assert!(bare.advanced.rate_sweep_interval.is_none());
    assert_eq!(
        bare.advanced.usage_flush_interval_ms,
        DEFAULT_USAGE_FLUSH_INTERVAL_MS
    );
}

#[test]
fn test_resolve_builds_registry_from_named_defs() {
    // ROOT-TERM-CUT: the pools and the all-pools `hooks:` ride in a plane's `pools:` block.
    let deploy = deploy_from_yaml_str(
        "hooks:\n  \
         pii-eng:\n    module: busbar-phi\n    kind: gate\n    groups: [engineering]\n    settings: { team: alpha }\n  \
         pii-all:\n    module: busbar-phi\n    kind: gate\n  \
         audit:\n    module: busbar-audit\n    kind: tap\n    phase: [response]\n\
         pools:\n  hooks: [audit]\n  a:\n    members: []\n    hooks: [cheapest, pii-eng]\n  \
         b:\n    members: []\n    hooks: [pii-all]\n",
        &crate::tests::pools_grammar(crate::tests::LLM),
    )
    .expect("the hooks and the pools block parse");

    let resolved = resolve_with_provider_planes(
        &deploy,
        &HashMap::new(),
        &[crate::tests::pools_plane(crate::tests::LLM, &[])],
    )
    .expect("resolve");
    let cfg = &resolved.config;
    let plan = &resolved.catalogs[crate::tests::LLM];
    let pool = |name: &str| &plan.member_sets()[plan.select(name).expect("the pool routes")].config;

    let mut names: Vec<&String> = cfg.hooks.keys().collect();
    names.sort();
    assert_eq!(names, ["audit", "pii-all", "pii-eng"]);

    assert_eq!(cfg.hooks["pii-eng"].plugin, "busbar-phi");
    assert_eq!(cfg.hooks["pii-all"].plugin, "busbar-phi");
    assert_eq!(cfg.hooks["pii-eng"].groups, ["engineering"]);
    assert!(
        cfg.hooks["pii-all"].groups.is_empty(),
        "pii-all is unscoped (all callers)"
    );

    assert_eq!(
        serde_json::to_value(
            cfg.hooks["pii-eng"]
                .settings
                .authoring(&crate::seal::acquire())
        )
        .unwrap()
        .get("team")
        .and_then(|v| v.as_str()),
        Some("alpha")
    );
    assert_eq!(cfg.hooks["pii-all"].kind, HookKind::Gate);

    assert_eq!(cfg.hooks["audit"].kind, HookKind::Tap);
    assert!(cfg.hooks["audit"].fires_at_stage(crate::config::HookStage::Response));
    assert!(!cfg.hooks["audit"].fires_at_stage(crate::config::HookStage::Request));

    assert_eq!(pool("a").gates, ["pii-eng"]);
    assert_eq!(pool("a").policy, MemberSetPolicy::Cheapest);
    assert_eq!(pool("b").gates, ["pii-all"]);
    // The block's `hooks:` is a plane's section hooks, kept exactly as written; core's
    // every-walk attach is the admin overlay's alone (ARCH-E07 ruling).
    assert_eq!(
        busbar_contract::yaml::ValueExt::get(&cfg.instance_sections()[crate::tests::LLM], "hooks")
            .cloned()
            .map(|listed| busbar_contract::yaml::from_value::<Vec<String>>(listed).unwrap()),
        Some(vec!["audit".to_string()])
    );
    assert!(cfg.global_hooks.is_empty());
}

#[test]
fn test_resolve_rejects_bad_hook_defs() {
    let mut deploy = base_deploy();
    deploy.hooks = busbar_contract::yaml::from_str("bad:\n  module: \"  \"\n").unwrap();
    let errs = resolve(&deploy, &HashMap::new()).expect_err("empty module must fail resolve");
    let joined = errs.join("\n");
    assert!(
        joined.contains("hooks.bad") && joined.contains("non-empty"),
        "{joined}"
    );

    // A ranking word is reserved by the admitted image that declares it (ARCH-E13, `D_WORD`).
    admit_ranking_words();
    let mut deploy = base_deploy();
    deploy.hooks = busbar_contract::yaml::from_str("cheapest:\n  module: busbar-phi\n").unwrap();
    let errs = resolve(&deploy, &HashMap::new()).expect_err("reserved def name must fail");
    assert!(errs.join("\n").contains("reserved name"), "{errs:?}");
}

#[test]
fn test_caller_in_hook_groups_scope() {
    use crate::config::caller_in_hook_groups;

    let tree: std::collections::BTreeMap<String, crate::config::GroupCfg> =
        busbar_contract::yaml::from_str(
            "acme: {}\n\
         engineering: { parent: acme }\n\
         sales: { parent: acme }\n\
         'user:bob': { parent: engineering }\n\
         'user:sue': { parent: sales }\n",
        )
        .expect("groups tree parses");
    let eng = ["engineering".to_string()];

    assert!(caller_in_hook_groups(Some("user:bob"), &eng, &tree));
    assert!(!caller_in_hook_groups(Some("user:sue"), &eng, &tree));

    assert!(caller_in_hook_groups(Some("engineering"), &eng, &tree));
    assert!(!caller_in_hook_groups(Some("sales"), &eng, &tree));

    assert!(caller_in_hook_groups(Some("user:sue"), &[], &tree));
    assert!(caller_in_hook_groups(None, &[], &tree));

    assert!(!caller_in_hook_groups(None, &eng, &tree));
}

#[test]
fn test_resolve_projects_admin_auth_names() {
    install_normal_root_metadata();
    let cfg = resolve(&base_deploy(), &HashMap::new()).expect("resolve");
    assert_eq!(cfg.admin_auth, [crate::config::operator_provider(), "keys"]);

    let mut deploy = base_deploy();
    let op = crate::config::operator_provider();
    let auth: crate::config::AuthDeployCfg =
        busbar_contract::yaml::from_str(&format!("chain: [keys]\nadmin_auth: [{op}, ad]\n"))
            .expect("auth parses");
    deploy.auth = Some(auth);

    deploy.identity_providers = busbar_contract::yaml::from_str(&format!(
        "{op}: {{ module: {op}, token: {{ module: fixture-source, settings: {{ slot: BUSBAR_ADMIN_TOKEN }} }} }}\n\
         ad: {{ module: ad, max_admin_scope: read-only }}\n",
    ))
    .expect("identity-providers parse");
    let cfg = resolve(&deploy, &HashMap::new()).expect("resolve");
    assert_eq!(cfg.admin_auth, [crate::config::operator_provider(), "ad"]);

    assert_eq!(
        cfg.auth.as_ref().and_then(|a| a.operator_token_ref()),
        Some(&crate::config::secret::descriptor_reference(
            "BUSBAR_ADMIN_TOKEN"
        ))
    );

    let mut deploy = base_deploy();
    deploy.auth = Some(busbar_contract::yaml::from_str("chain: [keys]\n").expect("auth parses"));
    let cfg = resolve(&deploy, &HashMap::new()).expect("resolve");
    assert_eq!(cfg.admin_auth, [crate::config::operator_provider(), "keys"]);
}

#[test]
fn test_public_url_parses_top_level() {
    let yaml = "\
listen: 0.0.0.0:8080
public_url: https://api.busbar.example
providers: {}
";
    let deploy: DeployCfg = busbar_contract::yaml::from_str(yaml).expect("public_url must parse");
    assert_eq!(
        deploy.public_url.as_deref(),
        Some("https://api.busbar.example")
    );

    let deploy2: DeployCfg =
        busbar_contract::yaml::from_str("listen: 0.0.0.0:8080\nproviders: {}\n")
            .expect("absent public_url ⇒ default None");
    assert_eq!(deploy2.public_url, None);
}

#[test]
fn test_auth_method_browser_login_parses() {
    let yaml = "\
test-idp-double:
  module: example-auth
  browser_login: {}
  settings:
    issuer: https://idp.example/
    audience: busbar
    client_id: busbar-web
    client_secret: { module: fixture-source, settings: { slot: BUSBAR_AUTH_SECRET } }
";
    let providers: crate::config::IdentityProviders =
        busbar_contract::yaml::from_str(yaml).expect("the provider definition must parse");
    let mut errors = Vec::new();
    let auth = crate::config::resolve_auth(
        &busbar_contract::yaml::from_str("chain: [test-idp-double]\n").expect("auth parses"),
        &providers,
        &mut errors,
    );
    assert!(errors.is_empty(), "{errors:?}");
    let method = auth
        .methods
        .get("test-idp-double")
        .expect("test-idp-double method present");
    assert_eq!(
        method.module, "example-auth",
        "the method carries the definition's MODULE, distinct from its NAME"
    );
    assert!(
        method.browser_login.is_some(),
        "an empty browser_login block is present: it puts the button on the hosted login page"
    );
    // The login client's credentials are the instance's own settings (KR-I9), never core keys.
    assert_eq!(
        serde_json::to_value(method.settings.authoring(&crate::seal::acquire()))
            .unwrap()
            .get("client_id")
            .and_then(|v| v.as_str()),
        Some("busbar-web")
    );
    assert!(method
        .settings
        .key_names()
        .contains(&"client_secret".to_owned()));

    assert_eq!(
        serde_json::to_value(method.settings.authoring(&crate::seal::acquire()))
            .unwrap()
            .get("issuer")
            .and_then(|v| v.as_str()),
        Some("https://idp.example/")
    );
    assert_eq!(
        serde_json::to_value(method.settings.authoring(&crate::seal::acquire()))
            .unwrap()
            .get("audience")
            .and_then(|v| v.as_str()),
        Some("busbar")
    );

    assert!(!method
        .settings
        .key_names()
        .contains(&"browser_login".to_owned()));
}

#[test]
fn test_browser_login_deny_unknown_field() {
    let yaml = "\
example-idp:
  module: example-auth
  browser_login:
    max_failures: 3
    client_idd: oops
";
    let err = busbar_contract::yaml::from_str::<crate::config::IdentityProviders>(yaml)
        .expect_err("typo under browser_login must be rejected");
    assert!(
        err.to_string().contains("client_idd") || err.to_string().contains("unknown field"),
        "unexpected error: {err}"
    );
}

#[test]
fn test_plugins_fetch_three_shapes_parse() {
    use crate::config::{PluginFetch, PluginsCfg};
    let yaml = "\
enabled: true
dir: plugins
fetch:
  - release: org/repo@v1.2.3
    sha256: abc123
  - url: https://host/plugin.tar.gz
  - env: BUSBAR_PLUGIN_URL
";
    let cfg: PluginsCfg =
        busbar_contract::yaml::from_str(yaml).expect("three fetch shapes must parse");
    assert_eq!(cfg.fetch.len(), 3);
    assert!(
        matches!(&cfg.fetch[0], PluginFetch::Release(g) if g.spec() == Ok("org/repo@v1.2.3") && g.sha256.as_deref() == Some("abc123"))
    );
    assert!(
        matches!(&cfg.fetch[1], PluginFetch::Url(u) if u.url == "https://host/plugin.tar.gz" && u.sha256.is_none())
    );
    assert!(matches!(&cfg.fetch[2], PluginFetch::Env(e) if e.env == "BUSBAR_PLUGIN_URL"));

    let bad = "enabled: true\nfetch:\n  - release: org/repo@v1\n    shaa: nope\n";
    assert!(
        busbar_contract::yaml::from_str::<PluginsCfg>(bad).is_err(),
        "typo'd fetch key must be rejected"
    );
}

/// `release` resolves to its download URL; the 1.5.5 key spelling is no field of 1.6.0 (the startup
/// upgrade moves it, crates/busbar-migrate formats/1.5.5/key-moves.tsv), so an entry writing it, alone
/// or beside `release`, matches no fetch shape and the parse refuses it; an entry with no source is
/// refused when the fetch targets resolve.
#[test]
fn test_fetch_release_key_resolves_and_its_older_spelling_is_refused() {
    use crate::config::PluginsCfg;
    let release = "enabled: true\nfetch:\n  - release: acme/widget@v2.0.1\n    sha256: deadbeef\n";
    let cfg: PluginsCfg = busbar_contract::yaml::from_str(release).expect("parses");
    let target = cfg.fetch_targets().expect("resolves").remove(0);
    assert_eq!(
        target.url,
        "https://getbusbar.com/download/widget/v2.0.1/widget.tar.gz"
    );
    assert_eq!(target.filename, "widget.tar.gz");
    assert_eq!(target.sha256.as_deref(), Some("deadbeef"));
    let older = "enabled: true\nfetch:\n  - github: acme/widget@v2.0.1\n    sha256: deadbeef\n";
    assert!(
        busbar_contract::yaml::from_str::<PluginsCfg>(older).is_err(),
        "the 1.5.5 key spelling is not read by 1.6.0"
    );
    let both =
        "enabled: true\nfetch:\n  - release: acme/widget@v2.0.1\n    github: acme/widget@v2.0.1\n";
    assert!(
        busbar_contract::yaml::from_str::<PluginsCfg>(both).is_err(),
        "the 1.5.5 key spelling beside `release` is refused"
    );
    let neither = "enabled: true\nfetch:\n  - sha256: deadbeef\n";
    let cfg: PluginsCfg = busbar_contract::yaml::from_str(neither).expect("parses");
    assert!(
        cfg.fetch_targets().is_err(),
        "an entry with no source is refused"
    );
}

#[test]
fn test_fetch_specs_maps_release_and_url() {
    use crate::config::PluginsCfg;
    let yaml = "\
enabled: true
fetch:
  - release: acme/widget@v2.0.1
    sha256: deadbeef
  - url: https://host/plugins/store-durable.tar.gz
";
    let cfg: PluginsCfg = busbar_contract::yaml::from_str(yaml).unwrap();
    let specs = cfg.fetch_targets().expect("fetch_targets resolves");
    assert_eq!(specs.len(), 2);

    assert_eq!(specs[0].filename, "widget.tar.gz");
    assert_eq!(
        specs[0].url,
        "https://getbusbar.com/download/widget/v2.0.1/widget.tar.gz"
    );
    assert_eq!(specs[0].sha256.as_deref(), Some("deadbeef"));

    assert_eq!(specs[1].url, "https://host/plugins/store-durable.tar.gz");
    assert_eq!(specs[1].filename, "store-durable.tar.gz");
    assert_eq!(specs[1].sha256, None);
}

#[test]
fn test_fetch_url_filename_requires_a_path_segment() {
    for url in [
        "https://host",
        "https://host?next=/plugin.tar.gz",
        "https://host#plugin.tar.gz",
        "https://user:pass@host:443",
        "https://user:pass@host:443/",
        "https://[::1]:443",
        "https://host/",
        "https://host/plugins/?download=1",
    ] {
        let cfg = PluginsCfg {
            fetch: vec![PluginFetch::Url(UrlFetch {
                url: url.to_string(),
                sha256: None,
            })],
            ..PluginsCfg::default()
        };
        let error = cfg.fetch_targets().expect_err("URL has no path basename");
        assert!(
            !error.contains("user:pass"),
            "URL credentials must not be echoed"
        );
    }
    for url in [
        "https://host/plugin.tar.gz",
        "https://host/plugins/plugin.tar.gz?next=/ignored#ignored",
        "https://[::1]:443/plugin.tar.gz",
    ] {
        let cfg = PluginsCfg {
            fetch: vec![PluginFetch::Url(UrlFetch {
                url: url.to_string(),
                sha256: Some("deadbeef".to_string()),
            })],
            ..PluginsCfg::default()
        };
        let targets = cfg.fetch_targets().expect("URL has a path basename");
        assert_eq!(targets[0].filename, "plugin.tar.gz");
        assert_eq!(targets[0].url, url);
        assert_eq!(targets[0].sha256.as_deref(), Some("deadbeef"));
    }
}

#[test]
fn test_fetch_env_spec_reads_var() {
    use crate::config::PluginsCfg;
    std::env::set_var("BUSBAR_T_FETCH_URL", "https://host/p/thing.tar.gz@abc123");
    let cfg: PluginsCfg =
        busbar_contract::yaml::from_str("enabled: true\nfetch:\n  - env: BUSBAR_T_FETCH_URL\n")
            .unwrap();
    let specs = cfg.fetch_targets().expect("env spec resolves");
    assert_eq!(specs[0].url, "https://host/p/thing.tar.gz");
    assert_eq!(specs[0].sha256.as_deref(), Some("abc123"));
    assert_eq!(specs[0].filename, "thing.tar.gz");
    std::env::remove_var("BUSBAR_T_FETCH_URL");
}

#[test]
fn test_fetch_env_spec_unset_is_error() {
    use crate::config::PluginsCfg;
    std::env::remove_var("BUSBAR_T_FETCH_UNSET");
    let cfg: PluginsCfg =
        busbar_contract::yaml::from_str("enabled: true\nfetch:\n  - env: BUSBAR_T_FETCH_UNSET\n")
            .unwrap();
    let err = cfg.fetch_targets().expect_err("unset env var must error");
    assert!(
        err.contains("BUSBAR_T_FETCH_UNSET") && err.contains("not set"),
        "{err}"
    );
}

#[test]
fn config_consolidation_keys_parse_into_deploy_cfg() {
    let yaml = "\
providers: {}
providers_file: catalog.yaml
config:
  locked: true
advanced:
  worker_threads: 3
  upstream_http1_only: true
  upstream_h2_prior_knowledge: true
";
    let d: crate::config::DeployCfg =
        busbar_contract::yaml::from_str(yaml).expect("current management and transport keys parse");
    assert!(d.config.locked);
    assert_eq!(d.providers_file.as_deref(), Some("catalog.yaml"));
    assert_eq!(
        d.advanced.worker_threads,
        std::num::NonZeroUsize::new(3),
        "the worker count is read"
    );
    assert!(d.outbound.http1_only, "the old key is carried to outbound");
    assert!(
        d.outbound.h2_prior_knowledge,
        "the old key is carried to outbound"
    );
    let mut deploy = base_deploy();
    deploy.outbound.http1_only = true;
    deploy.outbound.h2_prior_knowledge = true;
    let cfg = resolve(&deploy, &HashMap::new()).expect("resolve");
    assert!(
        cfg.limits.upstream_http1_only,
        "advanced.upstream_http1_only must reach cfg.limits"
    );
    assert!(
        cfg.limits.upstream_h2_prior_knowledge,
        "advanced.upstream_h2_prior_knowledge must reach cfg.limits"
    );

    for selector in [
        "false",
        "true",
        "{ module: fixture-source, settings: { slot: old-overlay.json } }",
    ] {
        let retired = format!("providers: {{}}\nconfig: {{locked: true, overlay: {selector}}}\n");
        assert!(
            busbar_contract::yaml::from_str::<crate::config::DeployCfg>(&retired).is_err(),
            "current DeployCfg must refuse retired config.overlay: {selector}"
        );
    }

    let yaml3 = "providers: {}\n";
    let d3: crate::config::DeployCfg =
        busbar_contract::yaml::from_str(yaml3).expect("absent config parses");
    assert!(!d3.config.locked);
    assert!(d3.providers_file.is_none());
    assert!(d3.advanced.worker_threads.is_none());
}

#[test]
fn reserved_hook_names_are_frozen() {
    install_normal_root_metadata();
    let mut frozen: Vec<&str> = crate::config::FROZEN_HOOK_NAME_WORD_SPACE.to_vec();
    frozen.sort();

    assert_eq!(
        frozen,
        [
            "cheapest",
            "fastest",
            "first",
            "least_busy",
            "nothing",
            "reject",
            "tokens",
            "usage",
            "weighted",
        ],
        "the 1.5.3 hook-name word space is FROZEN: a new bare terminal would retroactively \
         invalidate a legal 1.5.3 config. Add the new behavior as a STRUCTURED value instead \
         (e.g. `{{ hook: x }}`) — see RESERVED_HOOK_NAMES' doc comment."
    );

    // ARCH-E13: core reserves only its `on_error` terminals; a ranking word is reserved because the
    // admitted ranking image declares it (`D_WORD`). The frozen guarantee is that nothing core or
    // the first-party ranking image reserves lies outside the 1.5.3 word space, so no legal 1.5.3
    // hook name is ever refused for a new bare word.
    for word in crate::config::RESERVED_HOOK_NAMES {
        assert!(
            frozen.contains(word),
            "core reserves '{word}', a bare word outside the frozen 1.5.3 hook-name space"
        );
    }
    admit_ranking_words();
    for word in RANKING_WORDS {
        assert!(
            frozen.contains(&word),
            "the ranking image's '{word}' lies outside the frozen 1.5.3 hook-name space"
        );
    }
    let mut reserved: Vec<&str> = crate::config::RESERVED_HOOK_NAMES
        .iter()
        .copied()
        .chain(RANKING_WORDS)
        .collect();
    reserved.sort();
    for word in &reserved {
        assert!(
            crate::config::is_reserved_hook_name(word),
            "'{word}' must be reserved once its owner is admitted"
        );
    }
    for word in &frozen {
        assert_eq!(
            crate::config::is_reserved_hook_name(word),
            reserved.contains(word),
            "'{word}': within the frozen space, exactly core's terminals and the admitted \
             ranking words are reserved"
        );
    }

    let mut deploy = base_deploy();
    deploy.hooks.insert(
        "cheapest".to_string(),
        busbar_contract::yaml::from_str("module: some-hook-plugin").expect("hook def parses"),
    );
    let errs = resolve(&deploy, &HashMap::new())
        .expect_err("a hook named with a reserved word must refuse to boot");
    assert!(
        errs.iter()
            .any(|e| e.contains("cheapest") && e.contains("reserved")),
        "the error must name the reserved word: {errs:?}"
    );

    let operator = crate::config::operator_provider();
    assert!(crate::config::is_reserved_hook_name(operator));
    let mut deploy = base_deploy();
    deploy.hooks.insert(
        operator.to_string(),
        busbar_contract::yaml::from_str("module: some-hook-plugin").expect("hook def parses"),
    );
    let errs = resolve(&deploy, &HashMap::new())
        .expect_err("a hook named with the operator credential's provider must refuse to boot");
    assert!(
        errs.iter()
            .any(|e| e.contains(operator) && e.contains("reserved")),
        "the error must name the reserved word: {errs:?}"
    );
}

#[test]
fn named_hook_signal_grants_survive_resolution_and_omission_stays_empty() {
    use busbar_contract::signal::Signal;
    let def: super::HookDefCfg = busbar_contract::yaml::from_str(
        "module: fixture\nprompt: ro\nsignals: [request_text_complete]",
    )
    .unwrap();
    assert_eq!(
        super::hook_cfg_from_def(&def).unwrap().signals,
        vec![Signal::RequestTextComplete]
    );
    let def: super::HookDefCfg = busbar_contract::yaml::from_str("module: fixture").unwrap();
    assert!(super::hook_cfg_from_def(&def).unwrap().signals.is_empty());
    assert!(busbar_contract::yaml::from_str::<super::HookDefCfg>(
        "module: fixture\nsignals: [request_text_complet]",
    )
    .is_err());
}

#[test]
fn omitted_phase_is_exactly_the_four_core_stages() {
    use crate::config::HookStage;

    assert_eq!(
        crate::config::CORE_HOOK_PHASES,
        &[
            HookStage::Request,
            HookStage::Candidate,
            HookStage::Routing,
            HookStage::Response
        ],
        "the omitted-phase default is FROZEN at the four core stages; a stage added later must NOT \
         join this list, or it would retroactively widen every existing unscoped hook"
    );

    let def: crate::config::HookDefCfg =
        busbar_contract::yaml::from_str("module: h\nkind: tap").expect("hook def parses");
    let cfg = super::hook_cfg_from_def(&def).expect("lowers");
    assert!(cfg.phase.is_empty(), "the definition names no phase");
    for stage in crate::config::CORE_HOOK_PHASES {
        assert!(
            cfg.fires_at_stage(*stage),
            "an omitted phase must fire at the core stage {stage:?}"
        );
    }

    let def: crate::config::HookDefCfg =
        busbar_contract::yaml::from_str("module: h\nkind: tap\nphase: [response]").expect("parses");
    let cfg = super::hook_cfg_from_def(&def).expect("lowers");
    assert!(cfg.fires_at_stage(HookStage::Response));
    assert!(!cfg.fires_at_stage(HookStage::Request));
    assert!(!cfg.fires_at_stage(HookStage::Candidate));
    assert!(!cfg.fires_at_stage(HookStage::Routing));
}

#[test]
fn test_auth_policy_rejects_bad_input_at_parse() {
    let doc = |policy_body: &str| format!("auth:\n  policy:\n{policy_body}providers: {{}}\n");

    let bad_mode = doc("    binding_modes: [forever]\n");
    let err = crate::config::deploy_from_yaml_str(&bad_mode, &crate::config::Grammar::empty())
        .expect_err("an unknown binding mode must be rejected at parse");
    assert!(
        err.to_string().contains("forever") || err.to_string().contains("unknown variant"),
        "got: {err}"
    );

    let typo = doc("    slef_mint: true\n");
    let err = crate::config::deploy_from_yaml_str(&typo, &crate::config::Grammar::empty())
        .expect_err("a typo'd policy key must be rejected (deny_unknown_fields)");
    assert!(err.to_string().contains("unknown field"), "got: {err}");

    let ceiling_typo = doc("    mint_ceilings:\n      app-admin: { max_tll: \"7d\" }\n");
    let err = crate::config::deploy_from_yaml_str(&ceiling_typo, &crate::config::Grammar::empty())
        .expect_err("a typo'd ceiling key must be rejected (deny_unknown_fields)");
    assert!(err.to_string().contains("unknown field"), "got: {err}");
}

#[test]
fn auth_refusals_describe_the_current_schema_and_source_location() {
    let refusal = |auth: &str| {
        crate::config::deploy_from_yaml_str(
            &format!("providers: {{}}\n{auth}"),
            &crate::config::Grammar::empty(),
        )
        .expect_err("refused")
    };
    for (auth, line) in [
        ("auth:\n  bogus_key: 1\n", 3),
        ("auth:\n  policy: {}\n  bogus_key: 1\n", 4),
    ] {
        let error = refusal(auth);
        let message = error.to_string();
        // The current schema, `policy` and the sign-in limiter's `login_limits` block included, is
        // advertised in 1.5.5's spelling (serde's backticked list).
        assert_eq!(
            message,
            format!(
                "auth.bogus_key: unknown field `bogus_key`, expected one of `unknown_key_refresh_s`, `require_if_match`, `signing_key`, `signing_keys_verify_only`, \
                 `chain`, \
                 `admin_auth`, `role_bindings`, `key_ttl`, `policy`, `login_limits`, `verdict_cache`, `outbound`, `one_time_tokens` at line {line} \
                 column 3"
            )
        );
        assert_eq!(error.location().unwrap().line(), line);
    }
    let typo = refusal("auth:\n  policy:\n    slef_mint: true\n");
    assert!(typo
        .to_string()
        .contains("auth.policy.slef_mint: unknown field `slef_mint`"));
    assert_eq!(typo.location().unwrap().line(), 4);
    assert!(refusal("auth: 5\n")
        .to_string()
        .contains("expected mapping start"));
    assert!(refusal("auth:\n  policy: {}\n  policy: {}\n")
        .to_string()
        .contains("duplicate field `policy`"));
    let empty = crate::config::deploy_from_yaml_str(
        "providers: {}\nauth:\n",
        &crate::config::Grammar::empty(),
    )
    .expect("an empty auth block parses");
    assert!(empty.auth.is_none());
}

#[test]
fn core_sections_parse_directly_and_are_named_in_unknown_field_errors() {
    let parse = |tail: &str| {
        crate::config::deploy_from_yaml_str(
            &format!("providers: {{}}\n{tail}"),
            &crate::config::Grammar::empty(),
        )
    };
    let error = parse("bogus_key: true\n").expect_err("unknown field");
    // `issuer` is named among the document's fields, in 1.5.5's spelling
    // (serde's backticked list). `config_version` is the 1.6.0 stamp (MIGRATE-ON-BOOT r42 §3, 257c).
    // `node` is the X6A-NODEID section (operator `node.id`), declared after `shutdown`.
    // Rule 3's sentence follows the unknown-field refusal (4a7485fe98, prepass.rs).
    // `pricing` is the one pricing table (owner pricing scheme), declared after `groups`.
    assert_eq!(
        error.to_string(),
        "bogus_key: unknown field `bogus_key`, expected one of `config_version`, `listen`, \
         `public_url`, `tls`, `listen_insecure_transport`, \
         `admin_listen`, `config`, `providers_file`, `log`, `issuer`, `admin_tls`, \
         `admin_listen_insecure_transport`, \
         `admin_require_mtls`, `auth`, `identity-providers`, `providers`, \
         `hooks`, `groups`, `pricing`, `store`, \
         `secrets`, `advanced`, `shutdown`, `node`, `client_address`, `outbound`, `export`, \
         `plugins`, `security`, `limits`, `health`, `routing`, \
         `telemetry`, `records`, `audit`, `trust`. `bogus_key` is not a core section and no \
         admitted plane answers to it; plane sections are: (none) at line 2 column 1"
    );
    {
        let field = "issuer";
        let duplicate =
            parse(&format!("{field}: {{}}\n{field}: {{}}\n")).expect_err("duplicate core section");
        assert!(
            duplicate.to_string().contains("duplicate field"),
            "{duplicate}"
        );
    }
    let empty = parse("issuer: null\n").expect("null optional sections");
    assert!(empty.issuer.is_none());
}

#[test]
fn the_removed_credentials_section_is_refused_as_an_unknown_key() {
    for tail in [
        "credentials:\n  at_rest:\n    key: { module: fixture-source, settings: { slot: TEST_KEY } }\n",
        "credentials: {}\n",
    ] {
        let error = crate::config::deploy_from_yaml_str(
            &format!("providers: {{}}\n{tail}"),
            &crate::config::Grammar::empty(),
        )
        .expect_err("`credentials` is no longer a config key");
        assert!(
            error.to_string().contains("unknown field `credentials`"),
            "{error}"
        );
    }
}

#[test]
fn a_1_5_5_shaped_config_still_parses() {
    let deploy = crate::config::deploy_from_yaml_str(
        "listen: \"0.0.0.0:8080\"\nauth:\n  signing_key: { module: fixture-source, settings: { slot: SIGNING } }\nproviders: {}\n",
        &crate::config::Grammar::empty(),
    )
    .expect("a 1.5.5-shaped config parses");
    assert!(deploy.auth.is_some_and(|a| a.signing_key.is_some()));
}

fn parse_records(tail: &str) -> Result<DeployCfg, String> {
    crate::config::deploy_from_yaml_str(
        &format!("providers: {{}}\n{tail}"),
        &crate::config::Grammar::empty(),
    )
    .map_err(|error| error.to_string())
}

/// RED (ADMIN-API-1.6 §3.5): `records:` is off by default, reads `user` and up to eight `labels`,
/// and refuses a ninth label loudly, naming the key and the bound.
#[test]
fn records_labels_refuse_a_ninth_header() {
    use crate::config::{RecordsCfg, RecordsUser};
    let absent = parse_records("").expect("no records section");
    assert_eq!(absent.records, RecordsCfg::default());
    assert_eq!(absent.records.user, RecordsUser::Off);
    assert!(absent.records.labels.is_empty());

    let eight = parse_records(
        "records:\n  user: pseudonymous\n  labels: [x-a, x-b, x-c, x-d, x-e, x-f, x-g, x-h]\n",
    )
    .expect("eight labels");
    assert_eq!(eight.records.user, RecordsUser::Pseudonymous);
    assert_eq!(eight.records.labels.len(), 8);
    for (text, mode) in [
        ("off", RecordsUser::Off),
        ("plain", RecordsUser::Plain),
        ("pseudonymous", RecordsUser::Pseudonymous),
    ] {
        let read = parse_records(&format!("records:\n  user: {text}\n")).expect(text);
        assert_eq!(read.records.user, mode, "{text}");
    }

    let nine = parse_records("records:\n  labels: [x-a, x-b, x-c, x-d, x-e, x-f, x-g, x-h, x-i]\n")
        .expect_err("a ninth label is refused");
    assert!(
        nine.contains("records.labels") && nine.contains("at most 8"),
        "{nine}"
    );
}

/// RED (ADMIN-API-1.6 §3.5): `records:` denies unknown fields like its siblings (no body paths),
/// an unknown mode, a malformed or repeated header name, and a header that carries a credential.
#[test]
fn records_refuse_unknown_fields_and_bad_names() {
    let unknown = parse_records("records:\n  user: plain\n  body_paths: [$.user]\n")
        .expect_err("an unknown records field is refused");
    assert!(unknown.contains("unknown field `body_paths`"), "{unknown}");
    let mode = parse_records("records:\n  user: hashed\n").expect_err("an unknown mode");
    assert!(mode.contains("hashed"), "{mode}");
    for bad in ["''", "'x team'", "'x:team'"] {
        let refused = parse_records(&format!("records:\n  labels: [{bad}]\n"))
            .expect_err("not a header name");
        assert!(refused.contains("records.labels"), "{bad}: {refused}");
    }
    let repeated =
        parse_records("records:\n  labels: [x-team, X-Team]\n").expect_err("a header named twice");
    assert!(repeated.contains("records.labels"), "{repeated}");
    // The fields beyond core's own are the distribution's, stated as the root states them before any
    // configuration is read.
    crate::plane_driver::port::distribution_credentials::stated();
    for credential in [
        "authorization",
        "Cookie",
        "proxy-authorization",
        "x-api-key",
    ] {
        let refused = parse_records(&format!("records:\n  labels: [{credential}]\n"))
            .expect_err("a credential header is never sealed");
        assert!(
            refused.contains("records.labels"),
            "{credential}: {refused}"
        );
    }
}

/// C18: a record label is sealed into the audit chain and published, so it never names any head
/// field core treats as a client's credential: every `CLIENT_CREDENTIAL_FIELDS` name (the one
/// list), vendor key fields and the issuer owner's proof field (`issuer::seam::proof_field`, the
/// real owner's `DPoP`) included, not a narrower copy of it.
#[test]
fn records_labels_refuse_every_client_credential_field() {
    crate::issuer::issuer_seam_tests::owner();
    let proof = crate::issuer::seam::proof_field().expect("the test owner names its proof field");
    let stated = crate::plane_driver::port::distribution_credentials::stated();
    assert!(!stated.is_empty(), "the distribution states its fields");
    for credential in crate::plane_driver::port::CLIENT_CREDENTIAL_FIELDS
        .iter()
        .copied()
        .chain(stated.iter().map(|field| &**field))
        .chain(["X-Goog-Api-Key", "DPoP", proof])
    {
        let refused = parse_records(&format!("records:\n  labels: [{credential}]\n"))
            .expect_err("a credential header is never sealed");
        assert!(
            refused.contains("records.labels"),
            "{credential}: {refused}"
        );
    }
}

#[test]
fn a_planes_card_resolves_to_itself_under_its_plane() {
    // ROOT-TERM-CUT: no flat root card remains; the 1.5.5 card is the plane's own
    // (`pools.rate_card`, lanes priced by `units.<class>`), composed under its plane like any other.
    for (text, lanes) in [
        ("providers: {}\npools:\n  rate_card: {}\n", 0),
        (
            "providers: {}\npools:\n  rate_card:\n    m: { units: { input: 3, output: 15 } }\n",
            1,
        ),
    ] {
        let deploy = crate::config::deploy_from_yaml_str(
            text,
            &crate::tests::pools_grammar(crate::tests::LLM),
        )
        .expect("parses");
        assert_eq!(
            deploy.plane_rate_cards.keys().collect::<Vec<_>>(),
            [crate::tests::LLM],
            "{text}"
        );
        assert_eq!(
            deploy.plane_rate_cards[crate::tests::LLM].len(),
            lanes,
            "{text}"
        );
        let root = resolve(&deploy, &HashMap::new()).expect("resolves");
        assert_eq!(
            root.rate_card,
            busbar_kernel_ledger::cost::compose_plane_rate_cards(None, &deploy.plane_rate_cards),
            "{text}"
        );
    }
}

#[test]
fn warn_invalid_floors_keeps_both_warnings_byte_for_byte() {
    use crate::diagnostics::{CONFIG_ANTIDOWNGRADE_FLOOR_INVALID, CONFIG_FIRSTPARTY_FLOOR_INVALID};
    use tracing_subscriber::layer::SubscriberExt as _;
    let mut cfg = PluginsCfg::default();
    cfg.min_versions.insert("p".into(), "v1.2.3".into());
    cfg.first_party_floors.insert("q".into(), "1.2".into());
    let path = std::env::temp_dir().join(format!(
        "busbar-config-floor-warnings-{}-{}",
        std::process::id(),
        hex::encode(crate::door::op_id().0)
    ));
    let file = std::fs::File::create(&path).expect("warning capture file");
    let subscriber = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .without_time()
            .with_level(false)
            .with_target(false)
            .with_ansi(false)
            .with_writer(move || file.try_clone().expect("warning capture writer")),
    );
    tracing::subscriber::with_default(subscriber, || cfg.warn_invalid_floors());
    let min = "anti-downgrade floor is not a valid MAJOR.MINOR.PATCH version (no leading 'v'); it \
               cannot be satisfied, so this plugin will be refused. Fix or remove the entry.";
    let first =
        "anti-downgrade floor is not a valid MAJOR.MINOR.PATCH version (no leading 'v'); it \
                 cannot be satisfied, so this plugin will be refused — and this pin REPLACES the \
                 binary-version floor, so the plugin is refused unconditionally until this is \
                 fixed. Fix or remove the entry.";
    let captured = std::fs::read_to_string(&path).expect("captured warnings");
    let _ = std::fs::remove_file(path);
    let m: Vec<&str> = captured.lines().collect();
    assert_eq!(m.len(), 2, "{m:?}");
    assert!(
        m[0].starts_with(min)
            && m[0].contains("plugins.min_versions['p']")
            && m[0].contains(&CONFIG_ANTIDOWNGRADE_FLOOR_INVALID.banner().to_string()),
        "{m:?}"
    );
    assert!(
        m[1].starts_with(first)
            && m[1].contains("plugins.first_party_floors['q']")
            && m[1].contains(&CONFIG_FIRSTPARTY_FLOOR_INVALID.banner().to_string()),
        "{m:?}"
    );
}

/// A `providers:` section read the way boot reads it.
#[derive(serde::Deserialize)]
struct ProvidersDoc {
    #[serde(deserialize_with = "crate::config::providers::deployments")]
    providers: HashMap<String, ProviderDeploy>,
}

#[test]
fn a_deployments_options_ride_the_resolved_table_under_their_wire_names() {
    let doc: ProvidersDoc = busbar_contract::yaml::from_str(
        "providers:\n  p:\n    api_key: { module: fixture-source, settings: { slot: K } }\n    Example-Organization: org-abc\n    \
         api-version: 2024-10-21\n    path: /v1/x\n    organization: o\n",
    )
    .expect("reads");
    let dep = &doc.providers["p"];
    assert_eq!(dep.path.as_deref(), Some("/v1/x"));
    let mut names: Vec<&String> = dep.options.keys().collect();
    names.sort();
    assert_eq!(
        names,
        ["Example-Organization", "api-version", "organization"]
    );
    let merged = merge_provider_fallback(&provider_def("alpha", "https://api.example.com"), dep);
    assert_eq!(
        merged.table.get("Example-Organization"),
        Some(&serde_json::json!("org-abc"))
    );
    assert_eq!(
        merged.table.get("api-version"),
        Some(&serde_json::json!("2024-10-21"))
    );

    assert_eq!(
        crate::config::providers::judge_options("p", &merged),
        Err(
            "providers.p: unknown field `Example-Organization`: no loaded plane speaks this \
             provider's protocol, so it takes no option"
                .to_string()
        )
    );

    let plain: ProvidersDoc = busbar_contract::yaml::from_str(
        "providers:\n  p:\n    api_key: { module: fixture-source, settings: { slot: K } }\n",
    )
    .expect("reads");
    let plain = merge_provider_fallback(
        &provider_def("alpha", "https://api.example.com"),
        &plain.providers["p"],
    );
    assert_eq!(crate::config::providers::judge_options("p", &plain), Ok(()));
}

#[test]
fn a_catalog_entrys_stray_key_is_refused_at_resolve() {
    let defs = crate::config::providers::catalog_from_str(
        "p:\n  protocol: alpha\n  base_url: https://api.example.com\n  bogus_key: true\n\
         q:\n  protocol: alpha\n  base_url: https://api.example.com\n  stray: 1\n",
        &crate::config::Grammar::empty(),
    )
    .expect("the catalog reads; its options are judged at resolve");
    assert_eq!(defs["p"].options.keys().collect::<Vec<_>>(), ["bogus_key"]);
    let mut deploy = base_deploy();
    deploy
        .providers
        .insert("p".to_string(), provider_deploy("K"));
    let errors = resolve(&deploy, &defs).expect_err("a stray catalog key is refused");
    let no_plane = |name: &str, key: &str| {
        crate::diagnostics::coded::config_provider_invalid(format_args!(
            "providers.yaml: providers.{name}: unknown field `{key}`: no loaded plane speaks this \
             provider's protocol, so it takes no option"
        ))
        .to_string()
    };
    assert!(errors.contains(&no_plane("p", "bogus_key")), "{errors:?}");
    assert!(
        errors.contains(&no_plane("q", "stray")),
        "an entry config.yaml does not reference is judged too: {errors:?}"
    );
    let e = crate::config::providers::catalog_from_str(
        "p:\n  protocol: [1]\n  base_url: x\n",
        &crate::config::Grammar::empty(),
    )
    .expect_err("a typed key of the wrong type")
    .to_string();
    assert_eq!(e, "p.protocol: expected string scalar at line 2 column 13");
}

#[test]
fn an_unowned_catalog_is_deferred_only_while_no_provider_is_deployed() {
    let defs = crate::config::providers::catalog_from_str(
        "p:\n  protocol: catalog-deletion-qualification\n  base_url: https://p.example.invalid\n\
         q:\n  protocol: catalog-deletion-qualification\n  base_url: https://q.example.invalid\n  request_capability: {modes: [future]}\n",
        &crate::config::Grammar::empty(),
    )
    .expect("core catalog fields are valid");
    let mut deploy = base_deploy();
    deploy.providers.clear();
    let cfg = resolve(&deploy, &defs).expect("no provider consumes the unowned options");
    assert!(cfg.providers.is_empty());
    assert_eq!(
        defs["q"].options["request_capability"],
        serde_json::json!({"modes": ["future"]}),
        "deferring a check must not delete or rewrite the catalog data"
    );

    deploy.providers.insert("p".into(), provider_deploy("K"));
    let errors = resolve(&deploy, &defs).expect_err("deployment restores whole-catalog validation");
    assert!(
        errors
            .iter()
            .any(|e| e.contains("providers.q: unknown field `request_capability`")),
        "even an unreferenced catalog row is judged before a provider becomes effective: {errors:?}"
    );
}

#[test]
fn an_unused_catalog_still_requires_valid_core_fields() {
    let error = crate::config::providers::catalog_from_str(
        "p:\n  protocol: catalog-deletion-qualification\n  base_url: [not, a, string]\n",
        &crate::config::Grammar::empty(),
    )
    .expect_err("the core field is typed even for an unused catalog")
    .to_string();
    assert_eq!(
        error,
        "p.base_url: expected string scalar at line 3 column 13"
    );
}

#[test]
fn an_option_written_twice_is_refused() {
    let e = busbar_contract::yaml::from_str::<ProvidersDoc>(
        "providers:\n  p:\n    api_key: { module: fixture-source, settings: { slot: K } }\n    x-a: 1\n    x-a: 2\n",
    )
    .err()
    .map(|e| e.to_string())
    .unwrap_or_default();
    assert!(e.contains("x-a"), "{e}");
}

#[test]
fn the_catalog_keys_are_the_typed_grammars() {
    assert_eq!(
        crate::config::providers::catalog_grammar_keys(),
        crate::config::providers::CATALOG_KEYS,
    );
}

#[test]
fn the_deploy_keys_are_the_typed_grammars() {
    assert_eq!(
        crate::config::providers::deploy_grammar_keys(),
        crate::config::providers::DEPLOY_KEYS,
    );
}

#[test]
fn an_on_exhausted_naming_both_a_fallback_and_a_queue_is_refused() {
    let err = busbar_contract::yaml::from_str::<OnExhaustedCfg>(
        "{ fallback_set: cold, queue: { max_ms: 250 } }",
    )
    .expect_err("both keys present is an error");
    assert!(
        err.to_string().contains("exactly one of"),
        "must reject both fallback_set and queue; got: {err}"
    );
}

/// The ranking words the first-party ranking hook image declares of itself (`D_WORD`).
const RANKING_WORDS: [&str; 4] = ["cheapest", "fastest", "least_busy", "usage"];

/// Admit a ranking hook image declaring [`RANKING_WORDS`], as the root publishes an admitted
/// image's facts; every other root row stays as installed.
fn admit_ranking_words() {
    static FACTS: crate::preflight::HookImageFacts = crate::preflight::HookImageFacts::new();
    crate::preflight::publish_root_rows(crate::preflight::RootInstall {
        hook_facts: Some(&FACTS),
        ..crate::preflight::root_rows()
    });
    FACTS.publish(
        [("rank-image".to_owned(), "rank-image".to_owned())].into(),
        std::collections::BTreeSet::new(),
        RANKING_WORDS
            .iter()
            .map(|word| (*word).to_owned())
            .collect(),
    );
}

pub(crate) use crate::config::secret::install_normal_root_metadata; // a fixture: auth_bindings (shard d) and config_validate use it too

/// MIGRATE-ON-BOOT r42 §3: a stamped config.yaml (`config_version: 1`, its first key) passes the
/// strict parse; the seam has already judged the value.
#[test]
fn a_stamped_config_passes_the_strict_parse() {
    let grammar = crate::config::Grammar::empty();
    let stamped = "config_version: 1\nlisten: 0.0.0.0:8080\nproviders: {}\n";
    let deploy = crate::config::deploy_from_yaml_str(stamped, &grammar)
        .unwrap_or_else(|error| panic!("a stamped config is refused: {error}"));
    assert_eq!(deploy.listen, "0.0.0.0:8080");
    let unstamped = "listen: 0.0.0.0:8080\nproviders: {}\n";
    assert!(crate::config::deploy_from_yaml_str(unstamped, &grammar).is_ok());
}

/// MIGRATE-ON-BOOT r41 §9 C1 (u)(2): the schema order the one-time upgrade places an added
/// top-level key by is the document's own field order.
#[test]
fn document_keys_are_the_schema_order_of_config_yaml() {
    let keys = crate::config::document_keys();
    let at = |key: &str| {
        keys.iter()
            .position(|k| *k == key)
            .unwrap_or_else(|| panic!("`{key}` is a top-level key: {keys:?}"))
    };
    assert_eq!(keys.first(), Some(&"config_version"), "{keys:?}");
    assert!(at("listen") < at("providers_file"));
    assert!(at("providers_file") < at("hooks"));
    assert!(at("groups") < at("store"));
    for gone in ["models", "pools", "rate_card", "per_request_fee"] {
        assert!(
            !keys.contains(&gone),
            "`{gone}` is a plane's, inside its `pools:` block: {keys:?}"
        );
    }
    assert!(at("store") < at("advanced"));
    assert!(at("identity-providers") < at("providers"));
}

/// SEALING-FIX r20 §9 test 8 (§3.4): `audit.seal_every` is a whole number of milliseconds from 1
/// to 1000, default 1; every other form is refused at parse, explained; `audit:` has no other key.
#[test]
fn audit_seal_every_is_whole_milliseconds_from_1_to_1000() {
    let parse = |tail: &str| {
        crate::config::deploy_from_yaml_str(
            &format!("providers: {{}}\n{tail}"),
            &crate::config::Grammar::empty(),
        )
    };
    assert_eq!(
        parse("").unwrap().audit.seal_every,
        1,
        "absent: one stamp per ms"
    );
    assert_eq!(parse("audit: {}\n").unwrap().audit.seal_every, 1);
    for ok in [1u64, 250, 1000] {
        let cfg = parse(&format!("audit:\n  seal_every: {ok}\n")).unwrap();
        assert_eq!(cfg.audit.seal_every, ok);
    }
    for (bad, shown) in [
        ("0", "0"),
        ("1001", "1001"),
        ("-1", "-1"),
        ("\"1ms\"", "\"1ms\""),
        ("1.5", "1.5"),
    ] {
        let error = parse(&format!("audit:\n  seal_every: {bad}\n"))
            .expect_err("refused")
            .to_string();
        assert!(
            error.contains(&format!(
                "audit.seal_every must be a whole number of milliseconds from 1 to 1000 (got {shown})"
            )),
            "{bad}: {error}"
        );
    }
    let unknown = parse("audit:\n  seal_every: 1\n  sign_every: 2\n")
        .expect_err("an unknown key under audit: is refused")
        .to_string();
    assert!(unknown.contains("sign_every"), "{unknown}");
}

#[test]
fn plugin_trust_has_one_explicit_unverified_optin_and_scoped_keys() {
    let trust: PluginsTrustCfg = busbar_contract::yaml::from_str(
        "allow_untrusted: true\npublishers:\n- name: vendor\n  plugins: [example]\n  keys:\n  - public_key: deadbeef\n    revoked: true\n",
    ).unwrap();
    assert!(trust.allow_untrusted);
    assert_eq!(trust.publishers[0].plugins, ["example"]);
    assert!(trust.publishers[0].keys[0].revoked);
    for old in ["allow_unsigned", "allow_third_party"] {
        assert!(
            busbar_contract::yaml::from_str::<PluginsTrustCfg>(&format!("{old}: true")).is_err()
        );
    }
}

#[test]
fn shutdown_deregister_delay_is_a_bounded_document_duration() {
    let default: ShutdownCfg = busbar_contract::yaml::from_str("{}").unwrap();
    assert_eq!(
        default.delay(),
        std::time::Duration::ZERO,
        "no stated interval"
    );
    assert_eq!(
        busbar_contract::json::to_string(&default).unwrap(),
        "{}",
        "an unstated interval is not written"
    );
    for (written, expected) in [("0s", "0s"), ("5s", "5s"), ("300s", "300s"), ("5m", "300s")] {
        let value: ShutdownCfg =
            busbar_contract::yaml::from_str(&format!("deregister_delay: {written}\n")).unwrap();
        let view = busbar_contract::json::to_value(&value).unwrap();
        assert_eq!(view["deregister_delay"], expected);
    }
    for written in [
        "301s",
        "6m",
        "-1s",
        "0.5s",
        "never",
        "999999999999999999999999s",
        "5",
        "null",
    ] {
        let error = busbar_contract::yaml::from_str::<AdvancedCfg>(&format!(
            "shutdown:\n  deregister_delay: {written}\n"
        ))
        .unwrap_err();
        assert!(error.to_string().contains("deregister_delay"), "{error}");
    }
    assert!(
        busbar_contract::yaml::from_str::<crate::config::patch::AdvancedPatch>(
            "shutdown:\n  deregister_delay: 0s\n"
        )
        .is_err(),
        "the new field is document-editable, not a settings patch"
    );
}

/// node.id (designer 2A-sec 25 Nov 11:18 (a)): the operator names the node under `node:`; the
/// document reader refuses an id outside the grammar, or with a generated prefix, coded
/// BUSBAR-1058, so `--validate`, boot and the admin document edit refuse it alike.
#[test]
fn node_id_is_read_under_node_and_refused_outside_its_grammar() {
    let grammar = crate::config::Grammar::empty();
    let read = |text: &str| crate::config::deploy_from_yaml_str(text, &grammar);
    let deploy = read("providers: {}\nnode:\n  id: edge-1\n").expect("a node.id is admitted");
    assert_eq!(deploy.node.id.as_deref(), Some("edge-1"));
    assert_eq!(
        read("providers: {}\n").unwrap().node.id,
        None,
        "absent: the node's persisted identity"
    );
    assert_eq!(read("providers: {}\nnode: {}\n").unwrap().node.id, None);
    for refused in [
        "Edge-1",
        "-edge",
        "edge-",
        "edge_1",
        "node_edge",
        "nid_edge",
        "\"\"",
    ] {
        let why = match read(&format!("providers: {{}}\nnode:\n  id: {refused}\n")) {
            Ok(deploy) => panic!("node.id {refused} admitted as {:?}", deploy.node.id),
            Err(why) => why.to_string(),
        };
        assert!(why.contains("BUSBAR-1058"), "{refused}: {why}");
    }
    assert!(
        read("providers: {}\nnode:\n  name: edge-1\n").is_err(),
        "`node:` holds `id` alone"
    );
}

/// LIM-RECORDS_LABELS_MAX: `records.labels` keeps up to 8 request headers; a ninth is refused,
/// naming the bound.
#[test]
fn records_labels_max_admits_n_and_refuses_n_plus_one() {
    assert_eq!(crate::config::RECORDS_LABELS_MAX, 8);
    let labels = |n: usize| {
        let names: Vec<String> = (0..n).map(|i| format!("x-label-{i}")).collect();
        parse_records(&format!("records:\n  labels: [{}]\n", names.join(", ")))
    };
    let eight = labels(8).expect("eight labels are kept");
    assert_eq!(eight.records.labels.len(), 8);
    let nine = labels(9).expect_err("a ninth label is refused");
    assert!(
        nine.contains("records.labels names 9 headers; at most 8 are kept"),
        "{nine}"
    );
}

/// LIM-DEFAULT_BREAKER_WINDOW_SECS: a member set's breaker that states no window reads the 30 s
/// sliding window.
#[test]
fn default_breaker_window_secs_fires_at_its_published_value() {
    assert_eq!(crate::config::DEFAULT_BREAKER_WINDOW_SECS, 30);
    let absent: crate::config::BreakerTripConfig =
        busbar_contract::yaml::from_str("{}").expect("an empty trip block parses");
    assert_eq!(absent.window_secs, 30, "absent: the window is 30 seconds");
    assert_eq!(crate::config::BreakerTripConfig::default().window_secs, 30);
    let stated: crate::config::BreakerTripConfig =
        busbar_contract::yaml::from_str("{ window_secs: 31 }").expect("a stated window parses");
    assert_eq!(
        stated.window_secs, 31,
        "a stated window replaces the default"
    );
}

#[test]
fn plugins_trust_fips_strict_defaults_false_and_changes_security_digest() {
    let base: PluginsCfg =
        busbar_contract::yaml::from_str("enabled: true\n").expect("default plugins config parses");
    let explicit_false: PluginsCfg =
        busbar_contract::yaml::from_str("enabled: true\ntrust:\n  fips_strict: false\n")
            .expect("explicit fips_strict: false parses");
    let strict: PluginsCfg =
        busbar_contract::yaml::from_str("enabled: true\ntrust:\n  fips_strict: true\n")
            .expect("explicit fips_strict: true parses");

    let grammar = crate::config::Grammar::empty();
    let cfg = crate::config::deploy_from_yaml_str("providers: {}\n", &grammar).unwrap();
    let (resolved, _) = crate::config::resolve_saying(&cfg, &Default::default());
    let root = resolved.unwrap();

    let d_default = crate::config::security_policy::root_digest(&root, &base);
    let d_false = crate::config::security_policy::root_digest(&root, &explicit_false);
    let d_strict = crate::config::security_policy::root_digest(&root, &strict);
    assert_eq!(
        d_default, d_false,
        "fips_strict must default to false (non-FIPS/unverified plugins allowed with callouts)"
    );
    assert_eq!(
        d_default.changed(&d_strict),
        ["plugins.trust"],
        "toggling fips_strict must change the plugins.trust security digest"
    );
}
