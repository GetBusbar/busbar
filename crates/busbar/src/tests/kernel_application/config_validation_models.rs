// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Original provider/model/pool validation assertions, owned by the actual distribution.
use crate::distribution::config_validation_application::{make_member, make_model, make_pool, Doc};
use busbar_kernel::config::{self, RootCfg};
use busbar_kernel::config_validate::validate;
use std::collections::HashMap;

/// A core-only configuration: core's own sections, no plane block. Models and pools are the llm
/// plane's (its `pools:` block, ROOT-TERM-CUT); a case that needs them reads a [`Doc`].
fn make_root_cfg(providers: HashMap<String, config::ProviderCfg>) -> RootCfg {
    crate::dist_root_install::install();
    config::RootCfg {
        login_limits: Default::default(),
        plane_defs: Default::default(),
        plane_pools: Default::default(),
        plane_sections: Default::default(),
        grammar: busbar_kernel::config::GrammarField::bound(busbar_kernel::config::Grammar::empty()),
        min3: Default::default(),
        listen: busbar_kernel::config::DEFAULT_LISTEN_ADDR.into(),
        listen_explicit: false,

        endpoint_resources: Default::default(),
        oauth_as: None,
        public_url: None,
        log: None,
        tls: None,
        admin_listen: busbar_kernel::config::DEFAULT_ADMIN_LISTEN_ADDR.to_string(),
        admin_tls: None,
        // #359 SEC-L1: both root listeners serve plaintext here, so the fixtures write the explicit acceptance.
        listener_acceptances: busbar_kernel::config::listener_acceptance::ListenerAcceptances {
            listen: Some(fixture_plaintext()),
            admin_listen: Some(fixture_plaintext()),
            inert: Vec::new(),
        },
        // #358: the open posture is written explicitly; omission is refused.
        auth: Some(config::AuthCfg::default_none()),

        providers: providers
            .into_iter()
            .map(|(name, p)| (name, p.into()))
            .collect(),
        upstream_credentials: busbar_kernel::auth::UpstreamCreds::Own,
        hooks: HashMap::new(),
        admin_auth: config::default_admin_auth_names(),
        groups: std::collections::BTreeMap::new(),
        plane_fees: Default::default(),
        store: Some(config::StoreCfg {
            module: {
                let path = crate::root::test_plugins::application_store_library();
                crate::root::test_plugins::native_image(&path).name
            },
            settings: Default::default(),
            insecure_transport: None,
        }),
        secrets: std::collections::BTreeMap::new(),
        global_hooks: Vec::new(),
        blocked_metadata_hosts: Vec::new(),
        allow_metadata_hosts: Vec::new(),
        allow_all_metadata: false,
        guard: Default::default(),
        outbound_tls: Default::default(),
        proxy_resolution: Default::default(),
        limits: config::LimitsResolved::default(),
        export: Default::default(),
        identity_providers: Default::default(),
        operator_overlay_names: Default::default(),
        operator_file_defs: None,
        export_defs: Default::default(),
    }
}

fn make_provider(protocol: &str, base_url: &str, api_key_env: &str) -> config::ProviderCfg {
    let mut error_map = std::collections::HashMap::new();
    error_map.insert("400".to_string(), "client_error".to_string());

    config::ProviderCfg {
        protocol: protocol.into(),
        base_url: base_url.into(),

        api_key: crate::distribution::config_validation_application::source_fill(api_key_env),
        health: None,
        error_map,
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

fn shipped_protocol(nth: usize) -> &'static str {
    crate::dist_root_install::install();
    crate::dist_root_install::provider_dialects()
        .into_iter()
        .nth(nth)
        .unwrap_or_else(|| {
            panic!(
                "the actual distribution ships fewer than {} dialects",
                nth + 1
            )
        })
}

fn proto_a() -> &'static str {
    shipped_protocol(0)
}
fn proto_b() -> &'static str {
    shipped_protocol(1)
}

#[test]
fn test_validate_rejects_bad_protocol() {
    let mut providers = HashMap::new();
    let bad = make_provider("nope", "https://api.example.com", "API_KEY");
    providers.insert("bad".to_string(), bad);

    let ok = make_provider(
        proto_a(),
        "https://api.vendor-a.example.com",
        "VENDOR_A_KEY",
    );
    providers.insert("good".to_string(), ok);

    let cfg = make_root_cfg(providers);
    let errs = validate(&cfg).expect_err("unknown protocol must fail validation");
    assert!(
        errs.iter()
            .any(|e| e.contains("unknown protocol 'nope'") && e.contains("'bad'")),
        "expected an unknown-protocol error naming provider 'bad' and 'nope'; got: {errs:?}"
    );

    let msg = errs
        .iter()
        .find(|e| e.contains("unknown protocol 'nope'"))
        .unwrap_or_else(|| panic!("expected unknown-protocol error; got: {errs:?}"));
    for proto in crate::dist_root_install::provider_dialects() {
        assert!(
            msg.contains(proto),
            "allowed-set list must include '{proto}'; got: {msg}"
        );
    }

    let shipped = proto_a();
    assert!(
        !errs
            .iter()
            .any(|e| e.contains(&format!("unknown protocol '{shipped}'"))),
        "'{shipped}' is a valid protocol and must not error; got: {errs:?}"
    );
}

#[test]
fn test_error_map_invalid_class_message_lists_full_valid_set() {
    let mut providers = HashMap::new();
    let mut p = make_provider(proto_a(), "https://api.example.com", "API_KEY");

    p.error_map.clear();
    p.error_map
        .insert("429".to_string(), "not_a_class".to_string());
    providers.insert("bad".to_string(), p);

    let cfg = make_root_cfg(providers);
    let errs = validate(&cfg).expect_err("invalid StatusClass must fail validation");

    let msg = errs
        .iter()
        .find(|e| e.contains("invalid StatusClass 'not_a_class'"))
        .unwrap_or_else(|| panic!("expected invalid-StatusClass error; got: {errs:?}"));
    assert!(
        msg.contains("context_length"),
        "valid-values list must include 'context_length' (it is accepted by StatusClass::parse); got: {msg}"
    );

    for class in [
        "rate_limit",
        "overloaded",
        "server_error",
        "timeout",
        "network",
        "auth",
        "billing",
        "client_error",
        "context_length",
    ] {
        assert!(
            busbar_contract::upstream::StatusClass::parse(class).is_some(),
            "test invariant: '{class}' should be a real StatusClass"
        );
        assert!(
            msg.contains(class),
            "valid-values list must include '{class}'; got: {msg}"
        );
    }
}

#[test]
fn test_error_map_context_length_is_a_valid_class() {
    let mut providers = HashMap::new();
    let mut p = make_provider(proto_a(), "https://api.example.com", "API_KEY");
    p.error_map.clear();
    p.error_map
        .insert("400".to_string(), "context_length".to_string());
    providers.insert("ctx".to_string(), p);

    let cfg = make_root_cfg(providers);
    let result = validate(&cfg);
    if let Err(errs) = result {
        assert!(
            !errs.iter().any(|e| e.contains("invalid StatusClass")),
            "'context_length' is a valid StatusClass and must not error; got: {errs:?}"
        );
    }
}

// `default_max_tokens: 0` and an empty `upstream_model` (BUSBAR-3102) are the llm plane's refusals of
// its block: plane-llm `pools_block::the_plane_refuses_what_core_refused` ("model 'claude' has
// default_max_tokens: 0", "model 'claude' has an empty upstream_model"); its accepted block holds a
// positive `default_max_tokens` and a written `upstream_model`.

#[test]
fn test_validate_rejects_zero_request_body_read_timeout() {
    let mut providers = HashMap::new();
    providers.insert(
        "myprovider".to_string(),
        make_provider(proto_a(), "https://api.example.com", "API_KEY"),
    );
    let mut cfg = make_root_cfg(providers);
    cfg.limits.request_body_read_timeout_secs = 0;
    let errs = validate(&cfg).expect_err("request_body_read_timeout_secs: 0 must fail validation");
    assert!(
        errs.iter()
            .any(|e| e.contains("request_body_read_timeout_secs")),
        "expected a request_body_read_timeout_secs guard error; got: {errs:?}"
    );

    cfg.limits.request_body_read_timeout_secs = 30;
    let errs2 = validate(&cfg).err().unwrap_or_default();
    assert!(
        !errs2
            .iter()
            .any(|e| e.contains("request_body_read_timeout_secs")),
        "a positive request_body_read_timeout_secs must not error; got: {errs2:?}"
    );
}

/// A pool named like a provider: the provider is core's connection library, so the clash stays core's.
#[test]
fn test_validate_rejects_pool_name_equals_provider_name() {
    let result = Doc::new()
        .provider("myprovider", proto_a(), "https://api.example.com")
        .model("mymodel", make_model("myprovider", 10))
        .pool("myprovider", make_pool(vec![make_member("mymodel")]))
        .refusals();

    assert!(result.is_err());
    let errs = result.unwrap_err();
    assert_eq!(errs.len(), 1);
    assert!(errs[0].contains("myprovider"));
    assert!(errs[0].contains("pool name") && errs[0].contains("conflicts with provider name"));
}

/// The refusal is the llm plane's (plane-llm `pools_block::the_plane_refuses_what_core_refused`,
/// "pool 'smart' references unknown model 'nope'"). GAP (NEEDS 925): no plane-llm case holds that it
/// is the ONE refusal; this case holds it on the path boot and `--validate` take.
#[test]
fn test_validate_rejects_unknown_member_ref() {
    let result = Doc::new()
        .provider("myprovider", proto_a(), "https://api.example.com")
        .pool("mypoool", make_pool(vec![make_member("unknownmodel")]))
        .refusals();

    assert!(result.is_err());
    let errs = result.unwrap_err();
    assert_eq!(errs.len(), 1);
    assert!(errs[0].contains("unknownmodel"));
    assert!(errs[0].contains("references unknown model"));
}

#[test]
fn test_validate_token_url_ssrf_and_scheme() {
    let build = |token_url: &str| -> Vec<String> {
        let mut providers = HashMap::new();
        let mut entra = make_provider(
            proto_b(),
            "https://myres.vendor-a.azure.example.com",
            "API_KEY",
        );
        entra.token_url = Some(token_url.to_string());
        entra.scope = Some("api://x/.default".into());
        entra.auth = Some(config::ProviderAuth::named("oauth-client-credentials"));
        providers.insert("entra".to_string(), entra);
        let cfg = make_root_cfg(providers);
        validate(&cfg).err().unwrap_or_default()
    };

    assert!(
        build("https://login.microsoftonline.com/TENANT/oauth2/v2.0/token").is_empty(),
        "a valid https token_url must pass"
    );

    let up = build("HTTPS://login.microsoftonline.com/t/token");
    assert!(
        !up.iter()
            .any(|e| e.contains("token_url") && e.contains("must use")),
        "uppercase HTTPS token_url must not trip the scheme guard; got: {up:?}"
    );

    for scheme in ["http", "HTTP"] {
        let errs = build(&format!("{scheme}://token.example.com/oauth"));
        assert!(
            errs.iter()
                .any(|e| e.contains("token_url") && e.contains("https")),
            "{scheme}:// public token_url must be rejected; got: {errs:?}"
        );
    }

    // SEC-2 (#297 model A): no private or loopback host is exempt from TLS for a token endpoint.
    for tu in [
        "http://\x310.0.0.5/oauth2/token",
        "http://\x3172.16.4.2/token",
        "http://\x3192.168.1.20:8080/token",
        "http://127.0.0.1:9000/token",
        "http://[::1]:9000/token",
        "http://localhost:9000/token",
        "http://example.com/token",
    ] {
        let errs = build(tu);
        let want = format!(
            "provider 'entra' token_url must use https (got '{tu}'); it carries the client secret, and no private or loopback host is exempt"
        );
        assert!(
            errs.iter().any(|e| *e == want),
            "an http token_url must be refused whatever its host ({tu}); got: {errs:?}"
        );
    }

    for host in ["169.254.169.254", "metadata.google.internal"] {
        let errs = build(&format!("https://{host}/token"));
        assert!(
            errs.iter()
                .any(|e| e.contains("token_url") && e.contains("metadata")),
            "token_url at {host} must be SSRF-blocked; got: {errs:?}"
        );
    }

    let ws = build("   ");
    assert!(
        ws.iter().any(|e| e.contains("token_url")),
        "whitespace-only token_url must be rejected as missing; got: {ws:?}"
    );
}

/// The refusal is the llm plane's (plane-llm `pools_block::the_plane_refuses_what_core_refused`,
/// "conflicting context_max across pools (100 vs 200)"). GAP (NEEDS 925): no plane-llm case holds
/// that an identical or an absent `context_max` does not conflict; this case holds both on the path
/// boot and `--validate` take.
#[test]
fn test_validate_conflicting_context_max_across_pools() {
    let build = |ca: Option<usize>, cb: Option<usize>| -> Vec<String> {
        let mut a = make_member("m");
        if let Some(window) = ca {
            a["context_max"] = serde_json::json!(window);
        }
        let mut b = make_member("m");
        if let Some(window) = cb {
            b["context_max"] = serde_json::json!(window);
        }
        Doc::new()
            .provider("p", proto_b(), "https://api.example.com")
            .model("m", make_model("p", 10))
            .pool("poolA", make_pool(vec![a]))
            .pool("poolB", make_pool(vec![b]))
            .refusals()
            .err()
            .unwrap_or_default()
    };
    assert!(
        build(Some(128000), Some(200000))
            .iter()
            .any(|e| e.contains("conflicting context_max")),
        "differing context_max across pools must be a validate() error"
    );
    assert!(
        !build(Some(128000), Some(128000))
            .iter()
            .any(|e| e.contains("conflicting context_max")),
        "identical context_max must not conflict"
    );
    assert!(
        !build(Some(128000), None)
            .iter()
            .any(|e| e.contains("conflicting context_max")),
        "None must not conflict with an explicit value"
    );
}

/// One refusal is core's (a pool named like a provider), one is the llm plane's (a member naming
/// no model of its block); both are reported, each once.
#[test]
fn test_validate_collects_all_errors() {
    let result = Doc::new()
        .provider("conflict_provider", proto_a(), "https://api.example.com")
        .model("model1", make_model("conflict_provider", 10))
        .pool("conflict_provider", make_pool(vec![make_member("model1")]))
        .pool(
            "otherpool",
            make_pool(vec![make_member("nonexistent_model")]),
        )
        .refusals();

    assert!(result.is_err());
    let errs = result.unwrap_err();

    assert_eq!(errs.len(), 2);

    let err_text = errs.join(" | ");
    assert!(err_text.contains("conflict_provider"));
    assert!(err_text.contains("nonexistent_model"));
}

#[test]
fn test_validate_heterogeneous_pool_is_ok() {
    let result = Doc::new()
        .provider("acme_provider", proto_a(), "https://api.acme.example.com")
        .provider(
            "vendor_a_provider",
            proto_b(),
            "https://api.vendor-a.example.com",
        )
        .model("acme_model", make_model("acme_provider", 10))
        .model("vendor_a_model", make_model("vendor_a_provider", 10))
        .pool(
            "mixedpool",
            make_pool(vec![
                make_member("acme_model"),
                make_member("vendor_a_model"),
            ]),
        )
        .refusals();

    assert!(result.is_ok(), "{result:?}");
}

#[test]
fn test_validate_valid_config_succeeds() {
    let result = Doc::new()
        .provider("myprovider", proto_a(), "https://api.example.com")
        .model("mymodel", make_model("myprovider", 10))
        .pool("mypool", make_pool(vec![make_member("mymodel")]))
        .refusals();

    assert!(result.is_ok(), "{result:?}");
}

/// The provider a model names is core's connection library, so this cross-reference stays core's.
#[test]
fn test_validate_model_without_provider_error() {
    let result = Doc::new()
        .model("orphan_model", make_model("nonexistent_provider", 10))
        .refusals();

    assert!(result.is_err());
    let errs = result.unwrap_err();

    assert_eq!(errs.len(), 1);
    assert!(errs[0].contains("orphan_model"));
    assert!(errs[0].contains("references unknown provider"));
}

/// The explicit plaintext acceptance the root-listener fixtures write (#359 SEC-L1).
fn fixture_plaintext() -> busbar_kernel::config::min3::InsecureTransport {
    use busbar_plugin_abi::host_side::caller::Accept;
    busbar_kernel::config::min3::InsecureTransport {
        accept: Accept(Accept::PLAINTEXT),
        reason: "test fixture listener".into(),
    }
}
