// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

use std::collections::HashMap;

use busbar_kernel_ledger::cost::PLANE_LANE_SEP;

use crate::config;

/// An edit a case applies to a provider config.
type ProviderEdit = fn(&mut config::ProviderCfg);

fn make_root_cfg(providers: HashMap<String, config::ProviderCfg>) -> RootCfg {
    config::RootCfg {
        login_limits: Default::default(),
        plane_defs: Default::default(),
        plane_sections: Default::default(),
        grammar: crate::config::GrammarField::bound(crate::config::Grammar::empty()),
        min3: Default::default(),
        plugin_breakers: Default::default(),
        listen: crate::config::DEFAULT_LISTEN_ADDR.into(),
        listen_explicit: false,

        endpoint_resources: Default::default(),
        issuer: None,
        public_url: None,
        log: None,
        tls: None,
        admin_listen: crate::config::DEFAULT_ADMIN_LISTEN_ADDR.to_string(),
        admin_tls: None,
        // #359 SEC-L1: both root listeners serve plaintext here, so the fixtures write the explicit acceptance.
        listener_acceptances: crate::config::listener_acceptance::ListenerAcceptances {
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
        hooks: HashMap::new(),
        // No operator row is bound in these tests, so the default chain would be refused
        // (OPERATOR-FROM-ADMITTED-AUTH R19); with no `auth:` block no rule judges the empty chain.
        admin_auth: Vec::new(),
        groups: std::collections::BTreeMap::new(),
        rate_card: None,
        plane_fees: Default::default(),
        plane_expected_units: Default::default(),
        store: Some(config::StoreCfg {
            module: "inert-store-metadata".into(),
            settings: Default::default(),
            insecure_transport: None,
            private_reach: None,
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

        api_key: crate::config::secret::descriptor_reference(api_key_env),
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

fn proto_a() -> &'static str {
    "host-input-a"
}
fn proto_b() -> &'static str {
    "host-input-b"
}

#[test]
fn declared_provider_destinations_are_located_without_a_protocol_allowlist() {
    let provider = make_provider(proto_a(), "foreign-secure://api.example:7443", "KEY");
    let mut cfg = make_root_cfg(HashMap::from([("foreign".into(), provider)]));
    let locate = |target: &str| {
        if target.starts_with("foreign-secure://") {
            Ok(ProviderDestination {
                authority: "api.example:7443".into(),
                secure: true,
                name: Some("api.example".into()),
            })
        } else {
            Err("no admitted transport claims the target".into())
        }
    };
    assert!(validate_provider_destinations(&cfg, &[], &locate).is_ok());
    cfg.providers.get_mut("foreign").unwrap().base_url = "missing://api.example:7443".into();
    let errors = validate_provider_destinations(&cfg, &[], &locate).unwrap_err();
    assert!(errors
        .iter()
        .any(|e| e.contains("provider 'foreign'") && e.contains("claim 'missing'")));
}

#[test]
fn provider_destination_intent_does_not_bypass_independent_host_policy() {
    let provider = make_provider(proto_a(), "foreign://public.example:7443", "KEY");
    let mut cfg = make_root_cfg(HashMap::from([("foreign".into(), provider)]));
    let destination = |authority: &str, secure| ProviderDestination {
        authority: authority.into(),
        secure,
        name: None,
    };
    assert!(
        validate_provider_destinations(&cfg, &[], &|_| Ok(destination(
            "public.example:7443",
            false
        )))
        .unwrap_err()
        .iter()
        .any(|e| e.contains("secure connection"))
    );
    assert!(
        validate_provider_destinations(&cfg, &[], &|_| Ok(destination("127.0.0.1:7443", false)))
            .is_ok()
    );
    assert!(
        validate_provider_destinations(&cfg, &[], &|_| Ok(destination("0xa9fea9fe:7443", true)))
            .unwrap_err()
            .iter()
            .any(|e| e.contains("metadata"))
    );
    cfg.providers
        .get_mut("foreign")
        .unwrap()
        .allow_metadata_hosts
        .push("169.254.169.254".into());
    // 1.6.0 retired the provider carve-out (BUSBAR-3136): the destination stays refused.
    assert!(
        validate_provider_destinations(&cfg, &[], &|_| Ok(destination("0xa9fea9fe:7443", true)))
            .unwrap_err()
            .iter()
            .any(|e| e.contains("metadata")),
        "a provider's allow_metadata_hosts no longer admits a metadata destination"
    );
}

#[test]
fn deferred_targets_never_call_the_locator_and_userinfo_is_refused_first() {
    let provider = make_provider(proto_a(), "${TARGET}", "KEY");
    let mut cfg = make_root_cfg(HashMap::from([("foreign".into(), provider)]));
    let never = |_: &str| -> Result<ProviderDestination, String> {
        panic!("no lookup for deferred or invalid credentials")
    };
    assert!(validate_provider_destinations(&cfg, &["TARGET".into()], &never).is_ok());
    cfg.providers.get_mut("foreign").unwrap().base_url = "foreign://secret@host:443".into();
    let errors = validate_provider_destinations(&cfg, &[], &never).unwrap_err();
    assert!(errors[0].contains("userinfo"));
    assert!(!errors[0].contains("secret"));
}

#[test]
fn test_the_boot_count_shows_eleven_and_the_printed_list_every_enforced_entry() {
    let counted = crate::config_validate::metadata_denylist_entries();
    assert_eq!(counted.len(), 11, "1.5.5's displayed count: {counted:?}");
    let printed = crate::config_validate::metadata_enforced_entries();
    assert_eq!(printed.len(), 13, "every enforced entry: {printed:?}");
    for entry in &counted {
        assert!(printed.contains(entry), "{entry} is printed: {printed:?}");
    }
    for entry in ["fd00:ec2::23", "fe80::/10"] {
        assert!(
            printed.iter().any(|e| e == entry),
            "{entry} is printed: {printed:?}"
        );
    }
    let task: std::net::IpAddr = "fd00:ec2::23".parse().expect("an address");
    assert!(
        busbar_contract::net::ip_is_cloud_metadata(&task),
        "the EC2 task-metadata endpoint is enforced"
    );
    let imds: std::net::IpAddr = "fd00:ec2::254".parse().expect("an address");
    assert!(busbar_contract::net::ip_is_cloud_metadata(&imds));
    assert!(
        busbar_contract::net::host_is_link_local_v6("fe80::1"),
        "IPv6 link-local is refused as metadata is"
    );
}

#[test]
fn test_validate_rejects_oversized_inbound_and_webhook_concurrency_limits() {
    let mut cfg = make_root_cfg(HashMap::new());
    cfg.limits.max_inbound_concurrent = tokio::sync::Semaphore::MAX_PERMITS + 1;

    let errs = validate(&cfg).expect_err("the oversized limit must fail validation");
    assert!(
        errs.iter().any(|e| e.contains("max_inbound_concurrent")),
        "expected an oversized max_inbound_concurrent error; got: {errs:?}"
    );

    cfg.limits.max_inbound_concurrent = 0;
    assert!(
        validate(&cfg).is_ok(),
        "0 (disabled) and the exact boundary value must not error"
    );
}

#[test]
fn test_minimal_model_config_without_max_concurrent_deserializes() {
    let deploy: busbar_contract::yaml::Value =
        busbar_contract::yaml::from_str("models:\n  m:\n    provider: myprovider\n").unwrap();
    let m = config::member_sets::read_members(&deploy, &crate::tests::LLM_SETS, &|_: &str| false)
        .map(|mut members| members.remove("m").expect("the member is read"))
        .expect("a model config with only `provider` must load (max_concurrent is optional)");
    assert_eq!(m.provider, "myprovider");
    assert_eq!(
        m.max_concurrent, None,
        "an omitted max_concurrent must be None (unbounded)"
    );
    assert_eq!(
        m.max_requests, -1,
        "an omitted max_requests must default to -1 (unlimited)"
    );
}

#[test]
fn test_legacy_auth_keys_are_rejected_at_parse() {
    let yaml = r#"
listen: "0.0.0.0:8080"
auth:
  mode: token
  token: "stale-legacy-secret"
  client_tokens: ["real-secret"]
providers:
  acme:
    api_key: { module: fixture-source, settings: { slot: ACME_KEY } }
"#;
    let err = busbar_contract::yaml::from_str::<crate::config::DeployCfg>(yaml)
        .expect_err("a config setting the removed auth keys must fail to parse");
    let msg = err.to_string();
    assert!(
        msg.contains("unknown field"),
        "expected serde's unknown-field error at parse; got: {msg}"
    );

    assert!(
        !msg.contains("stale-legacy-secret"),
        "the parse error must not leak the configured token value; got: {msg}"
    );

    let yaml2 = r#"
listen: "0.0.0.0:8080"
providers:
  acme:
    api_key_env: ACME_KEY
"#;
    let err2 = busbar_contract::yaml::from_str::<crate::config::DeployCfg>(yaml2)
        .expect_err("the removed api_key_env key must fail to parse");
    assert!(
        err2.to_string().contains("missing field `api_key`"),
        "expected the entry with no credential refused; got: {err2}"
    );
}

#[test]
fn test_ssrf_blocks_metadata_denylist_by_default() {
    for blocked in [
        "https://169.254.169.254/latest/meta-data/",
        "https://169.254.169.254/",
        "http://169.254.169.254/",
        "https://169.254.170.2/v2/credentials",
        "https://169.254.0.23/",
        "https://\x3100.100.100.200/latest/meta-data/",
        "http://\x3100.100.100.200/",
        "https://168.63.129.16/",
        "https://[fd00:ec2::254]/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://METADATA.INTERNAL/",
        "https://metadata.tencentyun.com/",
        "https://metadata.platformequinix.com/",
        "https://instance-data/latest/meta-data/",
        "https://instance-data.ec2.internal/",
        "https://metadata.google.internal./",
        "https://[::ffff:169.254.169.254]/",
        "https://[::169.254.169.254]/",
        "https://[::ffff:169.254.170.2]/",
        "https://[::ffff:\x3100.100.100.200]/",
        "https://[::ffff:168.63.129.16]/",
        "https://2852039166/",
        "https://0xa9fea9fe/",
        "https://169.254.169.254./",
        "https://169%2E254%2E169%2E254/",
        "https://169.254.169.254:8443/",
        "https://user:pass@169.254.169.254/latest",
        "https://169.254.43518/",
        "https://169.16689662/",
    ] {
        let got = ssrf_blocked_host(blocked, &[], false, &[]);
        let host = got.as_deref().unwrap_or_else(|| {
            panic!("expected '{blocked}' to be flagged as a metadata SSRF target")
        });
        assert!(
            !host.is_empty(),
            "blocked '{blocked}' returned an EMPTY host string"
        );
    }
}

#[test]
fn test_ssrf_blocked_returns_exact_host_string() {
    assert_eq!(
        ssrf_blocked_host("https://169.254.169.254/latest", &[], false, &[]).as_deref(),
        Some("169.254.169.254")
    );
    assert_eq!(
        ssrf_blocked_host("https://user:pass@169.254.169.254:8443/x", &[], false, &[]).as_deref(),
        Some("169.254.169.254"),
        "userinfo and port must be stripped from the returned host"
    );
    assert_eq!(
        ssrf_blocked_host("https://metadata.google.internal/", &[], false, &[]).as_deref(),
        Some("metadata.google.internal")
    );
    assert_eq!(
        ssrf_blocked_host("https://\x3100.100.100.200/", &[], false, &[]).as_deref(),
        Some("\x3100.100.100.200")
    );
}

#[test]
fn test_expand_alternate_ipv4_imds_obfuscations() {
    let imds: std::net::Ipv4Addr = "169.254.169.254".parse().unwrap();
    assert_eq!(
        expand_alternate_ipv4("2852039166"),
        Some(imds),
        "1-part decimal"
    );
    assert_eq!(
        expand_alternate_ipv4("169.16689662"),
        Some(imds),
        "2-part inet_aton"
    );
    assert_eq!(
        expand_alternate_ipv4("169.254.43518"),
        Some(imds),
        "3-part inet_aton"
    );

    assert_eq!(
        expand_alternate_ipv4("169.254.169.254"),
        None,
        "an already-canonical dotted quad must return None from the expander"
    );
    assert_eq!(expand_alternate_ipv4("8.8.8.8"), None);

    for base in [
        "https://2852039166/",
        "https://169.16689662/",
        "https://169.254.43518/",
    ] {
        assert!(
            ssrf_blocked_host(base, &[], false, &[]).is_some(),
            "obfuscated IMDS form '{base}' must be blocked"
        );
    }
}

#[test]
fn test_expand_alternate_ipv4_imds_hex_octal_forms() {
    let imds: std::net::Ipv4Addr = "169.254.169.254".parse().unwrap();

    assert_eq!(
        expand_alternate_ipv4("0xA9FEA9FE"),
        Some(imds),
        "single-integer hex form of IMDS"
    );
    assert_eq!(
        expand_alternate_ipv4("0xA9.0xFE.0xA9.0xFE"),
        Some(imds),
        "dotted per-octet hex form of IMDS"
    );

    assert_eq!(
        expand_alternate_ipv4("025177524776"),
        Some(imds),
        "single-integer octal form of IMDS"
    );
    assert_eq!(
        expand_alternate_ipv4("0251.0376.0251.0376"),
        Some(imds),
        "dotted per-octet octal form of IMDS"
    );

    for base in [
        "https://0xA9FEA9FE/",
        "https://0xA9.0xFE.0xA9.0xFE/",
        "https://025177524776/",
        "https://0251.0376.0251.0376/",
    ] {
        assert!(
            ssrf_blocked_host(base, &[], false, &[]).is_some(),
            "hex/octal-obfuscated IMDS form '{base}' must be blocked"
        );
    }
}

#[test]
fn test_metadata_list_entries_are_mapped() {
    let full_width_ip = "\u{ff11}\u{ff10}.\u{ff19}\u{ff19}.\u{ff19}\u{ff19}.\u{ff19}\u{ff19}";
    let full_width_name = "\u{ff4d}\u{ff45}\u{ff54}\u{ff41}.example";
    for (entry, target) in [
        (full_width_ip, "https://\x310.99.99.99/v1"),
        (full_width_ip, "https://[::ffff:\x310.99.99.99]/v1"),
        (full_width_name, "https://meta.example/v1"),
        (full_width_name, "meta.example:443"),
    ] {
        assert!(
            ssrf_blocked_host(target, &[], false, &[entry.to_string()]).is_some(),
            "the entry `{entry}` must block `{target}`"
        );
        assert!(
            ssrf_blocked_host(target, &[entry.to_string()], false, &[entry.to_string()]).is_none(),
            "the allow entry `{entry}` must lift `{target}`"
        );
    }
}

#[test]
fn test_ssrf_allows_private_and_loopback_by_default() {
    for allowed in [
        "https://127.0.0.1/",
        "https://\x310.0.0.1/v1",
        "https://\x3172.16.0.1/",
        "https://\x3192.168.1.1:8443/",
        "https://[::1]/",
        "https://[::1]:443/",
        "https://[fe80::1]/",
        "https://[fc00::1]/",
        "https://0.0.0.0/",
        "https://user:pass@\x310.0.0.5/path",
        "https://\x3100.64.0.1/",
        "https://\x3100.127.255.255/",
        "https://[::ffff:\x310.0.0.1]/",
        "https://[::ffff:\x3100.64.0.1]/",
        "https://[::127.0.0.1]/",
        "https://2130706433/",
        "https://127.1/",
        "https://localhost/",
        "https://api.localhost:11434/v1",
        "https://service.internal.localhost/",
        "https://API.LOCALHOST/",
    ] {
        assert!(
            ssrf_blocked_host(allowed, &[], false, &[]).is_none(),
            "expected '{allowed}' to be ALLOWED (private/loopback is a local-model target, not metadata)"
        );
    }
}

#[test]
fn test_ssrf_cgnat_allowed_but_alibaba_literal_blocked() {
    assert!(ssrf_blocked_host("https://\x3100.64.0.0/", &[], false, &[]).is_none());
    assert!(ssrf_blocked_host("https://\x3100.127.255.255/", &[], false, &[]).is_none());
    assert!(ssrf_blocked_host("https://100.63.255.255/", &[], false, &[]).is_none());
    assert!(ssrf_blocked_host("https://100.128.0.1/", &[], false, &[]).is_none());

    assert!(
        ssrf_blocked_host("https://\x3100.100.100.200/", &[], false, &[]).is_some(),
        "the cloud-metadata literal \x3100.100.100.200 must stay blocked even though CGNAT is allowed"
    );
}

#[test]
fn test_ssrf_blocked_host_allows_public_targets() {
    for ok in [
        "https://api.acme.example.com/v1/messages",
        "https://api.vendor-a.example.com",
        "https://example.com:8443/v1",
        "https://8.8.8.8/",
        "https://[2606:4700:4700::1111]/",
        "https://mylocalhost.com/",
        "https://notlocalhost.example.com/",
        "https://localhost.example.com/",
    ] {
        assert!(
            ssrf_blocked_host(ok, &[], false, &[]).is_none(),
            "expected '{ok}' to be allowed (not an SSRF target)"
        );
    }
}

#[test]
fn test_on_exhausted_is_structured_and_rejects_malformed_at_parse() {
    assert!(
        busbar_contract::yaml::from_str::<config::OnExhaustedCfg>("bogus").is_err(),
        "an unknown on_exhausted keyword must fail to parse"
    );
    assert!(
        busbar_contract::yaml::from_str::<config::OnExhaustedCfg>("\"fallback_pool:backup\"")
            .is_err(),
        "the retired string form 'fallback_pool:name' must fail to parse (structured form only)"
    );
    assert!(matches!(
        busbar_contract::yaml::from_str::<config::OnExhaustedCfg>("reject").unwrap(),
        config::OnExhaustedCfg::Reject
    ));
    assert!(matches!(
        busbar_contract::yaml::from_str::<config::OnExhaustedCfg>("least_bad").unwrap(),
        config::OnExhaustedCfg::LeastBad
    ));
    match busbar_contract::yaml::from_str::<config::OnExhaustedCfg>("{ fallback_set: backup }")
        .unwrap()
    {
        config::OnExhaustedCfg::FallbackMemberSet(name) => assert_eq!(name, "backup"),
        other => panic!("expected FallbackPool, got {other:?}"),
    }
}

#[test]
fn test_queue_config_parses_and_both_keys_conflict() {
    match busbar_contract::yaml::from_str::<config::OnExhaustedCfg>("{ queue: { max_ms: 250 } }")
        .unwrap()
    {
        config::OnExhaustedCfg::Queue { max_ms } => assert_eq!(max_ms, 250),
        other => panic!("expected Queue, got {other:?}"),
    }
    let both = busbar_contract::yaml::from_str::<config::OnExhaustedCfg>(
        "{ fallback_set: cold, queue: { max_ms: 250 } }",
    );
    let err = format!("{}", both.expect_err("both keys must be a conflict error"));
    assert!(
        err.contains("exactly one of"),
        "both-keys error must say exactly one of fallback_set | queue; got: {err}"
    );
}

#[test]
fn test_affinity_mode_is_a_closed_enum() {
    assert_eq!(
        busbar_contract::yaml::from_str::<config::AffinityMode>("session").unwrap(),
        config::AffinityMode::Session
    );
    assert!(
        busbar_contract::yaml::from_str::<config::AffinityMode>("sticky").is_err(),
        "'sticky' is not a supported affinity mode and must fail to deserialize"
    );
}

#[test]
fn test_allow_override_matches_obfuscated_spellings() {
    let allow = vec!["169.254.169.254".to_string()];
    for base in [
        "https://169.254.169.254/",
        "http://2852039166/",
        "http://[::ffff:169.254.169.254]/",
        "https://169.254.169.254./",
    ] {
        assert!(
            ssrf_blocked_host(base, &allow, false, &[]).is_none(),
            "an allow entry must unblock the obfuscated spelling '{base}'"
        );
    }

    assert!(
        ssrf_blocked_host("https://168.63.129.16/", &allow, false, &[]).is_some(),
        "a non-allowed metadata IP must stay blocked"
    );
}

#[test]
fn test_removed_member_keys_rejected_at_parse() {
    let legacy_cost =
        "members:\n  - model: m\n    cost_per_mtok: { units: { widgets: 1, gadgets: 2 } }\n";
    let err = crate::tests::read_pool(legacy_cost)
        .expect_err("the removed cost_per_mtok member key must fail to parse");
    assert!(
        err.to_string().contains("unknown field"),
        "expected an unknown-field error for cost_per_mtok; got: {err}"
    );

    // A member mapping that writes neither `name` nor the plane's member word names no entry and is
    // refused before any of its keys is read (BUSBAR-3105, `member_sets::names_entry`).
    let legacy_target = "members:\n  - target: m\n";
    let err = crate::tests::read_pool(legacy_target)
        .expect_err("the retired target: member key must fail to parse");
    assert!(
        err.to_string()
            .contains("a model names no entry: write `name` or `model`"),
        "expected the names-no-entry refusal for target; got: {err}"
    );

    let ok = crate::tests::read_pool("members:\n  - model: m\n").unwrap();
    assert_eq!(ok.members[0].name, "m");
}

#[test]
fn test_validate_limits_boundary_fields_reject_zero_accept_one() {
    macro_rules! check_floor_one {
        ($field:ident, $needle:expr) => {{
            let mut bad = config::LimitsResolved::default();
            bad.$field = 0;
            let mut errs = Vec::new();
            validate_limits(&bad, &mut errs);
            assert!(
                errs.iter().any(|e| e.contains($needle)),
                "{}=0 must be rejected; got {errs:?}",
                stringify!($field)
            );

            let mut good = config::LimitsResolved::default();
            good.$field = 1;
            let mut errs = Vec::new();
            validate_limits(&good, &mut errs);
            assert!(
                !errs.iter().any(|e| e.contains($needle)),
                "{}=1 (the floor itself) must be ACCEPTED; got {errs:?}",
                stringify!($field)
            );
        }};
    }

    check_floor_one!(tls_handshake_timeout_secs, "tls_handshake_timeout_secs");
    check_floor_one!(
        request_body_read_timeout_secs,
        "request_body_read_timeout_secs"
    );

    check_floor_one!(max_honored_retry_after_secs, "max_honored_retry_after_secs");
    check_floor_one!(hard_down_cooldown_secs, "hard_down_cooldown_secs");
    check_floor_one!(
        upstream_error_body_max_bytes,
        "upstream_error_body_max_bytes"
    );
    check_floor_one!(default_probe_interval_secs, "default_probe_interval_secs");
    check_floor_one!(default_probe_timeout_secs, "default_probe_timeout_secs");

    check_floor_one!(
        upstream_request_timeout_secs,
        "upstream_request_timeout_secs must be >= 1"
    );
    check_floor_one!(
        default_policy_timeout_ms,
        "default_policy_timeout_ms must be >= 1"
    );
}

#[test]
fn test_validate_limits_request_body_max_bytes_floor_and_ceiling_are_exact() {
    use crate::config::{REQUEST_BODY_MAX_BYTES_CEIL, REQUEST_BODY_MAX_BYTES_FLOOR};

    let at_floor = config::LimitsResolved {
        request_body_max_bytes: REQUEST_BODY_MAX_BYTES_FLOOR,
        ..config::LimitsResolved::default()
    };
    let mut errs = Vec::new();
    validate_limits(&at_floor, &mut errs);
    assert!(
        !errs.iter().any(|e| e.contains("below the")),
        "exactly the floor must be accepted; got {errs:?}"
    );

    let below_floor = config::LimitsResolved {
        request_body_max_bytes: REQUEST_BODY_MAX_BYTES_FLOOR - 1,
        ..config::LimitsResolved::default()
    };
    let mut errs = Vec::new();
    validate_limits(&below_floor, &mut errs);
    assert!(
        errs.iter().any(|e| e.contains("below the")),
        "one byte below the floor must be rejected; got {errs:?}"
    );

    let at_ceil = config::LimitsResolved {
        request_body_max_bytes: REQUEST_BODY_MAX_BYTES_CEIL,
        ..config::LimitsResolved::default()
    };
    let mut errs = Vec::new();
    validate_limits(&at_ceil, &mut errs);
    assert!(
        !errs.iter().any(|e| e.contains("exceeds the")),
        "exactly the ceiling must be accepted; got {errs:?}"
    );

    let over_ceil = config::LimitsResolved {
        request_body_max_bytes: REQUEST_BODY_MAX_BYTES_CEIL + 1,
        ..config::LimitsResolved::default()
    };
    let mut errs = Vec::new();
    validate_limits(&over_ceil, &mut errs);
    assert!(
        errs.iter().any(|e| e.contains("exceeds the")),
        "one byte over the ceiling must be rejected; got {errs:?}"
    );
}

#[test]
fn test_validate_limits_max_inbound_concurrent_ceiling_is_exact() {
    let at_cap = config::LimitsResolved {
        max_inbound_concurrent: MAX_SEMAPHORE_PERMITS,
        ..config::LimitsResolved::default()
    };
    let mut errs = Vec::new();
    validate_limits(&at_cap, &mut errs);
    assert!(
        !errs
            .iter()
            .any(|e| e.contains("max_inbound_concurrent must be <=")),
        "exactly MAX_SEMAPHORE_PERMITS must be accepted; got {errs:?}"
    );

    let over_cap = config::LimitsResolved {
        max_inbound_concurrent: MAX_SEMAPHORE_PERMITS + 1,
        ..config::LimitsResolved::default()
    };
    let mut errs = Vec::new();
    validate_limits(&over_cap, &mut errs);
    assert!(
        errs.iter()
            .any(|e| e.contains("max_inbound_concurrent must be <=")),
        "MAX_SEMAPHORE_PERMITS + 1 must be rejected; got {errs:?}"
    );
}

fn parse_auth(yaml: &str) -> config::AuthCfg {
    #[derive(serde::Deserialize)]
    struct Doc {
        #[serde(default)]
        auth: config::AuthDeployCfg,
        #[serde(default, rename = "identity-providers")]
        identity_providers: config::IdentityProviders,
    }
    let doc: Doc = busbar_contract::yaml::from_str(yaml).expect("auth yaml parses");
    let mut errors = Vec::new();
    let out = config::resolve_auth(&doc.auth, &doc.identity_providers, &mut errors);
    assert!(
        errors.is_empty(),
        "auth yaml must resolve cleanly: {errors:?}"
    );
    out
}

/// The resolution errors of an `auth:` + `identity-providers:` document (the load's own step).
fn resolve_auth_errors(yaml: &str) -> Vec<String> {
    #[derive(serde::Deserialize)]
    struct Doc {
        #[serde(default)]
        auth: config::AuthDeployCfg,
        #[serde(default, rename = "identity-providers")]
        identity_providers: config::IdentityProviders,
    }
    let doc: Doc = busbar_contract::yaml::from_str(yaml).expect("auth yaml parses");
    let mut errors = Vec::new();
    config::resolve_auth(&doc.auth, &doc.identity_providers, &mut errors);
    errors
}

const ANONYMOUS_CONFIG: &str = "auth:\n  chain: [anonymous]\n  role_bindings:\n    anonymous:\n      \"*\": { allowed_pools: [conformance] }\n";

/// INB-009: the operator names the built-in member `anonymous` in `auth.chain` and grants it under
/// `role_bindings.anonymous`; that configuration loads, and the member resolves with no definition.
#[test]
fn anonymous_in_auth_chain_with_its_binding_loads() {
    // `allowed_pools` is the grant of the plane whose root term is `pools` (kind `pool`).
    crate::test_hooks::member_sets::declare_grant("pools", &["pool"]);
    let auth = parse_auth(ANONYMOUS_CONFIG);
    assert_eq!(auth.chain.len(), 1);
    assert_eq!(auth.chain[0].name, crate::auth::native_chain::ANONYMOUS);
    assert_eq!(auth.chain[0].module, crate::auth::native_chain::ANONYMOUS);
    assert!(auth.chain[0].settings.is_empty());
    assert!(auth.chain[0].max_admin_scope.is_none());
    // No admin chain member is anonymous.
    assert!(auth
        .admin_auth
        .iter()
        .all(|e| e.module != crate::auth::native_chain::ANONYMOUS));
    let mut cfg = make_root_cfg(HashMap::new());
    cfg.auth = Some(auth);
    let res = validate(&cfg);
    assert!(
        res.is_ok(),
        "the anonymous configuration must load: {res:?}"
    );
    // The member opens no plugin: preflight never looks for a `kind: auth` plugin named anonymous.
    assert!(!crate::preflight::is_real_auth_plugin_ref(
        crate::auth::native_chain::ANONYMOUS,
        |_| false
    ));
}

/// INB-009: anonymous reaches ONLY what its binding names. The binding above grants the pool
/// `conformance` and nothing else: no other pool, no plane scope of any other kind, no admin.
#[test]
fn an_anonymous_binding_reaches_only_what_it_names() {
    // `allowed_pools` is the grant of the plane whose root term is `pools` (kind `pool`).
    crate::test_hooks::member_sets::declare_grant("pools", &["pool"]);
    let auth = parse_auth(ANONYMOUS_CONFIG);
    let binding = &auth.role_bindings[crate::auth::native_chain::ANONYMOUS]
        [crate::config::auth::UNGOVERNED_ROLE];
    let scopes = binding.scope_grant().expect("an explicit grant, never all");
    assert_eq!(
        scopes,
        vec![busbar_contract::records::ScopeRef::of(
            "pool",
            "conformance".to_string()
        )]
    );
    assert!(binding.admin_scope.is_none() && binding.verbs.is_none());
}

/// INB-009: no default grant and no admin surface for anonymous. A binding that names no scope
/// (which would grant every pool and every plane) is refused, and so is any admin grant.
#[test]
fn an_anonymous_binding_with_no_scope_or_an_admin_grant_is_refused() {
    // `allowed_pools` is the grant of the plane whose root term is `pools` (kind `pool`).
    crate::test_hooks::member_sets::declare_grant("pools", &["pool"]);
    for (binding, needle) in [
        ("{}", "names no scope"),
        ("{ group: g }", "names no scope"),
        (
            "{ allowed_pools: [conformance], admin_scope: read-only }",
            "admin",
        ),
        ("{ allowed_pools: [conformance], verbs: \"*\" }", "admin"),
        (
            "{ allowed_pools: [conformance], verbs: [get_keys] }",
            "admin",
        ),
    ] {
        let yaml = format!(
            "auth:\n  chain: [anonymous]\n  role_bindings:\n    anonymous:\n      \"*\": {binding}\n"
        );
        let mut cfg = make_root_cfg(HashMap::new());
        cfg.auth = Some(parse_auth(&yaml));
        let errs = validate(&cfg).expect_err(&format!("{binding} must be refused"));
        assert!(
            errs.iter().any(|e| e.contains("role_bindings.anonymous")
                && e.contains(needle)
                && e.contains("BUSBAR-")),
            "{binding}: {errs:?}"
        );
    }
}

/// INB-009: `anonymous` is accepted only in `auth.chain`, where the operator writes it. It is never
/// an admin chain member, and no identity provider may be named (or be a module called) anonymous,
/// or its principals would earn the open relay's binding.
#[test]
fn anonymous_is_no_admin_member_and_no_identity_provider() {
    for yaml in [
        "auth:\n  admin_auth: [anonymous]\n",
        "identity-providers:\n  anonymous:\n    module: example-plugin\n",
        "identity-providers:\n  anonymous:\n    module: example-plugin\nauth:\n  chain: [anonymous]\n",
        "identity-providers:\n  open:\n    module: anonymous\nauth:\n  chain: [open]\n",
    ] {
        let errors = resolve_auth_errors(yaml);
        assert!(
            errors
                .iter()
                .any(|e| e.contains("anonymous") && e.contains("BUSBAR-3115")),
            "{yaml}: {errors:?}"
        );
    }
    // Writing it in the data chain is the one way in.
    assert!(resolve_auth_errors("auth:\n  chain: [anonymous]\n").is_empty());
}

/// OAUTH-CORE section 3 (OAC-3), under DESIGN-REFINE R22: the scopes of a credential core's issuer
/// issued are the roles it asserts under the reserved provider name `issuer`, bound like any
/// provider's under `auth.role_bindings.issuer.<scope>`. Only the built-in member `keys` admits
/// such a credential, so the binding loads where `auth.chain` names `keys` and is refused where it
/// does not (it would grant nothing). No identity provider may be named, or be a module called,
/// `issuer`: its principals would earn the issued scopes' bindings.
#[test]
fn issued_is_a_reserved_provider_name() {
    // `allowed_pools` is the grant of the plane whose root term is `pools` (kind `pool`).
    crate::test_hooks::member_sets::declare_grant("pools", &["pool"]);
    const RESERVED: &str = "issuer";
    for yaml in [
        "identity-providers:\n  issuer:\n    module: example-plugin\n",
        "identity-providers:\n  issuer:\n    module: example-plugin\nauth:\n  chain: [issuer]\n",
        "identity-providers:\n  sso:\n    module: issuer\nauth:\n  chain: [sso]\n",
    ] {
        let errors = resolve_auth_errors(yaml);
        assert!(
            errors
                .iter()
                .any(|e| e.contains("identity-providers.") && e.contains(RESERVED)),
            "{yaml}: {errors:?}"
        );
    }
    let bound = |chain: &str| {
        let yaml = format!(
            "auth:\n  chain: {chain}\n  role_bindings:\n    issuer:\n      read: {{ allowed_pools: [chat] }}\n"
        );
        let mut cfg = make_root_cfg(HashMap::new());
        cfg.auth = Some(parse_auth(&yaml));
        validate(&cfg)
            .err()
            .unwrap_or_default()
            .into_iter()
            .filter(|e| e.contains("role_bindings"))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        bound("[keys]"),
        Vec::<String>::new(),
        "role_bindings.issuer binds the issued scopes where `keys` admits them"
    );
    let refused = bound("[anonymous]");
    assert!(
        refused
            .iter()
            .any(|e| e.contains("role_bindings.issuer") && e.contains("keys")),
        "a chain without `keys` admits no issued credential, so the binding is refused: {refused:?}"
    );
}

/// ANON-E2E (NEEDS row 17): a role binding is judged before any plane mounts, so the kinds a loaded
/// plane image's describe states (each route's walk kind and the kinds of a route that selects,
/// built into the route's record as mount builds it) are declared from the describe first. A kind
/// no described route states stays refused, and a describe with a route that states no admission
/// declares nothing.
#[test]
fn an_anonymous_binding_grants_only_the_kinds_a_loaded_plane_image_states() {
    use crate::auth::route_record::wire::{
        AdmissionItem, CALLERS_DISTINCT, MONEY_UNIT, SCOPE_SELECTED, SCOPE_WALK,
    };
    use crate::plane_driver::port_routes::declare_described_kinds;
    use busbar_ports::plane::route_who::PRINCIPAL as AUTH_PRINCIPAL;
    use busbar_ports::plane::RouteInfo;

    let judged = |binding: &str| {
        let yaml = format!(
            "auth:\n  chain: [anonymous]\n  role_bindings:\n    anonymous:\n      \"*\": {binding}\n"
        );
        let mut cfg = make_root_cfg(HashMap::new());
        cfg.auth = Some(parse_auth(&yaml));
        validate(&cfg)
    };
    let refuses = |binding: &str, field: &str| {
        let errs = judged(binding).expect_err(&format!("{binding} must be refused"));
        assert!(
            errs.iter().any(
                |e| e.contains(&format!("role_bindings.anonymous.*.{field}"))
                    && e.contains("BUSBAR-3114")
            ),
            "{binding}: {errs:?}"
        );
    };
    let route = |id: u32, kinds: &[&str]| RouteInfo {
        route: id,
        methods: 1,
        flags: 0,
        auth: AUTH_PRINCIPAL,
        pattern: "/anon-e2e".into(),
        cred_header: None,
        resource_kinds: kinds.iter().map(|kind| Box::<str>::from(*kind)).collect(),
    };
    let walks_and_selects = AdmissionItem {
        route: 1,
        scope: SCOPE_WALK | SCOPE_SELECTED,
        money: MONEY_UNIT,
        callers: CALLERS_DISTINCT,
        walk_kind: "anon_e2e_server",
    };
    // The plane's one grant is `allowed_<root term>`: it grants both kinds its describe states.
    let granted = "{ allowed_anon_e2e: [example, search] }";

    // Before the image is described, its root term names no grant: refused.
    refuses(granted, "allowed_anon_e2e");

    // A describe whose route states no admission declares nothing.
    declare_described_kinds(
        Some("anon_e2e"),
        &[route(1, &["anon_e2e_tool"]), route(2, &[])],
        &[walks_and_selects],
        &[],
    );
    refuses(granted, "allowed_anon_e2e");

    // The loaded image's describe states the walk kind and the selected kind: both grantable.
    declare_described_kinds(
        Some("anon_e2e"),
        &[route(1, &["anon_e2e_tool"])],
        &[walks_and_selects],
        &[],
    );
    assert!(
        judged(granted).is_ok(),
        "the kinds a loaded plane image states are grantable: {:?}",
        judged(granted)
    );

    // A name that is not the root term stays refused (a kind with `s` appended, another term), and a
    // kind no loaded plane declares (`pool` here) is no kind: core holds none of its own.
    for misspelt in [
        "allowed_anon_e2e_servers",
        "allowed_anon_e2e_tools",
        "allowed_anon_e2es",
        "allowed_anon_e2e_agents",
    ] {
        refuses(&format!("{{ {misspelt}: [a] }}"), misspelt);
    }
    assert!(!crate::governance::plane_declares_kind("pool"));
}

/// TOOLKIND: a plane checks grants under a kind no route of it states (a plane asks under
/// `toolkind_tool`; its routes walk `toolkind_server`). The describe's `D_CHECKED_KIND` declares it with the
/// route-stated kinds before role bindings are judged, so a per-name grant of it validates. A
/// describe refused for a route without admission declares none of its checked kinds, a kind no
/// describe names stays refused, and a checked `pool` is a plane kind like any other.
#[test]
fn role_binding_plane_scope_a_checked_kind_is_grantable_before_mount() {
    use crate::auth::route_record::wire::{
        AdmissionItem, CALLERS_DISTINCT, MONEY_UNIT, SCOPE_WALK,
    };
    use crate::plane_driver::port_routes::declare_described_kinds;
    use busbar_ports::plane::route_who::PRINCIPAL as AUTH_PRINCIPAL;
    use busbar_ports::plane::RouteInfo;

    let judged = |binding: &str| {
        let yaml = format!(
            "auth:\n  chain: [anonymous]\n  role_bindings:\n    anonymous:\n      \"*\": {binding}\n"
        );
        let mut cfg = make_root_cfg(HashMap::new());
        cfg.auth = Some(parse_auth(&yaml));
        validate(&cfg)
    };
    let refuses = |binding: &str, field: &str| {
        let errs = judged(binding).expect_err(&format!("{binding} must be refused"));
        assert!(
            errs.iter().any(
                |e| e.contains(&format!("role_bindings.anonymous.*.{field}"))
                    && e.contains("BUSBAR-3114")
            ),
            "{binding}: {errs:?}"
        );
    };
    let route = |id: u32| RouteInfo {
        route: id,
        methods: 1,
        flags: 0,
        auth: AUTH_PRINCIPAL,
        pattern: "/toolkind".into(),
        cred_header: None,
        resource_kinds: Vec::<Box<str>>::new().into(),
    };
    let walks = AdmissionItem {
        route: 1,
        scope: SCOPE_WALK,
        money: MONEY_UNIT,
        callers: CALLERS_DISTINCT,
        walk_kind: "toolkind_server",
    };
    let checked: [Box<str>; 2] = ["toolkind_tool".into(), "pool".into()];
    // One list under the root term grants the walk kind and the checked kind, per name.
    let granted = "{ allowed_toolkind: [example, example-b] }";

    refuses(granted, "allowed_toolkind");

    // A describe refused for a route without admission declares none of its checked kinds.
    declare_described_kinds(Some("toolkind"), &[route(1), route(2)], &[walks], &checked);
    refuses(granted, "allowed_toolkind");

    // The whole describe: the walk kind and the checked kind are both grantable, per name.
    declare_described_kinds(Some("toolkind"), &[route(1)], &[walks], &checked);
    assert_eq!(
        crate::governance::plane_grant_kinds("allowed_toolkind"),
        Some(vec![
            "toolkind_server".to_owned(),
            "toolkind_tool".to_owned(),
            "pool".to_owned()
        ]),
        "the root term grants every kind its plane declares, `pool` like any other"
    );
    assert!(
        judged(granted).is_ok(),
        "a kind the loaded plane checks is grantable: {:?}",
        judged(granted)
    );

    // A kind with `s` appended is not a grant name and stays refused; `pool` stated as checked is a
    // plane kind like any other: no word is core's to exclude.
    refuses("{ allowed_toolkind_tools: [p] }", "allowed_toolkind_tools");
    assert!(
        crate::governance::plane_declares_kind("pool"),
        "a kind a loaded plane checks is declared, whatever its word"
    );
}

#[test]
fn test_browser_login_requires_public_url() {
    let auth = parse_auth(
        "identity-providers:\n  example:\n    module: example-plugin\n    browser_login: {}\n",
    );
    let mut cfg = make_root_cfg(HashMap::new());
    cfg.auth = Some(auth);
    cfg.public_url = None;
    let errs = validate(&cfg).expect_err("browser_login without public_url must fail");
    assert!(
        errs.iter()
            .any(|e| e.contains("browser_login") && e.contains("public_url")),
        "error must name both browser_login and public_url: {errs:?}"
    );

    cfg.public_url = Some("https://busbar.example".to_string());
    let res = validate(&cfg);
    assert!(
        res.as_ref()
            .err()
            .into_iter()
            .flatten()
            .all(|e| !e.contains("browser_login")),
        "browser_login error must clear once public_url is set: {res:?}"
    );
}

#[test]
fn test_role_binding_under_browser_method_active() {
    let auth = parse_auth(
        "identity-providers:\n  example:\n    module: example-plugin\n    browser_login: {}\nauth:\n  role_bindings:\n    example:\n      member: {}\n",
    );
    assert!(auth.methods["example"].browser_login.is_some());
    assert!(auth.role_bindings["example"].contains_key("member"));
    let mut cfg = make_root_cfg(HashMap::new());
    cfg.auth = Some(auth);
    cfg.public_url = Some("https://busbar.example".to_string());
    let res = validate(&cfg);
    assert!(
        res.as_ref()
            .err()
            .into_iter()
            .flatten()
            .all(|e| !e.contains("inactive module") && !e.contains("grants nothing")),
        "methods-only module must not be flagged inactive: {res:?}"
    );
    cfg.auth.as_mut().unwrap().methods.swap_remove("example");
    let errs = validate(&cfg).expect_err("without the browser method the binding is inactive");
    assert!(
        errs.iter()
            .any(|e| e.contains("role_bindings names module 'example'")
                && e.contains("inactive module")),
        "removing the only active method must be diagnosed: {errs:?}"
    );
}

#[test]
fn test_key_ttl_validates_duration() {
    let mut cfg = make_root_cfg(HashMap::new());
    let mut auth = config::AuthCfg::default_none();
    auth.key_ttl = Some("90d".to_string());
    cfg.auth = Some(auth);
    let res = validate(&cfg);
    assert!(
        res.as_ref()
            .err()
            .into_iter()
            .flatten()
            .all(|e| !e.contains("key_ttl")),
        "valid key_ttl must pass: {res:?}"
    );

    let mut auth = config::AuthCfg::default_none();
    auth.key_ttl = Some("banana".to_string());
    cfg.auth = Some(auth);
    let errs = validate(&cfg).expect_err("garbage key_ttl must fail");
    assert!(
        errs.iter().any(|e| e.contains("key_ttl")),
        "missing key_ttl error: {errs:?}"
    );
}

#[test]
fn an_empty_protocol_set_refuses_every_provider_naming_the_build() {
    let mut errors = Vec::new();
    super::validate_provider_protocol_with(&[], "prov-a", proto_a(), &mut errors);
    super::validate_provider_protocol_with(&[], "prov-b", "no-such-protocol", &mut errors);

    assert_eq!(
        errors.len(),
        2,
        "an empty protocol set must refuse EVERY provider (one error each), got: {errors:?}"
    );
    for (err, prov) in errors.iter().zip(["prov-a", "prov-b"]) {
        assert!(err.contains(prov), "the refusal names the provider: {err}");
        assert!(
            err.contains("NO protocol") && err.contains("compiled in"),
            "the refusal must name the BUILD as the cause (no protocol compiled in), not call the \
             protocol unknown against an empty list: {err}"
        );
        assert!(
            !err.contains("must be one of"),
            "the empty set must NOT render the unknown-protocol arm with an empty tail: {err}"
        );
    }

    let mut errors = Vec::new();
    super::validate_provider_protocol_with(&[proto_a(), proto_b()], "prov-c", "nope", &mut errors);
    assert_eq!(errors.len(), 1);
    assert!(
        errors[0].contains(&format!("must be one of: {}, {}", proto_a(), proto_b())),
        "the populated set names the choices: {}",
        errors[0]
    );
}

#[test]
fn provider_core_sweep_leaves_dialect_authority_to_the_native_resolver() {
    let mut providers = HashMap::new();
    providers.insert(
        "prov-a".to_string(),
        make_provider(proto_a(), "https://a.example.com", "KEY_A"),
    );
    providers.insert(
        "prov-b".to_string(),
        make_provider("native-only-dialect", "https://b.example.com", "KEY_B"),
    );
    let cfg = make_root_cfg(providers);
    for historical in [vec![], vec![proto_a(), proto_b()]] {
        let mut errors = Vec::new();
        super::validate_providers_with(&historical, &cfg, &[], &mut errors);
        assert!(
            errors.is_empty(),
            "core destination checks must not replace native descriptor validation: {errors:?}"
        );
    }
}

#[test]
fn native_provider_core_sweep_preserves_metadata_destination_refusal() {
    let mut providers = HashMap::new();
    providers.insert(
        "prov-a".to_string(),
        make_provider("native-only-dialect", "https://169.254.169.254", "KEY_A"),
    );
    let cfg = make_root_cfg(providers);
    let mut errors = Vec::new();
    super::validate_providers_with(&[], &cfg, &[], &mut errors);
    assert!(
        errors
            .iter()
            .any(|error| error.contains("blocked cloud-metadata host")),
        "{errors:?}"
    );
}

/// P155-05: the base_url+path and base_url+path_base metadata refusals must not tell the operator
/// to add `allow_metadata_hosts` / `allow_all_metadata`; 1.6 refuses those keys (BUSBAR-3136), so
/// that advice only produces a second refusal. The remedy matches the base_url refusal.
#[test]
fn composed_path_metadata_refusal_names_no_retired_carve_out_key() {
    let cases: [(&str, ProviderEdit); 2] = [
        ("base_url+path '", |p| {
            p.path = Some("/169.254.169.254/latest".into())
        }),
        ("base_url+path_base '", |p| {
            p.path_base = Some("/169.254.169.254/latest".into());
        }),
    ];
    for (label, set) in cases {
        // `https:/` holds no metadata host on its own; appending the '/'-led suffix composes
        // `https://169.254.169.254/latest`, which only the composed-URL refusal catches.
        let mut provider = make_provider("native-only-dialect", "https:/", "KEY_A");
        set(&mut provider);
        let cfg = make_root_cfg(HashMap::from([("prov-a".to_string(), provider)]));
        let mut errors = Vec::new();
        super::validate_providers_with(&[], &cfg, &[], &mut errors);
        let refusal = errors
            .iter()
            .find(|error| error.contains(label) && error.contains("blocked cloud-metadata host"))
            .unwrap_or_else(|| panic!("no {label}...' metadata refusal: {errors:?}"));
        assert!(
            !refusal.contains("allow_metadata_hosts") && !refusal.contains("allow_all_metadata"),
            "remedy names a retired 1.5.5 carve-out key that 1.6 refuses: {refusal}"
        );
        assert!(
            refusal.contains("no configuration admits them")
                && refusal.contains("security.blocked_metadata_hosts"),
            "remedy must state the 1.6 posture: {refusal}"
        );
    }
}

/// THREAT_MODEL.md:94-95: `path_base` must begin with '/'. It is appended to `base_url` verbatim,
/// so a value without the leading '/' would fuse into the host (`https://api.example.com` +
/// `.evil.example` = `https://api.example.com.evil.example`); validation refuses it, and a
/// '/'-led `path_base` is admitted.
#[test]
fn a_path_base_that_does_not_begin_with_a_slash_is_refused_and_one_that_does_is_not() {
    let errors_for = |path_base: &str| {
        let mut provider = make_provider("native-only-dialect", "https://api.example.com", "KEY_A");
        provider.path_base = Some(path_base.into());
        let cfg = make_root_cfg(HashMap::from([("prov-a".to_string(), provider)]));
        let mut errors = Vec::new();
        super::validate_providers_with(&[], &cfg, &[], &mut errors);
        errors
    };

    let fused = errors_for(".evil.example/v1");
    assert!(
        fused.iter().any(|error| error
            .contains("provider 'prov-a' path_base '.evil.example/v1' must begin with '/'")),
        "a path_base without a leading '/' was admitted: {fused:?}"
    );

    let led = errors_for("/v1");
    assert!(
        !led.iter()
            .any(|error| error.contains("path_base") && error.contains("must begin with '/'")),
        "a '/'-led path_base was refused: {led:?}"
    );
}

fn root_with_auth_policy(policy: config::AuthPolicyCfg) -> RootCfg {
    let mut auth = config::AuthCfg::default_none();
    auth.policy = policy;
    let mut cfg = make_root_cfg(HashMap::new());
    cfg.auth = Some(auth);
    cfg
}

fn policy_errors(cfg: &RootCfg) -> Vec<String> {
    validate(cfg)
        .err()
        .unwrap_or_default()
        .into_iter()
        .filter(|e| e.contains("auth.policy"))
        .collect()
}

#[test]
fn test_auth_policy_bad_duration_is_rejected() {
    let policy = config::AuthPolicyCfg {
        max_ttl: Some("90x".to_string()),
        ..Default::default()
    };
    let errs = policy_errors(&root_with_auth_policy(policy));
    assert!(
        errs.iter()
            .any(|e| e.contains("auth.policy.max_ttl") && e.contains("not a valid duration")),
        "a bad max_ttl must fail validation: {errs:?}"
    );
}

#[test]
fn test_auth_policy_ceiling_max_ttl_rules() {
    let mut ceilings = std::collections::BTreeMap::new();
    ceilings.insert(
        "app-admin".to_string(),
        config::MintCeilingCfg {
            max_ttl: Some("wat".to_string()),
            ..Default::default()
        },
    );
    let policy = config::AuthPolicyCfg {
        mint_ceilings: ceilings,
        ..Default::default()
    };
    let errs = policy_errors(&root_with_auth_policy(policy));
    assert!(
        errs.iter().any(
            |e| e.contains("auth.policy.mint_ceilings.app-admin.max_ttl")
                && e.contains("not a valid duration")
        ),
        "a bad ceiling max_ttl must fail validation: {errs:?}"
    );

    let mut ceilings = std::collections::BTreeMap::new();
    ceilings.insert(
        "app-admin".to_string(),
        config::MintCeilingCfg {
            max_ttl: Some("30d".to_string()),
            ..Default::default()
        },
    );
    let policy = config::AuthPolicyCfg {
        max_ttl: Some("7d".to_string()),
        mint_ceilings: ceilings,
        ..Default::default()
    };
    let errs = policy_errors(&root_with_auth_policy(policy));
    assert!(
        errs.iter().any(
            |e| e.contains("auth.policy.mint_ceilings.app-admin.max_ttl") && e.contains("exceeds")
        ),
        "a ceiling exceeding the block max must fail validation: {errs:?}"
    );
}

#[test]
fn test_auth_policy_role_modes_outside_the_block_modes_fail() {
    let mut ceilings = std::collections::BTreeMap::new();
    ceilings.insert(
        "app-admin".to_string(),
        config::MintCeilingCfg {
            binding_modes: Some(vec![config::BindingMode::TimeBound]),
            ..Default::default()
        },
    );
    let policy = config::AuthPolicyCfg {
        binding_modes: Some(vec![config::BindingMode::UserBound]),
        mint_ceilings: ceilings,
        ..Default::default()
    };
    let errs = policy_errors(&root_with_auth_policy(policy));
    assert!(
        errs.iter().any(
            |e| e.contains("auth.policy.mint_ceilings.app-admin.binding_modes")
                && e.contains("'time-bound'")
        ),
        "a role mode outside the block modes must fail validation: {errs:?}"
    );
}

/// A mint ceiling's plane grant is judged as a role binding's is: a field naming no loaded plane's
/// root term is refused (fail closed: a typo'd grant field must never sit inert), and its list
/// may not mix `*` with names.
#[test]
fn test_auth_policy_ceiling_plane_grant_rules() {
    let ceiling = |yaml: &str| -> config::MintCeilingCfg {
        busbar_contract::yaml::from_str(yaml).expect("a mint ceiling takes `allowed_<root term>`")
    };
    let errs_of = |c: config::MintCeilingCfg| {
        let mut ceilings = std::collections::BTreeMap::new();
        ceilings.insert("app-admin".to_string(), c);
        policy_errors(&root_with_auth_policy(config::AuthPolicyCfg {
            mint_ceilings: ceilings,
            ..Default::default()
        }))
    };

    let errs = errs_of(ceiling("allowed_e05nowhere: [x]\n"));
    assert!(
        errs.iter().any(
            |e| e.contains("auth.policy.mint_ceilings.app-admin.allowed_e05nowhere")
                && e.contains("names no loaded plane's grant")
        ),
        "a ceiling grant naming no loaded plane must fail validation: {errs:?}"
    );

    // A loaded plane image's describe checks one kind: its root term now names a grant.
    let checked: [Box<str>; 1] = ["e05_checked".into()];
    crate::plane_driver::port_routes::declare_described_kinds(
        Some("e05checked"),
        &[],
        &[],
        &checked,
    );
    let errs = errs_of(ceiling("allowed_e05checked: ['*', a]\n"));
    assert!(
        errs.iter()
            .any(|e| e.contains("auth.policy.mint_ceilings.app-admin.allowed_e05checked")),
        "a ceiling grant mixing `*` with names must fail validation: {errs:?}"
    );
    let errs = errs_of(ceiling("allowed_e05checked: [a]\n"));
    assert!(
        errs.is_empty(),
        "a well-formed plane grant passes: {errs:?}"
    );
}

/// GENERIC-MEMBERS (SECURITY): `allowed_pools` is the generated grant of the plane whose root term is
/// `pools`, and of no other. With no loaded plane declaring that root term, a role binding or a mint
/// ceiling carrying it names no grant and is refused, as every unknown grant field is: it never sits inert
/// (granting nothing silently) and never reads as a grant of every member set.
#[test]
fn allowed_pools_with_no_plane_declaring_it_is_refused() {
    let judged = |binding: &str| {
        let yaml = format!(
            "auth:\n  chain: [anonymous]\n  role_bindings:\n    anonymous:\n      \"*\": {binding}\n"
        );
        let mut cfg = make_root_cfg(HashMap::new());
        cfg.auth = Some(parse_auth(&yaml));
        validate(&cfg)
    };
    for binding in [
        "{ allowed_pools: [a] }",
        "{ allowed_pools: [] }",
        "{ allowed_pools: ['*'] }",
    ] {
        let errs = judged(binding).expect_err(&format!("{binding} must be refused"));
        assert!(
            errs.iter()
                .any(|e| e.contains("role_bindings.anonymous.*.allowed_pools")
                    && e.contains("BUSBAR-3114")),
            "{binding}: {errs:?}"
        );
    }

    let ceiling: config::MintCeilingCfg =
        busbar_contract::yaml::from_str("allowed_pools: [growth]\n").expect("a ceiling parses");
    let mut ceilings = std::collections::BTreeMap::new();
    ceilings.insert("app-admin".to_string(), ceiling);
    let errs = policy_errors(&root_with_auth_policy(config::AuthPolicyCfg {
        mint_ceilings: ceilings,
        ..Default::default()
    }));
    assert!(
        errs.iter().any(
            |e| e.contains("auth.policy.mint_ceilings.app-admin.allowed_pools")
                && e.contains("names no loaded plane's grant")
        ),
        "a ceiling grant naming no loaded plane must fail validation: {errs:?}"
    );

    // Once a loaded plane declares the root term `pools` with the kind `pool`, the same field is its grant.
    let checked: [Box<str>; 1] = ["pool".into()];
    crate::plane_driver::port_routes::declare_described_kinds(Some("pools"), &[], &[], &checked);
    assert!(
        judged("{ allowed_pools: [a] }").is_ok(),
        "{:?}",
        judged("{ allowed_pools: [a] }")
    );
    assert_eq!(
        crate::governance::plane_grant_kinds("allowed_pools"),
        Some(vec!["pool".to_owned()])
    );
}

#[test]
fn test_auth_policy_valid_block_passes() {
    // The grant of the plane whose root term is `pools` (kind `pool`), as its describe declares it.
    crate::test_hooks::member_sets::declare_grant("pools", &["pool"]);
    let mut ceilings = std::collections::BTreeMap::new();
    ceilings.insert(
        "app-admin".to_string(),
        config::MintCeilingCfg {
            max_ttl: Some("7d".to_string()),
            binding_modes: Some(vec![config::BindingMode::TimeBound]),
            plane_grants: std::collections::BTreeMap::from([(
                "allowed_pools".to_string(),
                vec!["growth".to_string()],
            )]),
        },
    );
    let policy = config::AuthPolicyCfg {
        self_mint: Some(true),
        binding_modes: Some(vec![
            config::BindingMode::TimeBound,
            config::BindingMode::Both,
        ]),
        max_ttl: Some("90d".to_string()),
        mint_ceilings: ceilings,
        ..Default::default()
    };
    let errs = policy_errors(&root_with_auth_policy(policy));
    assert!(errs.is_empty(), "a valid policy adds no error: {errs:?}");
}

#[test]
fn test_validate_refuses_every_duration_past_the_runtime_horizon() {
    let over_s = MAX_DURATION_SECS + 1;
    let over_ms = MAX_DURATION_MS + 1;
    let mut cfg = make_root_cfg(HashMap::new());
    cfg.limits.idle_conn_timeout_secs = 1u64 << 63;
    cfg.limits.upstream_request_timeout_secs = over_s;
    cfg.limits.hard_down_cooldown_secs = over_s;
    cfg.limits.tls_handshake_timeout_secs = over_s;
    cfg.limits.request_body_read_timeout_secs = over_s;
    cfg.limits.max_honored_retry_after_secs = over_s;
    cfg.limits.default_probe_interval_secs = over_s;
    cfg.limits.default_probe_timeout_secs = u64::MAX;
    cfg.limits.usage_flush_interval_ms = over_ms;
    cfg.limits.default_policy_timeout_ms = u64::MAX;

    let errs = validate(&cfg).expect_err("every over-horizon duration must fail validation");
    for name in [
        "limits.idle_conn_timeout_secs (9223372036854775808) exceeds",
        "limits.upstream_request_timeout_secs",
        "limits.hard_down_cooldown_secs",
        "limits.tls_handshake_timeout_secs",
        "limits.request_body_read_timeout_secs",
        "limits.max_honored_retry_after_secs",
        "health.default_probe_interval_secs",
        "health.default_probe_timeout_secs",
        "advanced.usage_flush_interval_ms",
        "routing.default_policy_timeout_ms",
    ] {
        assert!(
            errs.iter()
                .any(|e| e.contains(name) && (e.contains("30-year") || e.contains("30 years"))),
            "expected a named over-horizon refusal for {name}; got: {errs:?}"
        );
    }

    let mut cfg = make_root_cfg(HashMap::new());
    cfg.limits.idle_conn_timeout_secs = MAX_DURATION_SECS;
    cfg.limits.upstream_request_timeout_secs = MAX_DURATION_SECS;
    cfg.limits.default_probe_timeout_secs = MAX_DURATION_SECS;
    cfg.limits.usage_flush_interval_ms = MAX_DURATION_MS;
    cfg.limits.default_policy_timeout_ms = MAX_DURATION_MS;
    assert!(
        validate(&cfg).is_ok(),
        "the boundary values must not error: {:?}",
        validate(&cfg)
    );

    assert!(std::time::Instant::now()
        .checked_add(std::time::Duration::from_millis(MAX_DURATION_MS))
        .is_some());
}

/// ROOT-TERM-CUT: the configured lanes are handed in (the models plane's members, qualified by its
/// plane), as each plane's configured definitions enumerate them; no core `models:` remains.
fn validate_cost_metadata(
    cfg: &RootCfg,
    lanes: &[String],
    declarations: &[&crate::plane_driver::registry::PlaneDeclaration],
) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    let empty = std::collections::BTreeMap::new();
    let card = cfg.rate_card.as_ref().unwrap_or(&empty);
    let flat = cfg.rate_card.is_some()
        && flat_rate_card_present(card.keys().map(|k| split_plane_lane(k).0));
    for declaration in declarations {
        validate_plane_rate_card(declaration, card, flat, lanes, &mut errors);
        if let Some(fees) = cfg.plane_fees.get(declaration.key) {
            validate_plane_fees(declaration, fees, &mut errors);
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn capture_rate_warnings<T>(run: impl FnOnce() -> T) -> (T, String) {
    use std::io::Write;
    use std::sync::{Arc, Mutex};
    #[derive(Clone, Default)]
    struct Buffer(Arc<Mutex<Vec<u8>>>);
    impl Write for Buffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let buffer = Buffer::default();
    let writer = buffer.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .without_time()
        .with_max_level(tracing::Level::WARN)
        .finish();
    let result = tracing::subscriber::with_default(subscriber, run);
    let text = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
    (result, text)
}

static CLASS_PLANE: crate::plane_driver::registry::PlaneDeclaration =
    crate::plane_driver::registry::PlaneDeclaration {
        key: "class-plane",
        fallback: false,
        config_section: "tools",
        scope_kinds: &[],
        subject_noun: "class thing",
        admin_noun: "class-thing",
        audit_kind: "class-thing",
        signing_domain: None,
        signing_kid_prefix: None,
        owned_config_sections: &[],
        price_optional: &[],
        billable_classes: &[bc("calls", "count"), bc("bytes", "byte")],
        class_parents: &[],
        fee_units: &[],
        metric_families: &[],
        record_kinds: &[],
        required_config_sections: &[],
        trust_keys: &[],
        served_op_classes: &[],
        record_attributes: &[],
        caller_credential_refusal: None,
        metric_labels: &[],
        member_paths: &[],
        member_set_paths: &[],
        words: busbar_contract::member_set::MemberSetWords::CORE,
        want_keys: &[],
    };

const fn bc(
    class: &'static str,
    family: &'static str,
) -> crate::plane_driver::registry::BillableClass {
    crate::plane_driver::registry::BillableClass { class, family }
}

/// ROOT-TERM-CUT: the models plane, judged like every plane: its card is its block's `pools.rate_card`,
/// each lane qualified by its plane and priced by `units.<class>` (no flat card, no `*_utok`).
static MODELS_PLANE: crate::plane_driver::registry::PlaneDeclaration =
    crate::plane_driver::registry::PlaneDeclaration {
        key: "models",
        fallback: false,
        config_section: "pools",
        subject_noun: "model",
        price_optional: &[],
        billable_classes: &[
            bc("input", "token"),
            bc("output", "token"),
            bc("cache_read", "token"),
            bc("cache_write", "token"),
            bc("search_units", "count"),
            bc("images", "count"),
        ],
        ..CLASS_PLANE
    };

/// The models plane's card as its `pools.rate_card` writes it, each lane qualified by its plane.
fn models_card(y: &str) -> std::collections::BTreeMap<String, config::RateEntryCfg> {
    busbar_contract::yaml::from_str::<std::collections::BTreeMap<String, config::RateEntryCfg>>(y)
        .expect("a card parses")
        .into_iter()
        .map(|(lane, entry)| (models_lane(&lane), entry))
        .collect()
}

/// `lane` of the models plane, qualified as the composed card and the ledger key it.
fn models_lane(lane: &str) -> String {
    format!("{}{PLANE_LANE_SEP}{lane}", MODELS_PLANE.key)
}

fn plane_card(
    plane: &str,
    lane: &str,
    entry: &str,
) -> std::collections::BTreeMap<String, config::RateEntryCfg> {
    let key = format!(
        "{plane}{}{lane}",
        busbar_kernel_ledger::cost::PLANE_LANE_SEP
    );
    [(
        key,
        busbar_contract::yaml::from_str(entry).expect("an entry parses"),
    )]
    .into()
}

/// INTERFACE-MOVE row 10 (RULING, lane 1A money, 24 Nov 20:5x): a present card naming a lane that
/// leaves a price-required class unpriced is refused (BUSBAR-3118), no longer an advisory: a required
/// class nobody priced is never served at no charge. (The upgrade writes every class a 1.5.5 lane left
/// unstated at an explicit 0, so an upgraded card is complete.)
#[test]
fn a_card_missing_a_declared_required_class_is_refused_not_advised() {
    let mut cfg = make_root_cfg(HashMap::new());
    cfg.rate_card = Some(models_card(
        "m: { units: { input: 3, output: 0, cache_read: 0, cache_write: 3 } }\n",
    ));
    let (result, warnings) =
        capture_rate_warnings(|| validate_cost_metadata(&cfg, &[], &[&MODELS_PLANE]));
    let errors = result.expect_err("a required class nobody priced refuses the card");
    assert_eq!(
        errors,
        vec![crate::diagnostics::coded::config_rate_card_invalid(
            "pools.rate_card['m'] leaves price-required class(es) search_units, images unpriced: \
             a present rate card is AUTHORITATIVE and COMPLETE, and plane `models` requires a \
             price for each of them, so their usage is never served at no charge unless you say \
             so. Configure a rate for each class (0 explicitly makes it free), or remove the rate \
             card to turn usage pricing off"
        )
        .to_string()]
    );
    assert!(!warnings.contains("BUSBAR-3026"), "{warnings}");
}

#[test]
fn a_card_configuring_every_declared_class_passes_with_explicit_zero() {
    let mut cfg = make_root_cfg(HashMap::new());
    cfg.rate_card = Some(models_card(
        "m: { units: { input: 3, output: 0, cache_read: 0, cache_write: 3, search_units: 0, \
         images: 0 } }\n",
    ));
    let (result, warnings) =
        capture_rate_warnings(|| validate_cost_metadata(&cfg, &[], &[&MODELS_PLANE]));
    assert!(result.is_ok(), "{result:?}");
    assert!(!warnings.contains("BUSBAR-3026"), "{warnings}");
}

#[test]
fn a_non_fallback_planes_card_is_checked_per_lane_including_absent_cards() {
    let mut card = plane_card("class-plane", "a", "units: { calls: 10, bytes: 0 }");
    card.extend(plane_card("class-plane", "b", "units: { calls: 0 }"));
    let lanes = [
        format!("class-plane{PLANE_LANE_SEP}a"),
        format!("class-plane{PLANE_LANE_SEP}b"),
        format!("class-plane{PLANE_LANE_SEP}c"),
    ];
    let mut errors = Vec::new();
    let (_, warnings) = capture_rate_warnings(|| {
        validate_plane_rate_card(&CLASS_PLANE, &card, false, &lanes, &mut errors)
    });
    assert_eq!(errors.len(), 2, "{errors:?}");
    // Lane `b` has an entry that leaves out a declared (price-required) class: refused, no longer
    // an advisory (INTERFACE-MOVE row 10, RULING lane 1A money, 24 Nov 20:5x).
    assert!(
        errors[0].contains("tools.rate_card['b'] leaves price-required class(es) bytes unpriced"),
        "the named lane leaving a required class unpriced is refused: {errors:?}"
    );
    assert!(
        errors[1].starts_with(
            "BUSBAR-3118: tools.rate_card is present but 1 class thing has no rate entry"
        ) && errors[1].ends_with("\n    c: { units: { calls: 0, bytes: 0 } }\n"),
        "the unnamed lane is refused with a stub: {errors:?}"
    );
    assert!(!warnings.contains("lane 'a'"), "{warnings}");
    assert!(!warnings.contains("BUSBAR-3026"), "{warnings}");

    let mut errors = Vec::new();
    let (_, warnings) = capture_rate_warnings(|| {
        validate_plane_rate_card(
            &CLASS_PLANE,
            &Default::default(),
            false,
            &lanes,
            &mut errors,
        )
    });
    assert!(errors.is_empty(), "{errors:?}");
    for lane in ["a", "b", "c"] {
        assert!(
            warnings.contains(&format!("lane '{lane}' billable class(es) calls, bytes")),
            "{warnings}"
        );
    }
    assert!(
        warnings
            .contains("no rate card is configured for this plane; usage-based pricing is disabled"),
        "{warnings}"
    );
}

#[test]
fn a_model_lane_the_card_leaves_out_is_refused_while_no_card_only_warns() {
    let mut cfg = make_root_cfg(HashMap::new());
    let lanes = [models_lane("m1")];
    cfg.rate_card = Some(models_card(
        "m2: { units: { input: 1, output: 0, cache_read: 0, cache_write: 1, search_units: 0, \
         images: 0 } }",
    ));
    let errors = validate_cost_metadata(&cfg, &lanes, &[&MODELS_PLANE])
        .expect_err("a present card that leaves model 'm1' out is refused");
    assert!(
        errors
            .iter()
            .any(|e| e.contains("rate_card is present but") && e.contains("m1:")),
        "the unnamed lane is refused: {errors:?}"
    );

    cfg.rate_card = None;
    let (result, warnings) =
        capture_rate_warnings(|| validate_cost_metadata(&cfg, &lanes, &[&MODELS_PLANE]));
    assert!(result.is_ok(), "no card is advisory only: {result:?}");
    assert!(
        warnings
            .contains("no rate card is configured for this plane; usage-based pricing is disabled"),
        "{warnings}"
    );
}

#[test]
fn a_present_card_refuses_every_configured_lane_it_does_not_name() {
    let mut cfg = make_root_cfg(HashMap::new());
    let lanes = [models_lane("a"), models_lane("b"), models_lane("c")];
    const A: &str = "a: { units: { input: 1, output: 0, cache_read: 0, cache_write: 1, \
                     search_units: 0, images: 0 } }";
    cfg.rate_card = Some(models_card(A));
    let errors = validate_cost_metadata(&cfg, &lanes, &[&MODELS_PLANE])
        .expect_err("a present card silent about configured models is refused");
    assert_eq!(
        errors,
        vec![
            crate::diagnostics::coded::config_rate_card_invalid(
             "pools.rate_card is present but 2 models have no rate entry (a present rate card is \
             AUTHORITATIVE and COMPLETE: you either price nothing or price everything).\n\
             Paste these under pools.rate_card and fill in your rates:\n\n\
             \x20   b: { units: { input: 0, output: 0, cache_read: 0, cache_write: 0, search_units: 0, images: 0 } }\n\
             \x20   c: { units: { input: 0, output: 0, cache_read: 0, cache_write: 0, search_units: 0, images: 0 } }\n"
            )
            .to_string()
        ]
    );
    // The stub is paste-ready: pasting it verbatim closes the card with no refusal and no
    // unpriced-class warning for any class the plane declares.
    let stub = errors[0]
        .split("\n\n")
        .last()
        .expect("the refusal ends in a stub");
    let pasted = std::iter::once(A)
        .chain(stub.lines().map(str::trim))
        .collect::<Vec<_>>()
        .join("\n");
    cfg.rate_card = Some(models_card(&pasted));
    let (result, warnings) =
        capture_rate_warnings(|| validate_cost_metadata(&cfg, &lanes, &[&MODELS_PLANE]));
    assert!(result.is_ok(), "the pasted stub is accepted: {result:?}");
    assert!(
        !warnings.contains("BUSBAR-3026") && !warnings.contains("CONFIG_RATE_CARD_MISSING"),
        "the pasted stub prices every declared class: {warnings}"
    );

    let mut card = plane_card("class-plane", "a", "units: { calls: 10, bytes: 0 }");
    card.extend(plane_card(
        "class-plane",
        "b",
        "units: { calls: 0, bytes: 0 }",
    ));
    let lanes = [
        format!("class-plane{PLANE_LANE_SEP}a"),
        format!("class-plane{PLANE_LANE_SEP}b"),
        format!("class-plane{PLANE_LANE_SEP}c"),
    ];
    let mut errors = Vec::new();
    validate_plane_rate_card(&CLASS_PLANE, &card, false, &lanes, &mut errors);
    assert_eq!(
        errors,
        vec![
            crate::diagnostics::coded::config_rate_card_invalid(
             "tools.rate_card is present but 1 class thing has no rate entry (a present rate card is \
             AUTHORITATIVE and COMPLETE: you either price nothing or price everything).\n\
             Paste these under tools.rate_card and fill in your rates:\n\n\
             \x20   c: { units: { calls: 0, bytes: 0 } }\n"
            )
            .to_string()
        ]
    );

    let mut errors = Vec::new();
    let (_, warnings) = capture_rate_warnings(|| {
        validate_plane_rate_card(
            &CLASS_PLANE,
            &Default::default(),
            false,
            &lanes,
            &mut errors,
        )
    });
    assert!(errors.is_empty(), "no card is billing off: {errors:?}");
    assert!(
        warnings
            .contains("no rate card is configured for this plane; usage-based pricing is disabled"),
        "{warnings}"
    );
}

#[test]
fn a_named_lane_without_token_rates_is_accepted_as_in_1_5_5() {
    let mut cfg = make_root_cfg(HashMap::new());
    // 1.5.5 accepted this card (rc=0): token fields default to 0; only an UNNAMED model refuses.
    // The 1.5.5 card whose `a` priced only output at 1 and whose `b` priced input and output at 1,
    // as the upgrade writes it (omitted tiers at 0, cache writes at the input rate, and every other
    // class 1.5.5 billed at nothing at an explicit 0: INTERFACE-MOVE row 10, RULING lane 1A money,
    // 24 Nov 20:5x, item 3).
    cfg.rate_card = Some(models_card(
        "a: { units: { input: 0, output: 1, cache_read: 0, cache_write: 0, search_units: 0, \
         images: 0 } }\n\
         b: { units: { input: 1, output: 1, cache_read: 0, cache_write: 1, search_units: 0, \
         images: 0 } }",
    ));
    assert!(validate_cost_metadata(
        &cfg,
        &[models_lane("a"), models_lane("b")],
        &[&MODELS_PLANE]
    )
    .is_ok());
}

#[test]
fn missing_model_entries_refuse_while_unknown_models_and_invalid_rates_still_fail() {
    let mut cfg = make_root_cfg(HashMap::new());
    let lanes = [models_lane("a"), models_lane("b")];
    cfg.rate_card = Some(models_card(
        "a: { units: { input: 1, output: 0, cache_read: 0, cache_write: 1, search_units: 0, \
         images: 0 } }",
    ));
    let refused = validate_cost_metadata(&cfg, &lanes, &[&MODELS_PLANE])
        .expect_err("a present card silent about model 'b' is refused");
    assert_eq!(
        refused,
        vec![
            crate::diagnostics::coded::config_rate_card_invalid(
             "pools.rate_card is present but 1 model has no rate entry (a present rate card is \
             AUTHORITATIVE and COMPLETE: you either price nothing or price everything).\n\
             Paste these under pools.rate_card and fill in your rates:\n\n\
             \x20   b: { units: { input: 0, output: 0, cache_read: 0, cache_write: 0, search_units: 0, images: 0 } }\n"
            )
            .to_string()
        ]
    );
    // A lane the card names that is no configured member of the plane is refused, naming it (the members
    // stream: core names a plane's members in the kind-generic word, not the plane's own).
    let mut errors = Vec::new();
    cfg.rate_card = Some(models_card("typo: { units: { input: 1 } }"));
    validate_cost_model(&cfg, &mut errors);
    assert!(
        errors
            .iter()
            .any(|error| error.contains("'typo'") && error.contains("not defined under members")),
        "{errors:?}"
    );
    // A negative rate, and one finer than the card holds, never reach the card: a `units` rate is
    // read exactly or refused where it is written (1.5.5's "finite, non-negative" and "cannot
    // hold" refusals of `*_utok`).
    let refused = |entry: &str| {
        busbar_contract::yaml::from_str::<config::RateEntryCfg>(entry)
            .expect_err("the rate is refused")
            .to_string()
    };
    assert!(
        refused("units: { input: -1 }").contains("cannot be negative"),
        "{}",
        refused("units: { input: -1 }")
    );
    assert!(
        refused("units: { output: \"0.0001\" }").contains("finer than one nano-unit"),
        "{}",
        refused("units: { output: \"0.0001\" }")
    );
}

#[test]
fn parent_classes_do_not_supply_prices_for_raw_child_counts() {
    const CLASSES: &[crate::plane_driver::registry::BillableClass] =
        &[bc("measure", "count"), bc("detail", "count")];
    let declaration = crate::plane_driver::registry::PlaneDeclaration {
        price_optional: &[],
        billable_classes: CLASSES,
        class_parents: &[busbar_contract::plane::ClassParent {
            child: "detail",
            parent: "measure",
        }],
        ..CLASS_PLANE
    };
    let card = plane_card("class-plane", "a", "units: { measure: 0 }");
    let mut errors = Vec::new();
    let (_, warnings) = capture_rate_warnings(|| {
        validate_plane_rate_card(&declaration, &card, false, &[], &mut errors)
    });
    // The unpriced child is a price-required class the named lane leaves unpriced: refused, not
    // advised (INTERFACE-MOVE row 10, RULING lane 1A money, 24 Nov 20:5x).
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(
        errors[0].contains("tools.rate_card['a'] leaves price-required class(es) detail unpriced"),
        "{errors:?}"
    );
    assert!(!warnings.contains("BUSBAR-3026"), "{warnings}");
}

#[test]
fn missing_rate_diagnostic_matches_published_docs() {
    use crate::diagnostics::{render_json_for, render_markdown_for};
    let diagnostic = &CONFIG_RATE_CARD_MISSING;
    assert_eq!(
        diagnostic.severity,
        crate::diagnostics::Severity::Actionable
    );
    let published: Vec<busbar_contract::json::Value> =
        busbar_contract::json::parse_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/diagnostics.json"
        )))
        .unwrap();
    let rendered: Vec<busbar_contract::json::Value> =
        busbar_contract::json::parse_str(&render_json_for(&[diagnostic])).unwrap();
    assert_eq!(
        published
            .iter()
            .find(|entry| entry["number"] == diagnostic.code)
            .unwrap(),
        &rendered[0]
    );
    let rendered = render_markdown_for(&[diagnostic]);
    let entry = &rendered[rendered.find("<a id=").unwrap()..];
    assert!(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/diagnostics.md"
    ))
    .contains(entry));
}

/// The CHANGELOG upgrade promise for `rate_card` must describe what the validator does: a
/// present card that leaves out a configured model or lane refuses, and so does a named entry leaving a
/// price-required class unpriced (INTERFACE-MOVE row 10, RULING lane 1A money, 24 Nov 20:5x: it
/// replaces the promise that such an entry only warns and a hit answers 409); a price-optional
/// class is free; the upgrade states 0 for what a 1.5.5 entry left unstated.
#[test]
fn changelog_rate_card_promise_matches_the_validator() {
    let changelog = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../CHANGELOG.md"))
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        changelog.contains("must name every configured model and lane, or boot refuses"),
        "the CHANGELOG must promise entry completeness, which the validator enforces"
    );
    assert!(
        changelog.contains(
            "A named entry must also price every class the plane requires, or boot refuses \
             (BUSBAR-3118"
        ),
        "the CHANGELOG must promise the required-class refusal the validator enforces"
    );
    assert!(
        changelog.contains(
            "A class the plane declares price-optional may stay unpriced and costs nothing"
        ),
        "the CHANGELOG must state that an optional class is free"
    );
    assert!(
        !changelog.contains("only warns (BUSBAR-3026)"),
        "a required class left unpriced no longer only warns"
    );
}

static DOOR_FEE_PLANE: crate::plane_driver::registry::PlaneDeclaration =
    crate::plane_driver::registry::PlaneDeclaration {
        key: "door-fee-plane",
        price_optional: &[],
        billable_classes: &[
            bc("calls", "count"),
            bc("bytes", "byte"),
            bc(busbar_contract::plane::PER_REQUEST, "count"),
        ],
        class_parents: &[],
        fee_units: &[busbar_contract::plane::PER_REQUEST],
        ..CLASS_PLANE
    };

#[test]
fn a_door_planes_fee_unit_is_no_class_its_card_must_price() {
    let declarations = &[&DOOR_FEE_PLANE];
    let mut cfg = make_root_cfg(HashMap::new());
    cfg.rate_card = Some(plane_card(
        "door-fee-plane",
        "srv_read",
        "units: { calls: 2, bytes: 3 }",
    ));
    assert!(
        validate_cost_metadata(&cfg, &[], declarations).is_ok(),
        "{:?}",
        validate_cost_metadata(&cfg, &[], declarations)
    );

    cfg.rate_card = Some(plane_card(
        "door-fee-plane",
        "srv_read",
        "units: { calls: 2 }",
    ));
    // The lane leaves the price-required class bytes unpriced: refused (INTERFACE-MOVE row 10, RULING
    // lane 1A money, 24 Nov 20:5x), naming bytes and never the fee unit.
    let errs = validate_cost_metadata(&cfg, &[], declarations)
        .expect_err("a required class nobody priced refuses the card");
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert!(
        errs[0].contains("leaves price-required class(es) bytes unpriced")
            && !errs[0].contains("per_request"),
        "{errs:?}"
    );

    cfg.rate_card = Some(plane_card(
        "door-fee-plane",
        "srv_read",
        "units: { calls: 2, bytes: 3, per_request: 1 }",
    ));
    let errs = validate_cost_metadata(&cfg, &[], declarations)
        .expect_err("a fee unit is no class a card prices");
    let want = crate::diagnostics::coded::config_rate_card_invalid(
        "tools.rate_card configures unit(s) per_request not declared by this plane \
         (declared: calls, bytes); remove them or fix the name",
    )
    .to_string();
    assert!(errs.contains(&want), "{errs:?}");
}

#[test]
fn a_dropped_in_planes_declared_classes_are_honoured() {
    let names = ["frames".to_string(), "widgets".to_string()];
    let classes: Vec<crate::plane_driver::registry::BillableClass> = names
        .into_iter()
        .map(|s| bc(Box::leak(s.into_boxed_str()), "count"))
        .collect();
    let dropped: &'static crate::plane_driver::registry::PlaneDeclaration =
        Box::leak(Box::new(crate::plane_driver::registry::PlaneDeclaration {
            key: "dropped-plane",
            config_section: "agents",
            price_optional: &[],
            billable_classes: Box::leak(classes.into_boxed_slice()),
            ..CLASS_PLANE
        }));
    let declarations = &[dropped];
    let mut cfg = make_root_cfg(HashMap::new());
    cfg.rate_card = Some(plane_card("dropped-plane", "a", "units: { frames: 1 }"));
    // Its declared class widgets is price-required: the lane leaving it unpriced is refused
    // (INTERFACE-MOVE row 10, RULING lane 1A money, 24 Nov 20:5x).
    let errs = validate_cost_metadata(&cfg, &[], declarations)
        .expect_err("a required class nobody priced refuses the card");
    assert!(
        errs.iter().any(|e| e
            .contains("agents.rate_card['a'] leaves price-required class(es) widgets unpriced")),
        "{errs:?}"
    );

    let full = "units: { frames: 1, widgets: 0 }";
    cfg.rate_card = Some(plane_card("dropped-plane", "a", full));
    assert!(
        validate_cost_metadata(&cfg, &[], declarations).is_ok(),
        "{:?}",
        validate_cost_metadata(&cfg, &[], declarations)
    );
}

#[test]
fn a_card_configuring_an_undeclared_class_fails_naming_it_and_the_declared_list() {
    let declarations = &[&MODELS_PLANE, &CLASS_PLANE];
    let mut cfg = make_root_cfg(HashMap::new());
    cfg.rate_card = Some(models_card(
        "m: { units: { input: 3, output: 0, cache_read: 0, cache_write: 3, search_units: 0, \
         images: 0, typo_class: 1 } }\n",
    ));
    let errs = validate_cost_metadata(&cfg, &[], declarations)
        .expect_err("typo_class is declared by no plane");
    let want = crate::diagnostics::coded::config_rate_card_invalid(
        "pools.rate_card configures unit(s) typo_class not declared by this plane \
         (declared: input, output, cache_read, cache_write, search_units, images); remove \
         them or fix the name",
    )
    .to_string();
    assert!(errs.contains(&want), "{errs:?}");

    cfg.rate_card = Some(plane_card(
        "class-plane",
        "srv_read",
        "units: { calls: 1, bytes: 0, byts: 2 }",
    ));
    let errs = validate_cost_metadata(&cfg, &[], declarations)
        .expect_err("byts is not a declared tools class");
    let want = crate::diagnostics::coded::config_rate_card_invalid(
        "tools.rate_card configures unit(s) byts not declared by this plane (declared: \
         calls, bytes); remove them or fix the name",
    )
    .to_string();
    assert!(errs.contains(&want), "{errs:?}");

    cfg.rate_card = Some(models_card(
        "m: { units: { input: 3, output: 0, cache_read: 0, cache_write: 3, search_units: 0, \
         images: 0 } }\n",
    ));
    assert!(
        validate_cost_metadata(&cfg, &[], declarations).is_ok(),
        "{:?}",
        validate_cost_metadata(&cfg, &[], declarations)
    );
}

#[test]
fn a_fee_the_plane_does_not_count_fails_naming_it_and_the_counted_list() {
    use busbar_kernel_ledger::cost::{PlaneFees, PER_SESSION};
    let session: &'static crate::plane_driver::registry::PlaneDeclaration =
        Box::leak(Box::new(crate::plane_driver::registry::PlaneDeclaration {
            key: "session-plane",
            config_section: "streams",
            class_parents: &[],
            fee_units: &[PER_SESSION],
            ..CLASS_PLANE
        }));
    let declarations = &[session, &CLASS_PLANE];
    let fees = |plane: &str, per_request, per_session| {
        let f = PlaneFees {
            per_request,
            per_session,
        };
        config::PlaneFeesMap::from([(plane.to_string(), f)])
    };
    let mut cfg = make_root_cfg(HashMap::new());
    cfg.plane_fees = fees("session-plane", 2, 40);
    let errs = validate_cost_metadata(&cfg, &[], declarations)
        .expect_err("the session plane counts no request");
    let want = crate::diagnostics::coded::config_rate_card_invalid(
        "streams.fees.per_request is not counted by this plane (counted: per_session); remove it",
    );
    assert_eq!(errs, vec![want.to_string()]);

    cfg.plane_fees = fees("class-plane", 0, 1);
    let errs = validate_cost_metadata(&cfg, &[], declarations)
        .expect_err("the class plane counts no fee unit");
    let want = crate::diagnostics::coded::config_rate_card_invalid(
        "tools.fees.per_session is not counted by this plane (counted: none); remove it",
    );
    assert_eq!(errs, vec![want.to_string()]);

    cfg.plane_fees = fees("session-plane", 0, 40);
    assert!(
        validate_cost_metadata(&cfg, &[], declarations).is_ok(),
        "{:?}",
        validate_cost_metadata(&cfg, &[], declarations)
    );
}

#[test]
fn a_fee_unit_declared_as_a_class_is_neither_owed_nor_priced_by_the_card() {
    use busbar_kernel_ledger::cost::PER_SESSION;
    const CLASSES: &[crate::plane_driver::registry::BillableClass] =
        &[bc("calls", "count"), bc(PER_SESSION, "count")];
    let session: &'static crate::plane_driver::registry::PlaneDeclaration =
        Box::leak(Box::new(crate::plane_driver::registry::PlaneDeclaration {
            key: "session-plane",
            config_section: "live",
            price_optional: &[],
            billable_classes: CLASSES,
            class_parents: &[],
            fee_units: &[PER_SESSION],
            ..CLASS_PLANE
        }));
    let declarations = &[session];
    let mut cfg = make_root_cfg(HashMap::new());
    cfg.rate_card = Some(plane_card("session-plane", "a", "units: { calls: 1 }"));
    assert!(
        validate_cost_metadata(&cfg, &[], declarations).is_ok(),
        "{:?}",
        validate_cost_metadata(&cfg, &[], declarations)
    );

    cfg.rate_card = Some(plane_card(
        "session-plane",
        "a",
        "units: { calls: 1, per_session: 5 }",
    ));
    let errs = validate_cost_metadata(&cfg, &[], declarations)
        .expect_err("a card does not price the fee unit");
    let want = crate::diagnostics::coded::config_rate_card_invalid(
        "live.rate_card configures unit(s) per_session not declared by this plane \
         (declared: calls); remove them or fix the name",
    )
    .to_string();
    assert!(errs.contains(&want), "{errs:?}");
}

#[test]
fn test_reserved_admin_name_boundaries() {
    for name in ["apix", "api-pool", "api_portal", "adminx"] {
        assert!(
            !reserved_admin_name(name),
            "'{name}' is a boundary-safe name and must not be treated as reserved"
        );
        assert!(
            !reserved_legacy_admin_name(name),
            "'{name}' is a boundary-safe name and must not be treated as the legacy reserved name"
        );
    }
    assert!(reserved_admin_name("api"), "'api' must be reserved");
    assert!(
        reserved_legacy_admin_name("admin"),
        "'admin' must stay reserved"
    );
    assert!(
        reserved_legacy_admin_name("admin/x"),
        "'admin/x' puts admin in the first path segment and must stay reserved"
    );
    assert!(
        !reserved_admin_name("admin"),
        "'admin' is not the native-API root; it is refused by the legacy rule, not this one"
    );
}

/// OPERATOR-FROM-ADMITTED-AUTH R5: the no-mint-path refusal offers only remedies that exist: an
/// operator entry with its `settings`, or a provider whose ceiling and role binding reach `full`.
/// It never shows an empty operator word and never offers `mint`, which is not a scope.
#[test]
fn no_mint_path_names_remedies_that_exist() {
    for op in ["", "fixture-operator"] {
        let text = busbar_kernel_identity::operator::no_mint_path(op);
        assert!(text.contains("max_admin_scope: full"), "{op:?}: {text}");
        assert!(text.contains("settings"), "{op:?}: {text}");
        assert!(
            !text.contains("``"),
            "{op:?}: an empty word is shown: {text}"
        );
        assert!(
            !text.contains("`mint`"),
            "{op:?}: `mint` is offered: {text}"
        );
    }
}

/// MIGRATE-ON-BOOT r42 §9 C1 red (mc1)(2): the retired metadata carve-out keys are refused with a
/// text that names the key and the manual fix (remove it). 1.6.0 has no `--migrate-config`, so the
/// text names no such flag.
#[test]
fn a_retired_metadata_key_is_refused_with_the_manual_fix_and_no_migrate_flag() {
    for key in [
        "security.allow_metadata_hosts",
        "security.allow_all_metadata",
        "providers.p.allow_metadata_hosts",
    ] {
        let text = metadata_carve_out_retired(key);
        assert!(text.starts_with(key), "{text}");
        assert!(text.contains("remove the key"), "{text}");
        assert!(!text.contains("--migrate-config"), "{text}");
    }
}

/// The explicit plaintext acceptance the root-listener fixtures write (#359 SEC-L1).
fn fixture_plaintext() -> crate::config::min3::InsecureTransport {
    use busbar_plugin_sdk::host_side::caller::Accept;
    crate::config::min3::InsecureTransport {
        accept: Accept(Accept::PLAINTEXT),
        reason: "test fixture listener".into(),
    }
}

/// GRANT-SCOPE (ARCH-DECISIONS 7, NEEDS 576): `["*"]` is all of a kind only as the list's sole entry; a
/// wildcard beside names, or inside a name, is refused at validation for role bindings, never read as
/// "all".
#[test]
fn grant_scope_a_wildcard_is_the_sole_entry_or_refused() {
    // `allowed_pools` is the grant of the plane whose root term is `pools` (kind `pool`).
    crate::test_hooks::member_sets::declare_grant("pools", &["pool"]);
    let judged = |binding: &str| {
        let yaml = format!(
            "auth:\n  chain: [anonymous]\n  role_bindings:\n    anonymous:\n      \"*\": {binding}\n"
        );
        let mut cfg = make_root_cfg(HashMap::new());
        cfg.auth = Some(parse_auth(&yaml));
        validate(&cfg)
    };
    let wildcard_refused = |binding: &str| {
        judged(binding).err().into_iter().flatten().any(|e| {
            e.contains("role_bindings.anonymous.*.allowed_pools")
                && e.contains("must be the list's only entry")
        })
    };
    for mixed in [
        "{ allowed_pools: [\"*\", chat] }",
        "{ allowed_pools: [chat, \"*\"] }",
        "{ allowed_pools: [\"chat*\"] }",
    ] {
        assert!(wildcard_refused(mixed), "{mixed}: {:?}", judged(mixed));
    }
    for fine in [
        "{ allowed_pools: [\"*\"] }",
        "{ allowed_pools: [chat] }",
        "{ allowed_pools: [] }",
    ] {
        assert!(!wildcard_refused(fine), "{fine}: {:?}", judged(fine));
    }
}

/// BYOK-MODEL P10 (designer 2A-sec 15:48): `allow_caller_credential` is judged by the one grant-list rule
/// as every grant list is: `["*"]` is every Caller-source set only as the list's sole entry; `["*", x]`
/// or a wildcard inside a name is refused, never silently inert.
#[test]
fn a_caller_credential_wildcard_is_the_sole_entry_or_refused() {
    let judged = |binding: &str| {
        let yaml = format!(
            "auth:\n  chain: [anonymous]\n  role_bindings:\n    anonymous:\n      \"*\": {binding}\n"
        );
        let mut cfg = make_root_cfg(HashMap::new());
        cfg.auth = Some(parse_auth(&yaml));
        validate(&cfg)
    };
    let wildcard_refused = |binding: &str| {
        judged(binding).err().into_iter().flatten().any(|e| {
            e.contains("role_bindings.anonymous.*.allow_caller_credential")
                && e.contains("must be the list's only entry")
        })
    };
    for mixed in [
        "{ allow_caller_credential: [\"*\", byok] }",
        "{ allow_caller_credential: [byok, \"*\"] }",
        "{ allow_caller_credential: [\"byok*\"] }",
    ] {
        assert!(wildcard_refused(mixed), "{mixed}: {:?}", judged(mixed));
    }
    for fine in [
        "{ allow_caller_credential: [\"*\"] }",
        "{ allow_caller_credential: [byok] }",
        "{ allow_caller_credential: [] }",
    ] {
        assert!(!wildcard_refused(fine), "{fine}: {:?}", judged(fine));
    }
}

fn delegated(block: config::DelegatedMintCfg) -> Vec<String> {
    policy_errors(&root_with_auth_policy(config::AuthPolicyCfg {
        delegated_mint: block,
        ..Default::default()
    }))
}

fn enabled_block() -> config::DelegatedMintCfg {
    config::DelegatedMintCfg {
        enabled: true,
        principals: config::DelegatedPrincipalsCfg {
            ids: vec!["vk_parent".to_string()],
            ..Default::default()
        },
        max_ttl: Some("15m".to_string()),
        ..Default::default()
    }
}

#[test]
fn delegated_mint_default_and_a_complete_block_pass() {
    assert!(delegated(config::DelegatedMintCfg::default()).is_empty());
    assert!(delegated(enabled_block()).is_empty());
}

#[test]
fn delegated_mint_enabled_without_max_ttl_is_refused() {
    let errs = delegated(config::DelegatedMintCfg {
        max_ttl: None,
        ..enabled_block()
    });
    assert!(errs
        .iter()
        .any(|e| e.contains("delegated_mint") && e.contains("max_ttl")));
}

#[test]
fn delegated_mint_max_depth_outside_one_to_three_is_refused() {
    for depth in [0, 4] {
        let errs = delegated(config::DelegatedMintCfg {
            max_depth: depth,
            ..enabled_block()
        });
        assert!(
            errs.iter().any(|e| e.contains("delegated_mint.max_depth")),
            "depth {depth}: {errs:?}"
        );
    }
    for depth in [1, 3] {
        let errs = delegated(config::DelegatedMintCfg {
            max_depth: depth,
            ..enabled_block()
        });
        assert!(errs.is_empty(), "depth {depth}: {errs:?}");
    }
}

#[test]
fn delegated_mint_enabled_with_empty_principals_is_refused() {
    let errs = delegated(config::DelegatedMintCfg {
        principals: Default::default(),
        ..enabled_block()
    });
    assert!(errs.iter().any(|e| e.contains("empty principals")));
}

#[test]
fn delegated_mint_instance_that_is_not_loaded_is_refused() {
    let mut block = enabled_block();
    block
        .instances
        .insert("no-such-plane".to_string(), Default::default());
    let errs = delegated(block);
    assert!(errs
        .iter()
        .any(|e| e.contains("instances.no-such-plane") && e.contains("no loaded plane instance")));
}

#[test]
fn delegated_mint_bad_durations_and_zero_bounds_are_refused() {
    let errs = delegated(config::DelegatedMintCfg {
        max_ttl: Some("wat".to_string()),
        ..enabled_block()
    });
    assert!(errs
        .iter()
        .any(|e| e.contains("delegated_mint.max_ttl") && e.contains("not a valid duration")));
    let errs = delegated(config::DelegatedMintCfg {
        rate: config::DelegatedRateCfg {
            max: 0,
            window: "wat".to_string(),
        },
        ..enabled_block()
    });
    for needle in ["rate.max", "rate.window"] {
        assert!(
            errs.iter().any(|e| e.contains(needle)),
            "{needle}: {errs:?}"
        );
    }
}

#[test]
fn delegated_mint_instance_keys_are_not_yet_accepted() {
    let text = "delegated_mint:\n  instances:\n    p:\n      extra_scopes: {}\n";
    assert!(busbar_contract::yaml::from_str::<config::AuthPolicyCfg>(text).is_err());
    let text = "delegated_mint:\n  enabled: true\n  max_ttl: 15m\n  rate: { max: 5, window: 1m }\n";
    let parsed: config::AuthPolicyCfg = busbar_contract::yaml::from_str(text).unwrap();
    assert_eq!(parsed.delegated_mint.max_depth, 1);
    assert_eq!(parsed.delegated_mint.rate.max, 5);
}

fn verify_only_errors(
    signing_key: Option<&str>,
    verify_only: &[&str],
    delegated: bool,
) -> Vec<String> {
    let reference = |name: &str| config::secret::descriptor_reference(name);
    let mut auth = config::AuthCfg::default_none();
    auth.signing_key = signing_key.map(reference);
    auth.signing_keys_verify_only = verify_only.iter().map(|name| reference(name)).collect();
    if delegated {
        auth.policy.delegated_mint = enabled_block();
    }
    let mut cfg = make_root_cfg(HashMap::new());
    cfg.auth = Some(auth);
    validate(&cfg)
        .err()
        .unwrap_or_default()
        .into_iter()
        .filter(|e| e.contains("signing_keys_verify_only"))
        .collect()
}

#[test]
fn delegated_mint_verify_only_keys_up_to_two_distinct_pass() {
    assert!(verify_only_errors(Some("K_CUR"), &[], true).is_empty());
    assert!(verify_only_errors(Some("K_CUR"), &["K_OLD1"], true).is_empty());
    assert!(verify_only_errors(Some("K_CUR"), &["K_OLD1", "K_OLD2"], true).is_empty());
}

#[test]
fn delegated_mint_verify_only_keys_above_two_are_refused() {
    let errs = verify_only_errors(Some("K_CUR"), &["K_OLD1", "K_OLD2", "K_OLD3"], true);
    assert!(
        errs.iter().any(|e| e.contains("at most 2")),
        "three verify-only keys: {errs:?}"
    );
}

#[test]
fn delegated_mint_verify_only_key_equal_to_signing_key_is_refused() {
    let errs = verify_only_errors(Some("K_CUR"), &["K_CUR"], true);
    assert!(
        errs.iter().any(|e| e.contains("equals auth.signing_key")),
        "{errs:?}"
    );
}

#[test]
fn delegated_mint_verify_only_key_without_signing_key_is_refused() {
    let errs = verify_only_errors(None, &["K_OLD1"], true);
    assert!(
        errs.iter()
            .any(|e| e.contains("auth.signing_key is absent")),
        "{errs:?}"
    );
}

#[test]
fn delegated_mint_verify_only_keys_parse_as_secret_refs_beside_signing_key() {
    let parsed: config::AuthDeployCfg = busbar_contract::yaml::from_str(
        "signing_key: { module: fixture-source, settings: { slot: CUR } }\n\
         signing_keys_verify_only:\n  - { module: fixture-source, settings: { slot: OLD } }\n",
    )
    .unwrap();
    assert_eq!(parsed.signing_keys_verify_only.len(), 1);
    assert_ne!(
        parsed.signing_key.unwrap(),
        parsed.signing_keys_verify_only[0]
    );
}

#[test]
fn delegated_mint_max_ttl_above_24h_is_refused() {
    for ttl in ["25h", "2d"] {
        let errs = delegated(config::DelegatedMintCfg {
            max_ttl: Some(ttl.to_string()),
            ..enabled_block()
        });
        assert!(
            errs.iter()
                .any(|e| e.contains("delegated_mint.max_ttl") && e.contains("24h hard cap")),
            "{ttl}: {errs:?}"
        );
    }
    let errs = delegated(config::DelegatedMintCfg {
        max_ttl: Some("24h".to_string()),
        ..enabled_block()
    });
    assert!(errs.is_empty(), "24h is the cap itself: {errs:?}");
}

#[test]
fn watch_lines_enforce_the_approved_ceiling_and_memory_must_be_addressable() {
    let mut limits = config::LimitsResolved {
        plane_watch_lines: 4096,
        ..Default::default()
    };
    let mut errors = Vec::new();
    super::validate_limits(&limits, &mut errors);
    assert!(errors.is_empty());
    limits.plane_watch_lines = 4097;
    super::validate_limits(&limits, &mut errors);
    assert!(errors
        .iter()
        .any(|error| error.contains("plane_watch_lines")));
    errors.clear();
    limits.plane_watch_lines = 0;
    limits.watch_memory_bytes = usize::MAX;
    super::validate_limits(&limits, &mut errors);
    assert!(errors
        .iter()
        .any(|error| error.contains("watch_memory_bytes")));
}

#[test]
fn delegated_ttl_cap_secs_admits_n_and_refuses_n_plus_one() {
    assert_eq!(crate::config::auth::DELEGATED_TTL_CAP_SECS, 86_400);
    // Exactly 24 h is admitted, whichever unit writes it.
    for at_cap in ["86400s", "1440m", "24h", "1d"] {
        let errs = delegated(config::DelegatedMintCfg {
            max_ttl: Some(at_cap.to_string()),
            ..enabled_block()
        });
        assert!(errs.is_empty(), "{at_cap}: {errs:?}");
    }
    // One second more is refused for the hard cap.
    let errs = delegated(config::DelegatedMintCfg {
        max_ttl: Some("86401s".to_string()),
        ..enabled_block()
    });
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert!(
        errs[0].contains("auth.policy.delegated_mint.max_ttl 86401s is above the 24h hard cap"),
        "{errs:?}"
    );
}

// ---- F3 signoff: published config bounds at their boundary -------------------------------------

/// One member set of one member, its affinity and failover as given, judged by the plane-neutral
/// member-set rules: the refusals that name `needle`.
fn member_set_refusals(
    affinity: Option<config::AffinityCfg>,
    failover: Option<config::FailoverCfg>,
    needle: &str,
) -> Vec<String> {
    let set = config::member_sets::MemberSetCfg {
        members: vec![config::member_sets::MemberRef {
            name: "m".to_string(),
            weight: 1,
            tier: None,
            attempt_timeout_ms: None,
            tags: Vec::new(),
            capacity: Default::default(),
            attrs: Default::default(),
        }],
        affinity,
        failover,
        ..Default::default()
    };
    let words = busbar_contract::member_set::MemberSetWords {
        set: "pool",
        sets: "pools",
        member: "model",
        members: "models",
    };
    let mut errors = Vec::new();
    member_sets::judge_member_set(words, "p", &set, &|_| false, &mut errors);
    errors.retain(|e| e.contains(needle));
    errors
}

/// LIM-MAX_AFFINITY_HEADER_NAME_LEN: an affinity header name of 64 characters is accepted; one of
/// 65 is refused with BUSBAR-3108.
#[test]
fn max_affinity_header_name_len_admits_n_and_refuses_n_plus_one() {
    assert_eq!(MAX_AFFINITY_HEADER_NAME_LEN, 64);
    let named = |len: usize| {
        Some(config::AffinityCfg {
            mode: config::AffinityMode::Session,
            header_name: Some("x".repeat(len)),
        })
    };
    assert_eq!(
        member_set_refusals(named(64), None, "affinity.header_name"),
        Vec::<String>::new(),
        "a 64-character header name is accepted"
    );
    let refused = member_set_refusals(named(65), None, "affinity.header_name");
    assert!(
        refused
            .iter()
            .any(|e| e.starts_with("BUSBAR-3108") && e.contains("is 65 chars; must be <= 64")),
        "a 65-character header name is refused: {refused:?}"
    );
}

/// LIM-MAX_FAILOVER_DEADLINE_SECS: a failover budget of 86,400 s (24 h) is accepted; 86,401 s is
/// refused with BUSBAR-3106.
#[test]
fn max_failover_deadline_secs_fires_at_its_published_value() {
    assert_eq!(config::MAX_FAILOVER_DEADLINE_SECS, 86_400);
    let budget = |timeout_secs: u64| {
        Some(config::FailoverCfg {
            timeout_secs,
            exclusions: None,
            max_hops: config::DEFAULT_FAILOVER_CAP,
        })
    };
    assert_eq!(
        member_set_refusals(None, budget(86_400), "failover.timeout_secs"),
        Vec::<String>::new(),
        "a 24 h failover budget is accepted"
    );
    let refused = member_set_refusals(None, budget(86_401), "failover.timeout_secs");
    assert!(
        refused
            .iter()
            .any(|e| e.starts_with("BUSBAR-3106") && e.contains("exceeds the maximum of 86400 s")),
        "one second past 24 h is refused: {refused:?}"
    );
}

/// LIM-DELEGATED_TTL_CAP_SECS: `delegated_mint.max_ttl` of 86,400 s (24 h) is accepted; 86,401 s
/// is refused as above the 24 h hard cap.
#[test]
fn delegated_ttl_cap_secs_fires_at_its_published_value() {
    assert_eq!(config::auth::DELEGATED_TTL_CAP_SECS, 86_400);
    let ttl = |max_ttl: &str| {
        delegated(config::DelegatedMintCfg {
            max_ttl: Some(max_ttl.to_string()),
            ..enabled_block()
        })
    };
    assert!(
        ttl("86400s").is_empty(),
        "a 24 h delegate max_ttl is accepted: {:?}",
        ttl("86400s")
    );
    assert!(ttl("24h").is_empty());
    let refused = ttl("86401s");
    assert!(
        refused
            .iter()
            .any(|e| e.contains("delegated_mint.max_ttl 86401s is above the 24h hard cap")),
        "one second past 24 h is refused: {refused:?}"
    );
}

/// LIM-VERIFY_ONLY_KEYS_MAX: `auth.signing_keys_verify_only` may list 2 keys; a third is refused.
#[test]
fn verify_only_keys_max_admits_n_and_refuses_n_plus_one() {
    assert_eq!(config::auth::VERIFY_ONLY_KEYS_MAX, 2);
    assert_eq!(
        verify_only_errors(Some("K_CUR"), &["K_OLD1", "K_OLD2"], true),
        Vec::<String>::new(),
        "two verify-only keys are accepted"
    );
    let refused = verify_only_errors(Some("K_CUR"), &["K_OLD1", "K_OLD2", "K_OLD3"], true);
    assert!(
        refused
            .iter()
            .any(|e| e.contains("lists 3 keys; at most 2 are allowed")),
        "a third verify-only key is refused: {refused:?}"
    );
}
