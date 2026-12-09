// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_plugin_sdk::host_side::caller::Accept;

#[test]
fn outbound_credential_policy_uses_adopted_defaults_and_retains_overrides() {
    assert_eq!(
        parse_min3(&deploy("providers: {}\n")).unwrap().outbound,
        crate::custody::CredPolicy::DEFAULT
    );
    let cfg = deploy("providers: {}\nauth: {outbound: {refresh_ahead_s: 0, min_mint_interval_s: 60, mint_deadline_s: 120, max_keys_per_instance: 17, max_hold_s: 604800}}\n");
    let policy = parse_min3(&cfg).unwrap().outbound;
    assert_eq!(policy.refresh_ahead_s, 0);
    assert_eq!(policy.min_mint_interval_s, 60);
    assert_eq!(policy.mint_deadline_s, 120);
    assert_eq!(policy.max_keys_per_instance, 17);
    assert_eq!(policy.max_hold_s, 604800);
    let mut errors = Vec::new();
    let auth = crate::config::resolve_auth(
        cfg.auth.as_ref().unwrap(),
        &cfg.identity_providers,
        &mut errors,
    );
    assert!(errors.is_empty());
    let authored = serde_json::to_value(auth.authoring(&crate::seal::acquire())).unwrap();
    assert_eq!(
        authored["outbound"],
        serde_json::json!({"refresh_ahead_s":0,"min_mint_interval_s":60,"mint_deadline_s":120,"max_keys_per_instance":17,"max_hold_s":604800})
    );
    let partial = parse_min3(&deploy(
        "providers: {}\nauth: {outbound: {max_keys_per_instance: 2}}\n",
    ))
    .unwrap();
    assert_eq!(
        partial.outbound.refresh_ahead_s,
        crate::custody::CredPolicy::DEFAULT.refresh_ahead_s
    );
}

#[test]
fn outbound_credential_policy_refuses_invalid_types_and_adopted_bounds() {
    for value in [
        "null",
        "[]",
        "{refresh_ahead_s: -1}",
        "{mint_deadline_s: 1.5}",
        "{max_hold_s: null}",
        "{unknown: 1}",
        "{max_keys_per_instance: 4294967296}",
    ] {
        let yaml = format!("providers: {{}}\nauth: {{outbound: {value}}}\n");
        assert!(
            crate::config::deploy_from_yaml_str(&yaml, &crate::config::Grammar::empty()).is_err(),
            "{value}"
        );
    }
    for (key, value) in [
        ("refresh_ahead_s", 3601),
        ("min_mint_interval_s", 0),
        ("min_mint_interval_s", 61),
        ("mint_deadline_s", 0),
        ("mint_deadline_s", 121),
        ("max_keys_per_instance", 0),
        ("max_hold_s", 59),
        ("max_hold_s", 604801),
    ] {
        let yaml = format!("providers: {{}}\nauth: {{outbound: {{{key}: {value}}}}}\n");
        let errors = parse_min3(&deploy(&yaml))
            .err()
            .expect("invalid range refused");
        assert!(errors
            .iter()
            .any(|why| why.contains(&format!("auth.outbound.{key}"))));
    }
}

#[test]
fn unknown_key_refresh_policy_keeps_adopted_default_and_minimum() {
    assert_eq!(
        parse_min3(&deploy("providers: {}\n"))
            .unwrap()
            .unknown_key_refresh_s,
        30
    );
    for (written, expected) in [(0, 5), (4, 5), (5, 5), (17, 17)] {
        let cfg = deploy(&format!(
            "providers: {{}}\nauth: {{unknown_key_refresh_s: {written}}}\n"
        ));
        assert_eq!(parse_min3(&cfg).unwrap().unknown_key_refresh_s, expected);
    }
    for value in ["null", "-1", "1.5", "[]"] {
        let yaml = format!("providers: {{}}\nauth: {{unknown_key_refresh_s: {value}}}\n");
        assert!(
            crate::config::deploy_from_yaml_str(&yaml, &crate::config::Grammar::empty()).is_err()
        );
    }
}

#[test]
fn issued_kind_grants_are_explicit_per_configured_provider() {
    let cfg = deploy("providers: {}\nidentity-providers:\n  none: {module: verifier}\n  empty: {module: verifier, issued_kinds: []}\n  allowed: {module: verifier, issued_kinds: [signed]}\n");
    let parsed = parse_min3(&cfg).unwrap();
    assert!(!parsed.issued_kinds.contains_key("none"));
    assert!(parsed.issued_kinds.get("empty").unwrap().is_empty());
    assert_eq!(
        parsed
            .issued_kinds
            .get("allowed")
            .unwrap()
            .iter()
            .map(AsRef::as_ref)
            .collect::<Vec<&str>>(),
        ["signed"]
    );
    let authored =
        serde_json::to_value(cfg.identity_providers["allowed"].authoring(&crate::seal::acquire()))
            .unwrap();
    assert_eq!(authored["issued_kinds"], serde_json::json!(["signed"]));
    assert!(authored["settings"].get("issued_kinds").is_none());
}

#[test]
fn issued_kind_grants_reject_null_nontext_blank_and_duplicates() {
    for value in ["null", "signed", "[null]", "[1]", "{}"] {
        let yaml = format!("providers: {{}}\nidentity-providers:\n  verifier: {{module: verifier, issued_kinds: {value}}}\n");
        assert!(
            crate::config::deploy_from_yaml_str(&yaml, &crate::config::Grammar::empty()).is_err(),
            "{value}"
        );
    }
    for value in ["['']", "['  ']", "[signed, signed]"] {
        let yaml = format!("providers: {{}}\nidentity-providers:\n  verifier: {{module: verifier, issued_kinds: {value}}}\n");
        let errors = parse_min3(&deploy(&yaml))
            .err()
            .expect("invalid grant refused");
        assert!(errors
            .iter()
            .any(|why| why.contains("identity-providers.verifier.issued_kinds")));
    }
}

#[test]
fn verdict_cache_policy_uses_adopted_defaults_and_explicit_overrides() {
    let defaults = parse_min3(&deploy("providers: {}\n")).unwrap();
    assert_eq!(
        defaults.verdict_cache,
        crate::auth::verdicts::VerdictPolicy::DEFAULT
    );
    let configured = parse_min3(&deploy(
        "providers: {}\nauth:\n  verdict_cache:\n    default_ttl_s: 17\n    max_ttl_s: 40\n    max_entries: 0\n    max_identity_bytes: 1024\n",
    ))
    .unwrap();
    assert_eq!(configured.verdict_cache.default_ttl_s, 17);
    assert_eq!(configured.verdict_cache.max_ttl_s, 40);
    assert_eq!(configured.verdict_cache.max_entries, 0);
    assert_eq!(configured.verdict_cache.max_identity_bytes, 1024);
    let partial = parse_min3(&deploy(
        "providers: {}\nauth: {verdict_cache: {max_entries: 13}}\n",
    ))
    .unwrap();
    assert_eq!(partial.verdict_cache.max_entries, 13);
    assert_eq!(partial.verdict_cache.default_ttl_s, 300);
    assert_eq!(partial.verdict_cache.max_ttl_s, 3600);
    assert_eq!(partial.verdict_cache.max_identity_bytes, 8192);
}

#[test]
fn verdict_cache_policy_rejects_invalid_types_keys_and_ttl_range() {
    for value in [
        "null",
        "[]",
        "{max_entries: -1}",
        "{max_entries: 1.5}",
        "{max_entries: 4294967296}",
        "{max_entries: null}",
        "{unexpected: 1}",
    ] {
        let yaml = format!("providers: {{}}\nauth: {{verdict_cache: {value}}}\n");
        assert!(
            crate::config::deploy_from_yaml_str(&yaml, &crate::config::Grammar::empty()).is_err(),
            "invalid cache policy must refuse: {value}"
        );
    }
    for max in [0, 86_401] {
        let yaml = format!("providers: {{}}\nauth: {{verdict_cache: {{max_ttl_s: {max}}}}}\n");
        let errors = parse_min3(&deploy(&yaml)).err().expect("TTL range refused");
        assert!(errors
            .iter()
            .any(|error| error.contains("auth.verdict_cache.max_ttl_s")));
    }
}

#[test]
fn verdict_cache_overrides_survive_resolved_auth_authoring() {
    let deploy = deploy(
        "providers: {}\nauth: {chain: [], verdict_cache: {default_ttl_s: 0, max_ttl_s: 86400, max_entries: 7, max_identity_bytes: 512}}\n",
    );
    let mut errors = Vec::new();
    let auth = crate::config::resolve_auth(
        deploy.auth.as_ref().expect("auth configured"),
        &deploy.identity_providers,
        &mut errors,
    );
    assert!(errors.is_empty());
    let authored = serde_json::to_value(auth.authoring(&crate::seal::acquire())).unwrap();
    assert_eq!(
        authored["verdict_cache"],
        serde_json::json!({
            "default_ttl_s": 0,
            "max_ttl_s": 86400,
            "max_entries": 7,
            "max_identity_bytes": 512
        })
    );
}

fn transport(yaml: &str) -> Result<InsecureTransport, String> {
    let doc: InsecureTransportDoc =
        busbar_contract::yaml::from_str(yaml).map_err(|e| e.to_string())?;
    doc.resolve("auth.example")
}

#[test]
fn insecure_transport_accepts_one_word_or_a_list() {
    let t = transport("{ accept: plaintext, reason: \"legacy db, CHG-12\" }").expect("parses");
    assert_eq!(t.accept, Accept(Accept::PLAINTEXT));
    assert_eq!(t.accept_words(), ["plaintext"]);
    let t = transport("{ accept: [plaintext, unverified_tls], reason: r }").expect("both");
    assert_eq!(t.accept, Accept(Accept::PLAINTEXT | Accept::UNVERIFIED_TLS));
    let t = transport("{ accept: [unverified_tls], reason: r }").expect("list of one");
    assert_eq!(t.accept, Accept(Accept::UNVERIFIED_TLS));
}

#[test]
fn insecure_transport_refusals_are_busbar_3163_naming_the_key() {
    for (yaml, key) in [
        ("{ accept: [], reason: r }", "accept"),
        ("{ accept: [plaintext, plaintext], reason: r }", "accept"),
        ("{ accept: plaintext }", "reason"),
        ("{ accept: plaintext, reason: \"\" }", "reason"),
        ("{ accept: plaintext, reason: \"  \" }", "reason"),
        (
            "{ accept: plaintext, reason: \"<why this instance needs it>\" }",
            "reason",
        ),
        ("{ accept: plaintext, reason: \"two\\nlines\" }", "reason"),
    ] {
        let err = transport(yaml).expect_err(yaml);
        assert!(err.starts_with("BUSBAR-3163"), "{yaml}: {err}");
        assert!(
            err.contains(&format!("auth.example.insecure_transport.{key}")),
            "{yaml}: {err}"
        );
    }
    let long = format!("{{ accept: plaintext, reason: \"{}\" }}", "x".repeat(257));
    assert!(transport(&long).expect_err("257").contains("256"));
    let ok = format!("{{ accept: plaintext, reason: \"{}\" }}", "x".repeat(256));
    transport(&ok).expect("256 is the limit");
}

#[test]
fn insecure_transport_refuses_bad_words_and_unknown_keys() {
    assert!(transport("{ accept: yes, reason: r }").is_err());
    assert!(transport("{ accept: plaintext, reason: r, extra: 1 }")
        .expect_err("unknown key")
        .contains("unknown field"));
    assert!(transport("{ reason: r }").is_err(), "accept is required");
}

#[test]
fn the_warning_line_carries_the_instance_reason_and_removal_advice() {
    let t =
        transport("{ accept: unverified_tls, reason: \"AD DC cert expired\" }").expect("parses");
    let line = t.warning_line(
        "auth.example",
        "example",
        &["dc1.corp:636 (tcp+tls, certificate not verified)".to_owned()],
    );
    assert!(line.starts_with("BUSBAR-3162: auth.example (module example) runs with insecure_transport: accept unverified_tls for dc1.corp:636"), "{line}");
    assert!(line.contains("Reason: \"AD DC cert expired\"."), "{line}");
    assert!(
        line.ends_with(
            "Remove auth.example.insecure_transport once the server offers verifiable TLS."
        ),
        "{line}"
    );
    let none = t.warning_line("auth.example", "example", &[]);
    assert!(
        none.contains("no declared endpoint uses this yet"),
        "{none}"
    );
}

fn deploy(yaml: &str) -> crate::config::DeployCfg {
    crate::config::deploy_from_yaml_str(yaml, &crate::config::Grammar::empty())
        .unwrap_or_else(|e| panic!("the config parses: {e}"))
}

/// TRANSPORT-SECURITY-POLICY §4: every refusal names the instance's path in the file and the key;
/// an `insecure_transport` refusal is BUSBAR-3163. One load reports every instance's refusal.
#[test]
fn insecure_transport_refusals_name_the_instance_path() {
    let refused = parse_min3(&deploy(
        r#"
providers: {}
store:
  module: postgres
  insecure_transport: { accept: plaintext }
hooks:
  web:
    module: webrequest
    insecure_transport: { accept: yes, reason: "loopback test hook" }
export:
  siem:
    module: otlp
    insecure_transport: { accept: plaintext, reason: "collector sidecar", until: 2027 }
"#,
    ))
    .err()
    .expect("refused");
    for want in [
        "BUSBAR-3163: store.insecure_transport.reason",
        "BUSBAR-3163: hooks.web.insecure_transport.accept",
        "BUSBAR-3163: export.siem.insecure_transport.until",
    ] {
        assert!(
            refused.iter().any(|r| r.starts_with(want)),
            "{want}: {refused:?}"
        );
    }
}

/// Policy §4: the acceptance lands in the instance's `InstanceLimits.accept`, and the key
/// never reaches the plugin: the bag it is bound from is `settings` alone.
#[test]
fn insecure_transport_is_the_instance_s_accept_and_never_its_settings() {
    let deploy = deploy(
        r#"
providers: {}
store:
  module: postgres
  settings: { url: "postgres://db.internal/busbar?sslmode=disable" }
  insecure_transport: { accept: plaintext, reason: "pg sidecar on the pod network, INFRA-142" }
secrets:
  vault:
    module: vault
    insecure_transport: { accept: [plaintext, unverified_tls], reason: "dev vault, CHG-9" }
"#,
    );
    let cfg = crate::config::resolve(&deploy, &std::collections::HashMap::new()).expect("resolves");
    let store = crate::appbuild::instance_limits(&cfg, "store", "store");
    assert_eq!(store.accept, Accept(Accept::PLAINTEXT));
    assert_eq!(store.timeout_ms, 0, "no limits key: the kind's default");
    let vault = crate::appbuild::instance_limits(&cfg, "secrets", "vault");
    assert_eq!(
        vault.accept,
        Accept(Accept::PLAINTEXT | Accept::UNVERIFIED_TLS)
    );
    assert_eq!(
        crate::appbuild::instance_limits(&cfg, "secrets", "other").accept,
        Accept::default(),
        "absent = verified TLS only"
    );
    assert_eq!(
        cfg.store.as_ref().expect("store").settings.key_names(),
        ["url"],
        "insecure_transport is stripped before binding"
    );
}

/// A deployment read under a grammar that admits one plane instance per name, each section written
/// under its root term, which for these planes is the plane key (`tools:`, `agents:`; DESIGN-REFINE G2).
fn plane_deploy(yaml: &str, instances: &[&str]) -> crate::config::DeployCfg {
    use crate::config::grammar::{Item, ItemKind, Standing};
    let grammar = crate::config::Grammar::new(Default::default(), Default::default(), Vec::new())
        .with_items(
            instances
                .iter()
                .map(|name| Item {
                    kind: ItemKind::Section,
                    name: (*name).to_owned(),
                    module: format!("plane-{name}"),
                    image: "linked".to_owned(),
                    standing: Standing::Counts,
                })
                .collect(),
        )
        .with_section_keys(
            instances
                .iter()
                .map(|name| ((*name).to_owned(), (*name).to_owned())),
        );
    crate::config::deploy_from_yaml_str(yaml, &grammar)
        .unwrap_or_else(|e| panic!("the config parses: {e}"))
}

/// AGREED 2026-11-16 ~19:05Z, TRANSPORT-SECURITY-POLICY §4 (#297): a plane instance takes
/// `insecure_transport` from its own section, parsed like every other kind. It is core's key: it
/// lands in the instance's `InstanceLimits.accept` and never reaches the plane's bag.
#[test]
fn a_plane_sections_insecure_transport_is_the_instance_s_accept_and_never_its_bag() {
    let deploy = plane_deploy(
        r#"
providers: {}
tools:
  docs: { url: "http://127.0.0.1:9000/docs" }
  insecure_transport: { accept: plaintext, reason: "loopback test upstream" }
agents:
  peer: { url: "https://agent.example/peer" }
"#,
        &["tools", "agents"],
    );
    let bag = deploy
        .instance_sections
        .get("tools")
        .expect("the tools section");
    assert!(
        bag.get("insecure_transport").is_none(),
        "insecure_transport is lifted off before the plane sees its section: {bag:?}"
    );
    assert!(bag.get("docs").is_some(), "the plane keeps its own entries");
    let cfg = crate::config::resolve(&deploy, &std::collections::HashMap::new()).expect("resolves");
    assert_eq!(
        crate::appbuild::instance_limits(&cfg, "tools", "tools").accept,
        Accept(Accept::PLAINTEXT)
    );
    assert_eq!(
        cfg.min3
            .insecure_transport
            .get(&(Box::from("tools"), Box::from("tools")))
            .map(|t| &*t.reason),
        Some("loopback test upstream")
    );
    assert_eq!(
        crate::appbuild::instance_limits(&cfg, "agents", "agents").accept,
        Accept::default(),
        "a plane section without the key: verified TLS only"
    );
    assert!(cfg.instance_sections()["tools"]
        .get("insecure_transport")
        .is_none());
}

/// Policy §4: a plane section's `insecure_transport` is judged by the one grammar every kind uses;
/// each refusal is BUSBAR-3163 naming `<section>.insecure_transport[.<key>]`.
#[test]
fn a_plane_sections_insecure_transport_refusals_are_busbar_3163_naming_the_section() {
    let refused = parse_min3(&plane_deploy(
        r#"
providers: {}
tools:
  insecure_transport: { accept: yes, reason: "loopback test upstream" }
agents:
  insecure_transport: { accept: plaintext }
"#,
        &["tools", "agents"],
    ))
    .err()
    .expect("refused");
    for want in [
        "BUSBAR-3163: tools.insecure_transport.accept",
        "BUSBAR-3163: agents.insecure_transport.reason",
    ] {
        assert!(
            refused.iter().any(|r| r.starts_with(want)),
            "{want}: {refused:?}"
        );
    }
}

const UPSTREAMS: &str = r#"
providers: {}
upstreams:
  docs:
    url: https://docs.example/v1
    auth: example-outbound
    upstream_credentials: passthrough
  agent:
    url: https://agent.example/peer
    auth: { bearer: { module: file, settings: { path: /run/agent-token } }, cache_max_s: 300 }
  search:
    url: https://search.example/api
    auth: { api_key: { header: X-Api-Key, secret: { module: file, settings: { path: /run/search-key } } } }
  local:
    command: { argv: [/opt/tools/server] }
"#;

/// IF §12.1, §12.18: the top-level `upstreams:` section is config grammar, and each entry's `auth` and
/// `upstream_credentials` are parsed into the upstream's binding (the rest of the entry is W1-K1's).
#[test]
fn declared_registration_entries_carry_their_binding() {
    let upstreams = parsed_registrations(UPSTREAMS).expect("parses");
    let docs = &upstreams["docs"];
    assert!(
        matches!(
            &docs.auth,
            Some(UpstreamAuthCfg { form: UpstreamAuthForm::Instance(name), cache_max_s: None, .. })
                if &**name == "example-outbound"
        ),
        "the operator form names an auth instance"
    );
    assert_eq!(docs.upstream_credentials, Some(UpstreamCreds::Passthrough));
    assert!(matches!(
        &upstreams["agent"].auth,
        Some(UpstreamAuthCfg {
            form: UpstreamAuthForm::Bearer(SecretRef::Source(_)),
            cache_max_s: Some(300),
            ..
        })
    ));
    assert!(matches!(
        &upstreams["search"].auth,
        Some(UpstreamAuthCfg {
            form: UpstreamAuthForm::ApiKey { header, secret: SecretRef::Source(_) },
            cache_max_s: None,
            ..
        }) if &**header == "X-Api-Key"
    ));
    assert!(
        upstreams["local"].auth.is_none(),
        "an upstream with neither key has no binding"
    );
}

/// IF §12.18: `auth` is an instance name or exactly one core-vocabulary form; anything else is refused naming
/// the upstream.
#[test]
fn an_upstream_auth_with_two_forms_or_an_unknown_one_is_refused() {
    let refused = parsed_registrations(
        r#"
providers: {}
upstreams:
  two:
    url: https://two.example
    auth: { bearer: { module: file, settings: { path: /run/a } }, api_key: { header: X-Key, secret: { module: file, settings: { path: /run/b } } } }
  odd:
    url: https://odd.example
    auth: { basic: someone }
  creds:
    url: https://creds.example
    upstream_credentials: borrowed
"#,
    )
    .err()
    .expect("refused");
    for want in [
        "upstreams.two.auth",
        "upstreams.odd.auth",
        "upstreams.creds.upstream_credentials",
    ] {
        assert!(
            refused.iter().any(|r| r.contains(want)),
            "{want}: {refused:?}"
        );
    }
}

/// IF §12.1: a bad `upstreams.<name>` entry refuses the config at load (and so at `--validate`), not first at boot.
#[test]
fn a_bad_upstream_entry_refuses_the_config_at_load() {
    let refused = crate::upstreams::declared(
        "plane",
        &busbar_contract::secure::SecureJson::from_value(&busbar_contract::json::json!({
            "servers": {"nowhere": {}}
        }))
        .unwrap(),
        &["/servers/*"],
        &crate::plugin_config::upstream_anchor,
    )
    .err()
    .expect("refused at load");
    assert!(
        refused
            .iter()
            .any(|r| r.contains("plane/servers/nowhere") && r.contains("url:")),
        "{refused:?}"
    );
}

/// LEDGER S-R12 (cut-root/TESTS.tsv:306, restored on the native registration): an operator who pastes the secret
/// itself where a member's credential REFERENCE belongs (in each of the forms that take one, in each shape the
/// deleted per-hop test pasted it) is refused at load, and the refusal names the member and the key and never
/// repeats the secret.
#[test]
fn a_secret_pasted_as_its_reference_is_never_echoed_in_the_refusal() {
    const SECRET: &str = "sk-live-4f9QzX7pL2mV8rT1";
    let pasted = [
        format!("{{{SECRET}}}"),
        format!("{{{SECRET}: {{file: /x}}}}"),
        SECRET.to_string(),
        format!("'{SECRET}'"),
        format!("{{env: {{{SECRET}: 1}}}}"),
        format!("{{file: [{SECRET}]}}"),
        format!("{{module: file, settings: {SECRET}}}"),
        format!("{{module: [{SECRET}]}}"),
        format!("{{template: {SECRET}}}"),
    ];
    for secret in &pasted {
        for (key, auth) in [
            ("bearer", format!("{{bearer: {secret}}}")),
            (
                "api_key.secret",
                format!("{{api_key: {{header: x-api-key, secret: {secret}}}}}"),
            ),
            (
                "token_exchange.subject_token",
                format!(
                    "{{token_exchange: {{token_url: 'https://api.example.com/token', resource: \
                     'https://api.example.com', subject_token: {secret}}}}}"
                ),
            ),
        ] {
            let yaml = format!(
                "servers: {{planner: {{url: 'https://api.example.com/planner', auth: {auth}}}}}"
            );
            let doc: busbar_contract::yaml::Value =
                busbar_contract::yaml::from_str(&yaml).expect("the operator's YAML parses");
            let authored = busbar_contract::secure::SecureJson::from_value(
                &busbar_contract::json::to_value(&doc).expect("as JSON"),
            )
            .expect("in custody");
            let refused = crate::upstreams::declared(
                "plane",
                &authored,
                &["/servers/*"],
                &crate::plugin_config::upstream_anchor,
            )
            .err()
            .unwrap_or_else(|| panic!("`{key}: {secret}` is refused at load"));
            for line in &refused {
                assert!(
                    !line.contains(SECRET),
                    "the refusal for `{key}: {secret}` echoes the secret: {line}"
                );
            }
            assert!(
                refused
                    .iter()
                    .any(|line| line.contains(&format!("plane/servers/planner.auth.{key}"))),
                "the refusal for `{key}: {secret}` names the member and the key: {refused:?}"
            );
        }
    }
}

// These fixtures exercise core entry grammar; the former top-level section is no longer admitted.
fn parsed_registrations(yaml: &str) -> Result<BTreeMap<Box<str>, UpstreamCfg>, Vec<String>> {
    let doc: busbar_contract::yaml::Value = busbar_contract::yaml::from_str(yaml).unwrap();
    let section = busbar_contract::json::to_value(doc.get("upstreams").unwrap()).unwrap();
    let mut out = BTreeMap::new();
    let mut refused = Vec::new();
    for (name, entry) in section.as_object().unwrap() {
        match parse_upstream_entry(
            &format!("upstreams.{name}"),
            entry,
            &busbar_contract::secret_ref::Sugars::default(),
        ) {
            Ok(cfg) => {
                out.insert(Box::<str>::from(name), cfg);
            }
            Err(mut errors) => refused.append(&mut errors),
        }
    }
    if refused.is_empty() {
        Ok(out)
    } else {
        Err(refused)
    }
}

#[test]
fn top_level_upstreams_is_refused_with_registration_guidance() {
    let errors = crate::config::deploy_from_yaml_str(UPSTREAMS, &crate::config::Grammar::empty())
        .expect_err("retired core key");
    assert!(errors.to_string().contains("registration"));
}

/// PRD-4: a 1.5.5-shaped config (every instance block with only its 1.5.5 keys) carries no MIN-3 key; every new key
/// is additive. Since 01149013b8 (`module` required on a secret instance; "legacy conversion belongs to
/// migrate-on-boot") the module-keyed secret block is refused, pointing the operator at the upgrade; as the upgrade
/// writes it (`module` named after the key, busbar-migrate secret_instances) the config parses unchanged otherwise.
#[test]
fn a_1_5_5_shaped_config_parses_and_carries_no_min3_keys() {
    let unconverted =
        crate::config::deploy_from_yaml_str(LEGACY_1_5_5, &crate::config::Grammar::empty())
            .expect_err("a module-keyed secret instance needs the upgrade");
    let text = unconverted.to_string();
    assert!(
        text.contains("secrets.vault")
            && text.contains("missing field `module`")
            && text.contains("1.6.0 upgrade")
            && text.contains("docs/migration-1.6"),
        "{text}"
    );
    let deploy = deploy(&LEGACY_1_5_5.replace(
        "  vault:\n    settings:",
        "  vault:\n    module: vault\n    settings:",
    ));
    let min3 = parse_min3(&deploy).expect("nothing to refuse");
    assert!(min3 == Min3Config::default(), "no MIN-3 key was written");
}

const LEGACY_1_5_5: &str = r#"
providers: {}
store:
  module: sqlite
  settings: { db_path: /var/lib/busbar/busbar.db }
secrets:
  vault:
    settings: { addr: "https://vault.internal:8200" }
identity-providers:
  corp-ldap:
    module: ldap
    settings: { url: "ldaps://dc1.corp:636" }
hooks:
  pii:
    module: pii-scan
    timeout_ms: 20
export:
  metrics:
    module: prometheus
"#;

/// `<kind>.<name>.limits` is not a config key: an instance block of every kind that carries it is refused as an
/// unknown field naming `limits` (an instance runs at its kind's defaults; `insecure_transport` stays).
#[test]
fn a_limits_key_on_any_instance_is_refused_as_unknown() {
    for (kind, block) in [
        (
            "store",
            "store:\n  module: sqlite\n  limits: { timeout_ms: 5000 }\n",
        ),
        (
            "secrets",
            "secrets:\n  vault:\n    limits: { connect_timeout_ms: 2000 }\n",
        ),
        (
            "identity-providers",
            "identity-providers:\n  corp-ldap:\n    module: ldap\n    limits: { max_inflight: 4 }\n",
        ),
        (
            "hooks",
            "hooks:\n  pii:\n    module: pii-scan\n    limits: { stream_stall_ms: 5000 }\n",
        ),
        (
            "export",
            "export:\n  traces:\n    module: otlp\n    limits: { timeout_ms: 3000 }\n",
        ),
    ] {
        let yaml = format!("providers: {{}}\n{block}");
        let refused = crate::config::deploy_from_yaml_str(&yaml, &crate::config::Grammar::empty())
            .err()
            .unwrap_or_else(|| panic!("{kind}: `limits` is accepted"));
        let text = refused.to_string();
        assert!(
            text.contains("limits") && text.contains("unknown field"),
            "{kind}: {text}"
        );
    }
}

/// A 1.5.5-shaped config still parses with the key gone: the hook keeps its 1.5.5 `timeout_ms`, and
/// `insecure_transport` (kept) lands in the instance's `accept` while every number stays the kind's default.
#[test]
fn a_1_5_5_shaped_config_with_hook_timeout_ms_parses_and_instances_run_at_kind_defaults() {
    let deploy = deploy(
        r#"
providers: {}
store:
  module: sqlite
  settings: { db_path: /var/lib/busbar/busbar.db }
hooks:
  pii:
    module: pii-scan
    timeout_ms: 20
"#,
    );
    assert_eq!(deploy.hooks["pii"].timeout_ms, Some(20));
    let cfg = crate::config::resolve(&deploy, &std::collections::HashMap::new()).expect("resolves");
    let store = crate::appbuild::instance_limits(&cfg, "store", "store");
    assert_eq!(
        (
            store.timeout_ms,
            store.connect_timeout_ms,
            store.max_inflight
        ),
        (0, 0, 0),
        "0 is the kind's default in every number"
    );
}

fn provisioning_deploy(block: &str) -> crate::config::DeployCfg {
    deploy(&format!(
        "identity-providers:\n  scim:\n    module: directory\n    provisioning: {block}\n"
    ))
}

#[test]
fn provisioning_reads_clients_link_and_guard_outside_plugin_settings() {
    let deploy = provisioning_deploy("{clients: ['Client A'], link: {index: email, auth: [corp], refresh_ms: 1000}, guard: {max: 50, window_s: 3600}}");
    let parsed = parse_provisioning(&deploy).expect("approved provisioning grammar");
    assert_eq!(parsed.len(), 1);
    let cfg = parsed.get("scim").expect("configured instance");
    assert_eq!(cfg.clients, vec![Box::<str>::from("Client A")]);
    assert_eq!(
        cfg.guard,
        ProvisioningGuard {
            max: 50,
            window_s: 3600
        }
    );
    assert_eq!(
        cfg.link,
        Some(ProvisioningLink {
            index: "email".into(),
            auth: vec!["corp".into()],
            refresh_ms: 1000
        })
    );
    assert!(deploy.identity_providers["scim"].settings.is_empty());
}

#[test]
fn provisioning_without_link_is_explicitly_unlinked() {
    let parsed = parse_provisioning(&provisioning_deploy(
        "{clients: [client], guard: {max: 1, window_s: 60}}",
    ))
    .expect("link is optional");
    assert!(parsed["scim"].link.is_none());
}

#[test]
fn provisioning_refuses_invalid_policy_with_the_configured_key() {
    for (block, key) in [
        ("{clients: [], guard: {max: 1, window_s: 60}}", "clients"),
        ("{clients: [''], guard: {max: 1, window_s: 60}}", "clients[0]"),
        ("{clients: [client], guard: {max: 0, window_s: 60}}", "guard.max"),
        ("{clients: [client], guard: {max: 1, window_s: 59}}", "guard.window_s"),
        ("{clients: [client], link: {index: email, auth: [], refresh_ms: 1000}, guard: {max: 1, window_s: 60}}", "link.auth"),
        ("{clients: [client], link: {index: email, auth: [corp], refresh_ms: 249}, guard: {max: 1, window_s: 60}}", "link.refresh_ms"),
    ] {
        let why = parse_provisioning(&provisioning_deploy(block)).expect_err("invalid policy");
        let path = format!("identity-providers.scim.provisioning.{key}");
        assert!(why.iter().any(|reason| reason.contains(&path)), "{why:?}");
    }
}

#[test]
fn provisioning_rejects_unknown_keys_and_missing_required_fields() {
    for block in [
        "{clients: [client], surprise: true, guard: {max: 1, window_s: 60}}",
        "{clients: [client], guard: {max: 1, window_s: 60, enabled: false}}",
        "{clients: [client], link: {index: email, auth: [corp], refresh_ms: 1000, extra: true}, guard: {max: 1, window_s: 60}}",
        "{guard: {max: 1, window_s: 60}}",
        "{clients: [client]}",
        "null",
    ] {
        let why = parse_provisioning(&provisioning_deploy(block)).expect_err("invalid grammar");
        assert!(why.iter().all(|reason| reason.contains("identity-providers.scim.provisioning")), "{why:?}");
    }
}

/// IF §12.11 arm 1: `<plane>.routes.<id>.auth_instances`, lifted off the plane's section, parsed
/// by (plane instance, route id) in the order written; a malformed entry refuses naming its path.
#[test]
fn route_auth_instances_parse_by_plane_and_route_and_refuse_naming_the_path() {
    let with = |routes: &str| {
        let mut cfg = deploy("providers: {}\n");
        cfg.plane_routes.insert(
            "streams".into(),
            busbar_contract::yaml::from_str(routes).expect("yaml"),
        );
        cfg
    };
    let parsed = parse_min3(&with("{\"5\": {auth_instances: [twilio, standard]}}"))
        .unwrap()
        .route_auth_instances;
    assert_eq!(
        parsed[&(Box::from("streams"), 5)],
        vec![Box::<str>::from("twilio"), Box::from("standard")]
    );
    assert!(parse_min3(&deploy("providers: {}\n"))
        .unwrap()
        .route_auth_instances
        .is_empty());
    for (routes, path) in [
        ("{five: {auth_instances: [twilio]}}", "streams.routes.five"),
        (
            "{\"5\": {auth_instances: []}}",
            "streams.routes.5.auth_instances",
        ),
        (
            "{\"5\": {auth_instances: [a, a]}}",
            "streams.routes.5.auth_instances",
        ),
        ("{\"5\": {auth: principal}}", "streams.routes"),
    ] {
        let why = parse_min3(&with(routes)).err().expect(routes);
        assert!(
            why.iter().any(|reason| reason.contains(path)),
            "{routes}: {why:?}"
        );
    }
}

/// D6 / DESIGN-REFINE §17: `<plane>.routes.<id>.audience` is core's, the form a plane's migrate writes
/// back (plane-tools binds the 1.5.5 `canonical_uri` on routes 2, 3 and 4). The written document must
/// load again on the next boot (CF8-MCP-MIGRATE-REBOOT: it was refused BUSBAR-3129 `unknown field
/// audience`), beside or without `auth_instances`; an audience no token can name is refused naming
/// its path, never dropped.
#[test]
fn route_audience_is_read_by_plane_and_route_beside_auth_instances_and_refused_when_unnameable() {
    let with = |routes: &str| {
        let mut cfg = deploy("providers: {}\n");
        cfg.plane_routes.insert(
            "tools".into(),
            busbar_contract::yaml::from_str(routes).expect("yaml"),
        );
        cfg
    };
    const AUDIENCE: &str = "http://127.0.0.1:20100/docs";
    let parsed = parse_min3(&with(&format!(
        "{{\"2\": {{audience: \"{AUDIENCE}\"}}, \"3\": {{audience: \"{AUDIENCE}\"}}, \
         \"4\": {{audience: \"{AUDIENCE}\", auth_instances: [keys]}}}}"
    )))
    .expect("the migrated routes load again");
    for route in [2, 3, 4] {
        assert_eq!(
            parsed
                .route_audiences
                .get(&(Box::from("tools"), route))
                .map(|a| &**a),
            Some(AUDIENCE),
            "route {route}"
        );
    }
    assert_eq!(
        parsed.route_auth_instances.keys().collect::<Vec<_>>(),
        vec![&(Box::<str>::from("tools"), 4)],
        "a route that writes no auth_instances states no explicit chain"
    );
    for written in [
        "\"\"",
        "api.example.com/docs",
        "\"https:///docs\"",
        "\"https://api.example.com/docs#frag\"",
        "[a, b]",
    ] {
        let why = parse_min3(&with(&format!("{{\"2\": {{audience: {written}}}}}")))
            .err()
            .expect(written);
        assert!(
            why.iter().any(|reason| reason.contains("tools.routes")),
            "{written}: {why:?}"
        );
    }
}

/// D-MEDIA-GENERIC-PATH G1: `<plane>.routes.<id>.media.listen` is the address a route's datagram sessions
/// bind on, by (plane instance, route id). Core binds one port per session (port 0), so the value is an IP
/// address alone: a port, a name, an empty value, an unknown key under `media` and a `media` without
/// `listen` are each refused naming the path, never served on a guessed address.
#[test]
fn route_media_listen_is_an_ip_by_plane_and_route_and_refused_otherwise() {
    let with = |routes: &str| {
        let mut cfg = deploy("providers: {}\n");
        cfg.plane_routes.insert(
            "streams".into(),
            busbar_contract::yaml::from_str(routes).expect("yaml"),
        );
        cfg
    };
    let parsed = parse_min3(&with(
        "{\"2\": {media: {listen: \"127.0.0.1\"}}, \"3\": {media: {listen: \"::1\"}, audience: \"https://a.example/x\"}}",
    ))
    .expect("an IP listen loads");
    assert_eq!(
        parsed.route_media.get(&(Box::from("streams"), 2)),
        Some(&"127.0.0.1".parse::<std::net::IpAddr>().unwrap())
    );
    assert_eq!(
        parsed.route_media.get(&(Box::from("streams"), 3)),
        Some(&"::1".parse::<std::net::IpAddr>().unwrap())
    );
    assert!(parse_min3(&deploy("providers: {}\n"))
        .unwrap()
        .route_media
        .is_empty());
    assert!(
        parse_min3(&with("{\"2\": {audience: \"https://a.example/x\"}}"))
            .unwrap()
            .route_media
            .is_empty()
    );
    for written in [
        "{\"2\": {media: {listen: \"127.0.0.1:4000\"}}}",
        "{\"2\": {media: {listen: \"[::1]:4000\"}}}",
        "{\"2\": {media: {listen: \"media.example\"}}}",
        "{\"2\": {media: {listen: \"\"}}}",
        "{\"2\": {media: {listen: \"127.0.0.1\", port: 4000}}}",
        "{\"2\": {media: {}}}",
        "{\"2\": {media: \"127.0.0.1\"}}",
    ] {
        let why = parse_min3(&with(written)).err().expect(written);
        assert!(
            why.iter().any(|reason| reason.contains("streams.routes")),
            "{written}: {why:?}"
        );
    }
}

/// `auth.one_time_tokens` (owner decision): defaulted, overridable, checked at load, and kept through
/// the resolved auth authoring.
#[test]
fn ticket_cap_settings_default_override_and_are_checked() {
    use crate::auth::native_ticket::TicketCaps;
    let defaults = parse_min3(&deploy("providers: {}\n")).expect("defaults parse");
    assert_eq!(defaults.ticket_caps, TicketCaps::DEFAULT);
    let configured = parse_min3(&deploy(
        "providers: {}\nauth: {one_time_tokens: {max_unused_per_key: 2, max_unused_per_node: 10}}\n",
    ))
    .expect("a configured cap parses");
    assert_eq!(
        configured.ticket_caps,
        TicketCaps {
            per_key: 2,
            per_node: 10
        }
    );
    for (bad, key) in [
        ("{max_unused_per_key: 0}", "max_unused_per_key"),
        ("{max_unused_per_node: 0}", "max_unused_per_node"),
        (
            "{max_unused_per_key: 11, max_unused_per_node: 10}",
            "must not exceed",
        ),
    ] {
        let refused = parse_min3(&deploy(&format!(
            "providers: {{}}\nauth: {{one_time_tokens: {bad}}}\n"
        )))
        .err()
        .expect("an invalid cap is refused");
        assert!(refused.iter().any(|why| why.contains(key)), "{refused:?}");
    }
}

#[test]
fn ticket_cap_settings_survive_resolved_auth_authoring() {
    let deploy = deploy(
        "providers: {}\nauth: {chain: [], one_time_tokens: {max_unused_per_key: 3, max_unused_per_node: 9}}\n",
    );
    let mut errors = Vec::new();
    let auth = crate::config::resolve_auth(
        deploy.auth.as_ref().expect("auth configured"),
        &deploy.identity_providers,
        &mut errors,
    );
    assert!(errors.is_empty());
    let authored = serde_json::to_value(auth.authoring(&crate::seal::acquire())).unwrap();
    assert_eq!(
        authored["one_time_tokens"],
        serde_json::json!({"max_unused_per_key": 3, "max_unused_per_node": 9})
    );
}

/// `auth.tickets` never shipped: it is refused, and the refusal names the keys that replace it.
#[test]
fn auth_tickets_is_refused_naming_the_one_time_tokens_keys() {
    let err = crate::config::deploy_from_yaml_str(
        "providers: {}\nauth: {tickets: {max_outstanding_per_key: 2}}\n",
        &crate::config::Grammar::empty(),
    )
    .expect_err("auth.tickets is refused");
    let message = err.to_string();
    assert!(
        message.contains("auth.tickets")
            && message.contains("auth.one_time_tokens.max_unused_per_key")
            && message.contains("auth.one_time_tokens.max_unused_per_node"),
        "{message}"
    );
}

/// UPG-FIX-5 / OAUTH-LOOPBACK-KEY: `providers.<p>.insecure_transport` (config.yaml) is the acceptance of the
/// outbound binding core opens for the provider (`<p>-outbound`), keyed (`providers`, `<p>`), never a plane
/// option; it is admitted for a token endpoint on a loopback host only, and a catalog entry cannot carry it.
#[test]
fn a_providers_insecure_transport_is_its_binding_s_accept_for_a_loopback_token_url_only() {
    let deployed = deploy(
        "providers:\n  p:\n    api_key: none\n    token_url: \"http://127.0.0.1:9/token\"\n    \
         insecure_transport: { accept: plaintext, reason: \"token endpoint sidecar on loopback\" }\n",
    );
    let accepted = parse_min3(&deployed).expect("parses").insecure_transport;
    assert_eq!(
        crate::appbuild::limits_of(&accepted, PROVIDERS_SECTION, "p").accept,
        Accept(Accept::PLAINTEXT)
    );
    assert_eq!(
        crate::appbuild::limits_of(&accepted, PROVIDERS_SECTION, "q").accept,
        Accept::default(),
        "another provider stays verified TLS only"
    );
    let refused = parse_min3(&deploy(
        "providers:\n  p:\n    api_key: none\n    insecure_transport: { accept: plaintext }\n",
    ))
    .err()
    .expect("no reason: refused");
    assert!(
        refused
            .iter()
            .any(|r| r.starts_with("BUSBAR-3163: providers.p.insecure_transport.reason")),
        "{refused:?}"
    );
    for url in [
        "http://127.0.0.1:9/token",
        "http://127.9.9.9/token",
        "http://localhost:9/token",
        "http://[::1]:9/token",
        "http://[::ffff:127.0.0.1]:9/token",
    ] {
        assert_eq!(provider_acceptance_refusal("p", Some(url)), None, "{url}");
    }
    for url in [
        "http://10.0.0.5/token",
        "http://192.168.1.2:8080/token",
        "http://token.example.com/token",
        "http://127.0.0.1.example.com/token",
        "http://[::ffff:10.0.0.1]/token",
        // Designer 2A R2a: the GRANT reading (busbar_contract::net::host_is_loopback): neither an IPv4-compatible
        // address nor a name under localhost is loopback for plaintext.
        "http://[::127.0.0.1]:9/token",
        "http://app.localhost:9/token",
        "https://login.example.com/token",
    ] {
        let refusal = provider_acceptance_refusal("p", Some(url))
            .unwrap_or_else(|| panic!("{url} is refused"));
        assert!(
            refusal.starts_with(
                "BUSBAR-3163: providers.p.insecure_transport is set, but the provider's token_url is not \
                 on a loopback host"
            ),
            "{url}: {refusal}"
        );
    }
    // PV-2: with no token endpoint the acceptance is the connection's own, for its own destination alone.
    assert_eq!(provider_acceptance_refusal("p", None), None);
    // Config load judges the effective token_url (the catalog's here) and never takes the consent from
    // the catalog.
    let catalog = |extra: &str| {
        crate::config::providers::catalog_from_str(
            &format!("p:\n  protocol: openai\n  base_url: \"https://api.example.com\"\n{extra}"),
            &crate::config::Grammar::empty(),
        )
        .expect("the catalog parses")
    };
    let deploy_only = deploy(
        "providers:\n  p:\n    api_key: none\n    insecure_transport: { accept: plaintext, reason: \"lab\" }\n",
    );
    let errors = crate::config::resolve(
        &deploy_only,
        &catalog("  token_url: \"http://10.0.0.5:9/token\"\n"),
    )
    .expect_err("a catalog token_url off loopback: refused");
    assert!(
        errors.iter().any(|e| e.starts_with(
            "BUSBAR-3163: providers.p.insecure_transport is set, but the provider's token_url is not on a \
             loopback host"
        )),
        "{errors:?}"
    );
    // A catalog never states the acceptance: the read refuses it, naming the entry and the key, so a
    // catalog can never grant it. It is the operator's, in config.yaml.
    let refusal = crate::config::providers::catalog_from_str(
        "p:\n  protocol: openai\n  base_url: \"https://api.example.com\"\n  \
         insecure_transport: { accept: plaintext, reason: \"catalog\" }\n",
        &crate::config::Grammar::empty(),
    )
    .expect_err("a catalog stating insecure_transport is refused")
    .to_string();
    assert!(
        refusal.contains("`p.insecure_transport`")
            && refusal.contains("a providers catalog states endpoints only"),
        "{refusal}"
    );
}

/// The acceptances a generation build announces for `yaml` (no provider catalog).
fn announced(yaml: &str) -> Vec<Announced> {
    let cfg = crate::config::resolve(&deploy(yaml), &std::collections::HashMap::new())
        .unwrap_or_else(|e| panic!("resolves: {e:?}"));
    instance_acceptances(&cfg)
}

/// Asserts `rows` is exactly one BUSBAR-3162 line for `path` (module `module`) and one audit resource.
fn assert_one_announced(rows: &[Announced], path: &str, module: &str, resource: &str) {
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].resource, resource, "{rows:?}");
    assert!(
        rows[0].line.starts_with(&format!(
            "BUSBAR-3162: {path} (module {module}) runs with insecure_transport: accept "
        )),
        "{rows:?}"
    );
    assert!(
        rows[0].line.ends_with(&format!(
            "Remove {path}.insecure_transport once the server offers verifiable TLS."
        )),
        "{rows:?}"
    );
}

/// TRANSPORT-SECURITY-POLICY §4 "Visibility" (BUSBAR-3162): the store's acceptance is logged and audited at
/// every generation build, as a plane seat's is.
#[test]
fn a_store_acceptance_is_logged_and_audited() {
    let rows = announced(
        r#"
providers: {}
store:
  module: postgres
  settings: { url: "postgres://db.internal/busbar?sslmode=disable" }
  insecure_transport: { accept: plaintext, reason: "pg sidecar on the pod network, INFRA-142" }
"#,
    );
    assert_one_announced(&rows, "store", "postgres", "store:store:accept=plaintext");
    assert!(
        rows[0]
            .line
            .contains("Reason: \"pg sidecar on the pod network, INFRA-142\"."),
        "{rows:?}"
    );
}

/// TRANSPORT-SECURITY-POLICY §4 "Visibility": an acceptance in force at the last generation build that the
/// next build no longer carries is the one `config.insecure_transport_removed` names (`<kind>:<instance>`);
/// one that stays, under a changed `accept`, and one that is new are not.
#[test]
fn an_acceptance_the_next_build_drops_is_the_one_removed() {
    let before = announced(
        r#"
providers: {}
store:
  module: postgres
  insecure_transport: { accept: plaintext, reason: "pg sidecar, INFRA-142" }
secrets:
  vault:
    module: vault
    insecure_transport: { accept: plaintext, reason: "dev vault, CHG-9" }
"#,
    );
    let in_force: std::collections::BTreeSet<String> = before
        .iter()
        .map(|one| one.instance_key().to_owned())
        .collect();
    assert_eq!(
        in_force,
        ["secret:vault", "store:store"]
            .map(str::to_owned)
            .into_iter()
            .collect()
    );
    let after = announced(
        r#"
providers: {}
store:
  module: postgres
  insecure_transport: { accept: [plaintext, unverified_tls], reason: "pg sidecar, INFRA-142" }
secrets:
  vault:
    module: vault
hooks:
  web:
    module: webrequest
    insecure_transport: { accept: plaintext, reason: "loopback collector, CHG-10" }
"#,
    );
    assert_eq!(
        removed_acceptances(&in_force, &after),
        ["secret:vault".to_owned()]
    );
    assert!(removed_acceptances(&std::collections::BTreeSet::new(), &after).is_empty());
}

/// BUSBAR-3162: a secret instance's acceptance is logged and audited.
#[test]
fn a_secret_acceptance_is_logged_and_audited() {
    let rows = announced(
        r#"
providers: {}
secrets:
  vault:
    module: vault
    insecure_transport: { accept: [plaintext, unverified_tls], reason: "dev vault, CHG-9" }
"#,
    );
    assert_one_announced(
        &rows,
        "secrets.vault",
        "vault",
        "secret:vault:accept=plaintext,unverified_tls",
    );
    assert!(
        rows[0].line.contains("accept [plaintext, unverified_tls]"),
        "{rows:?}"
    );
}

/// BUSBAR-3162: an identity provider's acceptance is logged and audited.
#[test]
fn an_identity_provider_acceptance_is_logged_and_audited() {
    let rows = announced(
        r#"
providers: {}
identity-providers:
  corp-ldap:
    module: ldap
    insecure_transport: { accept: unverified_tls, reason: "AD DC cert expired" }
"#,
    );
    assert_one_announced(
        &rows,
        "identity-providers.corp-ldap",
        "ldap",
        "identity-provider:corp-ldap:accept=unverified_tls",
    );
}

/// BUSBAR-3162: a hook's acceptance is logged and audited.
#[test]
fn a_hook_acceptance_is_logged_and_audited() {
    let rows = announced(
        r#"
providers: {}
hooks:
  web:
    module: webrequest
    insecure_transport: { accept: plaintext, reason: "loopback test hook" }
"#,
    );
    assert_one_announced(
        &rows,
        "hooks.web",
        "webrequest",
        "hook:web:accept=plaintext",
    );
}

/// BUSBAR-3162: an export sink's acceptance is logged and audited.
#[test]
fn an_export_acceptance_is_logged_and_audited() {
    // No export plugin is installed in a kernel unit test, so the resolve refuses the sink (BUSBAR-3131): the
    // export block is read as written and the rest of the configuration resolved without it.
    let written = deploy(
        r#"
providers: {}
export:
  siem:
    module: otlp
    insecure_transport: { accept: plaintext, reason: "collector sidecar" }
"#,
    );
    let mut cfg = crate::config::resolve(
        &deploy("providers: {}\n"),
        &std::collections::HashMap::new(),
    )
    .expect("resolves");
    cfg.min3 = parse_min3(&written).expect("the acceptance parses");
    cfg.export_defs = written.export.clone();
    let rows = instance_acceptances(&cfg);
    assert_one_announced(&rows, "export.siem", "otlp", "export:siem:accept=plaintext");
}

/// BUSBAR-3162: a provider's own acceptance (its outbound auth binding's, loopback token endpoint only) is
/// logged and audited, naming the token endpoint and never its URL.
#[test]
fn a_provider_acceptance_is_logged_and_audited() {
    let catalog = crate::config::providers::catalog_from_str(
        "p:\n  protocol: openai\n  base_url: \"https://api.example.com\"\n",
        &crate::config::Grammar::empty(),
    )
    .expect("the catalog parses");
    let cfg = crate::config::resolve(
        &deploy(
            "providers:\n  p:\n    api_key: none\n    token_url: \"http://127.0.0.1:9/token\"\n    insecure_transport: { accept: plaintext, reason: \"lab\" }\n",
        ),
        &catalog,
    )
    .expect("resolves");
    let rows = instance_acceptances(&cfg);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].resource, "provider:p:accept=plaintext");
    assert!(
        rows[0]
            .line
            .starts_with("BUSBAR-3162: providers.p (module "),
        "{rows:?}"
    );
    assert!(rows[0].line.contains("token endpoint"), "{rows:?}");
    assert!(!rows[0].line.contains("127.0.0.1"), "{rows:?}");
}

/// A plane's acceptance is announced by its seat (`plane_seats::audit_acceptance`, with its upstreams), never
/// a second time here; an instance without an acceptance announces nothing.
#[test]
fn a_plane_acceptance_and_no_acceptance_are_not_announced_here() {
    let deploy = plane_deploy(
        r#"
providers: {}
store:
  module: sqlite
tools:
  docs: { url: "http://127.0.0.1:9000/docs" }
  insecure_transport: { accept: plaintext, reason: "loopback test upstream" }
"#,
        &["tools"],
    );
    let cfg = crate::config::resolve(&deploy, &std::collections::HashMap::new()).expect("resolves");
    assert!(cfg
        .min3
        .insecure_transport
        .contains_key(&(Box::from("tools"), Box::from("tools"))));
    assert_eq!(instance_acceptances(&cfg), Vec::new());
}

#[test]
fn route_unread_output_permission_is_an_explicit_boolean() {
    for permission in ["true", "false"] {
        let mut cfg = deploy("providers: {}\n");
        cfg.plane_routes.insert(
            "streams".into(),
            busbar_contract::yaml::from_str(&format!(
                "{{\"5\": {{allow_unread_output: {permission}}}, \"6\": {{}}}}"
            ))
            .unwrap(),
        );
        assert!(
            parse_min3(&cfg).is_ok(),
            "explicit route permission {permission}"
        );
    }
    for permission in ["null", "1", "[]", "\"true\""] {
        let mut cfg = deploy("providers: {}\n");
        cfg.plane_routes.insert(
            "streams".into(),
            busbar_contract::yaml::from_str(&format!(
                "{{\"5\": {{allow_unread_output: {permission}}}}}"
            ))
            .unwrap(),
        );
        let why = parse_min3(&cfg).err().expect("a boolean is required");
        assert!(
            why.iter().any(|reason| reason.contains("streams.routes")),
            "{why:?}"
        );
    }
}

// H-MCP-AUTHZ §3.10 `private_reach`.

/// RED (malformed entries refused): `private_reach` beside `module` is a list of origins; every malformed
/// entry refuses the config as BUSBAR-3166 naming `<path>.private_reach[<n>]`, a repeated origin too.
#[test]
fn private_reach_refusals_are_busbar_3166_naming_the_entry() {
    let refused = parse_min3(&deploy(
        r#"
providers: {}
store:
  module: postgres
  private_reach: "https://db.internal:5432"
secrets:
  vault:
    module: vault
    private_reach: ["https://vault.internal:8200/v1"]
hooks:
  web:
    module: webrequest
    private_reach: ["https://hook.internal", "https://HOOK.internal:443"]
export:
  siem:
    module: otlp
    private_reach: ["http://collector.internal:4318", "https://*.internal", 7]
"#,
    ))
    .err()
    .expect("refused");
    for want in [
        "BUSBAR-3166: store.private_reach must be a list",
        "BUSBAR-3166: secrets.vault.private_reach[0]",
        "BUSBAR-3166: hooks.web.private_reach[1] repeats the origin https://hook.internal:443",
        "BUSBAR-3166: export.siem.private_reach[0]",
    ] {
        assert!(
            refused.iter().any(|r| r.starts_with(want)),
            "{want}: {refused:?}"
        );
    }
}

/// `private_reach` lands in the instance's parsed origins (`appbuild::instance_reach`), never its settings,
/// and its generation build announces it (BUSBAR-3165, `config.private_reach_granted`).
#[test]
fn private_reach_is_the_instance_s_lift_and_never_its_settings() {
    let deploy = deploy(
        r#"
providers: {}
store:
  module: postgres
  settings: { url: "postgres://db.internal:5432/busbar" }
  private_reach: ["https://db.internal:5432", "http://localhost:*"]
"#,
    );
    let cfg = crate::config::resolve(&deploy, &std::collections::HashMap::new()).expect("resolves");
    let reach = crate::appbuild::instance_reach(&cfg, "store", "store");
    let shown: Vec<String> = reach.iter().map(ToString::to_string).collect();
    assert_eq!(shown, ["https://db.internal:5432", "http://localhost:*"]);
    assert!(crate::appbuild::instance_reach(&cfg, "secrets", "other").is_empty());
    assert_eq!(
        cfg.store.as_ref().expect("store").settings.key_names(),
        ["url"],
        "private_reach is stripped before binding"
    );
    let rows = instance_reaches(&cfg);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(
        rows[0].resource,
        "store:store:reach=https://db.internal:5432,http://localhost:*"
    );
    assert!(
        rows[0].line.starts_with(
            "BUSBAR-3165: store runs with private_reach [https://db.internal:5432, http://localhost:*]"
        ),
        "{rows:?}"
    );
    assert_eq!(rows[0].reach_key(), "store:store");
}

/// RED (the upstream form's implicit instance): `upstreams.<n>.auth.connection` may carry the implicit
/// `upstream-<n>-outbound` instance's `private_reach` and `insecure_transport`; core takes both off the form
/// (they never reach the settings forwarded to the auth image) and judges them as the same keys beside a
/// `module` are.
#[test]
fn a_connection_form_s_core_keys_are_taken_off_for_its_implicit_instance() {
    let upstreams = parsed_registrations(
        r#"
providers: {}
upstreams:
  mcp:
    url: http://localhost:7001/mcp
    auth:
      connection:
        issuer: http://localhost:7002
        resource: http://localhost:7001/mcp
        client_id: busbar
        redirect_uri: https://gw.example.com/connect/cb
        authorization_endpoint: http://localhost:7002/authorize
        token_endpoint: http://localhost:7002/token
        private_reach: ["http://localhost:*"]
        insecure_transport: { accept: plaintext, reason: "conformance kit on loopback" }
"#,
    )
    .expect("parses");
    let auth = upstreams["mcp"].auth.as_ref().expect("a form");
    let shown: Vec<String> = auth
        .implicit
        .private_reach
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(shown, ["http://localhost:*"]);
    assert_eq!(
        auth.implicit
            .insecure_transport
            .as_ref()
            .map(|accepted| accepted.accept),
        Some(Accept(Accept::PLAINTEXT))
    );
    let views = [crate::auth_bindings::UpstreamView {
        name: "mcp",
        auth: Some(auth),
        upstream_credentials: None,
        stdio: false,
        url: None,
    }];
    let styles = [("oauth", vec!["caller-connection"])];
    let flags = |_: &str, _: &str| busbar_plugin_sdk::auth::STYLE_CALLER;
    let bound = crate::auth_bindings::bind_upstreams(&views, &styles, &[], &flags).expect("binds");
    let forwarded = bound[0]
        .implicit
        .as_ref()
        .expect("an implicit instance")
        .config_json(None);
    for key in ["private_reach", "insecure_transport"] {
        assert!(!forwarded.contains(key), "{key} is core's: {forwarded}");
    }

    let refused = parsed_registrations(
        r#"
providers: {}
upstreams:
  mcp:
    url: https://mcp.example
    auth:
      connection:
        issuer: https://idp.example
        resource: https://mcp.example
        client_id: busbar
        redirect_uri: https://gw.example.com/connect/cb
        authorization_endpoint: https://idp.example/authorize
        token_endpoint: https://idp.example/token
        private_reach: ["https://127.0.0.1:*/x"]
        insecure_transport: { accept: plaintext }
"#,
    )
    .err()
    .expect("refused");
    assert!(
        refused
            .iter()
            .any(|r| r.starts_with("BUSBAR-3166: upstreams.mcp.auth.connection.private_reach[0]")),
        "{refused:?}"
    );
}

/// Guard (PM ruling, 2 Dec): the MCP conformance rig's posture (`admit_issuer: same-host`, a loopback any-port
/// `private_reach`) belongs to the rig's generated config only. The configs Busbar ships state neither, so the
/// product defaults stay `private_reach: []` (no lift) and the exact `issuers` allow-list.
#[test]
fn the_shipped_configs_never_carry_the_conformance_rigs_reach_posture() {
    let shipped = [
        ("config.yaml", include_str!("../../../../../config.yaml")),
        (
            "providers.yaml",
            include_str!("../../../../../providers.yaml"),
        ),
        ("plugins.yaml", include_str!("../../../../../plugins.yaml")),
    ];
    for (file, text) in shipped {
        for posture in [
            "private_reach",
            "admit_issuer",
            "same-host",
            "localhost:*",
            "127.0.0.1:*",
        ] {
            assert!(
                !text.contains(posture),
                "{file} ships `{posture}`: the rig's reach posture never enters a shipped default"
            );
        }
    }
}

/// docs/security/1.6.0-security-posture.md:168 and BUSBAR-3165's page: the grant is recorded as a
/// `config.private_reach_granted` audit row per instance at every boot and kept reload. Each
/// generation build runs `announce_private_reach` (appbuild.rs, the build path), and each run seals
/// one row for the instance, resource `<kind>:<instance>:reach=<origins>`, outcome `applied`, under
/// the `system` principal.
#[tokio::test]
async fn every_generation_build_seals_one_private_reach_granted_row_per_instance() {
    use crate::audit::auditlog::{ensure_global_audit_stream_registered, flush_pending, AUDIT_LOG};
    ensure_global_audit_stream_registered().await;
    let deploy = deploy(
        r#"
providers: {}
store:
  module: postgres
  settings: { url: "postgres://reach-audit.internal:5432/busbar" }
  private_reach: ["https://reach-audit.internal:5432"]
"#,
    );
    let cfg = crate::config::resolve(&deploy, &std::collections::HashMap::new()).expect("resolves");
    let resource = "store:store:reach=https://reach-audit.internal:5432";
    let sealed =
        || AUDIT_LOG.list_filtered(0, usize::MAX, Some(PRIVATE_REACH_GRANTED), Some(resource));
    flush_pending().await.expect("earlier rows confirmed");
    let before = sealed().len();
    // A boot, then a kept reload of the same configuration: one row each.
    for builds in 1..=2 {
        announce_private_reach(&cfg);
        flush_pending().await.expect("the grant row is confirmed");
        let rows = sealed();
        assert_eq!(rows.len(), before + builds, "one row per build: {rows:?}");
        let row = rows.last().expect("the row");
        assert_eq!(row.action, "config.private_reach_granted", "{row:?}");
        assert_eq!(row.outcome, crate::audit_ring::OUTCOME_APPLIED, "{row:?}");
        assert_eq!(row.principal, "system", "{row:?}");
    }
}

/// PROM-214dbf53b37a261c (CHANGELOG 1.6.0, `/metrics` moves to the admin listener): "`admin_listen`,
/// default `127.0.0.1:8081`". A configuration that writes no `admin_listen` (and no `listen`) parses
/// and resolves with the admin listener at loopback port 8081, apart from the data listener.
#[test]
fn an_omitted_admin_listen_is_loopback_port_8081() {
    let written = deploy("providers: {}\n");
    assert_eq!(written.admin_listen, "127.0.0.1:8081");
    let cfg = crate::config::resolve(&written, &std::collections::HashMap::new())
        .unwrap_or_else(|e| panic!("resolves: {e:?}"));
    assert_eq!(cfg.admin_listen, "127.0.0.1:8081");
    assert_eq!(cfg.admin_listen, crate::config::DEFAULT_ADMIN_LISTEN_ADDR);
    assert_ne!(
        cfg.listen, cfg.admin_listen,
        "the data listener is not the admin one"
    );
}
