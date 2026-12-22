// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for setting ranges, instance ID collisions, metadata host lists, and blank store modules.

fn refused(text: &str) -> Vec<String> {
    crate::load::read(&format!(
        "config_version: 1\nlisten: \"127.0.0.1:1\"\nauth: {{chain: [anonymous]}}\n{text}"
    ))
    .expect("settles")
    .refusals
}

fn one(text: &str, head: &str) {
    let refused = refused(text);
    assert!(
        refused.iter().any(|r| r.starts_with(head)),
        "{text}: {refused:?}"
    );
}

#[test]
fn a_zero_bound_is_refused_in_rc1s_words() {
    one(
        "limits: {upstream_request_timeout_secs: 0}\n",
        "BUSBAR-3117: limits.upstream_request_timeout_secs must be >= 1 (0 would time out every upstream call \
         instantly)",
    );
    one(
        "limits: {hard_down_cooldown_secs: 0}\n",
        "BUSBAR-3117: limits.hard_down_cooldown_secs must be >= 1 (a 0 sticky cooldown",
    );
    one(
        "health: {default_probe_timeout_secs: 0}\n",
        "BUSBAR-3117: health.default_probe_timeout_secs must be >= 1",
    );
    one(
        "routing: {default_policy_timeout_ms: 0}\n",
        "BUSBAR-3117: routing.default_policy_timeout_ms must be >= 1 (0 would make every policy decision",
    );
    one(
        "limits: {caller_watch_reauth_s: 0}\n",
        "BUSBAR-3117: limits.caller_watch_reauth_s must be a positive representable duration",
    );
    one(
        "limits: {plane_watch_lines: 4097}\n",
        "BUSBAR-3117: limits.plane_watch_lines must be at most 4096",
    );
    one(
        "limits: {request_body_max_bytes: 10}\n",
        "BUSBAR-3117: limits.request_body_max_bytes (10) is below the 65536-byte floor \u{2014} too small",
    );
    one(
        "limits: {request_body_max_bytes: 1073741825}\n",
        "BUSBAR-3117: limits.request_body_max_bytes (1073741825) exceeds the 1073741824-byte ceiling",
    );
    one(
        "limits: {max_inbound_concurrent: 4611686018427387904}\n",
        "BUSBAR-3117: limits.max_inbound_concurrent must be <= 2305843009213693951 (tokio::sync::Semaphore's",
    );
    one(
        "limits: {idle_conn_timeout_secs: 946080001}\n",
        "BUSBAR-3117: limits.idle_conn_timeout_secs (946080001) exceeds the maximum of 946080000 s (30 years, \
         the async runtime's own 'never' horizon)",
    );
    one(
        "advanced: {usage_flush_interval_ms: 946080000001}\n",
        "BUSBAR-3117: advanced.usage_flush_interval_ms (946080000001) exceeds the maximum of 946080000000 ms",
    );
    let fine =
        refused("limits: {upstream_request_timeout_secs: 5, request_body_max_bytes: 65536}\n");
    assert!(fine.is_empty(), "{fine:?}");
}

#[test]
fn instance_ids_are_unique_and_core_ids_are_reserved() {
    one(
        "secrets:\n  routing: {module: env}\n",
        "instance id \"routing\" is reserved for the core instance core/routing; rename secrets.routing",
    );
    one(
        "identity-providers:\n  corp: {module: oidc}\nsecrets:\n  corp: {module: env}\n",
        "instance id \"corp\" is used by both identity-providers.corp and secrets.corp; instance ids are unique \
         across the deployment in 1.6, rename one",
    );
}

#[test]
fn metadata_lists_name_exact_hosts_and_carve_outs_are_retired() {
    one(
        "security: {blocked_metadata_hosts: [\"169.254.0.0/16\"]}\n",
        "BUSBAR-3122: security.blocked_metadata_hosts entry '169.254.0.0/16' contains '/' (CIDR is not supported \
         here)",
    );
    one(
        "security: {blocked_metadata_hosts: [\"a%41b\"]}\n",
        "BUSBAR-3122: security.blocked_metadata_hosts entry 'a%41b' names no usable host: it holds a '%' escape \
         outside an IPv6 zone id",
    );
    one(
        "security: {blocked_metadata_hosts: [\"host.123\"]}\n",
        "BUSBAR-3122: security.blocked_metadata_hosts entry 'host.123' names no usable host: its last label reads \
         as a number",
    );
    one(
        "security: {allow_all_metadata: true}\n",
        "security.allow_all_metadata is retired (BUSBAR-3136): cloud metadata is refused for every outbound \
         connection and no configuration admits it; remove the key. security.blocked_metadata_hosts still extends \
         the denylist",
    );
    one(
        "providers:\n  p: {allow_metadata_hosts: [a], api_key: none}\n",
        "provider 'p' allow_metadata_hosts is retired (BUSBAR-3136)",
    );
    let fine =
        refused("security: {blocked_metadata_hosts: [\"metadata.internal\", \"10.0.0.1\"]}\n");
    assert!(fine.is_empty(), "{fine:?}");
}

#[test]
fn fix1_a_metadata_denylist_that_is_not_a_list_of_text_is_refused() {
    for bad in ["metadata.internal", "[metadata.internal, 7]", "{a: b}"] {
        one(
            &format!("security: {{blocked_metadata_hosts: {bad}}}\n"),
            "BUSBAR-3122: security.blocked_metadata_hosts must be a list of host strings",
        );
    }
    for fine in ["null", "[]", "[metadata.internal]"] {
        let refused = refused(&format!("security: {{blocked_metadata_hosts: {fine}}}\n"));
        assert!(refused.is_empty(), "{fine}: {refused:?}");
    }
}

#[test]
fn a_blank_store_module_is_refused() {
    one(
        "store: {module: \" \"}\n",
        "BUSBAR-3120: store.module must be non-empty; name the configured Store plugin",
    );
}

#[test]
fn backend_config_section_is_admitted_and_refusal_stops_config() {
    use super::accept_backend_section_with;
    use super::judge_roots_with;

    let with_section = crate::load::document(
        "config_version: 1\nauth: {chain: [anonymous]}\nfips: {mode: strict}\n",
    )
    .expect("parses");
    let mut seen = None;
    let mut out = Vec::new();
    accept_backend_section_with(
        &with_section,
        Some("fips"),
        "fips",
        |block| {
            seen = block.map(str::to_owned);
            Ok(())
        },
        &mut out,
    );
    assert!(out.is_empty(), "{out:?}");
    assert_eq!(seen.as_deref(), Some(r#"{"mode":"strict"}"#));

    let mut roots_ok = Vec::new();
    judge_roots_with(&with_section, &[], Some("fips"), &mut roots_ok);
    assert!(
        roots_ok.is_empty(),
        "declared backend section must be admitted: {roots_ok:?}"
    );
    let mut roots_bad = Vec::new();
    judge_roots_with(&with_section, &[], None, &mut roots_bad);
    assert!(
        roots_bad.iter().any(|r| r.contains("unknown field `fips`")),
        "undeclared section must be refused: {roots_bad:?}"
    );

    let without_section =
        crate::load::document("config_version: 1\nauth: {chain: [anonymous]}\n").expect("parses");
    let mut absent_seen = Some(String::new());
    let mut refused = Vec::new();
    accept_backend_section_with(
        &without_section,
        Some("fips"),
        "fips",
        |block| {
            absent_seen = block.map(str::to_owned);
            Err("crypto self-test failed: entitlement missing".to_owned())
        },
        &mut refused,
    );
    assert_eq!(absent_seen, None);
    assert!(
        refused.iter().any(|r| r.contains("BUSBAR-3129")
            && r.contains("fips: crypto self-test failed: entitlement missing")),
        "{refused:?}"
    );

    let src = include_str!("rules.rs");
    assert!(
        src.contains("busbar_host::crypto::CONFIG_SECTION")
            && src.contains("busbar_host::crypto::accept_section"),
        "rules.rs must call busbar_host::crypto::accept_section with CONFIG_SECTION"
    );
}
