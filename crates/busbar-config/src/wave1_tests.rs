// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Config that reads one way and means another is refused by name, never settled to a default.

use std::path::PathBuf;

use crate::stamp::{write_back_store_settings, WriteBack};
use crate::{HookOnError, Plane, Settled};

/// Settles `text` as a stamped document that states no chain of its own.
fn bare(text: &str) -> Settled {
    crate::load::read(&format!(
        "config_version: 1\nlisten: 127.0.0.1:8080\n{text}"
    ))
    .expect("settles")
}

fn open(text: &str) -> Settled {
    bare(&format!("auth: {{chain: [anonymous]}}\n{text}"))
}

/// Each of `bad` is refused in a line that holds its word.
fn each_refused(read: fn(&str) -> Settled, bad: &[(&str, &str)]) {
    for (text, word) in bad {
        let refusals = read(text).refusals;
        assert!(
            refusals.iter().any(|r| r.contains(word)),
            "{text:?} wants {word:?}: {refusals:?}"
        );
    }
}

fn each_accepted(read: fn(&str) -> Settled, good: &[&str]) {
    for text in good {
        let refusals = read(text).refusals;
        assert!(refusals.is_empty(), "{text:?}: {refusals:?}");
    }
}

fn models() -> Plane {
    Plane {
        term: "pools".into(),
        protocols: vec!["openai".into()],
        members: vec!["/models/*".into()],
        catalog: true,
        ..Plane::default()
    }
}

fn judged(text: &str) -> Vec<String> {
    let providers =
        "providers:\n  mock: {protocol: openai, base_url: \"https://m.example\", api_key: none}\n";
    open(&format!("{providers}{text}")).judge_planes(&[models()], &[])
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("busbar-wave1-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("a directory");
    dir
}

#[test]
fn a_key_or_type_core_does_not_read_is_refused_in_every_block() {
    each_refused(
        open,
        &[
            (
                "limits: {max_inbound_concurent: 5}\n",
                "max_inbound_concurent",
            ),
            (
                "limits: {max_inbound_concurrent: \"5\"}\n",
                "limits.max_inbound_concurrent must be a whole number",
            ),
            ("security: {blocked_hosts: [a]}\n", "blocked_hosts"),
            (
                "telemetry: {enabled: \"no\"}\n",
                "telemetry.enabled must be true or false",
            ),
            ("store: {module: memory, setings: {}}\n", "setings"),
            ("audit: {seal_evry: 5}\n", "seal_evry"),
            ("audit: {seal_every: 0}\n", "audit.seal_every"),
            ("audit: {seal_every: 1001}\n", "audit.seal_every"),
            (
                "health: {default_probe_interval: 5}\n",
                "default_probe_interval",
            ),
            (
                "groups:\n  a: {limit: [{requests: 1, per: day}]}\n",
                "groups.a: unknown field `limit`",
            ),
        ],
    );
    each_refused(
        bare,
        &[
            (
                "auth:\n  chain: [anonymous]\n  policy: {self_mint: \"false\"}\n",
                "auth.policy.self_mint must be true or false",
            ),
            (
                "auth:\n  chain: [anonymous]\n  require_if_match: \"true\"\n",
                "auth.require_if_match",
            ),
        ],
    );
}

#[test]
fn a_setting_this_release_does_not_act_on_is_refused_with_its_code() {
    for text in [
        "client_address: {trusted_proxies: [\"10.0.0.0/8\"]}\n",
        "pricing: {m: 1}\n",
        "advanced: {wait_for_commit: true}\n",
        "outbound: {http1_only: true}\n",
        "outbound: {h2_prior_knowledge: true}\n",
        "outbound: {proxy_resolution: remote}\n",
    ] {
        each_refused(open, &[(text, "BUSBAR-3171")]);
    }
    each_refused(
        bare,
        &[(
            "auth: {chain: [anonymous], login_limits: {admin: {max_failures: 3}}}\n",
            "BUSBAR-3171: auth.login_limits",
        )],
    );
    each_accepted(
        open,
        &["outbound: {http1_only: false, proxy_resolution: local}\nadvanced: {wait_for_commit: false}\n"],
    );
}

#[test]
fn an_old_advanced_key_is_carried_to_its_new_home_which_wins() {
    let old =
        "advanced:\n  block_private_addresses: true\n  response_headers: {server_timing: true}\n";
    let settled = open(old);
    assert!(settled.refusals.is_empty(), "{:?}", settled.refusals);
    assert!(settled.server_timing);
    let said = settled.advisories(&[]).join("\n");
    assert!(
        said.contains("advanced.block_private_addresses moved to outbound"),
        "{said}"
    );
    assert!(
        said.contains("advanced.response_headers moved to telemetry"),
        "{said}"
    );
    let both = format!("{old}telemetry: {{response_headers: {{server_timing: false}}}}\n");
    assert!(!open(&both).server_timing, "the new home wins");
    let said = open("advanced: {upstream_http1_only: true}\n").advisories(&[]);
    assert!(
        said.join("\n")
            .contains("advanced.upstream_http1_only is no longer"),
        "{said:?}"
    );
}

#[test]
fn a_chain_entry_that_names_nothing_is_refused_and_a_module_mapping_is_read() {
    each_refused(
        bare,
        &[
            ("auth: {chain: keys}\n", "auth.chain must be a list"),
            (
                "auth: {chain: [anonymous], admin_auth: keys}\n",
                "auth.admin_auth must be a list",
            ),
            (
                "auth: {chain: [anonymous, 7]}\n",
                "auth.chain[1] names no identity provider",
            ),
        ],
    );
    let settled = bare("auth: {chain: [{module: anonymous}]}\n");
    assert!(settled.refusals.is_empty(), "{:?}", settled.refusals);
    assert_eq!(settled.chains().data.len(), 1);
}

#[test]
fn a_role_binding_that_would_run_without_its_limits_is_refused() {
    let bound = |binding: &str| {
        bare(&format!(
            "auth:\n  chain: [anonymous]\n  role_bindings:\n    anonymous:\n      {binding}\n\
             groups:\n  team: {{}}\n"
        ))
        .refusals
    };
    for (binding, word) in [
        ("\"*\": {group: taem}", "which does not exist"),
        ("\"*\": {group: 7}", "group"),
        ("7: {group: team}", "role name that is not text"),
        (
            "\"*\": {admin_scope: ful}",
            "auth.role_bindings.anonymous.*.admin_scope",
        ),
    ] {
        let refusals = bound(binding);
        assert!(
            refusals.iter().any(|r| r.contains(word)),
            "{binding}: {refusals:?}"
        );
    }
    assert!(bound("\"*\": {group: team, verbs: [get_keys]}").is_empty());
}

#[test]
fn delegated_minting_needs_a_lifetime_a_principal_and_at_most_two_old_keys() {
    let minted = |rest: &str| {
        bare(&format!(
            "auth:\n  chain: [anonymous]\n  policy:\n    delegated_mint: {{enabled: true, {rest}}}\n"
        ))
        .refusals
        .join("\n")
    };
    assert!(minted("principals: {ids: [a]}").contains("delegated_mint.max_ttl is required"));
    assert!(minted("max_ttl: 1h").contains("principals names nobody"));
    assert!(minted("max_ttl: 1h, principals: {groups: []}").contains("principals names nobody"));
    each_refused(
        bare,
        &[
            ("auth: {chain: [anonymous], signing_keys_verify_only: {env: A}}\n", "signing_keys_verify_only"),
            ("auth: {chain: [anonymous], signing_keys_verify_only: [{env: A}, {env: B}, {env: C}]}\n", "at most two"),
        ],
    );
}

#[test]
fn a_mistyped_provisioning_guard_is_refused_rather_than_read_as_off() {
    let entry = |rest: &str| {
        format!("identity-providers:\n  corp: {{module: oidc, provisioning: {rest}}}\n")
    };
    let guard = entry("{enabled: true, mass_deprovision_guard: {max_deprovisions: \"5\"}}");
    let enabled = entry("{enabled: \"false\"}");
    each_refused(
        open,
        &[
            (guard.as_str(), "max_deprovisions must be a whole number"),
            (
                enabled.as_str(),
                "provisioning.enabled must be true or false",
            ),
        ],
    );
}

#[test]
fn hosted_sign_in_without_what_it_needs_is_refused_by_code() {
    let login = |top: &str, auth: &str, rest: &str| {
        bare(&format!(
            "{top}auth: {{chain: [anonymous]{auth}}}\nidentity-providers:\n  corp:\n    module: oidc\n    \
             browser_login: {{client_id: a{rest}}}\n"
        ))
        .refusals
        .join("\n")
    };
    let (url, key) = (
        "public_url: https://gw.example\n",
        ", signing_key: {env: K}",
    );
    assert!(login("public_url: http://gw.example\n", key, "").contains("BUSBAR-3179"));
    assert!(login(url, "", "").contains("BUSBAR-3182"));
    assert!(login(url, key, ", max_failures: 101").contains("BUSBAR-3133"));
    assert!(login(url, key, ", failure_window: 30s").contains("BUSBAR-3133"));
    let fine = login(url, key, ", max_failures: 5, failure_window: 10m");
    for code in ["3133", "3179", "3182"] {
        assert!(!fine.contains(code), "{fine}");
    }
}

#[test]
fn a_public_url_never_echoes_its_userinfo() {
    for url in ["https:/admin:hunter2@host", "https://admin:hunter2@host"] {
        let refusals = open(&format!("public_url: \"{url}\"\n"))
            .refusals
            .join("\n");
        assert!(refusals.contains("public_url"), "{url}: {refusals}");
        assert!(!refusals.contains("hunter2"), "{refusals}");
    }
}

#[test]
fn a_group_limit_that_would_not_do_what_it_says_is_refused() {
    let limited = |limit: &str| {
        open(&format!(
            "store: {{module: memory}}\ngroups:\n  a: {{limits: [{limit}]}}\n"
        ))
        .refusals
    };
    for (limit, word) in [
        ("{requests: 5}", "needs `per`"),
        ("{concurrent: 5, per: day}", "takes no `per`"),
        (
            "{budget: 5, per: day, on_exhaustion: finsh}",
            "on_exhaustion",
        ),
        (
            "{requests: 5, per: day, on_exhaustion: finish}",
            "on_exhaustion",
        ),
        (
            "{budget: 5, per: day, on_exhaust: downgrade, downgrade_to: b}",
            "downgrade_to",
        ),
    ] {
        let refusals = limited(limit);
        assert!(
            refusals.iter().any(|r| r.contains(word)),
            "{limit}: {refusals:?}"
        );
    }
    for limit in [
        "{requests: 5, per: total}",
        "{concurrent: 5}",
        "{budget: 5, per: day, on_exhaustion: finish}",
    ] {
        assert!(limited(limit).is_empty(), "{limit}: {:?}", limited(limit));
    }
}

#[test]
fn a_catalog_states_no_credential_or_consent_and_an_entry_merges_over_it() {
    let over = |catalog: &str, entry: &str| {
        let text = format!(
            "config_version: 1\nauth: {{chain: [anonymous]}}\nproviders:\n  x: {{api_key: none{entry}}}\n"
        );
        crate::load::read_with(&text, catalog, PathBuf::from("catalog.yaml")).expect("settles")
    };
    for key in [
        "api_key: k",
        "allow_private: true",
        "insecure_transport: {accept: [plaintext], reason: lab}",
    ] {
        let settled = over(
            &format!("x: {{protocol: openai, base_url: \"http://a.example\", {key}}}\n"),
            "",
        );
        let named = settled.refusals.iter().any(|r| r.contains("catalog.yaml"));
        assert!(named, "{key}: {:?}", settled.refusals);
        let provider = settled.provider("x").expect("x");
        assert!(!provider.private_reach && !provider.accepts_plaintext);
    }
    let base = "x:\n  protocol: openai\n  base_url: \"https://a.example\"\n  \
                health: {mode: active, interval_secs: 30}\n  error_map: {\"429\": a, \"500\": b}\n";
    let settled = over(
        base,
        ", health: {interval_secs: 10}, error_map: {\"429\": c}",
    );
    let provider = settled.provider("x").expect("x");
    assert_eq!(
        provider.probe_secs,
        Some(10),
        "the catalog's probing stays on"
    );
    let map = provider.extra.get("error_map").expect("a map");
    assert!(
        map.contains(r#""429":"c""#) && map.contains(r#""500":"b""#),
        "{map}"
    );
    for (entry, word) in [
        (", health: {mode: actve}", "health.mode"),
        (
            ", health: {interval_secs: 18446744073709551615}",
            "BUSBAR-3117",
        ),
        (
            ", upstream_credentials: passthrough",
            "providers.x.upstream_credentials",
        ),
    ] {
        let refusals = over(base, entry).refusals;
        assert!(
            refusals.iter().any(|r| r.contains(word)),
            "{entry}: {refusals:?}"
        );
    }
}

#[test]
fn a_plane_section_value_core_would_read_as_a_default_is_refused() {
    let model = "    m: {provider: mock}\n    n: {provider: mock}\n";
    for (text, word) in [
        (
            format!("pools:\n  upstream_credentials: pass-through\n  models:\n{model}"),
            "pools.upstream_credentials",
        ),
        (
            format!(
                "pools:\n  models:\n{model}  s: {{members: [m], upstream_credentials: mine}}\n"
            ),
            "pools.s.upstream_credentials",
        ),
        (
            "pools:\n  models:\n    m: {provider: mock, upstream_credentials: theirs}\n".to_owned(),
            "upstream_credentials",
        ),
        (
            format!("pools:\n  models:\n{model}  s: {{members: [{{name: m, weight: \"2\"}}]}}\n"),
            "weight must be >= 1",
        ),
        (
            format!("pools:\n  models:\n{model}  s: {{members: [{{name: m, weight: -1}}]}}\n"),
            "weight must be >= 1",
        ),
        (
            format!(
                "pools:\n  models:\n{model}  s: {{members: [m], weights: {{m: 4294967296}}}}\n"
            ),
            "weight must be >= 1",
        ),
        (
            format!("pools:\n  models:\n{model}  usage_observations: true\n"),
            "BUSBAR-3171",
        ),
        (
            format!(
                "pools:\n  models:\n{model}  routes: {{r: {{media: {{listen: \"0.0.0.0:9\"}}}}}}\n"
            ),
            "media.listen",
        ),
    ] {
        let refusals = judged(&text);
        assert!(
            refusals.iter().any(|r| r.contains(word)),
            "{text}: {refusals:?}"
        );
    }
}

#[test]
fn a_members_labels_reach_its_walk() {
    let settled = open(
        "pools:\n  models:\n    m: {provider: mock}\n  s:\n    members: [{name: m, tier: gold, tags: [eu, fast]}]\n",
    );
    let walks = settled.walks(&models());
    assert_eq!(walks.set_labels[0][0].tier.as_deref(), Some("gold"));
    assert_eq!(walks.set_labels[0][0].tags, ["eu", "fast"]);
}

#[test]
fn a_member_named_alone_takes_the_sections_passthrough() {
    let settled = open(
        "pools:\n  upstream_credentials: passthrough\n  models:\n    m: {provider: mock}\n    \
         n: {provider: mock, upstream_credentials: own}\n",
    );
    let members = settled.passthrough_members(&models());
    assert!(members.iter().any(|(name, _)| name == "m"), "{members:?}");
    assert!(!members.iter().any(|(name, _)| name == "n"), "{members:?}");
}

#[test]
fn a_hook_value_that_would_open_a_gate_is_refused() {
    let hook = |def: &str| open(&format!("hooks:\n  x: {{module: m, {def}}}\n")).refusals;
    for (def, word) in [
        ("kind: gate, prompt: readonly", "hooks.x.prompt"),
        ("kind: gate, global: \"yes\"", "hooks.x.global"),
        ("tap: \"false\"", "hooks.x.tap"),
        ("kind: Gate", "hooks.x.kind"),
        ("kind: gate, tap: true", "contradict"),
        ("kind: gate, timeout_ms: 0", "hooks.x.timeout_ms"),
        ("kind: gate, timeout_ms: \"50\"", "hooks.x.timeout_ms"),
        ("kind: gate, on_error: rejct", "hooks.x.on_error"),
        ("kind: gate, on_empty: open", "hooks.x.on_empty"),
        ("kind: gate, signals: [mood]", "hooks.x.signals"),
        (
            "kind: gate, phase: [output], prompt: ro, on_error: {hook: y}",
            "hooks.x.on_error",
        ),
        (
            "kind: gate, child_dispatch: {max_children: 2}",
            "hooks.x.child_dispatch.max_children",
        ),
    ] {
        let refusals = hook(def);
        assert!(
            refusals.iter().any(|r| r.contains(word)),
            "{def}: {refusals:?}"
        );
    }
}

#[test]
fn a_fallback_chain_must_end_in_a_gate_that_exists() {
    let judged = |defs: &str| {
        crate::judge_fallbacks(&open(&format!("hooks:\n{defs}")).hooks(), &["cheapest"])
    };
    let gate = |name: &str, on_error: &str| {
        format!("  {name}: {{module: m, kind: gate, on_error: {on_error}}}\n")
    };
    let first = gate("a", "{hook: b}");
    assert_eq!(judged(&first).len(), 1, "nothing defines b");
    assert_eq!(
        judged(&format!("{first}{}", gate("b", "{hook: a}"))).len(),
        2,
        "a loop"
    );
    assert_eq!(
        judged(&format!("{first}  b: {{module: m, kind: tap}}\n")).len(),
        1,
        "a tap"
    );
    assert!(judged(&format!("{first}{}", gate("b", "reject"))).is_empty());
    assert!(
        judged(&gate("a", "{hook: cheapest}")).is_empty(),
        "a routing word"
    );
    let hooks = open(&format!("hooks:\n{}", gate("a", "first"))).hooks();
    assert_eq!(hooks[0].on_error, HookOnError::First);
}

#[test]
fn a_node_block_names_the_node_or_is_refused() {
    each_refused(
        open,
        &[
            ("node: edge-1\n", "node must be a mapping"),
            ("node: {id: admin}\n", "reserved"),
        ],
    );
}

#[test]
fn a_listener_spelled_none_is_off_for_every_reader() {
    let settled = open("admin_listen: none\n");
    assert_eq!(settled.admin_listen, None);
    assert!(settled.refusals.is_empty(), "{:?}", settled.refusals);
}

#[test]
fn an_accepted_missing_export_is_reported_only_while_it_is_missing() {
    let settled =
        open("export:\n  e: {module: otlp, uninstalled: {accept: skip, reason: later}}\n");
    assert_eq!(settled.skipped_exports(|_| false).len(), 1);
    assert!(settled
        .skipped_exports(|module| module == "otlp")
        .is_empty());
}

#[test]
fn a_variable_cut_at_a_comment_is_refused() {
    std::env::set_var("BUSBAR_WAVE1_HASH", "abc #def");
    assert!(crate::load::interpolate("a: ${BUSBAR_WAVE1_HASH}\n").is_err());
    assert!(crate::load::interpolate("a: \"${BUSBAR_WAVE1_HASH}\"\n").is_ok());
}

#[test]
fn only_the_current_config_version_is_read_and_a_missing_catalog_is_named() {
    let dir = scratch("version");
    let path = dir.join("config.yaml");
    let load = |text: &str| {
        std::fs::write(&path, text).expect("written");
        crate::load_as(&path, None)
            .map(|_| ())
            .map_err(|refusal| refusal.text)
    };
    for stamp in ["", "config_version: 2\n", "config_version: \"1\"\n"] {
        let refused = load(&format!("{stamp}auth: {{chain: [anonymous]}}\n"));
        assert!(
            refused.is_err_and(|why| why.contains("config_version")),
            "{stamp:?}"
        );
    }
    assert_eq!(
        load("config_version: 1\nauth: {chain: [anonymous]}\n"),
        Ok(())
    );
    let refused = load("config_version: 1\nproviders_file: gone.yaml\n").expect_err("no catalog");
    assert!(
        refused.contains("provider catalog") && refused.contains("gone.yaml"),
        "{refused}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_store_write_back_refuses_a_concurrent_edit_and_never_writes_a_resolved_secret() {
    std::env::set_var("BUSBAR_WAVE1_TOKEN", "resolved-secret");
    let dir = scratch("writeback");
    let path = dir.join("config.yaml");
    let text = "store:\n  module: kv\n  settings: {token: \"${BUSBAR_WAVE1_TOKEN}\", ttl: 1}\n";
    std::fs::write(&path, text).expect("written");
    let same = br#"{"token":"resolved-secret","ttl":2}"#;
    let elsewhere = Some("store: {module: other}\n");
    let refused = write_back_store_settings(&path, same, elsewhere).expect_err("edited meanwhile");
    assert!(
        refused.text.contains("changed concurrently"),
        "{}",
        refused.text
    );
    let moved = br#"{"credential":"resolved-secret","ttl":2}"#;
    let skipped = write_back_store_settings(&path, moved, None).expect("answers");
    assert!(matches!(skipped, WriteBack::Skipped(_)), "{skipped:?}");
    assert_eq!(
        std::fs::read_to_string(&path).expect("read"),
        text,
        "untouched by either"
    );
    let (read, _) = crate::load::interpolate(text).expect("interpolates");
    let written = write_back_store_settings(&path, same, Some(&read)).expect("writes");
    assert!(matches!(written, WriteBack::Written(_)), "{written:?}");
    let after = std::fs::read_to_string(&path).expect("read");
    assert!(!after.contains("resolved-secret"), "{after}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_flag_wins_over_the_environment_which_wins_over_the_default() {
    std::env::set_var("BUSBAR_CONFIG", "/from/env.yaml");
    assert_eq!(
        crate::locate(Some("/from/flag.yaml")),
        PathBuf::from("/from/flag.yaml")
    );
    assert_eq!(crate::locate(None), PathBuf::from("/from/env.yaml"));
    std::env::remove_var("BUSBAR_CONFIG");
    assert_ne!(crate::locate(None), PathBuf::from("/from/env.yaml"));
}

#[test]
fn the_worker_count_is_the_first_variable_then_the_file_then_the_second() {
    let (first, second) = ("BUSBAR_WORKER_THREADS", "TOKIO_WORKER_THREADS");
    let (stated, silent) = (open("advanced: {worker_threads: 2}\n"), open(""));
    std::env::remove_var(first);
    std::env::set_var(second, "5");
    assert_eq!((stated.workers(), silent.workers()), (Some(2), Some(5)));
    std::env::set_var(first, "3");
    assert_eq!((stated.workers(), silent.workers()), (Some(3), Some(3)));
    std::env::remove_var(first);
    std::env::remove_var(second);
    assert_eq!((stated.workers(), silent.workers()), (Some(2), None));
    each_refused(
        open,
        &[("advanced: {worker_threads: 0}\n", "advanced.worker_threads")],
    );
}
