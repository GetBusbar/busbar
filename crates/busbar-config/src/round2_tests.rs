// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests verifying malformed or ambiguous config is rejected rather than silently dropped or widened.

use busbar_plugin_sdk::yaml::Value;

const HEAD: &str = "config_version: 1\nlisten: \"127.0.0.1:1\"\n";

fn bare(text: &str) -> crate::Settled {
    crate::load::read(&format!("{HEAD}{text}")).expect("settles")
}

fn settled(text: &str) -> crate::Settled {
    bare(&format!("auth: {{chain: [anonymous]}}\n{text}"))
}

fn says(settled: &crate::Settled, word: &str) -> bool {
    settled.refusals.iter().any(|r| r.contains(word))
}

fn doc(text: &str) -> Value {
    busbar_plugin_sdk::yaml::from_str(text).expect("a document")
}

#[test]
fn only_a_plaintext_acceptance_accepts_plaintext_and_a_null_or_malformed_one_is_refused() {
    let provider = |acceptance: &str| {
        let s = settled(&format!(
            "providers:\n  x:\n    base_url: \"https://a.example\"\n    api_key: none\n    \
             insecure_transport: {acceptance}\n"
        ));
        let p = s.provider("x").expect("provider x").clone();
        (s, p)
    };
    let (s, p) = provider("{accept: [unverified_tls], reason: lab}");
    assert!(
        !p.accepts_plaintext,
        "unverified_tls is no plaintext acceptance"
    );
    assert_eq!(p.accept, 2);
    assert!(
        !says(&s, "providers.x.insecure_transport"),
        "{:?}",
        s.refusals
    );
    let (_, p) = provider("{accept: plaintext, reason: lab}");
    assert!(p.accepts_plaintext);
    for bad in ["null", "~", "yes", "{accept: plaintext}"] {
        let (s, p) = provider(bad);
        assert!(!p.accepts_plaintext, "{bad}");
        assert!(
            says(&s, "providers.x.insecure_transport"),
            "{bad}: {:?}",
            s.refusals
        );
    }
}

#[test]
fn deregister_delay_reads_minutes_and_refuses_unreadable_or_over_300s() {
    let delay = |v: &str| settled(&format!("shutdown: {{deregister_delay: {v}}}\n"));
    let five = delay("5m");
    assert!(!says(&five, "deregister_delay"), "{:?}", five.refusals);
    assert_eq!(
        five.deregister_delay(),
        Some(std::time::Duration::from_secs(300))
    );
    assert_eq!(
        delay("10s").deregister_delay(),
        Some(std::time::Duration::from_secs(10))
    );
    assert_eq!(
        delay("1500ms").deregister_delay(),
        Some(std::time::Duration::from_millis(1500))
    );
    assert_eq!(delay("0s").deregister_delay(), None);
    for bad in ["bad", "301s", "6m", "400", "-1", "[1]"] {
        assert!(
            says(&delay(bad), "shutdown.deregister_delay"),
            "{bad}: {:?}",
            delay(bad).refusals
        );
    }
}

#[test]
fn a_limit_entry_naming_two_metrics_is_refused() {
    let s = settled(
        "store:\n  memory:\n    module: memory\ngroups:\n  a:\n    limits:\n      - {requests: 100, budget: 500, per: day}\n",
    );
    assert!(says(&s, "groups.a.limits"), "{:?}", s.refusals);
    let ok = settled(
        "store:\n  memory:\n    module: memory\ngroups:\n  a:\n    limits:\n      - {requests: 100, per: day}\n      - {budget: 30, of: requests, per: minute}\n",
    );
    assert!(!says(&ok, "groups.a.limits"), "{:?}", ok.refusals);
}

#[test]
fn a_hook_key_stage_or_scope_core_does_not_implement_is_refused() {
    let hook = |def: &str| settled(&format!("hooks:\n  x: {{module: webrequest, {def}}}\n"));
    for bad in [
        "on_eror: fail_closed",
        "phase: [respnse]",
        "stage: nowhere",
        "groups: 123",
    ] {
        assert!(
            says(&hook(bad), "hooks.x"),
            "{bad}: {:?}",
            hook(bad).refusals
        );
    }
    let documented = hook(
        "kind: gate, phase: [request, candidate, routing, response], prompt: ro, user: ro, \
         on_error: {hook: y}, on_empty: weighted, priority: 1, signals: [request_text_complete], \
         timeout_ms: 5, expose_message: true, settings: {url: \"https://h.example\"}, tap: false, global: false, \
         groups: [eng], private_reach: [\"https://h.example\"], output_overlap_bytes: 64, \
         insecure_transport: {accept: unverified_tls, reason: lab}",
    );
    assert!(!says(&documented, "hooks.x"), "{:?}", documented.refusals);
}

#[test]
fn unreadable_auth_durations_and_out_of_range_delegation_are_refused() {
    let auth = |text: &str| bare(&format!("auth:\n  chain: [anonymous]\n{text}"));
    assert!(says(&auth("  key_ttl: forever\n"), "auth.key_ttl"));
    assert!(says(
        &auth("  policy:\n    max_ttl: bad\n"),
        "auth.policy.max_ttl"
    ));
    let delegated = |text: &str| {
        auth(&format!(
            "  policy:\n    delegated_mint: {{enabled: true, principals: {{groups: [a]}}, {text}}}\n"
        ))
    };
    for (bad, word) in [
        ("max_ttl: soon", "delegated_mint.max_ttl"),
        ("max_ttl: 25h", "delegated_mint.max_ttl"),
        ("max_ttl: 1h, max_depth: 0", "delegated_mint.max_depth"),
        ("max_ttl: 1h, max_depth: 4", "delegated_mint.max_depth"),
        (
            "max_ttl: 1h, rate: {window: 0s}",
            "delegated_mint.rate.window",
        ),
        (
            "max_ttl: 1h, rate: {window: never}",
            "delegated_mint.rate.window",
        ),
    ] {
        assert!(
            says(&delegated(bad), word),
            "{bad}: {:?}",
            delegated(bad).refusals
        );
    }
    let ok = delegated("max_ttl: 24h, max_depth: 3, rate: {max: 5, window: 1m}");
    assert!(!says(&ok, "delegated_mint"), "{:?}", ok.refusals);
    let ok = auth("  key_ttl: 90d\n  policy:\n    max_ttl: 30d\n");
    assert!(!says(&ok, "ttl"), "{:?}", ok.refusals);
}

#[test]
fn both_pin_spellings_are_read_and_an_unknown_tls_key_is_refused() {
    let hex = "ab".repeat(32);
    let store = crate::outbound::read(&doc(&format!(
        "outbound:\n  tls:\n    destinations:\n      - match: a.example\n        pin_spki: \"sha256:{hex}\"\n"
    )))
    .expect("reads");
    assert_eq!(store.destinations[0].trust.pins, [[0xab; 32]]);
    let trust = crate::outbound::provider(
        "p",
        &doc(&format!("tls:\n  pin_spki_sha256: [\"sha256:{hex}\"]\n")),
    )
    .expect("reads")
    .expect("a tls block");
    assert_eq!(trust.pins, [[0xab; 32]]);
    assert!(crate::outbound::read(&doc(
        "outbound:\n  tls:\n    destinations:\n      - match: a.example\n        pinn: x\n"
    ))
    .is_err());
    assert!(crate::outbound::provider("p", &doc("tls:\n  trusst: x\n")).is_err());
}

#[test]
fn an_export_rotation_outside_its_bounds_is_refused() {
    let export = |settings: &str| {
        settled(&format!(
            "export:\n  e:\n    module: otlp\n    settings: {{path: /tmp/e.jsonl, {settings}}}\n"
        ))
    };
    for bad in ["rotate_mb: 0", "rotate_mb: 99999", "keep: 9999"] {
        assert!(
            says(&export(bad), "export.e.settings"),
            "{bad}: {:?}",
            export(bad).refusals
        );
    }
    let ok = export("rotate_mb: 64, keep: 9");
    assert!(!says(&ok, "export.e.settings"), "{:?}", ok.refusals);
}

#[test]
fn a_config_block_that_is_no_boolean_lock_is_refused() {
    for (bad, word) in [
        ("{locked: \"yes\"}", "config.locked"),
        ("{lockd: true}", "config: unknown field `lockd`"),
    ] {
        let s = settled(&format!("config: {bad}\n"));
        assert!(says(&s, word), "{bad}: {:?}", s.refusals);
    }
    let ok = settled("config: {locked: true}\n");
    assert!(
        !says(&ok, "config.locked") && !says(&ok, "config:"),
        "{:?}",
        ok.refusals
    );
}

#[test]
fn fix1_a_mint_ceiling_that_would_be_dropped_is_refused() {
    let policy = |text: &str| {
        bare(&format!(
            "auth:\n  chain: [anonymous]\n  policy: {{{text}}}\n"
        ))
    };
    for bad in [
        "{max_ttl: 3600}",
        "{max_ttl: \"1 hour\"}",
        "{binding_modes: user-bound}",
        "{allowed_pools: fast}",
        "{allow_caller_credential: [7]}",
        "7",
    ] {
        let s = policy(&format!("mint_ceilings: {{eng: {bad}}}"));
        assert!(says(&s, "mint_ceilings.eng"), "{bad}: {:?}", s.refusals);
    }
    let s = policy("binding_modes: user-bound");
    assert!(says(&s, "auth.policy.binding_modes"), "{:?}", s.refusals);
    let ok = policy(
        "binding_modes: [user-bound], mint_ceilings: {eng: {max_ttl: 1h, binding_modes: [user-bound], allowed_pools: [fast]}}",
    );
    assert!(
        !says(&ok, "mint_ceilings") && !says(&ok, "binding_modes"),
        "{:?}",
        ok.refusals
    );
}

#[test]
fn fix1_a_delegation_label_that_is_not_text_is_refused() {
    let labels = |text: &str| {
        bare(&format!(
            "auth:\n  chain: [anonymous]\n  policy:\n    delegated_mint: {{enabled: true, max_ttl: 1h, \
             principals: {{labels: {text}}}}}\n"
        ))
    };
    for bad in ["{team: sre, level: 3}", "{oncall: true}", "[team]"] {
        let s = labels(bad);
        assert!(says(&s, "principals.labels"), "{bad}: {:?}", s.refusals);
    }
    let ok = labels("{team: sre, level: \"3\"}");
    assert!(!says(&ok, "principals.labels"), "{:?}", ok.refusals);
}

#[test]
fn a_proxy_resolution_that_is_no_mode_is_refused() {
    let read = |mode: &str| {
        let text = format!("outbound:\n  proxy_resolution: {mode}\n");
        crate::outbound::read(&doc(&text))
    };
    for mode in ["local", "proxy", "null"] {
        assert!(read(mode).is_ok(), "{mode}");
    }
    for mode in ["remote", "true", "[proxy]"] {
        assert!(read(mode).is_err(), "{mode}");
    }
}

#[test]
fn a_limits_window_and_exhaustion_words_are_refused_when_they_would_be_ignored() {
    let limit = |text: &str| {
        settled(&format!(
            "groups:\n  g:\n    child_default: {{limits: [{text}]}}\n    limits: [{text}]\n"
        ))
    };
    for (bad, word) in [
        ("{requests: 1000}", "needs `per`"),
        ("{budget: 5000, per: null}", "needs `per`"),
        ("{budget: 5000, window: month}", "`window` is not"),
        ("{concurrent: 5, per: minute}", "takes no `per`"),
        (
            "{budget: 5, per: day, on_exhaustion: finsh}",
            "`on_exhaustion`",
        ),
        (
            "{budget: 5, per: day, on_exhaustion: null}",
            "`on_exhaustion`",
        ),
        (
            "{requests: 5, per: day, on_exhaustion: finish}",
            "`on_exhaustion`",
        ),
        (
            "{budget: 5, per: day, on_exhaust: finish}",
            "`on_exhaustion: finish`",
        ),
        (
            "{budget: 5, per: day, on_exhaust: reroute}",
            "`on_exhaust` takes",
        ),
        (
            "{budget: 5, per: day, pool: a, on_exhaust: downgrade, downgrade_to: b}",
            "not available",
        ),
    ] {
        let s = limit(bad);
        for at in ["groups.g.limits", "groups.g.child_default.limits"] {
            assert!(
                s.refusals
                    .iter()
                    .any(|r| r.starts_with(at) && r.contains(word)),
                "{at} {bad}: {:?}",
                s.refusals
            );
        }
    }
    for fine in [
        "{requests: 1000, per: total}",
        "{concurrent: 5}",
        "{concurrent: 5, per: null}",
        "{budget: 5, per: day, on_exhaustion: finish}",
        "{budget: 5, of: points, per: day, on_exhaustion: finish}",
        "{budget: 5, per: day, on_exhaust: block}",
    ] {
        let s = limit(fine);
        let own = s.refusals.iter().any(|r| r.starts_with("groups.g."));
        assert!(!own, "{fine}: {:?}", s.refusals);
    }
}

#[test]
fn a_limit_view_without_its_window_or_with_a_dead_word_is_no_limit() {
    let view = |rest: &str| {
        crate::Limit::of_view(&format!(r#"{{"metric":"budget","amount":5{rest}}}"#)).is_some()
    };
    assert!(view(r#","per":"day""#));
    for bad in [
        "",
        r#","per":"day","on_exhaustion":"finsh""#,
        r#","per":"day","on_exhaust":"downgrade","downgrade_to":"b""#,
    ] {
        assert!(!view(bad), "{bad}");
    }
    let concurrent = r#"{"metric":"concurrent","amount":5,"per":"day"}"#;
    assert_eq!(crate::Limit::of_view(concurrent), None);
}

#[test]
fn an_audit_block_core_would_not_read_as_written_is_refused() {
    for (bad, word) in [
        ("{seal_every: \"500ms\"}", "audit.seal_every"),
        ("{seal_every: -5}", "audit.seal_every"),
        ("{seal_every: 0}", "audit.seal_every"),
        ("{seal_every: 1001}", "audit.seal_every"),
        ("{seal_every: 1.5}", "audit.seal_every"),
        ("{seal_evry: 5}", "audit: unknown field `seal_evry`"),
        ("5", "audit must be a mapping"),
    ] {
        let s = settled(&format!("audit: {bad}\n"));
        assert!(says(&s, word), "{bad}: {:?}", s.refusals);
    }
    for (fine, every) in [("{seal_every: 1000}", 1000), ("{to: siem}", 1), ("{}", 1)] {
        let s = settled(&format!("audit: {fine}\n"));
        assert!(
            !says(&s, "audit:") && !says(&s, "audit.seal_every"),
            "{fine}: {:?}",
            s.refusals
        );
        assert_eq!(s.seal_every(), every, "{fine}");
    }
}

#[test]
fn a_plugin_breaker_block_nothing_reads_is_refused() {
    let s = settled("plugins:\n  breakers:\n    store: {trip: {consecutive_n: 20}}\n");
    assert!(says(&s, "plugins.breakers"), "{:?}", s.refusals);
    let none = settled("plugins: {enabled: false}\n");
    assert!(!says(&none, "plugins.breakers"), "{:?}", none.refusals);
}

#[test]
fn a_probe_interval_the_clock_cannot_add_is_refused() {
    let probed = |secs: &str| {
        settled(&format!(
            "providers:\n  x:\n    base_url: \"https://a.example\"\n    api_key: none\n    \
             health: {{mode: active, interval_secs: {secs}}}\n"
        ))
    };
    let s = probed("18446744073709551615");
    assert!(
        says(&s, "providers.x.health.interval_secs"),
        "{:?}",
        s.refusals
    );
    let fine = probed("60");
    assert!(!says(&fine, "interval_secs"), "{:?}", fine.refusals);
    assert_eq!(fine.providers[0].probe_secs, Some(60));
}

#[test]
fn a_provider_url_holding_a_password_is_refused_without_it() {
    let at = |url: &str| {
        settled(&format!(
            "providers:\n  x: {{base_url: \"{url}\", api_key: none}}\n"
        ))
    };
    let s = at("https://svc:s3cret@gateway.example/v1");
    assert!(says(&s, "providers.x.base_url"), "{:?}", s.refusals);
    assert!(!says(&s, "s3cret"), "{:?}", s.refusals);
    let fine = at("https://gateway.example/v1/@me");
    assert!(!says(&fine, "base_url"), "{:?}", fine.refusals);
}

#[test]
fn a_media_listener_that_is_no_bare_address_is_refused_by_its_path() {
    let plane = crate::Plane {
        term: "streams".into(),
        members: vec!["/models/*".into()],
        ..crate::Plane::default()
    };
    let judged = |listen: &str| {
        let s = settled(&format!(
            "streams:\n  routes:\n    \"2\": {{media: {{listen: {listen}}}}}\n"
        ));
        s.judge_planes(std::slice::from_ref(&plane), &[])
    };
    let at = "streams.routes.2.media.listen";
    for bad in ["\"203.0.113.5:4000\"", "media.example", "\"\"", "null", "5"] {
        let refused = judged(bad);
        assert!(refused.iter().any(|r| r.contains(at)), "{bad}: {refused:?}");
    }
    for fine in ["\"203.0.113.5\"", "\"2001:db8::1\""] {
        let refused = judged(fine);
        assert!(
            !refused.iter().any(|r| r.contains(at)),
            "{fine}: {refused:?}"
        );
    }
}
