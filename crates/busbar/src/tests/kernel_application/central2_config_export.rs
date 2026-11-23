// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
use busbar_kernel::config::*;

/// `document` read as the boot reads config.yaml with the export images installed: the exporters a
/// configuration names are separately built plugins, so the read is admitted over a plugins
/// directory that holds them, and exporters answer from that read's admitted images. The reference pull
/// export is staged as the release ships its images (first-party): only a first-party image is granted the
/// host recorder (#65), whose marked settings the limits read. Both images are neutral fixtures.
const PULL: &str = "reference-export-pull";
const PLAIN: &str = "reference-export";
/// The words the pull fixture states at its one-instance declaration.
const PULL_ONE_INSTANCE: &str = "The reference pull export serves the ONE well-known scrape route, so a second instance could only be silently ignored — keep a single instance.";

fn read_with_exporters(tag: &str, document: serde_json::Value) -> Result<DeployCfg, Vec<String>> {
    let directory = crate::root::test_plugins::scratch(tag);
    crate::root::test_plugins::stage_release(
        &directory,
        &[crate::root::test_plugins::REF_EXPORT_PULL_IMAGE],
    );
    crate::root::test_plugins::stage(&directory, &[crate::root::test_plugins::REF_EXPORT_IMAGE]);
    crate::distribution::config_validation_application::boot_read_under(
        document,
        &crate::root::test_plugins::trusted_config(&directory),
    )
}

#[test]
fn test_limits_set_value_overrides_default() {
    const CHILD: &str = "BUSBAR_CENTRAL2_EXPORT_LIMITS_5B1E";
    const WITNESS: &str = "actual root case test_limits_set_value_overrides_default completed";
    isolated!(CHILD, WITNESS);
    let deploy: DeployCfg = read_with_exporters(
        "central2-export-limits",
        serde_json::json!({
            "listen": "0.0.0.0:8080",
            "providers": { "acme": { "api_key": { "env": "ACME_KEY" } } },
            "pools": { "models": { "widget": { "provider": "acme", "max_concurrent": 10 } } },
            "limits": {
                "upstream_request_timeout_secs": 42,
                "max_inbound_concurrent": 256,
                "request_body_max_bytes": 1048576,
                "pool_idle_timeout_secs": 77
            },
            "export": { "metrics": { "module": PULL, "settings": { "buffer_seconds": 30, "key_gauge_limit": 9 } } },
            "advanced": { "rate_sweep_interval": 64, "usage_flush_interval_ms": 5 },
            "health": { "default_probe_interval_secs": 7 },
            "routing": { "default_policy_timeout_ms": 99 }
        }),
    )
    .expect("limits override must parse");
    // The export section resolves with no refusal, and the first-party pull image is the host
    // recorder's sink: its marked `key_gauge_limit` setting is what the recorder applies.
    let mut export_errors = Vec::new();
    let export = busbar_kernel::config::resolve_export_in(
        &deploy.export,
        &mut export_errors,
        ExportRead(deploy.grammar.read_context()),
    );
    assert!(
        export_errors.is_empty(),
        "the export section resolves: {export_errors:?}"
    );
    assert!(
        export.recorder.is_some(),
        "the pull instance is granted the host recorder: {export:?}"
    );
    let l = LimitsResolved::from_sections(
        &deploy.limits,
        &deploy.advanced,
        &deploy.outbound,
        &export,
        &deploy.health,
        &deploy.routing,
    );
    assert_eq!(l.upstream_request_timeout_secs, 42);
    assert_eq!(l.max_inbound_concurrent, 256);
    assert_eq!(l.request_body_max_bytes, 1_048_576);
    assert_eq!(l.pool_idle_timeout_secs, 77);
    assert_eq!(l.key_gauge_limit, 9);
    assert_eq!(l.usage_flush_interval_ms, 5);
    assert_eq!(l.default_probe_interval_secs, 7);
    assert_eq!(l.default_policy_timeout_ms, 99);

    assert_eq!(l.pool_max_idle_per_host, DEFAULT_POOL_MAX_IDLE_PER_HOST);
    assert_eq!(l.default_probe_timeout_secs, DEFAULT_PROBE_TIMEOUT_SECS);
    assert_eq!(l.hard_down_cooldown_secs, DEFAULT_HARD_DOWN_COOLDOWN_SECS);
    println!("{WITNESS}");
}

#[test]
fn export_named_map_allows_two_instances_of_one_module() {
    const CHILD: &str = "BUSBAR_CENTRAL2_EXPORT_NAMED_7C3A";
    const WITNESS: &str =
        "actual root case export_named_map_allows_two_instances_of_one_module completed";
    isolated!(CHILD, WITNESS);
    let boot = read_with_exporters(
        "central2-export-named",
        serde_json::json!({
            "listen": "0.0.0.0:8080",
            "providers": { "acme": { "api_key": { "env": "ACME_KEY" } } },
            "pools": { "models": { "widget": { "provider": "acme", "max_concurrent": 10 } } }
        }),
    )
    .expect("the minimal document parses under the boot's read");
    let read = ExportRead(boot.grammar.read_context());
    let defs: busbar_kernel::config::ExportDefs = busbar_contract::yaml::from_str(&format!(
        "req-log:  {{ module: {PLAIN}, settings: {{ url: \"https://logs.example.com/a\" }} }}\n\
         req-siem: {{ module: {PLAIN}, settings: {{ url: \"https://siem.internal/b\", delivery_timeout_secs: 9 }} }}\n"
    ))
    .expect("two instances of one module parse");
    let mut errors = Vec::new();
    let export = busbar_kernel::config::resolve_export_in(&defs, &mut errors, read.clone());
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(export.plugins.len(), 2);
    assert_eq!(export.plugins[0].name, "req-log");
    assert_eq!(export.plugins[1].name, "req-siem");

    assert_eq!(
        serde_json::to_value(
            export.plugins[0]
                .def
                .settings
                .authoring(&busbar_kernel::seal::acquire())
        )
        .unwrap()
        .get("delivery_timeout_secs"),
        None
    );
    assert_eq!(
        serde_json::to_value(
            export.plugins[1]
                .def
                .settings
                .authoring(&busbar_kernel::seal::acquire())
        )
        .unwrap()["delivery_timeout_secs"],
        serde_json::json!(9)
    );

    let defs: busbar_kernel::config::ExportDefs = busbar_contract::yaml::from_str(&format!(
        "one: {{ module: {PULL}, settings: {{ buffer_seconds: 60 }} }}\n\
         two: {{ module: {PULL}, settings: {{ buffer_seconds: 60 }} }}\n"
    ))
    .expect("parses");
    let mut errors = Vec::new();
    let export = busbar_kernel::config::resolve_export_in(&defs, &mut errors, read.clone());
    assert_eq!(
        errors,
        [format!("export.two: a second `module: {PULL}` instance (already defined as 'one'). {PULL_ONE_INSTANCE}")],
        "the module's own words, verbatim"
    );
    assert_eq!(
        export.plugins.len(),
        1,
        "the extra instance is not resolved"
    );

    let defs: busbar_kernel::config::ExportDefs =
        busbar_contract::yaml::from_str("x: { module: nope }\n").expect("parses");
    let mut errors = Vec::new();
    let _ = busbar_kernel::config::resolve_export_in(&defs, &mut errors, read.clone());
    assert!(
        errors
            .iter()
            .any(|e| e.starts_with("BUSBAR-3131: export.x.module: unknown exporter 'nope'")),
        "an unknown export module is refused by name, never with an empty list; got {errors:?}"
    );
    println!("{WITNESS}");
}
