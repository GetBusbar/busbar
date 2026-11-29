// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! F10: a 1.5.5 `export:` section still loads after the upgrade. 1.5.5 accepted a subscription only
//! to a stream its built-in module carried and produced (metrics, logs, traces) and refused every
//! `fields:` list those streams could take (their pinned join fields had no producer), so each
//! shape 1.5.5 accepted is planned here and its upgraded `export:` section is judged by core's own
//! projection grammar (`busbar_kernel::config::resolve_export`): no `streams:` or `fields:`
//! refusal. The retired plane words of the export field vocabulary leave nothing a 1.5.5 config
//! needed. An exporter is judged with no plugin installed, so the instance's acceptance key is set
//! aside (it would skip the instance before the grammar reads it) and the unknown-exporter lines
//! that remain are not this test's.

use busbar_contract::yaml::{self, Value, ValueExt};

use crate::scratch::{accept, facts, Scratch};
use crate::{plan, Inputs};

/// Each 1.5.5 `export:` section 1.5.5 accepted, as an operator wrote it.
const ACCEPTED_1_5_5: [&str; 5] = [
    // The module's own streams (no `streams:`), every built-in module.
    "export:\n  scrape:\n    module: prometheus\n  log:\n    module: request-log-file\n    \
     settings: {path: /var/log/busbar/requests.jsonl}\n  hook:\n    module: request-log-webhook\n    \
     settings: {url: 'https://logs.example/in'}\n  spans:\n    module: otlp\n    \
     settings: {url: 'https://otel.example:4318'}\n",
    // The same streams named.
    "export:\n  scrape: {module: prometheus, streams: [metrics]}\n  log: {module: request-log-file, \
     streams: [logs], settings: {path: /var/log/busbar/requests.jsonl}}\n  spans: {module: otlp, \
     streams: [traces], settings: {url: 'https://otel.example:4318'}}\n",
    // Block-style lists.
    "export:\n  log:\n    module: request-log-webhook\n    streams:\n    - logs\n    settings:\n      \
     url: https://logs.example/in\n",
    // Comments kept beside a section.
    "# telemetry\nexport:\n  spans:   # the collector\n    module: otlp\n    streams: [traces]   \
     # spans only\n    settings: {url: 'https://otel.example:4318'}\n",
    // The pull exporter alone.
    "export:\n  metrics: {module: prometheus}\n",
];

/// The upgraded `export:` section of `source`, each instance's acceptance key set aside.
fn upgraded_exports(source: &str) -> busbar_kernel::config::ExportDefs {
    let scratch = Scratch::new();
    let path = scratch.deployment(&format!("listen: 127.0.0.1:8080\n{source}"));
    let planned = plan(&Inputs::new(&path, &facts(), &accept))
        .unwrap_or_else(|refusal| panic!("planned: {refusal}\n{source}"));
    let tree: Value = yaml::from_str(planned.planned()).expect("the plan is YAML");
    let export = tree
        .get("export")
        .cloned()
        .expect("the export section is kept");
    let mut defs: busbar_kernel::config::ExportDefs =
        yaml::from_value(export).unwrap_or_else(|e| panic!("reads as 1.6.0's export: {e}"));
    for def in defs.values_mut() {
        def.uninstalled = None;
    }
    defs
}

#[test]
fn every_export_section_1_5_5_accepted_loads_after_the_upgrade() {
    for source in ACCEPTED_1_5_5 {
        let defs = upgraded_exports(source);
        assert!(!defs.is_empty(), "{source}");
        let mut errors = Vec::new();
        let _ = busbar_kernel::config::resolve_export(&defs, &mut errors);
        let projection: Vec<&String> = errors
            .iter()
            .filter(|line| {
                defs.keys().any(|name| {
                    [".streams", ".fields", ".durable"]
                        .iter()
                        .any(|key| line.contains(&format!("export.{name}{key}")))
                })
            })
            .collect();
        assert!(
            projection.is_empty(),
            "a 1.5.5 export section refused by the projection grammar after the upgrade:\n\
             {source}\n{projection:#?}"
        );
    }
}

/// The value moves leave every 1.5.5 projection word of an accepted section as written: the
/// streams it could name kept their names.
#[test]
fn the_upgrade_keeps_each_accepted_stream_word() {
    let defs = upgraded_exports(ACCEPTED_1_5_5[1]);
    let streams = |name: &str| defs[name].streams.clone().unwrap_or_default();
    assert_eq!(streams("scrape"), ["metrics"]);
    assert_eq!(streams("log"), ["logs"]);
    assert_eq!(streams("spans"), ["traces"]);
}
