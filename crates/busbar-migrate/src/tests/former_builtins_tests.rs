// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MIG-BUILTIN: a 1.5.5 setup that used a module 1.6.0 no longer links in (the four exporters, the
//! webhook-signature auth module) is carried, never refused: the config is kept as written, and when
//! the boot lists the words its installed plugins answer to, the report says to install the plugin
//! answering each word none does. Core holds no word-to-plugin table (CC-58).

use crate::scratch::{accept, facts, Scratch};
use crate::{plan, write, Facts, Inputs, Moves, Written};

const SOURCE: &str =
    include_str!("../../../../dist/default/tests/fixtures/upgrade_1_5_5/former_builtins.yaml");

/// The former built-ins the fixture names, with their instances.
const FORMER: [(&str, &str); 5] = [
    ("export.metrics", "prometheus"),
    ("export.traces", "otlp"),
    ("export.req-log", "request-log-webhook"),
    ("export.req-file", "request-log-file"),
    ("identity-providers.twilio", "webhook-signature"),
];

/// A build whose installed plugins answer to the store's word and none of the former built-ins.
fn installed() -> Facts {
    Facts {
        moves: Moves {
            modules: Some(vec!["memory".to_owned(), "keys".to_owned()]),
            ..Moves::default()
        },
        ..facts()
    }
}

#[test]
fn former_builtin_setup_is_carried_and_names_each_word_to_install() {
    let scratch = Scratch::new();
    let path = scratch.deployment(SOURCE);
    let facts = installed();
    let planned = plan(&Inputs::new(&path, &facts, &accept))
        .unwrap_or_else(|refusal| panic!("a former built-in is carried, not refused: {refusal}"));
    let report = planned.report().join("\n");
    assert_eq!(write(&planned, &accept), Ok(Written::Stamped));
    let written = std::fs::read_to_string(&path).unwrap();
    for (instance, module) in FORMER {
        assert!(
            written.contains(&format!("module: {module}")),
            "{module}: the entry is kept"
        );
        let line = report
            .lines()
            .find(|line| line.starts_with(&format!("{instance}:")))
            .unwrap_or_else(|| panic!("{instance} is named in the report:\n{report}"));
        assert!(
            line.contains(&format!("`module: {module}`")) && line.contains("install"),
            "{line}: names the module word and says to install the plugin answering it"
        );
    }
    assert!(
        !report.contains("store:"),
        "an answered word is not reported:\n{report}"
    );
    assert!(
        written.contains("signing_secret: { env: TWILIO_AUTH_TOKEN }")
            && written.contains("url: { env: REQ_LOG_URL }"),
        "secrets stay references"
    );
}

/// Without the installed words the upgrade reports nothing (the boot's unknown-module refusal
/// speaks), and holds no table of its own to report from.
#[test]
fn former_builtin_words_are_not_judged_without_the_installed_words() {
    let scratch = Scratch::new();
    let path = scratch.deployment(SOURCE);
    let facts = facts();
    let planned = plan(&Inputs::new(&path, &facts, &accept)).unwrap();
    let report = planned.report().join("\n");
    for (instance, _) in FORMER {
        assert!(
            !report.contains(&format!("{instance}:")),
            "{instance} reported with no installed words:\n{report}"
        );
    }
}

#[test]
fn former_builtin_report_never_carries_a_setting_value() {
    let scratch = Scratch::new();
    let path = scratch.deployment(SOURCE);
    let facts = installed();
    let planned = plan(&Inputs::new(&path, &facts, &accept)).unwrap();
    let report = planned.report().join("\n");
    for value in [
        "TWILIO_AUTH_TOKEN",
        "REQ_LOG_URL",
        "otel.example.com",
        "edge.example.com",
    ] {
        assert!(!report.contains(value), "{value} leaked into the report");
    }
}

/// PLUG-NEEDS r45 (NEEDS 287, ruled "not moved"): 1.5.5's `export.<name>.settings.buffer_seconds`
/// and `key_gauge_limit` stay the export instance's own settings in 1.6.0 (the host takes them from
/// the instance's public settings the image marks), so the upgrade carries both values exactly as
/// written and invents no core key for them.
#[test]
fn former_prometheus_recorder_settings_are_carried_as_written() {
    const WRITTEN_1_5_5: &str = "settings: { buffer_seconds: 30, key_gauge_limit: 50 }";
    let source = SOURCE.replace("settings: { buffer_seconds: 60 }", WRITTEN_1_5_5);
    assert!(
        source.contains(WRITTEN_1_5_5),
        "the fixture names the prometheus settings"
    );
    let scratch = Scratch::new();
    let path = scratch.deployment(&source);
    let facts = installed();
    let planned = plan(&Inputs::new(&path, &facts, &accept))
        .unwrap_or_else(|refusal| panic!("the prometheus settings are carried: {refusal}"));
    assert_eq!(write(&planned, &accept), Ok(Written::Stamped));
    let written = std::fs::read_to_string(&path).unwrap();
    for setting in ["buffer_seconds: 30", "key_gauge_limit: 50"] {
        assert!(
            written.contains(setting),
            "{setting} is carried:\n{written}"
        );
    }
    assert_eq!(
        written.matches("key_gauge_limit").count(),
        1,
        "no second (core) key is invented for the export setting:\n{written}"
    );
}
