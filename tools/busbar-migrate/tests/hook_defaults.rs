// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The 1.5.5 -> 1.6.0 upgrade writes out the hook defaults 1.6.0 changed: a hook with no `kind:` was a gate, and a
//! gate decided on the request whatever its `phase:` said.

use busbar_plugin_sdk::yaml::{self, prelude::*};

#[test]
fn a_1_5_5_gate_that_relied_on_defaults_is_still_a_gate_on_the_request() {
    let mut doc: Value = yaml::from_str(
        "hooks:\n\
         \x20 bare: { module: pii, prompt: ro }\n\
         \x20 late: { module: pii, kind: gate, phase: [response], on_error: reject }\n\
         \x20 kept: { module: pii, kind: gate, phase: [request, routing], on_error: reject }\n\
         \x20 audit: { module: log, kind: tap }\n",
    )
    .expect("a 1.5.5 config");
    let report = busbar_migrate::upgrade::plan(&mut doc, None, false).expect("planned");
    let hook = |name: &str| {
        doc.get("hooks")
            .and_then(|h| h.get(name))
            .expect("the hook")
    };
    let words = |name: &str| -> Vec<&str> {
        let phase = hook(name).get("phase").and_then(Value::as_sequence);
        phase
            .into_iter()
            .flatten()
            .filter_map(|w| w.as_str())
            .collect()
    };
    for name in ["bare", "late"] {
        assert_eq!(
            hook(name).get("kind").and_then(|k| k.as_str()),
            Some("gate"),
            "{name}"
        );
        assert_eq!(words(name), ["request"], "{name}");
        let line = format!("hooks.{name}:");
        assert!(
            report.iter().any(|l| l.starts_with(&line)),
            "{name} is reported: {report:?}"
        );
    }
    assert_eq!(words("kept"), ["request", "routing"]);
    assert!(words("audit").is_empty(), "a tap keeps its defaults");
    assert!(
        !report
            .iter()
            .any(|l| l.contains("hooks.kept") || l.contains("hooks.audit")),
        "{report:?}"
    );
}
