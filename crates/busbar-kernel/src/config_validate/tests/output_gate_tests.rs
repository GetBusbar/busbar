// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OUTPUT-GATE (pm/OUTPUT-GATE-DESIGN.md section 4): an output gate (`phase: [output]`) fails
//! closed. It is a gate, `output` is its only stage, its `on_error` is `reject`, it never rewrites,
//! and it states its own `timeout_ms` (the 1 ms default would refuse every response). Anything
//! else is refused at load, on the deploy path here and on the admin path through the same check.

use std::collections::HashMap;

use super::validate;
use crate::config::Grammar;

/// Both root listeners state their plaintext acceptance, so only the hook rule speaks.
const LISTENER_ACCEPTANCES: &str =
    "listen_insecure_transport: { accept: [plaintext], reason: \"fixture\" }\n\
     admin_listen_insecure_transport: { accept: [plaintext], reason: \"fixture\" }\n";

/// The output-gate refusals of a configuration whose `hooks:` map holds the one definition `def`.
fn output_gate_refusals(def: &str) -> Vec<String> {
    let yaml = format!("{LISTENER_ACCEPTANCES}hooks:\n  screen: {def}\n");
    let deploy =
        crate::config::deploy_from_yaml_str(&yaml, &Grammar::empty()).expect("the document parses");
    let cfg = crate::config::resolve(&deploy, &HashMap::new())
        .unwrap_or_else(|errors| panic!("{yaml:?} resolves: {errors:?}"));
    validate(&cfg)
        .err()
        .unwrap_or_default()
        .into_iter()
        .filter(|line| line.contains("is an output gate"))
        .collect()
}

#[test]
fn a_fail_closed_output_gate_validates() {
    for def in [
        "{ module: m, kind: gate, phase: [output], prompt: ro, timeout_ms: 250 }",
        "{ module: m, kind: gate, phase: [output], prompt: ro, timeout_ms: 250, on_error: reject }",
        "{ module: m, phase: [output], user: ro, timeout_ms: 250 }",
    ] {
        assert_eq!(output_gate_refusals(def), Vec::<String>::new(), "{def}");
    }
}

#[test]
fn an_output_gate_that_could_fail_open_or_rewrite_is_refused_at_load() {
    for (def, says) in [
        (
            "{ module: m, kind: gate, phase: [output], prompt: ro }",
            "timeout_ms",
        ),
        (
            "{ module: m, kind: gate, phase: [output], prompt: ro, timeout_ms: 1 }",
            "timeout_ms",
        ),
        (
            "{ module: m, kind: gate, phase: [output], timeout_ms: 250, on_error: nothing }",
            "on_error",
        ),
        (
            "{ module: m, kind: gate, phase: [output], timeout_ms: 250, on_error: first }",
            "on_error",
        ),
        (
            "{ module: m, kind: gate, phase: [output], timeout_ms: 250, on_error: weighted }",
            "on_error",
        ),
        (
            "{ module: m, kind: gate, phase: [output], prompt: rw, timeout_ms: 250 }",
            "prompt: rw",
        ),
        (
            "{ module: m, kind: tap, phase: [output], timeout_ms: 250 }",
            "kind: gate",
        ),
        (
            "{ module: m, kind: gate, phase: [request, output], timeout_ms: 250 }",
            "only phase",
        ),
    ] {
        let refusals = output_gate_refusals(def);
        assert_eq!(refusals.len(), 1, "{def}: {refusals:?}");
        assert!(
            refusals[0].contains("hook 'screen' is an output gate") && refusals[0].contains(says),
            "{def}: {refusals:?}"
        );
    }
}
