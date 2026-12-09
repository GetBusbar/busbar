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
        "{ module: m, phase: [output], prompt: ro, user: ro, timeout_ms: 250 }",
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
        (
            "{ module: m, kind: gate, phase: [output], user: ro, timeout_ms: 250 }",
            "prompt: ro",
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

/// The load refusals of a configuration whose one hook `def` states `output_window_bytes`.
fn window_refusals(def: &str) -> Vec<String> {
    let yaml = format!("{LISTENER_ACCEPTANCES}hooks:\n  screen: {def}\n");
    let deploy =
        crate::config::deploy_from_yaml_str(&yaml, &Grammar::empty()).expect("the document parses");
    let cfg = crate::config::resolve(&deploy, &HashMap::new())
        .unwrap_or_else(|errors| panic!("{yaml:?} resolves: {errors:?}"));
    validate(&cfg)
        .err()
        .unwrap_or_default()
        .into_iter()
        .filter(|line| line.contains("output_window_bytes"))
        .collect()
}

/// OUTPUT-GATE (pm/OUTPUT-GATE-DESIGN.md section 3, streamed text): an output gate's hold-back window is
/// 1 to 4194304 bytes (the most one output document carries); the key on any other hook would be
/// silently inert, so it is refused at load.
#[test]
fn an_output_window_out_of_bounds_or_on_another_hook_is_refused_at_load() {
    for def in [
        "{ module: m, kind: gate, phase: [output], prompt: ro, timeout_ms: 250, output_window_bytes: 1 }",
        "{ module: m, kind: gate, phase: [output], prompt: ro, timeout_ms: 250, output_window_bytes: 4194304 }",
    ] {
        assert_eq!(window_refusals(def), Vec::<String>::new(), "{def}");
    }
    for (def, says) in [
        (
            "{ module: m, kind: gate, phase: [output], prompt: ro, timeout_ms: 250, output_window_bytes: 0 }",
            "hook 'screen' is an output gate (`phase: [output]`): its output_window_bytes (0) must be 1 to 4194304",
        ),
        (
            "{ module: m, kind: gate, phase: [output], prompt: ro, timeout_ms: 250, output_window_bytes: 4194305 }",
            "hook 'screen' is an output gate (`phase: [output]`): its output_window_bytes (4194305) must be 1 to 4194304",
        ),
        (
            "{ module: m, kind: gate, timeout_ms: 250, output_window_bytes: 4096 }",
            "hook 'screen' states output_window_bytes, which only an output gate",
        ),
        (
            "{ module: m, kind: tap, phase: [response], output_window_bytes: 4096 }",
            "hook 'screen' states output_window_bytes, which only an output gate",
        ),
    ] {
        let refusals = window_refusals(def);
        assert_eq!(refusals.len(), 1, "{def}: {refusals:?}");
        assert!(refusals[0].contains(says), "{def}: {refusals:?}");
    }
}

#[test]
fn default_output_window_bytes_admits_n_and_refuses_n_plus_one() {
    assert_eq!(crate::config::DEFAULT_OUTPUT_WINDOW_BYTES, 4 * 1024 * 1024);
    // A gate that states no window holds the default, and it is a valid window.
    assert_eq!(
        window_refusals("{ module: m, kind: gate, phase: [output], prompt: ro, timeout_ms: 250 }"),
        Vec::<String>::new()
    );
    // Exactly the default is the largest window admitted.
    assert_eq!(
        window_refusals(
            "{ module: m, kind: gate, phase: [output], prompt: ro, timeout_ms: 250, output_window_bytes: 4194304 }"
        ),
        Vec::<String>::new()
    );
    // One byte more is refused at load.
    let refusals = window_refusals(
        "{ module: m, kind: gate, phase: [output], prompt: ro, timeout_ms: 250, output_window_bytes: 4194305 }",
    );
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    assert!(
        refusals[0].contains("its output_window_bytes (4194305) must be 1 to 4194304"),
        "{refusals:?}"
    );
}

/// LIM-DEFAULT_OUTPUT_WINDOW_BYTES: an output gate that states no window holds back 4,194,304
/// client bytes; a stated window of 4,194,304 is accepted and 4,194,305 refused.
#[test]
fn default_output_window_bytes_is_its_published_default() {
    assert_eq!(crate::config::DEFAULT_OUTPUT_WINDOW_BYTES, 4_194_304);
    let gate = "{ module: m, kind: gate, phase: [output], prompt: ro, timeout_ms: 250 }";
    let yaml = format!("{LISTENER_ACCEPTANCES}hooks:\n  screen: {gate}\n");
    let deploy =
        crate::config::deploy_from_yaml_str(&yaml, &Grammar::empty()).expect("the document parses");
    let cfg = crate::config::resolve(&deploy, &HashMap::new())
        .unwrap_or_else(|errors| panic!("{yaml:?} resolves: {errors:?}"));
    let screen = cfg.hooks.get("screen").expect("the gate is registered");
    assert_eq!(screen.output_window_bytes, None, "the setting is absent");
    assert_eq!(
        screen.output_window(),
        4_194_304,
        "absent: the effective window is 4 MiB"
    );
    let stated = |bytes: u64| {
        output_gate_refusals(&format!(
            "{{ module: m, kind: gate, phase: [output], prompt: ro, timeout_ms: 250, output_window_bytes: {bytes} }}"
        ))
    };
    assert_eq!(stated(4_194_304), Vec::<String>::new(), "4 MiB is accepted");
    let refused = stated(4_194_305);
    assert!(
        refused
            .iter()
            .any(|e| e.contains("(4194305) must be 1 to 4194304")),
        "one byte past 4 MiB is refused: {refused:?}"
    );
}
