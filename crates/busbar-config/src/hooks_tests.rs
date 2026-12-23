// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Side-file tests for hook config defaults (`tap` vs `gate`, fail-closed gates, raw settings passthrough).

use crate::{HookGrant, HookOnError, HookStage};

#[test]
fn omitted_kind_defaults_to_tap_and_explicit_gate_defaults_fail_closed() {
    let settled = crate::load::read(
        "config_version: 1\nlisten: 127.0.0.1:8080\nauth: {chain: [anonymous]}\nhooks:\n\
         \x20 obs: { module: guardrails, stage: output, prompt: ro }\n\
         \x20 rw_gate: { module: guardrails, kind: gate, stages: [send, output], prompt: rw, settings: { rules: { pii.payment-card: { action: mask } } } }\n\
         \x20 route_gate: { module: router, kind: gate, stage: route }\n\
         \x20 bool_gate: { module: router, tap: false, stage: route }\n",
    )
    .expect("settles");
    assert!(settled.refusals.is_empty(), "{:?}", settled.refusals);
    let hooks = settled.hooks();

    let obs = hooks.iter().find(|h| h.name == "obs").expect("obs");
    assert!(obs.tap);
    assert_eq!(obs.on_error, HookOnError::FailOpen);
    assert_eq!(obs.settings_json, "{}");

    let rw = hooks.iter().find(|h| h.name == "rw_gate").expect("rw_gate");
    assert!(!rw.tap);
    assert_eq!(rw.grant, HookGrant::Rw);
    assert_eq!(rw.on_error, HookOnError::FailClosed);
    assert_eq!(rw.stages, vec![HookStage::Send, HookStage::Output]);
    assert!(!rw.settings_json.contains("default_mode"));
    assert!(rw.settings_json.contains("\"action\":\"mask\""));

    let rg = hooks
        .iter()
        .find(|h| h.name == "route_gate")
        .expect("route_gate");
    assert!(!rg.tap);
    assert_eq!(rg.on_error, HookOnError::FailClosed);

    let bg = hooks
        .iter()
        .find(|h| h.name == "bool_gate")
        .expect("bool_gate");
    assert!(!bg.tap);
    assert_eq!(bg.on_error, HookOnError::FailClosed);
    assert_eq!(bg.output_overlap_bytes, 16 * 1024);
}

#[test]
fn tap_with_rw_stays_fail_open_and_mode_is_validated_alongside_kind() {
    let ok = crate::load::read(
        "config_version: 1\nlisten: 127.0.0.1:8080\nauth: {chain: [anonymous]}\nhooks:\n\
         \x20 rw_tap: { module: guardrails, kind: tap, stage: output, prompt: rw }\n",
    )
    .expect("settles");
    assert!(ok.refusals.is_empty(), "{:?}", ok.refusals);
    let rw_tap = ok.hooks().into_iter().next().expect("rw_tap");
    assert!(rw_tap.tap);
    assert_eq!(rw_tap.grant, HookGrant::Rw);
    assert_eq!(rw_tap.on_error, HookOnError::FailOpen);
    assert_eq!(rw_tap.output_overlap_bytes, 16 * 1024);

    let bad = crate::load::read(
        "config_version: 1\nlisten: 127.0.0.1:8080\nauth: {chain: [anonymous]}\nhooks:\n\
         \x20 mixed: { module: guardrails, kind: gate, mode: enforce, stage: send }\n",
    )
    .expect("settles");
    assert!(
        bad.refusals
            .iter()
            .any(|r| r.contains("hooks.mixed.mode: expected `tap` or `gate`")),
        "invalid legacy mode must be rejected even when kind is present: {:?}",
        bad.refusals
    );
}

/// The refusals of one `hooks.x` definition.
fn refused(def: &str) -> Vec<String> {
    let text = format!(
        "config_version: 1\nlisten: 127.0.0.1:8080\nauth: {{chain: [anonymous]}}\nhooks:\n  x: {{ module: m, {def} }}\n"
    );
    crate::load::read(&text).expect("settles").refusals
}

#[test]
fn a_gate_that_states_only_an_observing_stage_is_refused() {
    let bad = refused("kind: gate, prompt: ro, phase: [response]");
    assert!(
        bad.iter()
            .any(|r| r.contains("hooks.x.phase") && r.contains("never screen")),
        "{bad:?}"
    );
    for good in [
        "kind: tap, prompt: ro, phase: [response]",
        "kind: gate, prompt: ro, phase: [request, response]",
        "kind: gate, prompt: ro, phase: [send, output]",
        "kind: gate, prompt: ro",
    ] {
        assert!(refused(good).is_empty(), "{good}: {:?}", refused(good));
    }
}

#[test]
fn a_gates_keys_without_a_kind_are_refused_rather_than_read_as_a_tap() {
    for def in [
        "prompt: ro, on_error: reject",
        "on_empty: weighted",
        "prompt: rw",
    ] {
        let bad = refused(def);
        assert!(
            bad.iter().any(|r| r.contains("write `kind: gate`")),
            "{def}: {bad:?}"
        );
        let good = refused(&format!("kind: gate, {def}"));
        assert!(good.is_empty(), "{def}: {good:?}");
    }
    assert!(refused("prompt: ro").is_empty(), "a plain tap");
}
