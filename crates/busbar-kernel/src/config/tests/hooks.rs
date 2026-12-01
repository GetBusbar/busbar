// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

#[test]
fn the_serde_default_is_nothing() {
    assert_eq!(default_on_error(PromptAccess::No), ON_ERROR_NOTHING);
    assert_eq!(default_on_error(PromptAccess::Ro), ON_ERROR_NOTHING);
}

/// Issue #460: a `prompt: rw` hook that names no `on_error` fails closed, on the deploy path (a
/// `hooks:` definition) and the admin path (a runtime hook body) alike; a named one always wins.
#[test]
fn a_prompt_rw_hook_that_names_no_on_error_rejects() {
    assert_eq!(default_on_error(PromptAccess::Rw), ON_ERROR_REJECT);
    for (body, expected) in [
        (
            r#"{"kind":"gate","module":"m","prompt":"rw"}"#,
            ON_ERROR_REJECT,
        ),
        (
            r#"{"kind":"gate","module":"m","prompt":"rw","on_error":"nothing"}"#,
            ON_ERROR_NOTHING,
        ),
        (
            r#"{"kind":"gate","module":"m","prompt":"ro"}"#,
            ON_ERROR_NOTHING,
        ),
        (r#"{"kind":"gate","module":"m"}"#, ON_ERROR_NOTHING),
    ] {
        let hook: HookCfg = busbar_contract::json::parse_str(body).unwrap();
        assert_eq!(hook.on_error(), expected, "{body}");
    }
    for (prompt, expected) in [
        (PromptAccess::Rw, ON_ERROR_REJECT),
        (PromptAccess::Ro, ON_ERROR_NOTHING),
    ] {
        let def = HookDefCfg {
            module: "m".into(),
            settings: Default::default(),
            groups: Vec::new(),
            phase: Vec::new(),
            kind: None,
            timeout_ms: None,
            output_window_bytes: None,
            on_error: None,
            on_empty: None,
            prompt: Some(prompt),
            signals: Vec::new(),
            user: None,
            priority: None,
            insecure_transport: None,
            private_reach: None,
            child_dispatch: None,
            expose_message: false,
        };
        let hook = crate::config::hook_cfg_from_def(&def).unwrap();
        assert_eq!(
            hook.on_error(),
            expected,
            "a `hooks:` definition, {prompt:?}"
        );
    }
}

#[test]
fn nothing_resolves_to_the_same_terminal_as_weighted() {
    assert_eq!(
        on_error_terminal(ON_ERROR_NOTHING),
        on_error_terminal(ON_ERROR_WEIGHTED)
    );
    assert_eq!(
        on_error_terminal(ON_ERROR_NOTHING),
        Some(PolicyOnError::Weighted)
    );
}

#[test]
fn reject_is_not_the_default_terminal() {
    assert_ne!(
        on_error_terminal(ON_ERROR_REJECT),
        on_error_terminal(ON_ERROR_NOTHING)
    );
}

#[test]
fn runtime_hook_config_accepts_only_canonical_module_and_phase() {
    use crate::config::{HookCfg, HookStage, CORE_HOOK_PHASES};
    let canonical: HookCfg = busbar_contract::json::parse_str(
        r#"{"kind":"tap","module":"observer","phase":["response"]}"#,
    )
    .unwrap();
    assert_eq!(canonical.resolved_stages(), vec![HookStage::Response]);
    assert!(!canonical.fires_at_stage(HookStage::Request));
    for text in [
        r#"{"kind":"tap","plugin":"observer"}"#,
        r#"{"kind":"tap","module":"observer","at":"response"}"#,
    ] {
        assert!(
            busbar_contract::json::parse_str::<HookCfg>(text).is_err(),
            "{text}"
        );
    }
    let default: HookCfg =
        busbar_contract::json::parse_str(r#"{"kind":"tap","module":"observer"}"#).unwrap();
    assert_eq!(default.resolved_stages(), CORE_HOOK_PHASES);
}

/// BUSBAR-3173: a gate that keeps both defaults (no `on_error`, the 1 ms deadline, a prompt grant that
/// does not fail closed) is the one the boot and `--validate` warn about; naming either, a `rw`
/// grant, or being a tap takes it out.
#[test]
fn only_a_gate_on_both_defaults_fails_open_by_default() {
    for (body, expected) in [
        (r#"{"kind":"gate","module":"m"}"#, true),
        (r#"{"kind":"gate","module":"m","prompt":"ro"}"#, true),
        (r#"{"kind":"gate","module":"m","timeout_ms":1}"#, true),
        (
            r#"{"kind":"gate","module":"m","on_error":"nothing"}"#,
            false,
        ),
        (r#"{"kind":"gate","module":"m","on_error":"reject"}"#, false),
        (r#"{"kind":"gate","module":"m","timeout_ms":50}"#, false),
        (r#"{"kind":"gate","module":"m","prompt":"rw"}"#, false),
        (r#"{"kind":"tap","module":"m"}"#, false),
    ] {
        let hook: HookCfg = busbar_contract::json::parse_str(body).unwrap();
        assert_eq!(hook.fails_open_by_default(), expected, "{body}");
    }
}

/// OUTPUT-GATE: `phase: [output]` names the output stage. An output gate that names no `on_error`
/// fails closed (`reject`) whatever its prompt grant, and fires at that stage alone.
#[test]
fn an_output_gate_that_names_no_on_error_rejects() {
    for body in [
        r#"{"kind":"gate","module":"m","prompt":"ro","phase":["output"],"timeout_ms":200}"#,
        r#"{"kind":"gate","module":"m","phase":["output"],"timeout_ms":200}"#,
    ] {
        let hook: HookCfg =
            busbar_contract::json::parse_str(body).expect("`output` is a hook stage word");
        assert_eq!(hook.on_error(), ON_ERROR_REJECT, "{body}");
        assert!(!hook.fails_open_by_default(), "{body}");
        let stages: Vec<&str> = hook
            .resolved_stages()
            .iter()
            .map(|stage| stage.as_str())
            .collect();
        assert_eq!(stages, ["output"], "{body}");
    }
    // An omitted `phase:` never reaches the output stage: no existing hook becomes an output gate.
    let hook: HookCfg =
        busbar_contract::json::parse_str(r#"{"kind":"gate","module":"m"}"#).unwrap();
    assert!(hook
        .resolved_stages()
        .iter()
        .all(|stage| stage.as_str() != "output"));
}
