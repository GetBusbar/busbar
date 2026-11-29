// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A config stamped 1.6.0 that still names a 1.5.5 value is refused at boot and at `--validate`,
//! naming the new word, never read with the value ignored. The old and new words come from the
//! migrator's value-move data; this file names them only as test inputs.

use std::path::Path;

use super::{refuse_stale_words, run_in, Probe};

fn stamped(body: &str) -> String {
    format!("config_version: 1\n{body}")
}

fn refused(body: &str, old: &str, new: &str) {
    let text = refuse_stale_words(&stamped(body)).expect_err("an old word is refused");
    assert!(text.contains(old), "names the old word: {text}");
    assert!(text.contains(new), "names the new word: {text}");
}

#[test]
fn an_old_hook_signal_is_refused_naming_the_new_one() {
    refused(
        "hooks:\n  h: {module: m, signals: [requested_model]}\n",
        "hooks.h.signals",
        "requested_member",
    );
}

#[test]
fn the_removed_hook_signal_is_refused_saying_it_is_gone() {
    refused(
        "hooks:\n  h: {module: m, signals: [request_tool_count]}\n",
        "request_tool_count",
        "no longer exists",
    );
}

#[test]
fn an_old_export_stream_is_refused_naming_the_new_one() {
    refused(
        "export:\n  e: {module: m, streams: [decisions]}\n",
        "export.e.streams",
        "routing",
    );
}

#[test]
fn an_old_export_field_is_refused_naming_the_new_one() {
    refused(
        "export:\n  e: {module: m, fields: [model_served]}\n",
        "export.e.fields",
        "member_served",
    );
}

/// F10: a field that carried one plane's record shape is retired from core, so the refusal says to
/// remove it (the plane states that value as its own declared fact), never names a core word.
#[test]
fn a_retired_export_field_is_refused_saying_to_remove_it() {
    for old in [
        "tokens_in",
        "tokens_out",
        "provider",
        "messages",
        "finish_reason",
    ] {
        refused(
            &format!("export:\n  e: {{module: m, fields: [{old}]}}\n"),
            "export.e.fields",
            "Remove it",
        );
    }
}

#[test]
fn an_old_auth_style_is_refused_naming_the_new_one() {
    refused(
        "auth:\n  a: {style: oauth-connection}\n",
        "auth.a.style",
        "caller-connection",
    );
}

#[test]
fn a_migrated_config_and_an_unstamped_one_are_not_refused_here() {
    assert!(refuse_stale_words(&stamped(
        "hooks:\n  h: {module: m, signals: [requested_member]}\nauth:\n  a: {style: token-exchange}\n"
    ))
    .is_ok());
    // An unstamped document is the upgrade's to convert, not this check's.
    assert!(refuse_stale_words("hooks:\n  h: {signals: [requested_model]}\n").is_ok());
}

#[test]
fn boot_refuses_a_stamped_config_with_an_old_word() {
    let text = stamped("export:\n  e: {module: m, streams: [prompts]}\n");
    let env = |_: &str| -> Option<std::ffi::OsString> { None };
    let read = |_: &Path| -> Result<Option<String>, String> { Ok(Some(text.clone())) };
    let probe = Probe {
        env: &env,
        read: &read,
    };
    let refusal = run_in(Path::new("config.yaml"), false, false, &probe)
        .expect_err("boot refuses the stale word");
    assert!(refusal.contains("prompts"), "{refusal}");
    assert!(refusal.contains("Remove it"), "{refusal}");
}
