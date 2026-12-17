// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The admin read views against their `dist/default/openapi.json` schemas: `KeyView.state` tells a
//! disabled key from an active one, and a hook reads as the flat `HookView` (its settings as key names
//! alone, never their values).

use busbar_engine::Keys;
use busbar_plugin_sdk::json::{self, JsonContainerTrait as _, JsonValueTrait as _, Value};
use busbar_plugin_sdk::yaml;

use crate::control::hook_item_json;
use crate::groups::Groups;
use crate::keys::route_query;

/// `HookView.required`, in the schema's order.
const HOOK_VIEW: [&str; 17] = [
    "name",
    "kind",
    "transport",
    "prompt",
    "user",
    "priority",
    "on_error",
    "on_empty",
    "signals",
    "timeout_ms",
    "settings_keys",
    "global",
    "default",
    "phase",
    "fires_at",
    "groups",
    "attachments",
];

fn parsed(body: &str) -> Value {
    json::parse_typed(body.as_bytes()).unwrap_or_else(|e| panic!("a JSON body ({e}): {body}"))
}

fn strs(view: &Value, field: &str) -> Vec<String> {
    view.get(field)
        .and_then(|v| v.as_array())
        .unwrap_or_else(|| panic!("`{field}` is an array"))
        .iter()
        .map(|item| item.as_str().unwrap_or("<not a string>").to_owned())
        .collect()
}

fn answer(keys: &Keys, groups: &Groups, method: &str, route: &str, body: &[u8]) -> (u16, String) {
    let answer = route_query(keys, groups, method, route, "", body, None).expect("a key route");
    (answer.status, answer.body.to_string())
}

fn state(keys: &Keys, groups: &Groups, id: &str) -> String {
    let (status, body) = answer(keys, groups, "GET", &format!("/keys/{id}"), b"");
    assert_eq!(status, 200, "{body}");
    let view = parsed(&body);
    view.get("state")
        .and_then(|s| s.as_str())
        .unwrap_or_else(|| panic!("KeyView.state is a string: {body}"))
        .to_owned()
}

#[test]
fn a_key_view_state_follows_patch_enabled_and_revoke() {
    let (keys, groups) = (
        Keys::signed_by(busbar_engine::tokens::Signer::of_secret(&[7; 32]).ok()),
        Groups::default(),
    );
    let (status, minted) = answer(&keys, &groups, "POST", "/keys", br#"{"name":"k"}"#);
    assert_eq!(status, 201, "{minted}");
    let id = keys.list()[0].id.clone();
    let path = format!("/keys/{id}");
    assert_eq!(state(&keys, &groups, &id), "active");

    let (status, body) = answer(&keys, &groups, "PATCH", &path, br#"{"enabled":false}"#);
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        parsed(&body).get("state").and_then(|s| s.as_str()),
        Some("disabled"),
        "the PATCH answer's own view: {body}"
    );
    assert_eq!(state(&keys, &groups, &id), "disabled");

    let (status, body) = answer(&keys, &groups, "PATCH", &path, br#"{"enabled":true}"#);
    assert_eq!(status, 200, "{body}");
    assert_eq!(state(&keys, &groups, &id), "active");

    let (status, body) = answer(&keys, &groups, "POST", &format!("{path}/revoke"), b"");
    assert_eq!(status, 200, "{body}");
    assert_eq!(state(&keys, &groups, &id), "revoked");
}

#[test]
fn a_hook_reads_as_the_flat_hook_view_with_settings_key_names_only() {
    let cfg = yaml::from_str::<yaml::Value>(
        "module: webrequest\nkind: gate\nprompt: rw\nuser: ro\npriority: 7\n\
         phase: [notify, route]\ngroups: [team-a]\nsignals: [s1]\n\
         settings:\n  url: https://far.example/secret\n  b: 1\n",
    )
    .expect("a hook definition");
    let body = hook_item_json("cell", &cfg);
    let view = parsed(&body);
    for field in HOOK_VIEW {
        assert!(
            view.get(field).is_some(),
            "HookView.{field} is required: {body}"
        );
    }
    assert!(view.get("config").is_none(), "no nested config: {body}");
    assert!(!body.contains("far.example"), "no settings value: {body}");
    assert!(
        body.contains(r#""timeout_ms":5000"#),
        "a bare integer: {body}"
    );
    assert_eq!(view["name"].as_str(), Some("cell"));
    assert_eq!(view["kind"].as_str(), Some("gate"));
    assert_eq!(view["transport"]["kind"].as_str(), Some("plugin"));
    assert_eq!(view["transport"]["target"].as_str(), Some("webrequest"));
    assert_eq!(view["prompt"].as_str(), Some("rw"));
    assert_eq!(view["user"].as_str(), Some("ro"));
    assert_eq!(view["priority"].as_u64(), Some(7));
    assert_eq!(view["on_error"].as_str(), Some("reject"));
    assert!(view["on_empty"].is_null(), "{body}");
    assert_eq!(view["timeout_ms"].as_u64(), Some(5_000));
    assert_eq!(view["global"].as_bool(), Some(false));
    assert_eq!(view["default"].as_bool(), Some(false));
    assert_eq!(strs(&view, "settings_keys"), ["b", "url"]);
    assert_eq!(strs(&view, "signals"), ["s1"]);
    assert_eq!(strs(&view, "phase"), ["notify", "route"]);
    assert_eq!(strs(&view, "fires_at"), ["route", "notify"]);
    assert_eq!(strs(&view, "groups"), ["team-a"]);
    assert!(strs(&view, "attachments").is_empty(), "{body}");
}

#[test]
fn a_bare_hook_reads_with_the_hook_view_defaults() {
    let cfg = yaml::from_str::<yaml::Value>("tap: true\non_empty: first\ntimeout_ms: 250\n")
        .expect("a hook definition");
    let body = hook_item_json("bare", &cfg);
    let view = parsed(&body);
    for field in HOOK_VIEW {
        assert!(
            view.get(field).is_some(),
            "HookView.{field} is required: {body}"
        );
    }
    assert_eq!(view["kind"].as_str(), Some("tap"));
    // No `module`: the runtime runs the plugin named after the hook (busbar-config `hook_of`).
    assert_eq!(view["transport"]["kind"].as_str(), Some("plugin"));
    assert_eq!(view["transport"]["target"].as_str(), Some("bare"));
    assert_eq!(view["prompt"].as_str(), Some("no"));
    assert_eq!(view["user"].as_str(), Some("no"));
    assert_eq!(view["priority"].as_u64(), Some(0));
    assert_eq!(view["on_error"].as_str(), Some("weighted"));
    assert_eq!(view["on_empty"].as_str(), Some("first"));
    assert_eq!(view["timeout_ms"].as_u64(), Some(250));
    assert!(strs(&view, "settings_keys").is_empty(), "{body}");
    assert!(strs(&view, "phase").is_empty(), "{body}");
    assert_eq!(strs(&view, "fires_at"), ["route"]);
}

#[test]
fn an_output_gate_hook_view_reads_fail_closed_as_the_runtime_runs_it() {
    let cfg =
        yaml::from_str::<yaml::Value>("module: guard\nphase: [output]\non_error: fail_open\n")
            .expect("a hook definition");
    let view = parsed(&hook_item_json("guard", &cfg));
    assert_eq!(view["kind"].as_str(), Some("gate"));
    assert_eq!(
        view["on_error"].as_str(),
        Some("reject"),
        "an output gate always fails closed"
    );
    let tap = yaml::from_str::<yaml::Value>(
        "module: t\nphase: [output]\ntap: true\non_error: fail_open\n",
    )
    .expect("a hook definition");
    assert_eq!(
        parsed(&hook_item_json("t", &tap))["on_error"].as_str(),
        Some("weighted")
    );
}
