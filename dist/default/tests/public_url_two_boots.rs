// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PUBLIC-URL-ECHO-PERSISTED (R1 W2), on the REAL default binary: the default library with a top-level
//! `public_url` and the agents (a2a, settings `format` 2) and streams sections boots, stops, and boots again on
//! the config.yaml the first boot wrote back, ready both times. The a2a plane answers CONFIG on every open with
//! its bag as received, core's `public_url` included: that value is core's, so the write-back never copies it
//! into the agents section, and an operator who later changes only the top-level `public_url` still boots.
//! The same holds without a restart (19:06 supplement, reds h and i): after the boot's write-back, a reload of the
//! file with only the top-level `public_url` changed is applied, and so is an admin apply of that document.
//! These deployments omit `auth.signing_key` and use anonymous data auth, keeping the core issuer dormant:
//! a serving issuer deliberately requires a restart when its public identity changes.

#![cfg(unix)]
#![cfg(all(linked_section_agents, linked_section_streams))]

use crate::e2e_support;

use std::time::Duration;

use busbar_plugin_sdk::json::{self, Value};
use e2e_support::{bearer, closed_port, realtime, send, streams_section, Deployment, Node};
use e2e_support::{Reply, ADMIN_TOKEN};

const BEFORE: &str = "https://busbar-before.example";
const AFTER: &str = "https://busbar-after.example";

/// Stop `node` gracefully and wait for its process to exit.
fn stop(node: &mut Node) {
    node.terminate();
    node.exited_within(Duration::from_secs(60))
        .expect("the node exits after a graceful stop");
}

/// Boot the default library with the top-level `public_url` [`BEFORE`] and the agents (a2a, `format` 2) and
/// streams sections: ready, its config.yaml written back.
fn boot(tag: &str) -> Node {
    let agent_port = closed_port();
    let node = realtime(
        Deployment::new(tag)
            .chain("[anonymous]")
            .without_signing_key()
            .public_url_override(BEFORE),
        &format!("http://127.0.0.1:{}", closed_port()),
    )
    .section(&format!(
        "agents:\n  format: 2\n  agents:\n    echo-agent:\n      \
         url: \"http://127.0.0.1:{agent_port}/a2a\"\n      pin: unpinned\n"
    ))
    .section(&streams_section(
        &["voice-model"],
        "  insecure_transport: { accept: plaintext, reason: \"loopback test upstream\" }\n",
    ))
    .boot();
    let metadata = send(
        node.data,
        "GET",
        "/.well-known/oauth-authorization-server",
        &[],
        b"",
    );
    assert_eq!(
        metadata.status,
        404,
        "the issuer stays dormant: {}",
        metadata.text()
    );
    node
}

/// `written` with only its top-level `public_url` line set to `url` (no section's key touched).
fn top_level_public_url(written: &str, url: &str) -> String {
    let mut lines = 0;
    let mut out = String::new();
    for line in written.lines() {
        if line.starts_with("public_url:") {
            lines += 1;
            out.push_str(&format!("public_url: \"{url}\""));
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    assert_eq!(lines, 1, "one top-level public_url line:\n{written}");
    out
}

/// One operator request on the admin listener carrying these extra headers.
fn operator(node: &Node, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Reply {
    let authorization = bearer(ADMIN_TOKEN);
    let mut all = vec![
        ("Authorization", authorization.as_str()),
        ("Content-Type", "application/json"),
    ];
    all.extend_from_slice(headers);
    send(node.admin, method, path, &all, body)
}

/// One of the node's own YAML files, as JSON.
fn yaml_of(path: &std::path::Path) -> Value {
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("the node's own {} reads: {e}", path.display()));
    busbar_plugin_sdk::yaml::from_str(&text)
        .unwrap_or_else(|e| panic!("the node's own {} is YAML: {e}", path.display()))
}

#[test]
fn the_default_library_with_public_url_and_agents_boots_twice_on_what_the_first_boot_wrote() {
    let mut node = boot("public-url-two-boots");
    stop(&mut node);

    let written = std::fs::read_to_string(node.config_path()).expect("read config.yaml");
    assert_eq!(
        written.matches("busbar-before.example").count(),
        1,
        "core's public_url stays top-level only; no plane section holds a copy:\n{written}"
    );

    // The second boot reads what the first wrote: ready.
    node.reboot();
    stop(&mut node);

    // The operator changes only the top-level public_url: the next boot is still ready.
    let written = std::fs::read_to_string(node.config_path()).expect("read config.yaml");
    assert_eq!(
        written.matches(BEFORE).count(),
        1,
        "the top-level public_url, once:\n{written}"
    );
    std::fs::write(node.config_path(), written.replacen(BEFORE, AFTER, 1))
        .expect("rewrite config.yaml");
    node.reboot();
}

/// (h) After the boot's write-back, the operator changes only the top-level `public_url` in config.yaml and
/// reloads: the candidate generation is applied (no copy of the old value in the agents section refuses it).
#[test]
fn a_reload_with_only_the_top_level_public_url_changed_is_applied() {
    let node = boot("public-url-reload");
    let written = std::fs::read_to_string(node.config_path()).expect("read config.yaml");
    std::fs::write(node.config_path(), top_level_public_url(&written, AFTER))
        .expect("rewrite config.yaml");
    let reloaded = operator(&node, "POST", "/api/v1/admin/config/reload", &[], b"");
    assert!(
        reloaded.status < 300,
        "a reload changing only the top-level public_url is applied: {} {}",
        reloaded.status,
        reloaded.text()
    );
}

/// (i) The same change through the admin apply in the same process: the node's own documents (as written back
/// by its boot) with only the top-level `public_url` changed, under the config ETag, are applied.
#[test]
fn an_admin_apply_with_only_the_top_level_public_url_changed_is_applied() {
    let node = boot("public-url-apply");
    let mut config = yaml_of(&node.config_path());
    config
        .as_object_mut()
        .expect("the written config is a mapping")
        .insert("public_url".to_owned(), Value::from(AFTER));
    let providers = yaml_of(&node.config_path().with_file_name("providers.yaml"));
    let current = operator(&node, "GET", "/api/v1/admin/config", &[], b"");
    assert_eq!(current.status, 200, "the config reads: {}", current.text());
    let etag = current.header("etag").map(str::to_owned);
    let if_match: Vec<(&str, &str)> = etag.iter().map(|e| ("If-Match", e.as_str())).collect();
    let body = json::to_vec(&json::json!({ "config": config, "providers": providers }))
        .expect("the apply body");
    let applied = operator(
        &node,
        "POST",
        "/api/v1/admin/config/apply",
        &if_match,
        &body,
    );
    assert_eq!(
        applied.status,
        200,
        "an apply changing only the top-level public_url is applied: {}",
        applied.text()
    );
    assert_eq!(
        applied.json()["applied"].as_bool(),
        Some(true),
        "the engine applied it: {}",
        applied.text()
    );
}
