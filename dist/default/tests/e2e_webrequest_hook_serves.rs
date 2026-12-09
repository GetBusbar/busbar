// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A node that defines one hook boots and serves through it. The gate is configured by its
//! module word (`webrequest`), a former name of the admitted image, so the serving open must find
//! the image's descriptor by the identity the word resolves to, not by the word itself.

#![cfg(unix)]
#![cfg(all(
    linked_section_pools,
    linked_section_tools,
    linked_section_agents,
    linked_section_decisions,
    linked_section_streams
))]

use crate::e2e_support;

use busbar_contract::json::json;
use e2e_support::{abstain, chat_answer, llm, post_json, Scripted, CHAT};

#[test]
fn a_node_with_one_hook_boots_and_serves_a_request_through_it() {
    let upstream = Scripted::start(200, &chat_answer(3, 2));
    let gate = Scripted::start(200, &abstain());
    let node = llm("hook-serves", &upstream, Some(&gate)).boot();
    // Granted the pool it calls: a key naming no pool reaches none (1.6 one-grant rule).
    let key = node.mint(&json!({ "name": "e2e-hook-serves", "allowed_pools": ["e2e"] }));

    let served = post_json(node.data, "/v1/chat/completions", &key.token, CHAT);

    assert_eq!(served.status, 200, "the served request: {}", served.text());
    assert!(
        gate.posts("/decide") >= 1,
        "the request was served without asking its hook"
    );
    assert_eq!(
        upstream.posts("chat/completions"),
        1,
        "the request served through the hook reached the provider once"
    );
}

/// docs/security/1.6.0-security-posture.md:166-168 and BUSBAR-3165's page: an instance's
/// `private_reach` is logged and recorded as one `config.private_reach_granted` audit row per
/// instance at every boot and every kept reload. The node boots with one webrequest gate carrying
/// `private_reach: ["http://127.0.0.1:*"]` (the gate's declared loopback origin), then the operator
/// edits its `config.yaml` (the gate's timeout) and reloads it twice: the audit log holds exactly one
/// row for the gate after the boot and exactly one more after each kept reload, each `applied` under
/// the `system` principal, and the log carries one BUSBAR-3165 line per build.
#[test]
fn a_hooks_private_reach_is_audited_once_at_boot_and_once_at_each_kept_reload() {
    use busbar_contract::json::{JsonContainerTrait as _, JsonValueTrait as _};
    use e2e_support::Deployment;

    const RESOURCE: &str = "hook:gate:reach=http://127.0.0.1:*";
    let upstream = Scripted::start(200, &chat_answer(3, 2));
    let gate = Scripted::start(200, &abstain());
    let node = Deployment::new("private-reach-audit")
        .keyless_provider("mock", "openai", &upstream.url(""))
        .staged_image("hook", e2e_support::WEBREQUEST_HOOK_IMAGE)
        .section(&format!(
            "hooks:\n  gate:\n    module: webrequest\n    kind: gate\n    prompt: ro\n    \
             timeout_ms: 2000\n    on_error: reject\n    expose_message: true\n    \
             settings: {{ url: \"{}\" }}\n    \
             insecure_transport: {{ accept: plaintext, reason: \"loopback test gate\" }}\n    \
             private_reach: [\"http://127.0.0.1:*\"]\n",
            gate.url("/decide")
        ))
        .section(
            "pools:\n  models:\n    test-model:\n      provider: mock\n  \
             insecure_transport: { accept: plaintext, reason: \"loopback scripted upstream\" }\n  \
             hooks: [gate]\n  e2e:\n    members:\n      - { model: test-model }\n",
        )
        .boot();

    // The gate's `config.private_reach_granted` rows: (outcome, principal) of each.
    let granted = || -> Vec<(String, String)> {
        let reply = node.operator(
            "GET",
            "/api/v1/admin/audit?action=config.private_reach_granted&limit=100",
            None,
        );
        assert_eq!(reply.status, 200, "the audit read: {}", reply.text());
        reply.json()["items"]
            .as_array()
            .unwrap_or_else(|| panic!("an audit page has items: {}", reply.text()))
            .iter()
            .filter(|row| row["resource"].as_str() == Some(RESOURCE))
            .map(|row| {
                (
                    row["outcome"].as_str().unwrap_or_default().to_owned(),
                    row["principal"].as_str().unwrap_or_default().to_owned(),
                )
            })
            .collect()
    };
    // Exactly `builds` rows: waited for (a row is sealed off the build path), then held there.
    let holds = |builds: usize, after: &str| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        let mut rows = granted();
        while rows.len() < builds && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(100));
            rows = granted();
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
        let rows = granted();
        assert_eq!(
            rows.len(),
            builds,
            "one `config.private_reach_granted` row for the gate per build, {after}: {rows:?}"
        );
        assert!(
            rows.iter()
                .all(|(outcome, principal)| outcome == "applied" && principal == "system"),
            "each grant row is applied by the system, {after}: {rows:?}"
        );
        let lines = node
            .log()
            .lines()
            .filter(|line| line.contains("BUSBAR-3165") && line.contains("hooks.gate"))
            .count();
        assert_eq!(lines, builds, "one BUSBAR-3165 line per build, {after}");
    };
    holds(1, "after the boot");

    for (reload, timeout) in [(1, 2001), (2, 2002)] {
        let path = node.config_path();
        let text = std::fs::read_to_string(&path).expect("read the node's config.yaml");
        let previous = format!("timeout_ms: {}", timeout - 1);
        assert!(
            text.contains(&previous),
            "the gate's timeout is written: {text}"
        );
        std::fs::write(
            &path,
            text.replace(&previous, &format!("timeout_ms: {timeout}")),
        )
        .expect("rewrite the node's config.yaml");
        let reloaded = node.operator("POST", "/api/v1/admin/config/reload", None);
        assert!(
            reloaded.status < 300,
            "reload {reload} is kept: {} {}",
            reloaded.status,
            reloaded.text()
        );
        holds(1 + reload, &format!("after kept reload {reload}"));
    }
}

/// PROM-1bf2a0f64d3e0fef (docs/configuration.md "Catalog fields": `path`, default "Protocol's
/// standard path", appended to `base_url`): a catalog entry that writes no `path` is dialled at its
/// protocol's standard path. One `openai` entry and one `anthropic` entry, each at a loopback
/// `base_url` with no path, each serve a call: the first far end is asked at exactly
/// `/v1/chat/completions` and the second at exactly `/v1/messages`.
#[test]
fn a_catalog_entry_with_no_path_is_dialled_at_its_protocols_standard_path() {
    use e2e_support::Deployment;

    let chat_far = Scripted::start(200, &chat_answer(3, 2));
    let messages_far = Scripted::start(
        200,
        &json!({
            "id": "msg_standard_path", "type": "message", "role": "assistant",
            "model": "claude-standard-path",
            "content": [{ "type": "text", "text": "hello" }],
            "stop_reason": "end_turn", "stop_sequence": null,
            "usage": { "input_tokens": 3, "output_tokens": 2 },
        }),
    );
    let node = Deployment::new("standard-path")
        .keyless_provider("oa", "openai", &chat_far.url(""))
        .keyless_provider("an", "anthropic", &messages_far.url(""))
        .section(
            "pools:\n  models:\n    m-oa:\n      provider: oa\n    m-an:\n      provider: an\n  \
             insecure_transport: { accept: plaintext, reason: \"loopback scripted upstream\" }\n  \
             p-oa:\n    members:\n      - { model: m-oa }\n  \
             p-an:\n    members:\n      - { model: m-an }\n",
        )
        .boot();
    let key = node.mint(&json!({ "name": "standard-path", "allowed_pools": ["p-oa", "p-an"] }));
    for (pool, far, path) in [
        ("p-oa", &chat_far, "/v1/chat/completions"),
        ("p-an", &messages_far, "/v1/messages"),
    ] {
        let body = json!({ "model": pool, "messages": [{ "role": "user", "content": "hi" }] });
        let served = post_json(
            node.data,
            "/v1/chat/completions",
            &key.token,
            body.to_string().as_bytes(),
        );
        assert_eq!(served.status, 200, "the call to {pool}: {}", served.text());
        let lines: Vec<String> = far
            .post_heads("")
            .iter()
            .map(|head| head.lines().next().unwrap_or_default().to_owned())
            .collect();
        assert!(!lines.is_empty(), "the call to {pool} reached its far end");
        for line in &lines {
            let target = line.split(' ').nth(1).unwrap_or_default();
            assert_eq!(
                target.split('?').next(),
                Some(path),
                "{pool}'s far end is asked at its protocol's standard path: {line}"
            );
        }
    }
}

/// PROM-8d1071f16bd43f41 (plugins/hooks/webrequest: "Forwards each hook op as a POST to a URL you
/// run"), the op the served tests never observed: `notify`. A webrequest `kind: tap` hook on the
/// response stage, attached to every pool, is POSTed the `notify` op (docs/hooks.md "The forwarded
/// wire": the projection JSON with its `op` discriminator, the stage object naming `response`) for a
/// served request, and the request is served whatever the tap answers.
#[test]
fn a_webrequest_tap_is_posted_the_notify_op_for_a_served_request() {
    use busbar_contract::json::JsonValueTrait as _;
    use e2e_support::Deployment;

    let upstream = Scripted::start(200, &chat_answer(3, 2));
    let tap = Scripted::start(500, &json!({ "not": "read" }));
    let node = Deployment::new("hook-notify")
        .keyless_provider("mock", "openai", &upstream.url(""))
        .staged_image("hook", e2e_support::WEBREQUEST_HOOK_IMAGE)
        .section(&format!(
            "hooks:\n  tap:\n    module: webrequest\n    kind: tap\n    phase: [response]\n    \
             timeout_ms: 2000\n    settings: {{ url: \"{}\" }}\n    \
             insecure_transport: {{ accept: plaintext, reason: \"loopback test tap\" }}\n",
            tap.url("/notify")
        ))
        .section(
            "pools:\n  models:\n    test-model:\n      provider: mock\n  \
             insecure_transport: { accept: plaintext, reason: \"loopback scripted upstream\" }\n  \
             hooks: [tap]\n  e2e:\n    members:\n      - { model: test-model }\n",
        )
        .boot();
    let key = node.mint(&json!({ "name": "e2e-hook-notify", "allowed_pools": ["e2e"] }));

    let served = post_json(node.data, "/v1/chat/completions", &key.token, CHAT);
    assert_eq!(
        served.status,
        200,
        "the request is served whatever the tap answers: {}",
        served.text()
    );

    let deadline = std::time::Instant::now() + e2e_support::WAIT;
    let notified = loop {
        let bodies: Vec<busbar_contract::json::Value> = tap
            .post_bodies("/notify")
            .iter()
            .filter_map(|body| {
                busbar_contract::json::parse_value(std::str::from_utf8(body).ok()?).ok()
            })
            .collect();
        if let Some(found) = bodies
            .into_iter()
            .find(|body| body["op"].as_str() == Some("notify"))
        {
            break found;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the tap was never POSTed the notify op ({} POSTs)",
            tap.posts("/notify")
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    assert_eq!(
        notified["stage"]["at"].as_str(),
        Some("response"),
        "the notify names the response stage: {notified}"
    );
}
