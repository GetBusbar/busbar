// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PV-2 (DESIGN-REFINE PROVIDERS question 5, section 19 LOOPBACK-PLAINTEXT), on the real binary: a
//! `providers.<name>.insecure_transport` acceptance is that connection's own. One mock upstream on
//! 127.0.0.1 over plain HTTP, two keyed entries at it in the one llm plane, and no plane-wide acceptance:
//! the entry that accepts plaintext is served (its credential rides in clear to loopback, audited
//! `egress.credential_in_clear_admitted`), the other is refused before anything is dialled
//! (`egress.insecure_transport_refused`), and with no acceptance anywhere both are refused. One
//! `config.insecure_transport_accepted` row is written at load for the accepting connection.

#![cfg(unix)]

use crate::e2e_support;

use std::time::Instant;

use busbar_contract::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Value};
use e2e_support::{chat_answer, post_json, Deployment, Node, Reply, Scripted, WAIT};

/// The accepting entry's acceptance, as the operator writes it in config.yaml.
const ACCEPT_PLAINTEXT: &str =
    "insecure_transport: { accept: plaintext, reason: \"local mock on loopback\" }";

/// The two pools, one over each entry's model.
const POOLS: &str = "pools:\n  models:\n    open-model:\n      provider: open\n    shut-model:\n      \
                     provider: shut\n  via-open:\n    members:\n      - { model: open-model }\n  via-shut:\n    \
                     members:\n      - { model: shut-model }\n";

/// The node: entries `open` and `shut`, both keyed and both at `mock` over plain HTTP; `open` states
/// `ACCEPT_PLAINTEXT` when `accepting`. No plane section states an acceptance.
fn node(tag: &str, mock: &Scripted, accepting: bool) -> Node {
    let mut deployment = Deployment::new(tag)
        .provider("open", "openai", &mock.url(""))
        .provider("shut", "openai", &mock.url(""))
        .section(POOLS);
    if accepting {
        deployment = deployment.provider_key("open", ACCEPT_PLAINTEXT);
    }
    deployment.boot()
}

/// One OpenAI chat request for `pool`.
fn chat(node: &Node, token: &str, pool: &str) -> Reply {
    let body = format!(r#"{{"model":"{pool}","messages":[{{"role":"user","content":"hi"}}]}}"#);
    post_json(node.data, "/v1/chat/completions", token, body.as_bytes())
}

/// The audit rows of `action`, as the operator reads them.
fn audit(node: &Node, action: &str) -> Vec<Value> {
    let reply = node.operator(
        "GET",
        &format!("/api/v1/admin/audit?action={action}&limit=100"),
        None,
    );
    assert_eq!(reply.status, 200, "the audit read: {}", reply.text());
    reply.json()["items"]
        .as_array()
        .unwrap_or_else(|| panic!("an audit page has items: {}", reply.text()))
        .iter()
        .cloned()
        .collect()
}

/// The audit rows of `action` once there are at least `count` of them.
fn audited(node: &Node, action: &str, count: usize) -> Vec<Value> {
    let deadline = Instant::now() + WAIT;
    loop {
        let rows = audit(node, action);
        if rows.len() >= count {
            return rows;
        }
        assert!(
            Instant::now() < deadline,
            "{count} `{action}` audit row(s) never written; so far: {rows:?}"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

mod e2e_provider_plaintext_loopback {
    use super::*;

    #[test]
    fn the_accepting_entry_is_served_and_its_credential_in_clear_audited() {
        let mock = Scripted::start(200, &chat_answer(3, 2));
        let node = node("pv2-served", &mock, true);
        // At load: one row for the accepting connection, with the words it accepts.
        let accepted = audited(&node, "config.insecure_transport_accepted", 1);
        let connection: Vec<&Value> = accepted
            .iter()
            .filter(|row| {
                row["resource"]
                    .as_str()
                    .is_some_and(|r| r.starts_with("provider:open:"))
            })
            .collect();
        assert_eq!(
            connection.len(),
            1,
            "one row for providers.open (provider:open:accept=plaintext): {accepted:?}"
        );
        assert_eq!(
            connection[0]["resource"].as_str(),
            Some("provider:open:accept=plaintext"),
            "the row names the provider and the words it accepts"
        );
        assert!(
            !accepted.iter().any(|row| row["resource"]
                .as_str()
                .is_some_and(|r| r.starts_with("provider:shut:"))),
            "the entry stating no acceptance has no row: {accepted:?}"
        );
        let key = node.mint(&json!({ "name": "pv2-served", "allowed_pools": ["via-open"] }));

        let served = chat(&node, &key.token, "via-open");
        assert_eq!(
            served.status,
            200,
            "the entry accepting plaintext to its loopback mock is served: {}",
            served.text()
        );
        assert_eq!(
            mock.posts("chat/completions"),
            1,
            "the mock was dialled once"
        );
        let admitted = audited(&node, "egress.credential_in_clear_admitted", 1);
        assert_eq!(
            admitted.len(),
            1,
            "one admitted credential-in-clear dial: {admitted:?}"
        );
        assert!(
            audit(&node, "egress.insecure_transport_refused").is_empty(),
            "nothing was refused"
        );
    }

    #[test]
    fn the_other_entry_at_the_same_mock_is_refused_and_not_dialled() {
        let mock = Scripted::start(200, &chat_answer(3, 2));
        let node = node("pv2-other", &mock, true);
        let key = node.mint(&json!({ "name": "pv2-other", "allowed_pools": ["via-shut"] }));

        let refused = chat(&node, &key.token, "via-shut");
        assert_ne!(
            refused.status,
            200,
            "an entry stating no acceptance is not covered by another entry's: {}",
            refused.text()
        );
        let rows = audited(&node, "egress.insecure_transport_refused", 1);
        assert!(!rows.is_empty(), "the refused dial is audited");
        assert_eq!(mock.posts("chat/completions"), 0, "nothing was dialled");
        assert!(
            audit(&node, "egress.credential_in_clear_admitted").is_empty(),
            "no credential rode in clear"
        );
    }

    #[test]
    fn with_no_acceptance_anywhere_both_entries_are_refused() {
        let mock = Scripted::start(200, &chat_answer(3, 2));
        let node = node("pv2-none", &mock, false);
        assert!(
            !audit(&node, "config.insecure_transport_accepted")
                .iter()
                .any(|row| row["resource"]
                    .as_str()
                    .is_some_and(|r| r.starts_with("provider:"))),
            "no connection accepts anything"
        );
        let key =
            node.mint(&json!({ "name": "pv2-none", "allowed_pools": ["via-open", "via-shut"] }));
        for pool in ["via-open", "via-shut"] {
            let refused = chat(&node, &key.token, pool);
            assert_ne!(
                refused.status,
                200,
                "{pool}: no acceptance covers a plaintext dial: {}",
                refused.text()
            );
        }
        let rows = audited(&node, "egress.insecure_transport_refused", 2);
        assert!(rows.len() >= 2, "both refused dials are audited: {rows:?}");
        assert_eq!(mock.posts("chat/completions"), 0, "nothing was dialled");
        assert!(
            audit(&node, "egress.credential_in_clear_admitted").is_empty(),
            "no credential rode in clear"
        );
    }

    /// CFG-providers.<name>.auth ("The default for providers.<name>.auth is Catalog value", and the
    /// key overrides it): two keyed openai entries at the same loopback mock, each accepting
    /// plaintext, their catalog rows stating no `auth`. `open` sets `auth: api-key` in config.yaml;
    /// `shut` sets nothing. The engine observes the setting: `open`'s upstream request carries the
    /// key as `api-key: <key>` and no `authorization`, while `shut`'s carries the catalog default,
    /// `Authorization: Bearer <key>`, and no `api-key`.
    #[test]
    fn a_providers_auth_set_in_config_yaml_is_the_style_its_upstream_request_carries() {
        let mock = Scripted::start(200, &chat_answer(3, 2));
        let node = Deployment::new("pv2-auth-style")
            .provider("open", "openai", &mock.url(""))
            .provider("shut", "openai", &mock.url(""))
            .provider_key("open", ACCEPT_PLAINTEXT)
            .provider_key("open", "auth: api-key")
            .provider_key("shut", ACCEPT_PLAINTEXT)
            .section(POOLS)
            .boot();
        let key = node
            .mint(&json!({ "name": "pv2-auth-style", "allowed_pools": ["via-open", "via-shut"] }));
        for pool in ["via-open", "via-shut"] {
            let served = chat(&node, &key.token, pool);
            assert_eq!(served.status, 200, "{pool} is served: {}", served.text());
        }
        let heads = mock.post_heads("chat/completions");
        assert_eq!(heads.len(), 2, "one upstream request per pool: {heads:?}");
        let field = |head: &str, name: &str| -> Option<String> {
            head.lines().skip(1).find_map(|line| {
                let (field, value) = line.split_once(':')?;
                field
                    .trim()
                    .eq_ignore_ascii_case(name)
                    .then(|| value.trim().to_owned())
            })
        };
        // The mock's port is shared: the two requests arrive in the order the pools were called.
        let (open, shut) = (&heads[0], &heads[1]);
        assert_eq!(
            field(open.as_str(), "api-key").as_deref(),
            Some("k"),
            "providers.open.auth: api-key sends the key as `api-key`: {open}"
        );
        assert_eq!(
            field(open.as_str(), "authorization"),
            None,
            "providers.open.auth: api-key sends no bearer: {open}"
        );
        assert_eq!(
            field(shut.as_str(), "authorization").as_deref(),
            Some("Bearer k"),
            "an entry stating no auth takes the catalog default, a bearer: {shut}"
        );
        assert_eq!(
            field(shut.as_str(), "api-key"),
            None,
            "an entry stating no auth sends no `api-key`: {shut}"
        );
    }
}
