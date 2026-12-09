// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The operator's admin changes the Console makes against a live LLM deployment, through the real
//! binary: a group created and deleted rebuilds the cost model with the groups, and a reload of
//! the unchanged configuration (root `public_url` set) is accepted. Every refusal stays: these
//! changes are valid, so the engine must apply them and keep serving priced calls.

#![cfg(unix)]
#![cfg(all(
    linked_section_pools,
    linked_section_tools,
    linked_section_agents,
    linked_section_decisions,
    linked_section_streams
))]

use crate::common;
use crate::e2e_support;

use busbar_contract::json::json;
use e2e_support::{chat_answer, post_json, Deployment, Node, Scripted};

/// The model the calls name, the only lane the rate card prices.
const MODEL: &str = "admin-mutation-model";

/// The LLM deployment the Console's live engine runs: one keyless loopback provider, the model,
/// and a rate card pricing it per token (every declared class priced, no flat fee).
fn llm_node(tag: &str, upstream: &Scripted) -> Node {
    Deployment::new(tag)
        .keyless_provider("mock", "openai", &upstream.url(""))
        .section(&format!(
            "pools:\n  models:\n    {MODEL}:\n      provider: mock\n  \
             insecure_transport: {{ accept: plaintext, reason: \"loopback scripted upstream\" }}\n  \
             rate_card:\n{}  fees: {{ per_request: 0 }}\n",
            common::llm_card::lane(MODEL, 2000, 8000)
        ))
        .boot()
}

/// One priced chat call with this key: served.
fn served(node: &Node, token: &str, when: &str) {
    let chat =
        json!({ "model": MODEL, "messages": [{ "role": "user", "content": "ping" }] }).to_string();
    let reply = post_json(node.data, "/v1/chat/completions", token, chat.as_bytes());
    assert_eq!(
        reply.status,
        200,
        "a priced call {when} is served: {}",
        reply.text()
    );
}

/// MONEY: groups are created and deleted on a deployment that serves an LLM plane, and a key bound
/// to the new group is served under it.
#[test]
fn an_operator_creates_and_deletes_groups_on_an_llm_deployment() {
    let upstream = Scripted::start(200, &chat_answer(7, 3));
    let node = llm_node("group-mutation", &upstream);

    let created = node.operator(
        "POST",
        "/api/v1/admin/groups",
        Some(&json!({ "name": "team-a", "config": {} })),
    );
    assert!(
        created.status < 300,
        "the operator creates a group: {} {}",
        created.status,
        created.text()
    );
    let key = node.mint(&json!({
        "name": "group-mutation",
        "group": "team-a",
        "allowed_pools": [MODEL]
    }));
    served(&node, &key.token, "under the created group");

    let other = node.operator(
        "POST",
        "/api/v1/admin/groups",
        Some(&json!({ "name": "team-b", "config": {} })),
    );
    assert!(
        other.status < 300,
        "the operator creates a second group: {} {}",
        other.status,
        other.text()
    );
    let deleted = node.operator("DELETE", "/api/v1/admin/groups/team-b", None);
    assert!(
        deleted.status < 300,
        "the operator deletes the unbound group: {} {}",
        deleted.status,
        deleted.text()
    );
    let gone = node.operator("GET", "/api/v1/admin/groups/team-b", None);
    assert_eq!(
        gone.status,
        404,
        "the deleted group is gone: {}",
        gone.text()
    );
    served(&node, &key.token, "after the group deletion");
    assert_eq!(
        upstream.posts("chat/completions"),
        2,
        "every served call reached the provider once"
    );
}

/// A reload of the unchanged configuration (root `public_url` set, as every deployment here sets
/// it) is accepted, twice, and the deployment keeps serving.
#[test]
fn an_operator_reloads_an_unchanged_config_with_public_url_set() {
    let upstream = Scripted::start(200, &chat_answer(7, 3));
    let node = llm_node("reload-unchanged", &upstream);
    let key = node.mint(&json!({ "name": "reload-unchanged", "allowed_pools": [MODEL] }));
    for reload in 0..2 {
        let reply = node.operator("POST", "/api/v1/admin/config/reload", None);
        assert!(
            reply.status < 300,
            "reload {reload} of the unchanged configuration is accepted: {} {}",
            reply.status,
            reply.text()
        );
        served(&node, &key.token, &format!("after reload {reload}"));
    }
}

/// PROM-9268287776fde1c0 / PROM-664461070c2da036 ("Engines keep serving if Console is down"),
/// docs/architecture.md:69 ("A running engine continues serving if Console becomes unavailable"):
/// Console reaches the engine only as an admin-API client, so its outage is, to the engine, an admin
/// client that is absent, or one that connected and then stalled or vanished mid-request. Through
/// all three the data plane serves every request, at the latency it served at with no admin client
/// at all: a window with no admin client, a window with three half-open admin connections held
/// (one silent, one stopped inside its head, one stopped inside its body), and a window after
/// those connections vanish.
#[test]
fn the_data_plane_serves_while_its_admin_client_is_absent_stalled_or_gone() {
    use std::io::Write as _;
    use std::time::{Duration, Instant};

    const CALLS: usize = 12;
    let upstream = Scripted::start(200, &chat_answer(7, 3));
    let node = llm_node("admin-client-outage", &upstream);
    let key = node.mint(&json!({ "name": "admin-client-outage", "allowed_pools": [MODEL] }));
    // Every call is served; the median of the window's latencies.
    let window = |what: &str| -> Duration {
        let mut took: Vec<Duration> = (0..CALLS)
            .map(|n| {
                let started = Instant::now();
                served(&node, &key.token, &format!("{what}, call {n}"));
                started.elapsed()
            })
            .collect();
        took.sort();
        took[CALLS / 2]
    };

    // The admin client is absent for the whole window.
    let absent = window("no admin client");

    // Three admin connections held half-open: silent, mid-head, mid-body.
    let stalled: Vec<std::net::TcpStream> = [
        Vec::new(),
        b"POST /api/v1/admin/config/reload HTTP/1.1\r\nHost: admin\r\n".to_vec(),
        format!(
            "POST /api/v1/admin/keys HTTP/1.1\r\nHost: admin\r\nAuthorization: Bearer {}\r\n\
             Content-Type: application/json\r\nContent-Length: 4096\r\n\r\n{{\"name\":",
            e2e_support::ADMIN_TOKEN
        )
        .into_bytes(),
    ]
    .into_iter()
    .map(|sent| {
        let mut conn = std::net::TcpStream::connect(("127.0.0.1", node.admin))
            .expect("an admin client connects");
        conn.write_all(&sent)
            .expect("the admin client sends part of its request");
        conn
    })
    .collect();
    let during = window("admin clients stalled");

    // The admin clients vanish without finishing.
    for conn in stalled {
        let _ = conn.shutdown(std::net::Shutdown::Both);
    }
    let after = window("admin clients gone");

    let bound = absent * 4 + Duration::from_millis(500);
    for (what, median) in [("stalled", during), ("gone", after)] {
        assert!(
            median <= bound,
            "with its admin clients {what} the data plane serves at its normal latency: median \
             {median:?}, with no admin client {absent:?}"
        );
    }
    assert_eq!(
        upstream.posts("chat/completions"),
        3 * CALLS,
        "every data-plane call reached the provider once"
    );
    let answers = node.operator("GET", "/api/v1/admin/info", None);
    assert_eq!(
        answers.status,
        200,
        "the admin listener still answers a whole request: {}",
        answers.text()
    );
}
