// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! E:49 (METRICS-HIST): a `/metrics` scrape after a served request renders the latency/size
//! distributions (histogram or summary families), not only counters and gauges. The prometheus
//! export image is dropped in from the variable a runner names it by (`busbar-ci-checks test-libs`).

#![cfg(unix)]
#![cfg(linked_section_pools)]

use crate::e2e_support;

use busbar_plugin_sdk::json::json;
use e2e_support::{
    bearer, chat_answer, post_json_kept, send_kept, Deployment, Node, Reply, Scripted, ADMIN_TOKEN,
};
use std::path::PathBuf;
use std::time::{Duration, Instant};

const PROMETHEUS_IMAGE: &str = "BUSBAR_TEST_EXPORT_PROMETHEUS_CDYLIB";

/// The image `variable` names. Unset is this test's failure, never a skip: the default
/// distribution links no exporter, so the image is the only way the sink exists.
fn image(variable: &str) -> PathBuf {
    crate::common::needs_dropped_in_plugins(variable);
    let path = PathBuf::from(std::env::var_os(variable).unwrap_or_else(|| {
        panic!("{variable} is unset: it names the export image under test (busbar-ci-checks test-libs); this test never skips")
    }));
    assert!(
        path.is_absolute() && path.is_file(),
        "{variable} names an existing absolute image: {}",
        path.display()
    );
    path
}

/// The LLM deployment these tests serve: one keyless OpenAI provider at the loopback `upstream`
/// (a credential is never presented over plaintext), its reasoned plaintext acceptance, the model
/// `test-model` and the pool `e2e` over it, and `block` (more keys of `pools:`, indented two spaces).
fn served(tag: &str, upstream: &Scripted, block: &str) -> Deployment {
    Deployment::new(tag)
        .keyless_provider("mock", "openai", &upstream.url(""))
        .section(&format!(
            "pools:\n  models:\n    test-model:\n      provider: mock\n  \
             insecure_transport: {{ accept: plaintext, reason: \"loopback scripted upstream\" }}\n  \
             e2e:\n    members:\n      - {{ model: test-model }}\n{block}"
        ))
}

/// One minted key that reaches every pool.
fn key(node: &Node, name: &str) -> String {
    node.mint(&json!({ "name": name, "allowed_pools": ["*"] }))
        .token
}

/// The prometheus sink as an operator configures it (operations.md: the data listener's `/metrics`
/// exists only when a Prometheus export is configured).
const SCRAPE_SINK: &str = "  metrics: { module: prometheus, settings: { buffer_seconds: 60 } }\n";

/// A node with the prometheus image dropped in as the release's own (only a first-party image is
/// granted the host recorder `/metrics` renders) and the scrape sink configured.
fn prometheus_node(tag: &str, upstream: &Scripted) -> Node {
    image(PROMETHEUS_IMAGE);
    served(tag, upstream, "")
        .staged_release_image("export", PROMETHEUS_IMAGE)
        .section(&format!("export:\n{SCRAPE_SINK}"))
        .boot()
}

/// The operator's scrape of `path` on the admin listener, where `/metrics` is served (ADMIN-API 1.6 MR12;
/// the admitted scrape sink answers it behind core's admin route, CC-40).
fn scrape(node: &Node, path: &str) -> Reply {
    let authorization = bearer(ADMIN_TOKEN);
    send_kept(
        node.admin,
        "GET",
        path,
        &[("Authorization", authorization.as_str())],
        &[],
    )
}

/// The scrape of `path` once the sink's registry has its first snapshot (until then it is 503).
fn settled(node: &Node, path: &str) -> Reply {
    let deadline = Instant::now() + e2e_support::WAIT;
    loop {
        let reply = scrape(node, path);
        if reply.status != 503 {
            return reply;
        }
        assert!(
            Instant::now() < deadline,
            "GET {path} never left 503: {}",
            reply.text()
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn kind_rank(kind: &str) -> u8 {
    match kind {
        "counter" => 0,
        "gauge" => 1,
        "histogram" | "summary" => 2,
        _ => 3,
    }
}

/// E:49. A `/metrics` scrape renders every counter before every gauge before every distribution
/// (v1.5.5's own render pass order), after a served request has produced families of each.
#[test]
fn every_counter_precedes_every_gauge_precedes_every_distribution() {
    let upstream = Scripted::start(200, &chat_answer(3, 2));
    let node = prometheus_node("metrics-kind-order", &upstream).kept_alive();
    let token = key(&node, "metrics-kind-order");
    let answered = post_json_kept(node.data, "/v1/chat/completions", &token, e2e_support::CHAT);
    assert_eq!(answered.status, 200, "served: {}", answered.text());

    let deadline = Instant::now() + e2e_support::WAIT;
    let kinds = loop {
        let reply = settled(&node, "/metrics");
        assert_eq!(reply.status, 200, "the scrape is served: {}", reply.text());
        let body = reply.text();
        let kinds: Vec<(String, String)> = body
            .lines()
            .filter_map(|l| l.strip_prefix("# TYPE "))
            .filter_map(|rest| rest.split_once(' '))
            .map(|(name, kind)| (name.to_owned(), kind.to_owned()))
            .collect();
        let counter = kinds.iter().any(|(_, k)| k == "counter");
        let distribution = kinds
            .iter()
            .any(|(_, k)| k == "histogram" || k == "summary");
        if counter && distribution {
            break kinds;
        }
        assert!(
            Instant::now() < deadline,
            "the exposition never carried both a counter and a distribution (the order would be \
             vacuous):\n{body}"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    let ranks: Vec<u8> = kinds.iter().map(|(_, k)| kind_rank(k)).collect();
    let mut sorted = ranks.clone();
    sorted.sort_unstable();
    assert_eq!(
        ranks, sorted,
        "every counter precedes every gauge, which precedes every histogram/summary; families in \
         scrape order: {kinds:?}"
    );
}

/// The scrape's sample lines (every non-comment, non-empty line of the exposition).
fn samples(body: &str) -> Vec<&str> {
    body.lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect()
}

/// PLG-WEB-prometheus (website: the metrics' label cardinality is bounded): a caller floods the node
/// with 300 requests, each naming a model of its own choosing, then the operator scrapes `/metrics`.
/// No caller-chosen value becomes a label, and the exposition's series count stays within a small
/// fixed bound of what one served and one refused request left: a series' labels are the plane, phase, pool, caller
/// protocol and outcome core states, never a value the caller wrote.
#[test]
fn a_flood_of_caller_chosen_label_values_never_grows_the_scraped_series() {
    let upstream = Scripted::start(200, &chat_answer(3, 2));
    let node = prometheus_node("metrics-label-flood", &upstream).kept_alive();
    let token = key(&node, "metrics-label-flood");
    let flood = |n: usize| {
        let body = json!({
            "model": format!("flood-label-{n}"),
            "messages": [{ "role": "user", "content": "hi" }]
        })
        .to_string();
        let _ = post_json_kept(node.data, "/v1/chat/completions", &token, body.as_bytes());
    };
    // The baseline holds every label set a served request and a refused one leave: one of each.
    let answered = post_json_kept(node.data, "/v1/chat/completions", &token, e2e_support::CHAT);
    assert_eq!(answered.status, 200, "served: {}", answered.text());
    flood(0);
    let again = post_json_kept(node.data, "/v1/chat/completions", &token, e2e_support::CHAT);
    assert_eq!(again.status, 200, "served: {}", again.text());
    let before = steady(&node);

    for n in 1..300 {
        flood(n);
    }
    // A served request makes the sink take a fresh snapshot after the flood.
    let again = post_json_kept(node.data, "/v1/chat/completions", &token, e2e_support::CHAT);
    assert_eq!(
        again.status,
        200,
        "served after the flood: {}",
        again.text()
    );
    let after = steady(&node);
    let body = settled(&node, "/metrics").text();
    assert!(
        !body.contains("flood-label-"),
        "no caller-chosen model became a label value:\n{body}"
    );
    assert!(
        after <= before + 4,
        "299 more distinct caller values added no series ({before} after one served and one \
         refused request, {after} after the flood):\n{body}"
    );
}

/// The scrape's sample count once two reads 300 ms apart agree (the sink's snapshot has caught up).
fn steady(node: &Node) -> usize {
    let deadline = Instant::now() + e2e_support::WAIT;
    let mut last = samples(&settled(node, "/metrics").text()).len();
    loop {
        std::thread::sleep(Duration::from_millis(300));
        let now = samples(&settled(node, "/metrics").text()).len();
        if now == last {
            return now;
        }
        assert!(
            Instant::now() < deadline,
            "the scrape never settled ({last} then {now} samples)"
        );
        last = now;
    }
}
