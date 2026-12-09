// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The scrape routes take admin auth (owner decision: the metrics endpoint is ADMIN auth; v1.5.5
//! served `/metrics` on the operator's side). A node whose `export` names the prometheus sink
//! answers `/metrics` and `/metrics/hooks` on the admin listener only: the sink declares the paths
//! as `RouteAuth::Admin` scrape routes, the admin chain authenticates before core hands the text
//! scrape to the sink. A caller with no credential, or one nobody issued, is refused and given no
//! exposition; the operator is served the exposition. The data listener does not mount the paths:
//! a key the operator minted is told 404 there, never the exposition.

#![cfg(unix)]
#![cfg(linked_section_pools)]

use crate::e2e_support;

use busbar_contract::json::json;
use e2e_support::{bearer, chat_answer, llm, send, Reply, Scripted, ADMIN_TOKEN, WAIT};
use std::time::Instant;

/// The variable a runner names the dropped-in prometheus export image by (the
/// `export-prometheus` row of `busbar-ci-checks test-libs`). Unset, the distribution is taken to link
/// the image; a node that neither links it nor is given it refuses to boot, and the test fails.
const PROMETHEUS_IMAGE: &str = "BUSBAR_TEST_EXPORT_PROMETHEUS_CDYLIB";

/// The prometheus sink as an operator configures it.
const EXPORT: &str =
    "export:\n  metrics: { module: prometheus, settings: { buffer_seconds: 60 } }\n";

/// The two exposition paths the sink declares.
const SCRAPE_PATHS: [&str; 2] = ["/metrics", "/metrics/hooks"];

fn scrape(port: u16, path: &str, credential: Option<&str>) -> Reply {
    let authorization = credential.map(bearer);
    let mut headers = Vec::new();
    if let Some(authorization) = &authorization {
        headers.push(("Authorization", authorization.as_str()));
    }
    send(port, "GET", path, &headers, &[])
}

/// Whether the reply carries any exposition sample line: in the text format a sample is a metric
/// name (`[a-zA-Z_:][a-zA-Z0-9_:]*`) followed by its labels (`{`) or by whitespace and a value.
/// A JSON refusal body (`{"error":..}`) is not one, so the refusals asserted below are not read
/// as a leak, while any leaked sample line still is.
fn has_samples(reply: &Reply) -> bool {
    reply.text().lines().any(|line| {
        let starts_name = line
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || c == ':');
        let after =
            line.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_' || c == ':');
        let valued = after.starts_with([' ', '\t']) && !after.trim().is_empty();
        starts_name && (after.starts_with('{') || valued)
    })
}

#[test]
fn metrics_scrape_is_served_to_the_operator_on_the_admin_listener_only() {
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let node = llm("metrics-scrape", &upstream, None)
        .staged_release_image("export", PROMETHEUS_IMAGE)
        .section(EXPORT)
        .boot();

    // The operator's scrape first: it proves the sink serves, so the refusals below are the
    // admin chain's, not a missing route's. The registry is ready once the first snapshot exists;
    // until then the route answers 503, never a body.
    for path in SCRAPE_PATHS {
        let deadline = Instant::now() + WAIT;
        let served = loop {
            let reply = scrape(node.admin, path, Some(ADMIN_TOKEN));
            if reply.status != 503 {
                break reply;
            }
            assert!(
                Instant::now() < deadline,
                "the operator's scrape never left 503: {}",
                reply.text()
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        };
        assert_eq!(
            served.status,
            200,
            "the operator's scrape is served: {}",
            served.text()
        );
        assert!(
            served
                .header("content-type")
                .is_some_and(|value| value.starts_with("text/plain; version=0.0.4")),
            "the operator's scrape is the Prometheus exposition: {:?}",
            served.header("content-type")
        );
        if path == "/metrics" {
            assert!(
                has_samples(&served),
                "the primary scrape carries samples:\n{}",
                served.text()
            );
        }
    }

    let key = node.mint(&json!({ "name": "e2e-metrics-scrape" }));
    for path in SCRAPE_PATHS {
        for (caller, credential) in [
            ("no credential", None),
            (
                "a credential nobody issued",
                Some("bbk_not_a_key_anyone_issued"),
            ),
        ] {
            let refused = scrape(node.admin, path, credential);
            assert_eq!(
                refused.status,
                401,
                "admin GET {path} [{caller}]: answered {} {:?} {}",
                refused.status,
                refused.header("content-type"),
                refused.text()
            );
            assert!(
                !has_samples(&refused) && !refused.text().contains("# TYPE"),
                "admin GET {path} [{caller}]: a refused scrape leaks exposition:\n{}",
                refused.text()
            );
        }

        // A data-plane key is not an operator credential: the data listener does not serve the
        // scrape at all.
        let data = scrape(node.data, path, Some(&key.token));
        assert_eq!(
            data.status,
            404,
            "data GET {path} [a minted key]: answered {} {:?} {}",
            data.status,
            data.header("content-type"),
            data.text()
        );
        assert!(
            !has_samples(&data) && !data.text().contains("# TYPE"),
            "data GET {path} [a minted key]: the data listener leaks exposition:\n{}",
            data.text()
        );
    }

    assert_eq!(upstream.posts(""), 0, "no scrape reached a provider");
}

/// The scrape answered on the admin listener at `path` presenting `credential`, once it leaves the
/// registry's not-ready 503 (`until_reason`: or once a 503 names that reason).
fn settled_scrape(port: u16, path: &str, credential: &str, until_reason: Option<&str>) -> Reply {
    let deadline = Instant::now() + WAIT;
    loop {
        let reply = scrape(port, path, Some(credential));
        let named = until_reason.is_some_and(|reason| reply.text().contains(reason));
        if reply.status != 503 || named {
            return reply;
        }
        assert!(
            Instant::now() < deadline,
            "the scrape never left 503: {}",
            reply.text()
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// PROM-214dbf53b37a261c: the scrape is served "behind the admin chain (read-only scope is
/// enough)". With the admin chain admitting keys (`admin_auth: [admin-tokens, keys]`), an admin key the operator minted with `scope: read-only` is served the Prometheus
/// exposition with samples on the admin listener, and is told 404 on the data listener.
#[test]
fn a_read_only_admin_key_is_served_the_scrape() {
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let node = llm("metrics-scrape-read-only", &upstream, None)
        .admin_auth("[admin-tokens, keys]")
        .staged_release_image("export", PROMETHEUS_IMAGE)
        .section(EXPORT)
        .boot();
    let reader = node.mint(&json!({ "name": "scraper", "admin": { "scope": "read-only" } }));

    let served = settled_scrape(node.admin, "/metrics", &reader.token, None);
    assert_eq!(
        served.status,
        200,
        "a read-only admin key is served the scrape: {}",
        served.text()
    );
    assert!(
        served
            .header("content-type")
            .is_some_and(|value| value.starts_with("text/plain; version=0.0.4")),
        "the read-only scrape is the Prometheus exposition: {:?}",
        served.header("content-type")
    );
    assert!(
        has_samples(&served),
        "the read-only scrape carries samples:\n{}",
        served.text()
    );
    let data = scrape(node.data, "/metrics", Some(&reader.token));
    assert_eq!(
        data.status,
        404,
        "the data listener does not serve the scrape: {}",
        data.text()
    );
    assert!(!has_samples(&data), "{}", data.text());
}

/// PROM-214dbf53b37a261c: the scrape is "governed by `telemetry.enabled`". A node whose
/// configuration writes `telemetry: { enabled: false }` answers the operator's `/metrics` on the
/// admin listener 503 with reason `telemetry_disabled`, and no exposition.
#[test]
fn telemetry_enabled_false_answers_the_scrape_503_telemetry_disabled() {
    use busbar_contract::json::JsonValueTrait as _;
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let node = llm("metrics-scrape-telemetry-off", &upstream, None)
        .staged_release_image("export", PROMETHEUS_IMAGE)
        .section(EXPORT)
        .section("telemetry:\n  enabled: false\n")
        .boot();

    let refused = settled_scrape(
        node.admin,
        "/metrics",
        ADMIN_TOKEN,
        Some("telemetry_disabled"),
    );
    assert_eq!(
        refused.status,
        503,
        "telemetry.enabled: false refuses the scrape: {}",
        refused.text()
    );
    assert_eq!(
        refused.json()["error"]["reason"].as_str(),
        Some("telemetry_disabled"),
        "the refusal names telemetry_disabled: {}",
        refused.text()
    );
    assert!(
        !has_samples(&refused) && !refused.text().contains("# TYPE"),
        "a disabled scrape leaks exposition:\n{}",
        refused.text()
    );
}
