// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The data listener's scrape routes behind the auth chain (LEDGER S-R35, the prometheus `/metrics`
//! auth case deleted with the old export door). A node whose `auth.chain` is configured and whose
//! `export` names the prometheus sink mounts `/metrics` and `/metrics/hooks` on the data listener;
//! the sink declares the paths, core authenticates before it calls the sink. A caller with no
//! credential, or one nobody issued, is given the one unverified answer and no exposition; a caller
//! holding a key the operator minted is served the exposition.

#![cfg(unix)]
#![cfg(linked_section_pools)]

mod common;
mod e2e_support;

use busbar_contract::json::json;
use e2e_support::{bearer, chat_answer, llm, send, Reply, Scripted, WAIT};
use std::time::Instant;

/// The variable a runner names the dropped-in prometheus export image by (the
/// `export-prometheus` row of `scripts/test-libs.sh`). Unset, the distribution is taken to link
/// the image; a node that neither links it nor is given it refuses to boot, and the test fails.
const PROMETHEUS_IMAGE: &str = "BUSBAR_TEST_EXPORT_PROMETHEUS_CDYLIB";

/// The prometheus sink as an operator configures it (operations.md: the data listener's
/// `/metrics` exists only when a Prometheus export is configured).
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
/// A JSON refusal body (`{"error":..}`) is not one, so the refusal asserted above is not read as
/// a leak, while any leaked sample line still is.
fn has_samples(reply: &Reply) -> bool {
    reply.text().lines().any(|line| {
        let mut chars = line.chars();
        let starts_name = chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || c == ':');
        let after =
            line.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_' || c == ':');
        starts_name
            && (after.starts_with('{')
                || after.starts_with(|c: char| c == ' ' || c == '\t') && !after.trim().is_empty())
    })
}

#[test]
fn metrics_scrape_refuses_the_unauthenticated_and_serves_the_authenticated() {
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let node = llm("metrics-scrape", &upstream, None)
        .staged_release_image("export", PROMETHEUS_IMAGE)
        .section(EXPORT)
        .boot();

    // The authenticated scrape first: it proves the route is mounted and the sink serves, so the
    // refusals below are the auth chain's, not a missing route's. The registry is ready once the
    // first snapshot exists; until then the route answers 503, never a body.
    let key = node.mint(&json!({ "name": "e2e-metrics-scrape" }));
    let deadline = Instant::now() + WAIT;
    let served = loop {
        let reply = scrape(node.data, "/metrics", Some(&key.token));
        if reply.status != 503 {
            break reply;
        }
        assert!(
            Instant::now() < deadline,
            "the authenticated scrape never left 503: {}",
            reply.text()
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    assert_eq!(
        served.status,
        200,
        "the authenticated scrape is served: {}",
        served.text()
    );
    assert!(
        served
            .header("content-type")
            .is_some_and(|value| value.starts_with("text/plain; version=0.0.4")),
        "the authenticated scrape is the Prometheus exposition: {:?}",
        served.header("content-type")
    );
    assert!(
        has_samples(&served),
        "the authenticated scrape carries samples:\n{}",
        served.text()
    );

    for path in SCRAPE_PATHS {
        for (caller, credential) in [
            ("no credential", None),
            (
                "a credential nobody issued",
                Some("bbk_not_a_key_anyone_issued"),
            ),
        ] {
            let refused = scrape(node.data, path, credential);
            assert!(
                refused.is_the_unverified_answer(),
                "GET {path} [{caller}]: answered {} {:?} {}",
                refused.status,
                refused.header("content-type"),
                refused.text()
            );
            // RFC 6750 §3.1: a presented credential that is rejected is told `invalid_token`;
            // a caller that presented none is told no error.
            let expected = match credential {
                None => "Bearer",
                Some(_) => "Bearer error=\"invalid_token\"",
            };
            assert_eq!(
                refused.header("www-authenticate"),
                Some(expected),
                "GET {path} [{caller}]: the challenge names no realm, resource or reason"
            );
            assert!(
                !has_samples(&refused) && !refused.text().contains("# TYPE"),
                "GET {path} [{caller}]: a refused scrape leaks exposition:\n{}",
                refused.text()
            );
        }
    }

    assert_eq!(upstream.posts(""), 0, "no scrape reached a provider");
}
