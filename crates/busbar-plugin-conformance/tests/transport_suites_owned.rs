// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The TLS and HTTP/2 suites belong to busbar-transport-http (owner rule R6: core owns listeners, TLS and
//! ALPN, but the suites that test them run through that plugin, in its pipeline, against `engine-green`).
//! The engine's catalog registers them under that repository, labels `tls-assert` as ours, and neither
//! the registry nor the engine's own `testing/conformance/suites.tsv` claims the engine runs them.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

const TRANSPORT_HTTP: &str = "GetBusbar/busbar-transport-http";

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn suites() -> Vec<BTreeMap<String, String>> {
    let text = fs::read_to_string(root().join("conformance/registry.toml")).expect("registry.toml");
    let mut out: Vec<BTreeMap<String, String>> = Vec::new();
    let mut in_suite = false;
    for line in text.lines().map(str::trim) {
        if line.starts_with("[[") {
            in_suite = line == "[[suite]]";
            if in_suite {
                out.push(BTreeMap::new());
            }
        } else if let (true, Some(block), Some((k, v))) =
            (in_suite, out.last_mut(), line.split_once(" = "))
        {
            block.insert(k.trim().to_string(), v.trim().trim_matches('"').to_string());
        }
    }
    out
}

fn suite(id: &str) -> BTreeMap<String, String> {
    suites()
        .into_iter()
        .find(|b| b.get("id").map(String::as_str) == Some(id))
        .unwrap_or_else(|| panic!("{id}: not in conformance/registry.toml"))
}

#[test]
fn tls_h2_tlsfuzzer_and_tls_assert_are_registered_under_transport_http() {
    for id in ["tls", "tls-assert", "tlsfuzzer", "h2"] {
        let b = suite(id);
        assert_eq!(
            b["repo"], TRANSPORT_HTTP,
            "{id}: not owned by transport-http"
        );
        assert!(
            matches!(
                b.get("origin").map(String::as_str),
                Some("ours" | "third-party")
            ),
            "{id}: states no origin"
        );
        assert!(b.contains_key("instrument"), "{id}: names no instrument");
    }
    for id in ["tls", "tlsfuzzer", "h2"] {
        assert_eq!(suite(id)["origin"], "third-party", "{id}");
    }
    let ours = suite("tls-assert");
    assert_eq!(ours["origin"], "ours");
    assert!(
        matches!(ours["tier"].as_str(), "capable" | "evidence-only"),
        "tls-assert: an own check cannot hold tier {}",
        ours["tier"]
    );
}

#[test]
fn the_engine_claims_to_run_none_of_them() {
    for b in suites() {
        let id = &b["id"];
        assert_ne!(
            id, "evidence-tls",
            "the engine registry still lists evidence-tls"
        );
        if b["repo"] == "GetBusbar/busbar" {
            assert!(
                !id.starts_with("tls") && id != "h2",
                "{id}: registered as run by the engine"
            );
        }
    }
    let tsv =
        fs::read_to_string(root().join("testing/conformance/suites.tsv")).expect("suites.tsv");
    for line in tsv.lines().filter(|l| !l.starts_with('#')) {
        let id = line.split('\t').next().unwrap_or("");
        assert!(
            !["tls", "tls-assert", "tlsfuzzer", "h2", "evidence-tls"].contains(&id),
            "engine suites.tsv still runs {id}"
        );
    }
}
