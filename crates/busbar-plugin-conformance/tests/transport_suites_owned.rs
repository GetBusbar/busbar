// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Ownership of the TLS and HTTP/2 conformance suites:
//! - `tls`, `tls-assert` (origin `ours`), and `h2` belong to `GetBusbar/busbar-transport-http`.
//! - `tlsfuzzer` belongs to `GetBusbar/busbar`, because `busbar-host` owns the production TLS
//!   listener and carrier (`crates/busbar-host/src/tls.rs` and `carriers.rs`).

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

const ENGINE: &str = "GetBusbar/busbar";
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
fn tls_h2_and_tls_assert_are_registered_under_transport_http_and_tlsfuzzer_under_engine() {
    for id in ["tls", "tls-assert", "h2"] {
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
    let tf = suite("tlsfuzzer");
    assert_eq!(tf["repo"], ENGINE, "tlsfuzzer: must be owned by engine");
    assert_eq!(tf["origin"], "third-party", "tlsfuzzer");
    assert!(
        tf.contains_key("instrument"),
        "tlsfuzzer: names no instrument"
    );
    for id in ["tls", "h2"] {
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
fn the_engine_only_owns_tlsfuzzer_among_tls_and_h2_suites() {
    for b in suites() {
        let id = &b["id"];
        assert_ne!(
            id, "evidence-tls",
            "the engine registry still lists evidence-tls"
        );
        if b["repo"] == ENGINE {
            assert!(
                id == "tlsfuzzer" || (!id.starts_with("tls") && id != "h2"),
                "{id}: registered as run by the engine"
            );
        }
    }
    let tsv =
        fs::read_to_string(root().join("testing/conformance/suites.tsv")).expect("suites.tsv");
    for line in tsv.lines().filter(|l| !l.starts_with('#')) {
        let id = line.split('\t').next().unwrap_or("");
        assert!(
            !["tls", "tls-assert", "h2", "evidence-tls"].contains(&id),
            "engine suites.tsv still runs {id}"
        );
    }
}
