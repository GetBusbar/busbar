// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Origin labels of the engine's conformance registry (owner scope, 30 Nov: our own tests are origin `ours`,
//! never shown as third-party conformance). A suite whose judge or oracle is ours must say so in
//! `conformance/registry.toml` and `conformance/ci-coverage.json`, and a check that is not conformance
//! (sbom, the signed build attestation, the audit chain, RBAC) is release evidence, not a registry suite.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// `[[table]]` name -> list of key/value maps (strings only), a minimal reader for registry.toml.
fn blocks(text: &str) -> Vec<(String, BTreeMap<String, String>)> {
    let mut out: Vec<(String, BTreeMap<String, String>)> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if let Some(name) = line.strip_prefix("[[").and_then(|l| l.strip_suffix("]]")) {
            out.push((name.to_string(), BTreeMap::new()));
        } else if let (Some((_, block)), Some((k, v))) = (out.last_mut(), line.split_once(" = ")) {
            block.insert(k.trim().to_string(), v.trim().trim_matches('"').to_string());
        }
    }
    out
}

fn registry() -> Vec<(String, BTreeMap<String, String>)> {
    blocks(&fs::read_to_string(root().join("conformance/registry.toml")).expect("registry.toml"))
}

const EVIDENCE: [&str; 4] = [
    "sbom",
    "build-attestation",
    "evidence-audit-trail",
    "evidence-rbac",
];

#[test]
fn checks_that_are_ours_are_release_evidence_not_conformance_suites() {
    let reg = registry();
    for (table, b) in &reg {
        let id = b.get("id").map(String::as_str).unwrap_or("");
        assert!(
            table != "suite" || !(EVIDENCE.contains(&id) || id == "slsa-verifier"),
            "{id} is not conformance: it is release evidence of origin ours"
        );
    }
    for id in EVIDENCE {
        let (_, b) = reg
            .iter()
            .find(|(t, b)| t == "release-evidence" && b.get("id").map(String::as_str) == Some(id))
            .unwrap_or_else(|| panic!("{id}: no [[release-evidence]] entry"));
        assert_eq!(b.get("origin").map(String::as_str), Some("ours"), "{id}");
        assert!(
            b.get("instrument").is_some_and(|i| !i.is_empty()),
            "{id}: names no instrument"
        );
        assert_ne!(
            b.get("tier").map(String::as_str),
            Some("conformant"),
            "{id}"
        );
    }
}

#[test]
fn every_registry_suite_states_its_origin_and_ours_never_claims_a_spec_tier() {
    for (table, b) in registry() {
        let id = &b["id"];
        if table != "suite" || !["llm-anthropic", "webrtc-browser", "otlp"].contains(&id.as_str()) {
            continue;
        }
        let origin = b.get("origin").map(String::as_str);
        assert!(
            matches!(origin, Some("ours" | "third-party")),
            "{id}: origin is {origin:?}"
        );
        if origin == Some("ours") {
            assert!(
                matches!(b["tier"].as_str(), "capable" | "evidence-only"),
                "{id}: an own check cannot hold tier {}",
                b["tier"]
            );
            assert!(b.contains_key("instrument"), "{id}: names no instrument");
        }
    }
    let reg = registry();
    let webrtc = reg
        .iter()
        .find(|(_, b)| b.get("id").map(String::as_str) == Some("webrtc-browser"));
    assert_eq!(
        webrtc
            .and_then(|(_, b)| b.get("origin"))
            .map(String::as_str),
        Some("ours")
    );
}

#[test]
fn ci_coverage_labels_the_own_checks_ours() {
    let text =
        fs::read_to_string(root().join("conformance/ci-coverage.json")).expect("ci-coverage.json");
    for id in ["sbom", "webrtc-browser"] {
        let at = text
            .find(&format!("\"{id}\": {{"))
            .unwrap_or_else(|| panic!("{id} not covered"));
        let entry = &text[at..text[at..].find("}\n").map_or(text.len(), |e| at + e)];
        assert!(entry.contains("\"origin\": \"ours\""), "{id}: {entry}");
        assert!(
            entry.contains("\"instrument\":"),
            "{id}: names no instrument"
        );
    }
}
