// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! DEP-5 permits the existing aws-lc-rs and fastrand attestations, not new local audits.
//! Compare the entire active file, so alternate TOML spelling, delta/wildcard records, and
//! additional versions cannot evade the policy. The historical files are inert evidence;
//! cargo-vet must never import them. Imports and existing exemptions stay in their own files.

const CORE_HISTORY: &str =
    include_str!("../../../../supply-chain/history/core-audits-before-dep5-390.txt");
const DEFAULT_HISTORY: &str =
    include_str!("../../../../supply-chain/history/default-audits-before-dep5-390.txt");

// This extracts only fixed, canonical historical records. It is deliberately not a parser of
// the live policy: that file must equal these exact records, including their versions and notes.
fn grandfathered(history: &str, allowed: &[(&str, &str)]) -> String {
    let mut expected = String::from("\n# cargo-vet audits file\n\n");
    for (name, version) in allowed {
        let prefix = format!("{name}]]\ncriteria = \"safe-to-deploy\"\nversion = \"{version}\"\n");
        let records: Vec<_> = history
            .split("[[audits.")
            .skip(1)
            .filter(|record| record.starts_with(&prefix))
            .collect();
        assert_eq!(records.len(), 1, "historical {name} {version} record");
        expected.push_str("[[audits.");
        expected.push_str(records[0].trim_end());
        expected.push_str("\n\n");
    }
    expected
}

fn assert_store(path: &str, history: &str, allowed: &[(&str, &str)], trusted: &[&str]) {
    let full = std::fs::read_to_string(crate::repo_root().join(path)).expect("active audit store");
    // Trusted-publisher records (DEP-5 permits them) are pinned by crate name below; everything
    // before the first one must still be exactly the grandfathered local audits.
    let (actual, trust_part) = match full.find("\n[[trusted.") {
        Some(i) => full.split_at(i),
        None => (full.as_str(), ""),
    };
    let names: Vec<&str> = trust_part
        .lines()
        .filter_map(|l| l.strip_prefix("[[trusted.")?.strip_suffix("]]"))
        .collect();
    assert_eq!(names, trusted, "{path}: trusted-publisher set changed");
    assert!(
        !trust_part.contains("[[audits.") && !trust_part.contains("[[wildcard"),
        "{path}: only trusted-publisher records may follow the grandfathered audits"
    );
    assert_eq!(
        actual.trim_end(),
        grandfathered(history, allowed).trim_end(),
        "{path}: DEP-5 allows only the exact grandfathered local audits; use imported coverage, \
         trusted publishers, or a separately justified exemption for uncovered dependencies"
    );
}

#[test]
fn core_vet_policy_retains_only_exact_grandfathered_audits() {
    assert_store(
        "supply-chain/audits.toml",
        CORE_HISTORY,
        &[("aws-lc-rs", "1.19.0"), ("fastrand", "2.5.0")],
        &[
            "aho-corasick",
            "bytes",
            "log",
            "loom",
            "memchr",
            "proc-macro2",
            "rustls-pki-types",
            "serde_json",
            "socket2",
            "syn",
            "tokio",
            "tokio-rustls",
            "tokio-util",
            "webpki-roots",
        ],
    );
}

#[test]
fn default_vet_policy_retains_only_exact_grandfathered_audits() {
    assert_store(
        "dist/default/supply-chain/audits.toml",
        DEFAULT_HISTORY,
        &[("aws-lc-rs", "1.19.0")],
        &[],
    );
}

// cargo-vet keys git exemptions by the full revision, so a pin bump without a matching
// exemption bump orphans the row and turns `cargo vet --locked` red. Each locked fork crate
// below must have an exemption row naming exactly the revision Cargo.lock resolves.
#[test]
fn default_fork_exemptions_name_the_locked_rev() {
    let root = crate::repo_root().join("dist/default");
    let config = std::fs::read_to_string(root.join("supply-chain/config.toml")).expect("config");
    let lock = std::fs::read_to_string(root.join("Cargo.lock")).expect("Cargo.lock");
    for name in ["is", "str0m", "str0m-proto"] {
        let block = lock
            .split("[[package]]")
            .find(|b| b.contains(&format!("\nname = \"{name}\"\n")))
            .unwrap_or_else(|| panic!("{name} locked"));
        let field = |key: &str| {
            block
                .lines()
                .find_map(|l| l.strip_prefix(&format!("{key} = \"")))
                .and_then(|l| l.strip_suffix('"'))
                .unwrap_or_else(|| panic!("{name} {key}"))
        };
        let rev = field("source").rsplit('#').next().expect("rev");
        let header = format!(
            "[[exemptions.{name}]]\nversion = \"{}@git:{rev}\"\n",
            field("version")
        );
        assert!(
            config.contains(&header),
            "dist/default/supply-chain/config.toml needs {header:?} to match Cargo.lock"
        );
    }
}
