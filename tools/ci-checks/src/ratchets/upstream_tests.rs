// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `fork-pins`, the upstream half: the rows a manifest's comments cite, and the decision per row.

use super::forks::fork_rows_tracked;
use super::upstream::{
    citation_findings, fork_rows, json_scalar, judge, pr_parts, pr_state, version_reaches, ForkRow,
    PrState,
};

const MANIFEST: &str = r#"[workspace]
members = ["a"]

[dependencies]
serde = { git = "https://github.com/someone/serde", rev = "1" }

[patch.crates-io]
# TLS output storage.
# upstream: pending prepared on the fork's upstream/vec-input-release branch
rustls = { git = "https://github.com/MattJackson/rustls", rev = "2530617844" }
# YAML options.
# upstream: https://github.com/bourumir-wyngs/serde-saphyr/pull/282
# upstream: https://github.com/bourumir-wyngs/serde-saphyr/pull/296
# release: 3.0.0
serde-saphyr = { git = "https://github.com/MattJackson/serde-saphyr", rev = "cda4892" }
granit-parser = { git = "https://github.com/MattJackson/granit-parser", rev = "6597ae7" }
# No citation here.
sonic-rs = { git = "https://github.com/MattJackson/sonic-rs", rev = "1241c12" }
# upstream PR: https://github.com/tikv/jemallocator/pull/189
tikv-jemalloc-ctl = { path = "third_party/tikv-jemalloc-ctl" }
busbar-contract = { path = "crates/busbar-contract" }

[patch.'https://github.com/GetBusbar/busbar']
busbar-crypto-backend = { git = "https://github.com/GetBusbar/busbar.git", rev = "9" }
"#;

fn row(name: &str) -> ForkRow {
    fork_rows(MANIFEST, "Cargo.toml")
        .into_iter()
        .find(|row| row.name == name)
        .expect("the row is read")
}

#[test]
fn only_crates_io_patch_rows_from_a_fork_or_third_party_are_read() {
    let names: Vec<String> = fork_rows(MANIFEST, "Cargo.toml")
        .into_iter()
        .map(|row| row.name)
        .collect();
    assert_eq!(
        names,
        [
            "rustls",
            "serde-saphyr",
            "granit-parser",
            "sonic-rs",
            "tikv-jemalloc-ctl"
        ]
    );
}

#[test]
fn a_row_takes_the_comment_block_above_it() {
    let saphyr = row("serde-saphyr");
    assert_eq!(saphyr.prs.len(), 2);
    assert_eq!(saphyr.release.as_deref(), Some("3.0.0"));
    // granit-parser sits directly under serde-saphyr's block, with no comment of its own.
    assert_eq!(row("granit-parser").prs, saphyr.prs);
    let rustls = row("rustls");
    assert!(rustls.prs.is_empty());
    assert_eq!(
        rustls.pending.as_deref(),
        Some("prepared on the fork's upstream/vec-input-release branch")
    );
    assert_eq!(
        row("tikv-jemalloc-ctl").prs,
        ["https://github.com/tikv/jemallocator/pull/189"]
    );
    assert!(row("sonic-rs").prs.is_empty() && row("sonic-rs").pending.is_none());
}

#[test]
fn a_row_citing_nothing_is_a_finding() {
    let findings = citation_findings(&fork_rows(MANIFEST, "Cargo.toml"));
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(findings[0].contains("sonic-rs"), "{findings:?}");
}

#[test]
fn the_decision_per_row() {
    let saphyr = row("serde-saphyr");
    let url = |n: u32| format!("https://github.com/bourumir-wyngs/serde-saphyr/pull/{n}");
    let merged = [(url(282), PrState::Merged), (url(296), PrState::Merged)];
    // One still open: wait.
    assert_eq!(
        judge(
            &saphyr,
            &[(url(282), PrState::Merged), (url(296), PrState::Open)],
            Some("2.2.0")
        ),
        None
    );
    // All merged, the release not out: wait.
    assert_eq!(judge(&saphyr, &merged, Some("3.0.0-rc.1")), None);
    assert_eq!(judge(&saphyr, &merged, Some("2.2.0")), None);
    // Released: drop the row.
    assert!(judge(&saphyr, &merged, Some("3.0.0")).is_some_and(|f| f.contains("drop the row")));
    assert!(judge(&saphyr, &merged, Some("3.1.2")).is_some_and(|f| f.contains("drop the row")));
    // Merged with no release named: a finding.
    let tikv = row("tikv-jemalloc-ctl");
    let jemalloc = [(tikv.prs[0].clone(), PrState::Merged)];
    assert!(judge(&tikv, &jemalloc, Some("0.7.0")).is_some_and(|f| f.contains("# release:")));
    // Closed without a merge: a finding, whatever else.
    assert!(judge(&saphyr, &[(url(282), PrState::ClosedUnmerged)], None)
        .is_some_and(|f| f.contains("closed without a merge")));
    // Pending (nothing asked): wait.
    assert_eq!(judge(&row("rustls"), &[], None), None);
    // Part still pending: merged and released citations do not drop it yet.
    let mut part = saphyr.clone();
    part.pending = Some("one option not proposed yet".to_owned());
    assert_eq!(judge(&part, &merged, Some("3.0.0")), None);
}

#[test]
fn versions_compare_by_number_and_pre_releases_sort_below() {
    assert!(version_reaches("0.11.0", "0.11.0"));
    assert!(version_reaches("0.11.1", "0.11.0"));
    assert!(version_reaches("1.0", "0.11.0"));
    assert!(!version_reaches("0.10.9", "0.11.0"));
    assert!(!version_reaches("3.0.0-rc.1", "3.0.0"));
}

#[test]
fn pull_request_urls_and_github_answers() {
    assert_eq!(
        pr_parts("https://github.com/algesten/sctp-proto/pull/84"),
        Some(("algesten", "sctp-proto", 84))
    );
    assert_eq!(
        pr_parts("https://github.com/algesten/sctp-proto/issues/84"),
        None
    );
    assert_eq!(
        pr_parts("https://github.com/algesten/sctp-proto/pull/84/files"),
        None
    );
    let merged = r#"{"url": "x", "state": "closed", "merged_at": "2026-11-22T09:53:29Z"}"#;
    let open = r#"{"state":"open","merged_at":null}"#;
    let closed = r#"{"state": "closed", "merged_at": null}"#;
    assert_eq!(pr_state(merged), Some(PrState::Merged));
    assert_eq!(pr_state(open), Some(PrState::Open));
    assert_eq!(pr_state(closed), Some(PrState::ClosedUnmerged));
    assert_eq!(
        json_scalar(
            r#"{"crate":{"max_stable_version":"0.11.0","max_version":"0.12.0-rc1"}}"#,
            "max_stable_version"
        ),
        Some("0.11.0")
    );
}

#[test]
fn a_null_stable_version_falls_back_to_the_newest_of_all() {
    use super::upstream::newest_version;
    let rc = r#"{"crate":{"max_stable_version":null,"max_version":"0.12.0-rc1"}}"#;
    assert_eq!(newest_version(rc), Some("0.12.0-rc1"));
    let stable = r#"{"crate":{"max_stable_version":"0.11.0","max_version":"0.12.0-rc1"}}"#;
    assert_eq!(newest_version(stable), Some("0.11.0"));
    let none = r#"{"crate":{"max_stable_version":null,"max_version":null}}"#;
    assert_eq!(newest_version(none), None);
}

#[test]
fn fix1_build_metadata_does_not_order_versions() {
    assert!(version_reaches("0.11.0+x", "0.11.0"));
    assert!(version_reaches("0.11.0", "0.11.0+x"));
    assert!(!version_reaches("0.11.0-rc.1+x", "0.11.0"));
}

#[test]
fn fix1_pending_needs_its_reason() {
    let found = |citation: &str| {
        let manifest = format!(
            "[patch.crates-io]\n# upstream: {citation}\nfoo = {{ git = \"https://g/foo\", rev = \"1\" }}\n"
        );
        citation_findings(&fork_rows(&manifest, "Cargo.toml")).len()
    };
    assert_eq!(found("pending"), 1);
    assert_eq!(found("pendingfoo"), 1);
    assert_eq!(found("pending why"), 0);
}

#[test]
fn fix1_a_fork_row_in_any_toml_spelling_is_read() {
    for manifest in [
        "[patch.crates-io.foo]\ngit = \"https://g/foo\"\nrev = \"1\"\n",
        "[patch.\"crates-io\"]\nfoo = { git = \"https://g/foo\", rev = \"1\" }\n",
        "[patch.crates-io] # note\nfoo = { git = \"https://g/foo\", rev = \"1\" }\n",
        "[patch.crates-io]\nfoo = { git=\"https://g/foo\", rev=\"1\" }\n",
        "[patch.crates-io]\nfoo = { git = 'https://g/foo', rev = '1' }\n",
    ] {
        let rows = fork_rows(manifest, "Cargo.toml");
        assert_eq!(rows.len(), 1, "{manifest}: {rows:?}");
        assert_eq!(rows[0].name, "foo", "{manifest}");
        assert_eq!(rows[0].source, "https://g/foo", "{manifest}");
        assert_eq!(citation_findings(&rows).len(), 1, "{manifest}");
    }
    // A manifest that does not parse is reported, never read as one with no fork.
    let broken = fork_rows("[patch.crates-io\n", "Cargo.toml");
    assert_eq!(citation_findings(&broken).len(), 1, "{broken:?}");
}

/// Core's own manifests: every fork row cites its upstream pull request, or says why none exists yet.
#[test]
fn every_fork_row_of_core_cites_its_upstream() {
    let rows = fork_rows_tracked(&crate::repo_root()).expect("the tracked manifests are read");
    assert!(!rows.is_empty(), "core patches crates from forks today");
    let findings = citation_findings(&rows);
    assert!(findings.is_empty(), "{}", findings.join("\n"));
}
