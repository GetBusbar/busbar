// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THREAT_MODEL.md names the files and tests that enforce each mitigation. A path that moved or
//! was deleted leaves the claim pointing at nothing, so every repo path the document cites must
//! exist. Paths in other repositories are written without a `crates/`, `docs/`, `dist/` or
//! `tests/` prefix and are not checked here.

use crate::walk;

const ROOTS: [&str; 4] = ["crates/", "docs/", "dist/", "tests/"];

fn cited_paths(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find('`') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('`') else { break };
        out.push(after[..end].to_string());
        rest = &after[end + 1..];
    }
    let mut rest = text;
    while let Some(start) = rest.find("](") {
        let after = &rest[start + 2..];
        let Some(end) = after.find(')') else { break };
        out.push(after[..end].to_string());
        rest = &after[end + 1..];
    }
    out.into_iter()
        .map(|t| t.split('#').next().unwrap_or("").to_string())
        .filter(|t| !t.contains(char::is_whitespace) && !t.contains("::"))
        .filter(|t| {
            ROOTS.iter().any(|r| t.starts_with(r))
                || (!t.contains("://")
                    && !t.contains('/')
                    && [".md", ".toml"].iter().any(|e| t.ends_with(e)))
        })
        .collect()
}

#[test]
fn every_path_threat_model_cites_exists() {
    let root = walk::repo();
    let text = std::fs::read_to_string(root.join("THREAT_MODEL.md")).expect("THREAT_MODEL.md");
    let paths = cited_paths(&text);
    assert!(
        paths.len() > 20,
        "found only {} cited paths: the extractor is broken",
        paths.len()
    );
    let missing: Vec<&String> = paths.iter().filter(|p| !root.join(p).exists()).collect();
    assert!(
        missing.is_empty(),
        "THREAT_MODEL.md cites paths that do not exist: {missing:#?}"
    );
}

#[test]
fn threat_model_links_the_docs_site_not_github() {
    let root = walk::repo();
    let text = std::fs::read_to_string(root.join("THREAT_MODEL.md")).expect("THREAT_MODEL.md");
    assert!(
        !text.contains("](https://github.com/"),
        "THREAT_MODEL.md is synced to the docs site: link the docs site, not github.com"
    );
}

/// What ships (MAIN ruling 8 Dec): every release signature is the engine key's cosign signature with
/// an RFC 3161 timestamp, and no transparency log. No page may promise a Rekor entry or keyless
/// signing, each signing page states the timestamp, and every documented `cosign verify` command
/// carries the flags that verify exactly that (the timestamp, with the transparency log off).
#[test]
fn release_signing_pages_state_key_signatures_with_rfc3161_timestamps() {
    let root = walk::repo();
    let read = |page: &str| {
        std::fs::read_to_string(root.join(page)).unwrap_or_else(|e| panic!("{page}: {e}"))
    };
    let signing = [
        "THREAT_MODEL.md",
        "docs/security/1.6.0-security-posture.md",
        "docs/verify.md",
    ];
    for page in signing.iter().chain(["conformance/registry.toml"].iter()) {
        let text = read(page);
        assert!(
            !text.contains("Rekor")
                && !text.to_ascii_lowercase().contains("transparency log entry"),
            "{page} promises a Rekor transparency log entry; release signatures carry none"
        );
        assert!(
            !text.contains("keyless"),
            "{page} promises keyless signing; releases are signed with the engine key"
        );
    }
    for page in signing {
        assert!(
            read(page).contains("RFC 3161"),
            "{page} does not state the RFC 3161 timestamp on release signatures"
        );
    }
    let verify = read("docs/verify.md").replace("\\\n", " ");
    let commands: Vec<&str> = verify
        .lines()
        .map(str::trim_start)
        .filter(|l| l.starts_with("cosign verify"))
        .collect();
    assert!(
        commands.len() >= 3,
        "docs/verify.md lost its cosign verify commands"
    );
    for command in commands {
        assert!(
            command.contains("--use-signed-timestamps")
                && command.contains("--insecure-ignore-tlog=true")
                && command.contains("--trusted-root busbar-trusted-root.json"),
            "docs/verify.md `{command}` does not verify the RFC 3161 timestamp without a transparency log"
        );
    }
}

fn security_supported_line<'a>(page: &'a str, line: &str) -> &'a str {
    let marker = format!("- **{line}**");
    page.lines()
        .find(|l| l.starts_with(&marker))
        .unwrap_or_else(|| panic!("no supported-lines bullet for {line}"))
}

/// Owner ruling 6v (2026-12-09): SECURITY.md supports 1.6.x and 1.5.x, and marks 1.0.x-1.4.x End of life.
#[test]
fn security_md_lists_every_line_the_policy_still_supports() {
    let text = std::fs::read_to_string(walk::repo().join("SECURITY.md")).expect("SECURITY.md");
    for (line, marker) in [
        ("1.6.x", "from its release"),
        (
            "1.5.x",
            "until the later of 2027-08-01 and 6 months after `v1.6.0`",
        ),
    ] {
        let bullet = security_supported_line(&text, line);
        assert!(bullet.contains(marker), "{bullet}");
    }
    for (line, tag) in [
        ("1.4.x", "`v1.4.0`, 2026-07-19"),
        ("1.3.x", "`v1.3.0`, 2026-07-13"),
        ("1.2.x", "`v1.2.0`, 2026-07-10"),
        ("1.1.x", "`v1.1.0`, 2026-06-30"),
        ("1.0.x", "`v1.0.0`, 2026-06-21"),
    ] {
        let bullet = security_supported_line(&text, line);
        assert!(bullet.contains(tag), "{bullet}");
        assert!(bullet.contains("End of life"), "{bullet}");
        assert!(!bullet.contains("until 2027-"), "{bullet}");
    }
}
