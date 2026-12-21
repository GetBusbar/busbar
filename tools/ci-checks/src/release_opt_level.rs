// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `release-opt-level`: fail-closed enforcement of the two-tier release `opt-level` policy
//! across root `Cargo.toml` and `dist/default/Cargo.toml`.
//!
//! Rules:
//! 1. `[profile.release]` MUST set `opt-level = 3`.
//! 2. Every `[profile.release.package.<pkg>]` entry's `opt-level` MUST be either integer `3` or
//!    string `"z"` (`"s"`, `0`, `1`, `2`, and any other value are banned).
//! 3. No live runtime or hot-path crate (core engine/host/SDK/FFI/crypto, any plane/transport/
//!    hook/auth/store plugin, or hot networking/TLS/JSON/matching crates) may ever be set to `"z"`.
//! 4. Every crate set to `"z"` MUST appear on the reviewed [`COLD_Z_ALLOWLIST`] AND carry an
//!    inline or header reason comment in the manifest.

use std::path::Path;

use toml_edit::{ImDocument, Item};

use super::Outcome;

/// Manifests holding shipped `[profile.release]` tables.
const MANIFESTS: [&str; 2] = ["Cargo.toml", "dist/default/Cargo.toml"];

/// Runtime/hot-path package names that MUST NEVER be set to `opt-level = "z"`.
const HOT_DENY_EXACT: &[&str] = &[
    "busbar",
    "busbar-core",
    "busbar-default",
    "busbar-host",
    "busbar-engine",
    "busbar-plugin-sdk",
    "busbar-ffi",
    "busbar-crypto",
    "busbar-crypto-backend",
    "busbar-contract",
    "busbar-kernel-breaker",
    "busbar-ports",
    "busbar-seal",
    "tokio",
    "hyper",
    "h2",
    "http",
    "httparse",
    "rustls",
    "aws-lc-rs",
    "aws-lc-sys",
    "serde_json",
    "serde",
    "serde_core",
    "str0m",
    "str0m-proto",
    "sctp-proto",
    "dimpl",
    "is",
    "combine",
    "bytes",
    "memchr",
    "crc32fast",
    "regex",
    "regex-automata",
    "base64",
    "sketches-ddsketch",
    "agui-sdk",
    "prost",
    "pbjson",
    "sseer",
    "arc-swap",
    "hashbrown",
    "foldhash",
    "smallvec",
    "bumpalo",
    "mio",
    "socket2",
    "tikv-jemallocator",
    "tikv-jemalloc-sys",
    "zerocopy",
    "zeroize",
];

/// Runtime/hot-path package prefixes that MUST NEVER be set to `opt-level = "z"`.
const HOT_DENY_PREFIXES: &[&str] = &[
    "busbar-plane-",
    "busbar-transport-",
    "busbar-hook-",
    "busbar-auth-",
    "busbar-store-",
    "busbar-export-",
    "tokio-",
    "hyper-",
    "http-",
    "rustls-",
    "aws-lc-",
    "str0m-",
];

/// Reviewed cold boot/config/verification/control-plane crates allowed to use `opt-level = "z"`.
/// Adding a crate here requires verifying zero hot data-plane request usage.
const COLD_Z_ALLOWLIST: &[&str] = &[
    // Cold config loading, YAML parsing/serialization, and YAML error rendering.
    "busbar-config",
    "serde-saphyr",
    "serde_path_to_error",
    "granit-parser",
    "annotate-snippets",
    "anstyle",
    "unicode-width",
    "encoding_rs",
    "encoding_rs_io",
    "ciborium",
    "ciborium-io",
    "ciborium-ll",
    "half",
    // Cold control-plane admin API and OAuth 2.1 issuer.
    "busbar-admin",
    "oauth-as",
    // Cold boot-time plugin verification, archive unpack, and dlopen bounds check.
    "busbar-artifact-verifier",
    "tar",
    "flate2",
    "miniz_oxide",
    "adler2",
    "simd-adler32",
    "object",
    "libloading",
    // Cold boot-time X.509 trust anchor validation and DER/OID tables.
    "x509-cert",
    "spki",
    "der",
    "const-oid",
    "flagset",
    // Cold boot-time secret source plugins (`{ env: VAR }`, `{ file: PATH }`).
    "busbar-secret-env",
    "busbar-secret-file",
    // Cold schema-compile regex AST parser (matching stays at opt-level 3).
    "regex-syntax",
    // Cold non-ASCII IDNA / Unicode confusable tables (ASCII hosts take a fast path).
    "idna",
    "idna_adapter",
    "idna_mapping",
    "unicode-bidi",
    "unicode-normalization",
    "unicode-joining-type",
    // Cold boot-time Ed25519 pinned-key decompression (AWS-LC does all live signing/verify).
    "curve25519-dalek",
];

fn is_hot_denied(pkg: &str) -> bool {
    HOT_DENY_EXACT.contains(&pkg)
        || HOT_DENY_PREFIXES
            .iter()
            .any(|prefix| pkg.starts_with(prefix))
}

fn has_reason_comment(text: &str, pkg: &str) -> bool {
    let bare = format!("[profile.release.package.{pkg}]");
    let quoted = format!("[profile.release.package.\"{pkg}\"]");
    let lines: Vec<&str> = text.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed != bare && trimmed != quoted {
            continue;
        }
        // Accept a non-empty comment immediately above the section header.
        if idx > 0 {
            let prev = lines[idx - 1].trim();
            if let Some(comment) = prev.strip_prefix('#') {
                if !comment.trim().is_empty() {
                    return true;
                }
            }
        }
        // Or an inline comment on the `opt-level = "z"` line inside the section.
        for body in lines.iter().skip(idx + 1) {
            let b = body.trim();
            if b.starts_with('[') {
                break;
            }
            if b.starts_with("opt-level") {
                if let Some((_, comment)) = b.split_once('#') {
                    if !comment.trim().is_empty() {
                        return true;
                    }
                }
            }
        }
        return false;
    }
    false
}

fn check_manifest(root: &Path, rel_path: &str, findings: &mut Vec<String>) -> Result<(), String> {
    let path = root.join(rel_path);
    if !path.is_file() {
        findings.push(format!(
            "{rel_path}: missing manifest required for release-opt-level check"
        ));
        return Ok(());
    }
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{rel_path}: {e}"))?;
    let doc = ImDocument::parse(text.as_str()).map_err(|e| format!("{rel_path}: {e}"))?;
    let Some(release) = doc
        .as_table()
        .get("profile")
        .and_then(Item::as_table_like)
        .and_then(|p| p.get("release"))
        .and_then(Item::as_table_like)
    else {
        findings.push(format!("{rel_path}: missing [profile.release] table"));
        return Ok(());
    };
    match release.get("opt-level").and_then(Item::as_integer) {
        Some(3) => {}
        _ => findings.push(format!(
            "{rel_path}: [profile.release] must set `opt-level = 3`"
        )),
    }
    let Some(packages) = release.get("package").and_then(Item::as_table_like) else {
        return Ok(());
    };
    for (pkg, entry) in packages.iter() {
        let Some(table) = entry.as_table_like() else {
            continue;
        };
        let Some(opt) = table.get("opt-level") else {
            continue;
        };
        if opt.as_integer() == Some(3) {
            continue;
        }
        if opt.as_str() == Some("z") {
            if is_hot_denied(pkg) {
                findings.push(format!(
                    "{rel_path}: [profile.release.package.{pkg}] sets opt-level = \"z\", \
                     but `{pkg}` is a runtime/hot-path crate and must stay at opt-level = 3"
                ));
            } else if !COLD_Z_ALLOWLIST.contains(&pkg) {
                findings.push(format!(
                    "{rel_path}: [profile.release.package.{pkg}] sets opt-level = \"z\", \
                     but `{pkg}` is not on COLD_Z_ALLOWLIST in release_opt_level.rs"
                ));
            }
            if !has_reason_comment(&text, pkg) {
                findings.push(format!(
                    "{rel_path}: [profile.release.package.{pkg}] sets opt-level = \"z\" \
                     without an inline or header `# <reason>` comment"
                ));
            }
            continue;
        }
        let shown = format!("{opt:?}");
        findings.push(format!(
            "{rel_path}: [profile.release.package.{pkg}] sets disallowed opt-level = {} \
             (only `3` or reviewed cold `\"z\"` are permitted; `\"s\"`, `0`, `1`, `2` are banned)",
            shown.trim()
        ));
    }
    Ok(())
}

pub(crate) fn release_opt_level(root: &Path) -> Outcome {
    let mut findings = Vec::new();
    for rel_path in MANIFESTS {
        check_manifest(root, rel_path, &mut findings)?;
    }
    Ok(findings)
}
