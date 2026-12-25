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
//! 4. Every crate set to `"z"` MUST appear on the reviewed `ci/size/cold-z-allowlist.tsv` AND carry an
//!    inline or header reason comment in the manifest.

use std::path::Path;

use toml_edit::{ImDocument, Item};

use super::Outcome;

/// Manifests holding shipped `[profile.release]` tables.
const MANIFESTS: [&str; 2] = ["Cargo.toml", "dist/default/Cargo.toml"];

/// Runtime/hot-path package names that MUST NEVER be set to `opt-level = "z"`.
const HOT_DENY_EXACT: &[&str] = &[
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
    "bytes",
    "memchr",
    "crc32fast",
    "regex",
    "regex-automata",
    "base64",
    "sketches-ddsketch",
    "prost",
    "pbjson",
    "agui-sdk",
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
/// Stored in `ci/size/cold-z-allowlist.tsv` so core Rust source holds zero plugin identifiers.
const COLD_Z_ALLOWLIST_TSV: &str = include_str!("../../../ci/size/cold-z-allowlist.tsv");

fn is_cold_z_allowed(pkg: &str) -> bool {
    COLD_Z_ALLOWLIST_TSV
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .any(|line| line == pkg)
}

fn is_hot_denied(pkg: &str) -> bool {
    HOT_DENY_EXACT.contains(&pkg)
        || HOT_DENY_PREFIXES
            .iter()
            .any(|prefix| pkg.starts_with(prefix))
}

fn has_trailing_comment(text: &str, byte_end: usize) -> bool {
    let rest = text.get(byte_end..).unwrap_or("");
    let line_tail = rest.split('\n').next().unwrap_or("");
    line_tail
        .trim_start()
        .strip_prefix('#')
        .is_some_and(|c| !c.trim().is_empty())
}

fn has_preceding_comment(text: &str, byte_start: usize) -> bool {
    let prefix = text.get(..byte_start).unwrap_or("");
    let Some(nl) = prefix.rfind('\n') else {
        return false;
    };
    let prev_start = prefix[..nl].rfind('\n').map_or(0, |i| i + 1);
    let prev_line = prefix[prev_start..nl].trim();
    prev_line
        .strip_prefix('#')
        .is_some_and(|c| !c.trim().is_empty())
}

fn has_reason_comment(
    text: &str,
    pkg_key_span: Option<std::ops::Range<usize>>,
    entry: &Item,
    opt_key_span: Option<std::ops::Range<usize>>,
    opt_item: &Item,
) -> bool {
    if opt_item
        .span()
        .is_some_and(|s| has_trailing_comment(text, s.end))
    {
        return true;
    }
    if entry.is_inline_table()
        && entry
            .span()
            .is_some_and(|s| has_trailing_comment(text, s.end))
    {
        return true;
    }
    if pkg_key_span.is_some_and(|s| has_preceding_comment(text, s.start)) {
        return true;
    }
    if opt_key_span.is_some_and(|s| has_preceding_comment(text, s.start)) {
        return true;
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
    let Some(packages_item) = release.get("package") else {
        return Ok(());
    };
    let Some(packages) = packages_item.as_table_like() else {
        findings.push(format!(
            "{rel_path}: [profile.release.package] must be a table"
        ));
        return Ok(());
    };
    for (pkg, entry) in packages.iter() {
        let Some(table) = entry.as_table_like() else {
            findings.push(format!(
                "{rel_path}: [profile.release.package.{pkg}] must be a table"
            ));
            continue;
        };
        let Some((opt_key, opt)) = table.get_key_value("opt-level") else {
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
            } else if !is_cold_z_allowed(pkg) {
                findings.push(format!(
                    "{rel_path}: [profile.release.package.{pkg}] sets opt-level = \"z\", \
                     but `{pkg}` is not on COLD_Z_ALLOWLIST in ci/size/cold-z-allowlist.tsv"
                ));
            }
            let pkg_key_span = packages.get_key_value(pkg).and_then(|(k, _)| k.span());
            if !has_reason_comment(&text, pkg_key_span, entry, opt_key.span(), opt) {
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

const BOOT_RS: &str = "crates/busbar/src/boot.rs";
const PIPELINE_RS: &str = "crates/busbar-engine/src/pipeline.rs";
const FFI_RAW_RS: &str = "crates/busbar-ffi/src/raw.rs";
const SDK_SECURE_RS: &str = "crates/busbar-plugin-sdk/src/secure.rs";

/// `16a.1`: verify `-Oz` `crates/busbar` enters the hot data-plane through `busbar-engine`'s
/// concrete `#[inline(never)] pub fn serve_node` rather than monomorphizing `carriers::serve` at `-Oz`.
fn check_serve_node_boundary(root: &Path, findings: &mut Vec<String>) -> Result<(), String> {
    let boot_path = root.join(BOOT_RS);
    let pipe_path = root.join(PIPELINE_RS);
    let real_workspace = root.join("crates/busbar/Cargo.toml").is_file();
    if real_workspace && !boot_path.is_file() {
        findings.push(format!(
            "{BOOT_RS}: missing for 16a.1 serve_node boundary check"
        ));
    }
    if real_workspace && !pipe_path.is_file() {
        findings.push(format!(
            "{PIPELINE_RS}: missing for 16a.1 serve_node boundary check"
        ));
    }
    if boot_path.is_file() {
        let boot = std::fs::read_to_string(&boot_path).map_err(|e| format!("{BOOT_RS}: {e}"))?;
        if !boot.contains("busbar_engine::pipeline::serve_node(") {
            findings.push(format!(
                "{BOOT_RS}: must call `busbar_engine::pipeline::serve_node(...)` so the hot data-plane compiles at -O3 (16a.1)"
            ));
        }
        if boot.contains("carriers::serve(") {
            findings.push(format!(
                "{BOOT_RS}: direct `carriers::serve(...)` call in -Oz `busbar` monomorphizes the hot data-plane at -Oz; route through `busbar_engine::pipeline::serve_node` (16a.1)"
            ));
        }
    }
    if pipe_path.is_file() {
        let pipe =
            std::fs::read_to_string(&pipe_path).map_err(|e| format!("{PIPELINE_RS}: {e}"))?;
        let has_entry = pipe
            .lines()
            .any(|line| line.contains("#[inline(never)]") && line.contains("pub fn serve_node("));
        if !has_entry {
            findings.push(format!(
                "{PIPELINE_RS}: must define `#[inline(never)] pub fn serve_node(...)` so LLVM cannot inline the hot data-plane into -Oz `busbar` (16a.1)"
            ));
        }
    }
    Ok(())
}

/// `16a.2`: verify Q24 secret copy/shift helpers use `#[inline(never)]` + per-word
/// `compiler_fence(SeqCst)` without address-taken `black_box(&...)` stack spills.
fn check_q24_secret_copy_file(
    root: &Path,
    rel_path: &str,
    symbols: &[&str],
    real_workspace: bool,
    findings: &mut Vec<String>,
) -> Result<(), String> {
    let path = root.join(rel_path);
    if !path.is_file() {
        if real_workspace {
            findings.push(format!(
                "{rel_path}: missing for 16a.2 Q24 secret-copy check"
            ));
        }
        return Ok(());
    }
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{rel_path}: {e}"))?;
    for sym in symbols {
        let matched: Vec<&str> = text.lines().filter(|l| l.contains(sym)).collect();
        if matched.is_empty() {
            findings.push(format!(
                "{rel_path}: missing Q24 secret-copy helper `{sym}` (16a.2)"
            ));
            continue;
        }
        for line in matched {
            if !line.contains("#[inline(never)]") {
                findings.push(format!(
                    "{rel_path}: `{sym}` must carry `#[inline(never)]` (16a.2)"
                ));
            }
            if !line.contains("compiler_fence(SeqCst)") {
                findings.push(format!(
                    "{rel_path}: `{sym}` must fence scalar word loads/stores with `compiler_fence(SeqCst)` (16a.2)"
                ));
            }
            if line.contains("black_box(&") {
                findings.push(format!(
                    "{rel_path}: `{sym}` must not use address-taken `black_box(&...)` stack-spilling barriers (16a.2)"
                ));
            }
        }
    }
    Ok(())
}

fn check_q24_secret_copy(root: &Path, findings: &mut Vec<String>) -> Result<(), String> {
    let real_workspace = root.join("crates/busbar/Cargo.toml").is_file();
    check_q24_secret_copy_file(
        root,
        FFI_RAW_RS,
        &[
            "fn copy_secret_uninit(",
            "fn copy_secret_bytes(",
            "fn shift_secret_front(",
        ],
        real_workspace,
        findings,
    )?;
    check_q24_secret_copy_file(
        root,
        SDK_SECURE_RS,
        &["pub fn copy_bytes(", "pub fn shift_front("],
        real_workspace,
        findings,
    )?;
    Ok(())
}

pub(crate) fn release_opt_level(root: &Path) -> Outcome {
    let mut findings = Vec::new();
    for rel_path in MANIFESTS {
        check_manifest(root, rel_path, &mut findings)?;
    }
    check_serve_node_boundary(root, &mut findings)?;
    check_q24_secret_copy(root, &mut findings)?;
    Ok(findings)
}
