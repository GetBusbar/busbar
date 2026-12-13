// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Zero-Shadow-Crypto compile-time gate negative-control suite (`PC-1`, `NC-1`, `NC-2`, `NC-3`).
//!
//! Builds an offline scratch Cargo workspace inside `CARGO_TARGET_TMPDIR/zero-shadow-crypto-gate/`
//! using the canonical `LR-168`-compliant (`#![forbid(unsafe_code)]`, zero build-deps, zero network,
//! zero `rustc-link-*`) plugin `build.rs` gate and local path stub crates (`fake-rustls`, `fake-ring`,
//! `innocent-helper`):
//! - **PC-1 (Positive Control):** clean fixture plugin passes `cargo check --offline`.
//! - **NC-1 (Direct Rogue `rustls`):** direct `rustls` dep + `use rustls::ClientConfig;` fails at compile time.
//! - **NC-2 (Direct Rogue `ring`):** direct `ring` dep + `use ring::digest;` fails at compile time.
//! - **NC-3 (Transitive Shadow Crypto):** `innocent-helper -> rustls` and `innocent-helper -> ring`
//!   fail at compile time via `Cargo.lock` BFS, reporting the exact reverse dependency path.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Canonical `LR-168`-compliant Zero-Shadow-Crypto compile-time gate (`build.rs`).
const GATE_BUILD_RS: &str = r#"#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

const BANNED: &[&str] = &[
    "rustls",
    "rustls-webpki",
    "tokio-rustls",
    "hyper-rustls",
    "ring",
    "aws-lc-rs",
    "aws-lc-sys",
    "aws-lc-fips-sys",
    "openssl",
    "openssl-sys",
    "native-tls",
    "boring",
    "boring-sys",
    "libsodium-sys",
    "sodiumoxide",
    "sha1",
    "sha2",
    "sha3",
    "md-5",
    "md5",
    "hmac",
    "aes",
    "aes-gcm",
    "chacha20",
    "chacha20poly1305",
    "cipher",
    "digest",
    "hkdf",
    "pbkdf2",
    "p256",
    "p384",
    "p521",
    "rsa",
    "ed25519",
    "ed25519-dalek",
    "curve25519-dalek",
    "x25519-dalek",
    "blake2",
    "blake3",
    "rcgen",
    "x509-parser",
];

fn is_banned(name: &str) -> bool {
    BANNED.contains(&name)
}

fn manifest_deps(text: &str, include_dev: bool) -> Vec<String> {
    let mut deps = Vec::new();
    let mut active = false;
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let sec = &line[1..line.len() - 1];
            active = sec == "dependencies"
                || sec == "build-dependencies"
                || sec.ends_with(".dependencies")
                || sec.ends_with(".build-dependencies")
                || (include_dev
                    && (sec == "dev-dependencies" || sec.ends_with(".dev-dependencies")));
            continue;
        }
        if active {
            if let Some((lhs, _)) = line.split_once('=') {
                let name = lhs.trim().trim_matches('"');
                if !name.is_empty() {
                    deps.push(name.to_owned());
                }
            }
        }
    }
    deps
}

fn find_lockfile(start: &Path) -> Option<PathBuf> {
    let mut cur = Some(start);
    while let Some(dir) = cur {
        let candidate = dir.join("Cargo.lock");
        if candidate.is_file() {
            return Some(candidate);
        }
        cur = dir.parent();
    }
    None
}

fn lock_graph(text: &str) -> BTreeMap<String, Vec<String>> {
    let mut graph: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut cur_name: Option<String> = None;
    let mut in_deps = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line == "[[package]]" {
            cur_name = None;
            in_deps = false;
            continue;
        }
        if let Some(rest) = line.strip_prefix("name = \"") {
            if let Some(name) = rest.strip_suffix('"') {
                cur_name = Some(name.to_owned());
                graph.entry(name.to_owned()).or_default();
            }
            continue;
        }
        if line == "dependencies = [" {
            in_deps = true;
            continue;
        }
        if in_deps {
            if line == "]" {
                in_deps = false;
                continue;
            }
            let item = line.trim_end_matches(',').trim().trim_matches('"');
            if let Some(dep_name) = item.split_whitespace().next() {
                if let Some(pkg) = cur_name.as_ref() {
                    graph.entry(pkg.clone()).or_default().push(dep_name.to_owned());
                }
            }
        }
    }
    graph
}

fn check_transitive(pkg: &str, direct: &[String], lock_path: &Path) {
    let Ok(text) = fs::read_to_string(lock_path) else {
        return;
    };
    let graph = lock_graph(&text);
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<Vec<String>> = VecDeque::new();
    for dep in direct {
        if visited.insert(dep.clone()) {
            queue.push_back(vec![pkg.to_owned(), dep.clone()]);
        }
    }
    while let Some(path) = queue.pop_front() {
        let Some(node) = path.last() else {
            continue;
        };
        if is_banned(node) {
            panic!(
                "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: banned crate '{}' reachable via {}",
                node,
                path.join(" -> ")
            );
        }
        if let Some(nexts) = graph.get(node) {
            for next in nexts {
                if visited.insert(next.clone()) {
                    let mut p = path.clone();
                    p.push(next.clone());
                    queue.push_back(p);
                }
            }
        }
    }
}

fn scan_src(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            scan_src(&path);
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        for (idx, line) in text.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            for &crate_name in BANNED {
                let ident = crate_name.replace('-', "_");
                let use_pat = format!("use {ident}::");
                let ext_pat = format!("extern crate {ident}");
                let path_pat = format!("{ident}::");
                if trimmed.starts_with(&use_pat)
                    || trimmed.starts_with(&ext_pat)
                    || trimmed.contains(&path_pat)
                {
                    panic!(
                        "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: banned import '{}' at {}:{}",
                        crate_name,
                        path.display(),
                        idx + 1
                    );
                }
            }
        }
    }
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let pkg = env::var("CARGO_PKG_NAME").expect("CARGO_PKG_NAME");
    let manifest_path = manifest_dir.join("Cargo.toml");
    println!("cargo:rerun-if-changed={}", manifest_path.display());
    println!("cargo:rerun-if-changed={}", manifest_dir.join("src").display());

    let include_dev = env::var("BUSBAR_SHADOW_CRYPTO_INCLUDE_DEV")
        .map(|v| v == "1")
        .unwrap_or(false);
    let manifest = fs::read_to_string(&manifest_path).expect("read Cargo.toml");
    let direct = manifest_deps(&manifest, include_dev);
    for dep in &direct {
        if is_banned(dep) {
            panic!(
                "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: direct banned dependency '{}' in {}",
                dep, pkg
            );
        }
    }
    if let Some(lock_path) = find_lockfile(&manifest_dir) {
        println!("cargo:rerun-if-changed={}", lock_path.display());
        check_transitive(&pkg, &direct, &lock_path);
    }
    scan_src(&manifest_dir.join("src"));
}
"#;

fn write_stub_crate(dir: &Path, pkg_name: &str, dep_line: Option<&str>, lib_src: &str) {
    std::fs::create_dir_all(dir.join("src")).expect("create stub src");
    let deps = dep_line.map_or_else(String::new, |d| format!("\n[dependencies]\n{d}\n"));
    let toml = format!(
        "[package]\nname = \"{pkg_name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\npublish = false\n{deps}"
    );
    std::fs::write(dir.join("Cargo.toml"), toml).expect("write stub Cargo.toml");
    std::fs::write(dir.join("src/lib.rs"), lib_src).expect("write stub lib.rs");
}

fn setup_case(case: &str, extra_deps: &str, lib_src: &str, lock_extra: Option<&str>) -> PathBuf {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("zero-shadow-crypto-gate")
        .join(case);
    let _ = std::fs::remove_dir_all(&root);
    let plugin = root.join("fixture-plugin");
    std::fs::create_dir_all(plugin.join("src")).expect("create plugin src");

    write_stub_crate(
        &root.join("fake-rustls"),
        "rustls",
        None,
        "pub struct ClientConfig;\n",
    );
    write_stub_crate(
        &root.join("fake-ring"),
        "ring",
        None,
        "pub mod digest { pub fn sha256() {} }\n",
    );
    write_stub_crate(
        &root.join("innocent-rustls"),
        "innocent-rustls",
        Some("rustls = { path = \"../fake-rustls\" }"),
        "pub fn touch() -> rustls::ClientConfig { rustls::ClientConfig }\n",
    );
    write_stub_crate(
        &root.join("innocent-ring"),
        "innocent-ring",
        Some("ring = { path = \"../fake-ring\" }"),
        "pub fn touch() { ring::digest::sha256(); }\n",
    );

    let manifest = format!(
        "[package]\nname = \"fixture-plugin\"\nversion = \"0.1.0\"\nedition = \"2021\"\npublish = false\n\n\
         [dependencies]\n{extra_deps}\n\n[workspace]\n"
    );
    std::fs::write(plugin.join("Cargo.toml"), manifest).expect("write plugin Cargo.toml");
    std::fs::write(plugin.join("build.rs"), GATE_BUILD_RS).expect("write plugin build.rs");
    std::fs::write(plugin.join("src/lib.rs"), lib_src).expect("write plugin lib.rs");

    if let Some(lock_body) = lock_extra {
        std::fs::write(plugin.join("Cargo.lock"), lock_body).expect("write plugin Cargo.lock");
    }
    plugin
}

fn cargo_check(plugin_dir: &Path) -> Output {
    let target_dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("zero-shadow-crypto-gate-target");
    Command::new(std::env::var_os("CARGO").unwrap_or_else(|| env!("CARGO").into()))
        .args(["check", "--offline", "--quiet", "--manifest-path"])
        .arg(plugin_dir.join("Cargo.toml"))
        .arg("--target-dir")
        .arg(target_dir)
        .output()
        .expect("run cargo check")
}

fn shown(o: &Output) -> String {
    format!(
        "{}\n--- stdout\n{}\n--- stderr\n{}",
        o.status,
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

#[test]
fn pc1_clean_plugin_passes_compile_gate() {
    let dir = setup_case("pc1-clean", "", "pub fn ok() -> u32 { 42 }\n", None);
    let out = cargo_check(&dir);
    assert!(
        out.status.success(),
        "PC-1 clean plugin must pass compile gate:\n{}",
        shown(&out)
    );
}

#[test]
fn nc1_direct_rogue_rustls_fails_compile_gate() {
    let dir = setup_case(
        "nc1-rogue-rustls",
        "rustls = { path = \"../fake-rustls\" }",
        "use rustls::ClientConfig;\npub fn rogue() -> ClientConfig { ClientConfig }\n",
        None,
    );
    let out = cargo_check(&dir);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success()
            && stderr.contains("ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE")
            && stderr.contains("rustls"),
        "NC-1 rogue rustls must fail compile gate naming rustls:\n{}",
        shown(&out)
    );
}

#[test]
fn nc2_direct_rogue_ring_fails_compile_gate() {
    let dir = setup_case(
        "nc2-rogue-ring",
        "ring = { path = \"../fake-ring\" }",
        "use ring::digest;\npub fn rogue() { digest::sha256(); }\n",
        None,
    );
    let out = cargo_check(&dir);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success()
            && stderr.contains("ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE")
            && stderr.contains("ring"),
        "NC-2 rogue ring must fail compile gate naming ring:\n{}",
        shown(&out)
    );
}

#[test]
fn nc3_transitive_shadow_crypto_fails_compile_gate() {
    let lock_rustls = "\
version = 4

[[package]]
name = \"fixture-plugin\"
version = \"0.1.0\"
dependencies = [
 \"innocent-rustls\",
]

[[package]]
name = \"innocent-rustls\"
version = \"0.1.0\"
dependencies = [
 \"rustls\",
]

[[package]]
name = \"rustls\"
version = \"0.1.0\"
";
    let dir_rustls = setup_case(
        "nc3-transitive-rustls",
        "innocent-rustls = { path = \"../innocent-rustls\" }",
        "pub fn call() { let _ = innocent_rustls::touch(); }\n",
        Some(lock_rustls),
    );
    let out_rustls = cargo_check(&dir_rustls);
    let stderr_rustls = String::from_utf8_lossy(&out_rustls.stderr);
    assert!(
        !out_rustls.status.success()
            && stderr_rustls.contains("ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE")
            && stderr_rustls.contains("fixture-plugin -> innocent-rustls -> rustls"),
        "NC-3 transitive rustls must report exact reverse path:\n{}",
        shown(&out_rustls)
    );

    let lock_ring = "\
version = 4

[[package]]
name = \"fixture-plugin\"
version = \"0.1.0\"
dependencies = [
 \"innocent-ring\",
]

[[package]]
name = \"innocent-ring\"
version = \"0.1.0\"
dependencies = [
 \"ring\",
]

[[package]]
name = \"ring\"
version = \"0.1.0\"
";
    let dir_ring = setup_case(
        "nc3-transitive-ring",
        "innocent-ring = { path = \"../innocent-ring\" }",
        "pub fn call() { innocent_ring::touch(); }\n",
        Some(lock_ring),
    );
    let out_ring = cargo_check(&dir_ring);
    let stderr_ring = String::from_utf8_lossy(&out_ring.stderr);
    assert!(
        !out_ring.status.success()
            && stderr_ring.contains("ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE")
            && stderr_ring.contains("fixture-plugin -> innocent-ring -> ring"),
        "NC-3 transitive ring must report exact reverse path:\n{}",
        shown(&out_ring)
    );
}
