// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Core's repository checks. Each runs as its own CI job (the job lines live in busbar-release
//! `ci/core.yml`), and the crate's tests run each over the real tree too.
//!
//! - `no-getrandom`: randomness is the crypto facade's (`busbar_contract::crypto::{fill, u64,
//!   random}`; CRYPTO-SEAM, decision 229). No first-party code under `crates/` outside
//!   `crates/busbar-crypto*` names the `getrandom` crate, except test code: an item or module under a
//!   test-only `#[cfg(test)]` (read from the syn AST, as bad-patterns does), a `#[test]` fn, or a
//!   `tests/` tree. A file syn cannot parse is scanned line by line instead, so it is never skipped. No
//!   manifest there depends on it either, under any name, except as a dev-dependency.
//! - `spdx-headers`: every tracked `.rs` file and migration-corpus YAML carries `SPDX-License-Identifier:
//!   Apache-2.0` near the top and none names another licence (#277, `spdx.rs`).
//! - `no-sonic-rs`: JSON is `serde_json` through `busbar_plugin_sdk::json` / `busbar_contract::json`
//!   (DEP-3): no first-party Rust file or manifest under the first-party source trees (crates, dist,
//!   the repo's utility crates, testing) or root/fuzz manifests names `sonic_rs`, `sonic_number`,
//!   `sonic_simd`, or `faststr`, tests included, with zero allowlist (`no_sonic_rs.rs`).
//! - `one-codec`: the ABI is defined once, in the sdk; core restates none of its numbers or record layouts
//!   and builds no call head by hand (owner ruling "one alphabet, one codec", `one_codec.rs`).
//! - `raw-global-alloc`: production engine binaries install raw `tikv_jemallocator::Jemalloc` on
//!   non-MSVC and raw `std::alloc::System` on MSVC; wrapping global allocators (`Zeroizing<...>`)
//!   and `impl GlobalAlloc` are banned in production engine crates (`raw_alloc.rs`).
//! - `crypto-graph`: AWS-LC is the one crypto provider, reached only through the facade (229). In
//!   the root workspace's feature-resolved graph (`cargo tree`: every feature, target and edge
//!   kind), `ring`, `sha2`, `hmac`, `md-5`, `aes`, `cipher`, `ed25519-dalek`, `curve25519-dalek`,
//!   `rsa`, `p256`, `aes-gcm`, `chacha20poly1305`, `hkdf` and `openssl` are built only beneath
//!   `busbar-crypto*`, and `aws-lc-rs` outside `busbar-crypto*` may appear only under the explicit
//!   non-first-party TLS wrappers (`rustls`, `rustls-webpki`, `quinn-proto`). Dev edges count:
//!   tests use the facade too. Inside `busbar-crypto*`, `ring` is forbidden altogether (AWS-LC is
//!   the sole provider), `curve25519-dalek` is built only beneath `busbar-crypto-backend` (a FIPS
//!   build swaps the backend and keeps the facade, QE-BOOT-KEYCHECK), and the seam itself links no
//!   third-party random source (`rand`, `rand_core`, `rand_chacha`, `chacha20`, `getrandom`): its
//!   randomness is the backend's DRBG (#288). The engine's own workspace alone (R5: green solo);
//!   `crypto-graph --bundle` also checks dist/default's graph (outside-seam crypto, `aws-lc-rs`
//!   wrappers, inside-seam `ring`, and inside-seam RNG) over the assembled manifest and lock.
//! - `bundle-deny [checks...]`: runs `cargo deny` against `dist/default/Cargo.toml` with the root
//!   `deny.toml` (`bans licenses sources` by default).
//! - `runtime-graph`: the shipped graphs (busbar, the pack CLI, the plugin sdk, and `dist/default`
//!   `busbar-default`; normal and build edges) build no jsonschema, jsonschema-regex, fancy-regex
//!   or bit-set: test code only (DEPENDENCY HEALTH, `runtime_graph.rs`).
//! - `migrate-flag-text`, `migrate-retired-words`, `migrate-anchors`: the migrate-on-boot checks
//!   (`migrate.rs`).
//! - `migrate-overlay-separation`, `migrate-overlay-keys`, `migrate-overlay-docs`: the 1.5.5
//!   overlay's separation, key and upgrade-page checks (`migrate_overlay.rs`).
//! - `core-lines`, `core-bytes <binary> --target T --profile P`: DOWN-ONLY size ratchets against
//!   `ci/size/core-lines.tsv` and `ci/size/core-bytes.tsv` (`core_lines.rs`, `core_bytes.rs`).
//! - `migrate-size`: the migrator's separation and anchor gates, with its sizes printed
//!   (`migrate_size.rs`).
//! - `fleet-manifest`: `fleet/deps.toml`'s `[min3-closure]` and `plugins.yaml`'s 35 ported repos
//!   (IF §15 rules 1a, 1b).
//! - `c-transport`, `export-stream`, `no-licence`, `core-scan`: source checks over core (C-TRANSPORT
//!   test 11, C-EXPORT-STREAM, C-NO-LICENCE (a), the §15.8 core scan). `loc-report` prints per-file
//!   production and test lines (a report, no gate).
//! - `core-boundary`, `plugin-boundary <repo-dir>`: the core/plugin boundary rules S1-S10 (`boundary.rs`).
//! - `no-known-red`: no known-red, baseline or allow-failure list of failing tests (TST-8, busbar#280;
//!   `known_red.rs`).
//! - `abi-frozen <from> <to>`: after the freeze, no commit of the pushed range changes `crates/busbar-plugin-sdk/abi.frozen` (the
//!   frozen plugin interface) or any other guarded path (the pin, the freeze and pin tests, fp.rs, kind.rs,
//!   versions.rs, the C header asserts, this rule and its tests (a test there holds this file's abi-frozen
//!   arm), `pins/`) without an `Owner-Ruling: <inbox id>` trailer (INTERFACE-MOVE freeze; `abi_frozen.rs` `GUARDED`). Run on
//!   the dev pipeline over the pushed range and on the green-tag move over the range the tag moves across.
//! - `no-uncompiled-tests`: every `.rs` file under `dist/default/tests` and `crates/*/tests` is compiled by a Cargo target (`uncompiled_tests.rs`).
//! - `no-stubs`: no `todo!(` or `unimplemented!(` in crates/ or the repo's utility crates, no `#[ignore` in crates/ beyond the named
//!   cost-measurement tests (RULES A.5/A.6, busbar#284; `no_stubs.rs`).
//! - `rule-13`: a dlopened library leaves the loader only by IF §11.1's two exits (IF §15 rule 13, I13).
//! - `openapi-additive`, `openapi-breaking --since-tag`: the served OpenAPI only grows (`openapi.rs`).
//! - `size --baseline <tsv>`, `fork-pins`, `fleet-compile`: the nightly ratchets (`ratchets.rs`).
//! - `test-libs`, `with-test-libs <command>...`: the plugin images the tests load by variable, built once
//!   into `target/test-libs`, and a command run with their variables (`test_libs.rs`).
//! - `verdict <junit-dir> <job>...`: the ONE verdict of a CI pipeline: every partition reported, and the
//!   known-failures ratchet over their JUnit reports (`verdict.rs`).
//! - With arguments, the first one naming the check: `template-drift`, `patch-drift`, `no-host-link`,
//!   `plugin-rules` and `c-alias`, run from a plugin repo's CI against the repo or its files.
//!
//! Usage: `busbar-ci-checks [check...]`; with no argument every check runs. Each finding prints as
//! one line; any finding or error fails the run.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode};

use proc_macro2::{Spacing, TokenStream, TokenTree};
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{
    Attribute, Expr, ExprLit, ImplItem, Item, ItemMod, Lit, Meta, Token, TraitItem, UseTree,
};

mod abi_frozen;
mod core_bytes;
mod core_lines;
mod corev3_arch;
mod migrate;
mod migrate_overlay;
mod migrate_size;
mod no_sonic_rs;
mod no_stubs;
mod one_codec;
mod openapi;
mod ratchets;
mod raw_alloc;
mod record_op_source;
mod release_opt_level;
mod spdx;
mod test_libs;
mod uncompiled_tests;
mod verdict;

/// Checks over core's own tree: with no argument every one runs.
const CHECKS: [&str; 27] = [
    "no-getrandom",
    "sdk-self-contained",
    "no-known-red",
    "no-stubs",
    "spdx-headers",
    "no-sonic-rs",
    "crypto-graph",
    "runtime-graph",
    "fleet-manifest",
    "c-transport",
    "export-stream",
    "no-licence",
    "core-scan",
    "rule-13",
    "migrate-flag-text",
    "migrate-retired-words",
    "migrate-anchors",
    "migrate-overlay-separation",
    "migrate-overlay-keys",
    "migrate-overlay-docs",
    "migrate-size",
    "record-op-source",
    "no-uncompiled-tests",
    "one-codec",
    "raw-global-alloc",
    "release-opt-level",
    "dist-pins",
];
/// Checks that take arguments (a plugin repo, files). Named first, the rest of the command line is theirs.
const ARG_CHECKS: [&str; 21] = [
    "openapi-additive",
    "crypto-graph",
    "bundle-deny",
    "openapi-breaking",
    "size",
    "fork-pins",
    "fleet-compile",
    "verdict",
    "core-lines",
    "core-bytes",
    "template-drift",
    "patch-drift",
    "no-host-link",
    "plugin-rules",
    "c-alias",
    "core-scan",
    "loc-report",
    "core-boundary",
    "plugin-boundary",
    "abi-frozen",
    "test-libs",
];

/// A check's findings, or the error that stopped it.
pub(crate) type Outcome = Result<Vec<String>, String>;

mod boundary;
mod core_scan;
mod core_src;
mod fleet;
mod host_link;
mod known_red;
mod plugin_rules;
mod protocol_opaque;
mod rule13;
mod runtime_graph;
mod sdk_crate;
mod supply;
/// The crypto seam: `busbar-crypto` and `busbar-crypto-backend` (crate directories and packages).
const SEAM: &str = "busbar-crypto";
/// The backend inside the seam: a private build swaps it by `[patch]`.
const BACKEND: &str = "busbar-crypto-backend";
/// Crypto crates reachable only through the seam. `sha2`, `hmac` and `md-5` are what
/// a SCRAM client builds itself (#289; a database store authenticates through the host).
const SEAM_ONLY: [&str; 14] = [
    "ring",
    "sha2",
    "hmac",
    "md-5",
    "aes",
    "cipher",
    "ed25519-dalek",
    "curve25519-dalek",
    "rsa",
    "p256",
    "aes-gcm",
    "chacha20poly1305",
    "hkdf",
    "openssl",
];
/// Non-first-party TLS wrappers allowed to depend on `aws-lc-rs` outside `busbar-crypto*`.
/// Every first-party crate and every other third-party crate reaches AWS-LC through the seam alone.
const AWS_LC_TLS_WRAPPERS: [&str; 3] = ["rustls", "rustls-webpki", "quinn-proto"];
/// Crypto providers forbidden even inside `busbar-crypto*`: AWS-LC is the sole provider.
const SEAM_FORBIDDEN_CRYPTO: [&str; 1] = ["ring"];
/// Crates only core's software backend may build: never the facade, which a FIPS build keeps
/// (QE-BOOT-KEYCHECK: curve25519-dalek decompresses pinned Ed25519 keys in the backend alone).
const BACKEND_ONLY: [&str; 1] = ["curve25519-dalek"];
/// Third-party random sources. Every random byte the seam hands out (nonces, secrets, handshake
/// randoms) is the backend's DRBG, so the facade and the backend build none of these at run time:
/// core #288, where dimpl drew DTLS record nonces, its cookie secret and the handshake Random from
/// rand's ThreadRng. Build-time edges do not count (cc's jobserver reads getrandom while compiling
/// AWS-LC; nothing of it links).
const THIRD_PARTY_RNG: [&str; 5] = ["rand", "rand_core", "rand_chacha", "chacha20", "getrandom"];

fn main() -> ExitCode {
    let root = repo_root();
    let args: Vec<String> = std::env::args().skip(1).collect();
    // corev3-filter prints only the filterset: core-default-corev3 reads it with $(...).
    if args.first().map(String::as_str) == Some("corev3-filter") {
        // The binary may run in another checkout than it was built in (core-default-corev3 takes it from
        // macos-test-libs): read the scoreboard of the tree it runs in.
        let here = std::env::current_dir()
            .ok()
            .filter(|dir| dir.join("ci/rc3/scoreboard.tsv").is_file())
            .unwrap_or_else(|| root.clone());
        return match corev3_arch::corev3_filter(&here) {
            Ok(filter) => {
                println!("{filter}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("corev3-filter: {error}");
                ExitCode::FAILURE
            }
        };
    }
    if let Some(("with-test-libs", rest)) = args
        .split_first()
        .map(|(first, rest)| (first.as_str(), rest))
    {
        return match test_libs::with_test_libs(rest) {
            Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
            Err(error) => {
                eprintln!("with-test-libs: {error}");
                ExitCode::FAILURE
            }
        };
    }
    // A check that takes arguments is named first and owns the rest of the command line.
    let (names, rest): (Vec<&str>, &[String]) = match args.split_first() {
        None => (CHECKS.to_vec(), &[]),
        Some((first, rest)) if ARG_CHECKS.contains(&first.as_str()) => (vec![first.as_str()], rest),
        Some(_) => (args.iter().map(String::as_str).collect(), &[]),
    };
    if let ([name @ ("core-lines" | "loc-report" | "test-libs")], [_, ..]) =
        (names.as_slice(), rest)
    {
        eprintln!("{name} takes no arguments, got {rest:?}");
        return ExitCode::FAILURE;
    }
    let mut failed = false;
    for name in names {
        let outcome = match name {
            "no-getrandom" => no_getrandom(&root),
            "no-known-red" => known_red::no_known_red(&root),
            "no-stubs" => no_stubs::no_stubs(&root),
            "spdx-headers" => spdx::spdx_headers(&root),
            "no-sonic-rs" => no_sonic_rs::no_sonic_rs(&root),
            "crypto-graph" => crypto_graph_cli(&root, rest),
            "bundle-deny" => bundle_deny_cli(&root, rest),
            "runtime-graph" => runtime_graph::runtime_graph(&root),
            "migrate-flag-text" => migrate::flag_text(&root),
            "migrate-retired-words" => migrate::retired_words(&root),
            "migrate-anchors" => migrate::anchors(&root),
            "migrate-overlay-separation" => migrate_overlay::separation(&root),
            "migrate-overlay-keys" => migrate_overlay::hook_keys(&root),
            "migrate-overlay-docs" => migrate_overlay::docs(&root),
            "migrate-size" => migrate_size::run(&root),
            "core-lines" => core_lines::core_lines(&root),
            "core-bytes" => core_bytes::core_bytes(&root, rest),
            "record-op-source" => record_op_source::record_op_source(&root),
            "no-uncompiled-tests" => uncompiled_tests::no_uncompiled_tests(&root),
            "one-codec" => one_codec::one_codec(&root),
            "raw-global-alloc" => raw_alloc::raw_global_alloc(&root),
            "release-opt-level" => release_opt_level::release_opt_level(&root),
            "dist-pins" => ratchets::dist_pins(&root),
            "fleet-manifest" => fleet::fleet_manifest(&root),
            "sdk-self-contained" => sdk_crate::sdk_self_contained(&root),
            "c-alias" => fleet::c_alias(&root, rest),
            "c-transport" => core_src::c_transport(&root),
            "export-stream" => core_src::export_stream(&root),
            "no-licence" => core_src::no_licence(&root),
            "core-scan" => core_scan::core_scan(&root, rest),
            "rule-13" => rule13::rule_13(&root),
            "loc-report" => core_src::loc_report(&root),
            "template-drift" => supply::template_drift_cli(rest),
            "patch-drift" => supply::patch_drift_cli(&root, rest),
            "no-host-link" => host_link::no_host_link(rest),
            "plugin-rules" => plugin_rules::plugin_rules(rest),
            "core-boundary" => boundary::core_boundary(&root, rest),
            "protocol-opaque" => protocol_opaque::protocol_opaque(&root),
            "plugin-boundary" => boundary::plugin_boundary(&root, rest),
            "openapi-additive" => openapi::additive(&root, rest),
            "openapi-breaking" => openapi::breaking(&root, rest),
            "size" => ratchets::size(&root, rest),
            "fork-pins" => ratchets::fork_pins(&root, rest),
            "fleet-compile" => ratchets::fleet_compile(&root, rest),
            "verdict" => verdict::verdict(rest),
            "test-libs" => test_libs::test_libs(&root),
            "abi-frozen" => abi_frozen::abi_frozen(&root, rest),
            "corev3-arch" => corev3_arch::corev3_arch(&root),
            other => Err(format!(
                "unknown check `{other}` (checks: {}; with arguments: {})",
                CHECKS.join(", "),
                ARG_CHECKS.join(", ")
            )),
        };
        match outcome {
            Ok(findings) if findings.is_empty() => println!("{name}: clean"),
            Ok(findings) => {
                failed = true;
                for finding in &findings {
                    println!("{finding}");
                }
                println!("{name}: {} finding(s)", findings.len());
            }
            Err(error) => {
                failed = true;
                eprintln!("{name}: {error}");
            }
        }
    }
    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

/// The repository root: two directories above this crate's manifest, or `BUSBAR_CI_CHECKS_ROOT` when set (the
/// fixture trees of tests/rc3_arch.rs).
fn repo_root() -> PathBuf {
    if let Some(root) = std::env::var_os("BUSBAR_CI_CHECKS_ROOT") {
        return PathBuf::from(root);
    }
    normalize(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
}

// ---- no-getrandom -------------------------------------------------------------------------------

fn no_getrandom(root: &Path) -> Result<Vec<String>, String> {
    // A manifest's text, empty when the directory has none.
    let read = |path: &Path| match std::fs::read_to_string(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        read => read.map_err(|error| format!("{}: {error}", rel(root, path))),
    };
    let shared = read(&root.join("Cargo.toml"))?;
    let mut findings = Vec::new();
    let mut files = Vec::new();
    for dir in sorted_entries(&root.join("crates"))? {
        let seam = dir
            .file_name()
            .is_some_and(|name| name.to_string_lossy().starts_with(SEAM));
        if !seam && dir.is_dir() {
            rust_files(&dir, &mut files)?;
            let manifest = dir.join("Cargo.toml");
            let path = rel(root, &manifest);
            let rows = getrandom_rows(&read(&manifest)?, &shared)
                .map_err(|error| format!("{path}: {error}"))?;
            findings.extend(rows.into_iter().map(|row| {
                format!(
                    "{path}: dependency `{row}` is the getrandom crate outside busbar-crypto*; \
                     randomness is busbar_contract::crypto::{{fill, u64, random}}"
                )
            }));
        }
    }
    let mut hits = Vec::new();
    let mut test_modules = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(&file)
            .map_err(|error| format!("{}: {error}", rel(root, &file)))?;
        let scan = scan_source(&file, &text);
        test_modules.extend(scan.test_modules);
        for (line, note) in scan.hits {
            hits.push((file.clone(), line, note));
        }
    }
    findings.extend(
        hits.into_iter()
            .filter(|(file, _, _)| !test_modules.iter().any(|module| module.covers(file)))
            .map(|(file, line, note)| {
                format!(
                    "{}:{line}: names the getrandom crate outside busbar-crypto*; randomness is \
                     busbar_contract::crypto::{{fill, u64, random}}{note}",
                    rel(root, &file)
                )
            }),
    );
    Ok(findings)
}

/// The dependency keys of a manifest that are the `getrandom` crate, renamed (`package = "getrandom"`)
/// or inherited from the root manifest `shared` included. Dev-dependencies are test code.
fn getrandom_rows(manifest: &str, shared: &str) -> Result<Vec<String>, toml_edit::TomlError> {
    use toml_edit::{ImDocument, Item};
    let doc = ImDocument::parse(manifest)?;
    let shared = ImDocument::parse(shared)?;
    let shared = shared
        .get("workspace")
        .and_then(|workspace| workspace.get("dependencies"));
    let mut groups = vec![doc.as_item()];
    if let Some(targets) = doc.get("target").and_then(Item::as_table_like) {
        groups.extend(targets.iter().map(|(_, target)| target));
    }
    let mut rows = Vec::new();
    for group in groups {
        for kind in ["dependencies", "build-dependencies", "build_dependencies"] {
            let Some(table) = group.get(kind).and_then(Item::as_table_like) else {
                continue;
            };
            for (name, spec) in table.iter() {
                let inherited = spec
                    .get("workspace")
                    .and_then(|_| shared.and_then(|rows| rows.get(name)));
                let package = inherited.unwrap_or(spec).get("package");
                if package.and_then(Item::as_str).unwrap_or(name) == "getrandom" {
                    rows.push(name.to_owned());
                }
            }
        }
    }
    Ok(rows)
}

/// Every `.rs` file under `dir`, in path order, skipping `tests/` trees and build output.
fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    for path in sorted_entries(dir)? {
        if path.is_dir() {
            // Cargo's own output, not a source module that happens to be named `target`.
            let skipped = path.file_name().is_some_and(|name| name == "tests")
                || no_sonic_rs::is_cargo_target_dir(dir, dir, &path)?;
            if !skipped {
                rust_files(&path, out)?;
            }
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

fn sorted_entries(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let entries = std::fs::read_dir(dir).map_err(|error| format!("{}: {error}", dir.display()))?;
    let mut paths = Vec::new();
    for entry in entries {
        paths.push(
            entry
                .map_err(|error| format!("{}: {error}", dir.display()))?
                .path(),
        );
    }
    paths.sort();
    Ok(paths)
}

/// One file's production `getrandom` sites and the module files it declares under test cfg.
struct Scan {
    /// Where a `mod name;` declared at the current point resolves `name`.
    dir: PathBuf,
    /// The declaring file's directory: a `#[path]` outside any inline module resolves against it.
    file_dir: PathBuf,
    /// Inline `mod name { .. }` blocks entered (a `#[path]` inside one resolves against `dir`).
    inline: usize,
    /// Test-only scopes entered; sites found inside one are test code.
    test_depth: usize,
    /// (line, note) of each production site.
    hits: Vec<(usize, String)>,
    test_modules: Vec<TestModule>,
}

/// A module file declared under test cfg, and the directory its own submodules live in.
struct TestModule {
    file: PathBuf,
    tree: PathBuf,
}

impl TestModule {
    fn covers(&self, file: &Path) -> bool {
        file == self.file || file.starts_with(&self.tree)
    }
}

fn scan_source(file: &Path, text: &str) -> Scan {
    let mut scan = Scan {
        dir: module_dir(file),
        file_dir: file.parent().map(Path::to_path_buf).unwrap_or_default(),
        inline: 0,
        test_depth: 0,
        hits: Vec::new(),
        test_modules: Vec::new(),
    };
    match syn::parse_file(text) {
        Ok(ast) => {
            // `#![cfg(test)]`: the whole file is test code.
            scan.test_depth = usize::from(is_test(&ast.attrs));
            scan.visit_file(&ast);
        }
        Err(error) => {
            let note = format!(" (scanned by line: syn could not parse the file: {error})");
            for (index, line) in text.lines().enumerate() {
                let code = line.trim_start();
                if !code.starts_with("//") && code.contains("getrandom::") {
                    scan.hits.push((index + 1, note.clone()));
                }
            }
        }
    }
    scan
}

/// The directory a file's `mod name;` declarations resolve against: a crate root or `mod.rs`
/// resolves beside itself, any other module file in the directory named after it.
fn module_dir(file: &Path) -> PathBuf {
    let parent = file.parent().unwrap_or(Path::new(""));
    match file.file_name().and_then(|name| name.to_str()) {
        Some("lib.rs" | "main.rs" | "mod.rs" | "build.rs") => parent.to_path_buf(),
        _ => file
            .file_stem()
            .map_or_else(|| parent.to_path_buf(), |stem| parent.join(stem)),
    }
}

impl Scan {
    fn hit(&mut self, line: usize) {
        if self.test_depth == 0 {
            self.hits.push((line, String::new()));
        }
    }

    fn guarded(&mut self, attrs: &[Attribute], walk: impl FnOnce(&mut Self)) {
        let test = usize::from(is_test(attrs));
        self.test_depth += test;
        walk(self);
        self.test_depth -= test;
    }

    fn use_root(&mut self, tree: &UseTree) {
        match tree {
            UseTree::Path(path) if path.ident == "getrandom" => {
                self.hit(path.ident.span().start().line);
            }
            UseTree::Name(name) if name.ident == "getrandom" => {
                self.hit(name.ident.span().start().line);
            }
            UseTree::Rename(rename) if rename.ident == "getrandom" => {
                self.hit(rename.ident.span().start().line);
            }
            UseTree::Group(group) => {
                for item in &group.items {
                    self.use_root(item);
                }
            }
            _ => {}
        }
    }

    /// `getrandom::` inside a macro's tokens (macro bodies are not parsed into paths). A later segment of
    /// a path (`my::getrandom::`, `<T>::getrandom::`) is another crate's; `::getrandom::` is not.
    fn tokens(&mut self, stream: TokenStream) {
        let level: Vec<TokenTree> = stream.into_iter().collect();
        for (at, token) in level.iter().enumerate() {
            let before = |back: usize| at.checked_sub(back).and_then(|at| level.get(at));
            let punct = |back: usize| match before(back) {
                Some(TokenTree::Punct(punct)) => Some(punct.as_char()),
                _ => None,
            };
            match token {
                TokenTree::Group(group) => self.tokens(group.stream()),
                TokenTree::Ident(ident) if ident == "getrandom" => {
                    let path_follows = matches!(
                        level.get(at + 1),
                        Some(TokenTree::Punct(punct))
                            if punct.as_char() == ':' && punct.spacing() == Spacing::Joint
                    );
                    // The `>` of `=>` and `->` closes no type.
                    let qualified = matches!(before(3), Some(TokenTree::Ident(_)))
                        || (punct(3) == Some('>') && !matches!(punct(4), Some('=' | '-')));
                    let segment = punct(1) == Some(':') && punct(2) == Some(':') && qualified;
                    if path_follows && !segment {
                        self.hit(ident.span().start().line);
                    }
                }
                _ => {}
            }
        }
    }
}

impl<'ast> Visit<'ast> for Scan {
    fn visit_item(&mut self, item: &'ast Item) {
        self.guarded(item_attrs(item), |scan| visit::visit_item(scan, item));
    }

    fn visit_impl_item(&mut self, item: &'ast ImplItem) {
        self.guarded(impl_item_attrs(item), |scan| {
            visit::visit_impl_item(scan, item);
        });
    }

    fn visit_trait_item(&mut self, item: &'ast TraitItem) {
        self.guarded(trait_item_attrs(item), |scan| {
            visit::visit_trait_item(scan, item);
        });
    }

    fn visit_item_mod(&mut self, module: &'ast ItemMod) {
        let name = module.ident.to_string();
        if module.content.is_some() {
            let outer = self.dir.clone();
            self.dir.push(&name);
            self.inline += 1;
            visit::visit_item_mod(self, module);
            self.inline -= 1;
            self.dir = outer;
        } else if self.test_depth > 0 {
            let file = match path_attr(&module.attrs) {
                Some(path) if self.inline > 0 => normalize(&self.dir.join(path)),
                Some(path) => normalize(&self.file_dir.join(path)),
                None => normalize(&self.dir.join(format!("{name}.rs"))),
            };
            // A file a `mod` declaration reaches is never a crate root, whatever its name.
            let tree = if file.ends_with("mod.rs") {
                file.parent().map(Path::to_path_buf).unwrap_or_default()
            } else {
                file.with_extension("")
            };
            self.test_modules.push(TestModule { file, tree });
        }
    }

    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        self.use_root(&item.tree);
        visit::visit_item_use(self, item);
    }

    fn visit_item_extern_crate(&mut self, item: &'ast syn::ItemExternCrate) {
        if item.ident == "getrandom" {
            self.hit(item.ident.span().start().line);
        }
        visit::visit_item_extern_crate(self, item);
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        let crate_path = path.segments.len() > 1;
        if let Some(first) = path
            .segments
            .first()
            .filter(|first| crate_path && first.ident == "getrandom")
        {
            self.hit(first.ident.span().start().line);
        }
        visit::visit_path(self, path);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        self.tokens(mac.tokens.clone());
        visit::visit_macro(self, mac);
    }
}

fn item_attrs(item: &Item) -> &[Attribute] {
    match item {
        Item::Const(item) => &item.attrs,
        Item::Enum(item) => &item.attrs,
        Item::ExternCrate(item) => &item.attrs,
        Item::Fn(item) => &item.attrs,
        Item::ForeignMod(item) => &item.attrs,
        Item::Impl(item) => &item.attrs,
        Item::Macro(item) => &item.attrs,
        Item::Mod(item) => &item.attrs,
        Item::Static(item) => &item.attrs,
        Item::Struct(item) => &item.attrs,
        Item::Trait(item) => &item.attrs,
        Item::TraitAlias(item) => &item.attrs,
        Item::Type(item) => &item.attrs,
        Item::Union(item) => &item.attrs,
        Item::Use(item) => &item.attrs,
        _ => &[],
    }
}

fn impl_item_attrs(item: &ImplItem) -> &[Attribute] {
    match item {
        ImplItem::Const(item) => &item.attrs,
        ImplItem::Fn(item) => &item.attrs,
        ImplItem::Type(item) => &item.attrs,
        ImplItem::Macro(item) => &item.attrs,
        _ => &[],
    }
}

fn trait_item_attrs(item: &TraitItem) -> &[Attribute] {
    match item {
        TraitItem::Const(item) => &item.attrs,
        TraitItem::Fn(item) => &item.attrs,
        TraitItem::Type(item) => &item.attrs,
        TraitItem::Macro(item) => &item.attrs,
        _ => &[],
    }
}

/// Test code: a `#[test]`-style attribute (`#[test]`, `#[tokio::test]`), or a `cfg` that holds
/// only under `test` (`cfg(test)`, `cfg(all(test, ..))`; `cfg(any(test, ..))` is production).
fn is_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        let path = attr.path();
        path.segments
            .last()
            .is_some_and(|last| last.ident == "test")
            || (path.is_ident("cfg")
                && attr.parse_args::<Meta>().is_ok_and(|meta| test_only(&meta)))
    })
}

fn test_only(meta: &Meta) -> bool {
    match meta {
        Meta::Path(path) => path.is_ident("test"),
        Meta::List(list) if list.path.is_ident("all") => list
            .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
            .is_ok_and(|all| all.iter().any(test_only)),
        _ => false,
    }
}

fn path_attr(attrs: &[Attribute]) -> Option<String> {
    attrs
        .iter()
        .find(|attr| attr.path().is_ident("path"))
        .and_then(|attr| match &attr.meta {
            Meta::NameValue(pair) => match &pair.value {
                Expr::Lit(ExprLit {
                    lit: Lit::Str(path),
                    ..
                }) => Some(path.value()),
                _ => None,
            },
            _ => None,
        })
}

/// `a/./b/../c` as `a/c`, without touching the file system.
fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

fn rel(root: &Path, file: &Path) -> String {
    file.strip_prefix(root)
        .unwrap_or(file)
        .display()
        .to_string()
}

// ---- crypto-graph -------------------------------------------------------------------------------

/// The root workspace's feature-resolved graph (every feature, target and edge kind) outside the seam and, when
/// `bundle` is asked, the shipped workspace's (dist/default): cargo's own resolver decides what builds. `Cargo.lock`
/// alone over-reports: it also records an optional dependency that only a weak feature names (rustls-webpki's
/// `alloc = ["ring?/alloc"]` keeps a `ring` entry that no build compiles). Then the facade's own graph without the backend:
/// a private (FIPS) build swaps the backend and keeps the facade, so a backend-only crate reached
/// from the facade would enter that build too.
///
/// The facade's own graph is read once, in the root workspace, where busbar-crypto is a member and
/// `--all-features` turns on every feature it has. In the shipped workspace busbar-crypto is a path
/// dependency, not a member: cargo refuses features for it there, and the features its members
/// unify on it are a subset of the root reading's, so only the graph outside the seam is read.
///
/// The recorded exceptions are the one list in `deny.toml` (see `recorded_exceptions`): a seam-only
/// crate built by a recorded parent is printed as a tracked exception with its issue and does not
/// fail; anything else fails.
///
/// The engine judges its own workspace alone (OWNER RULINGS R5, #25: the engine is green solo; its pipeline neither
/// resolves nor builds dist/default, whose lock is the release candidate's `bundle` job's to assemble). The shipped
/// graph is read only when asked, over that assembled manifest and lock: `crypto-graph --bundle`.
fn crypto_graph(root: &Path, bundle: bool) -> Result<Vec<String>, String> {
    let (findings, tracked) = crypto_graph_report(root, bundle)?;
    for line in tracked {
        println!("tracked exception: {line}");
    }
    Ok(findings)
}

/// `crypto-graph`: the engine's own workspace; `crypto-graph --bundle`: dist/default's graph too (the assembled bundle).
fn crypto_graph_cli(root: &Path, args: &[String]) -> Outcome {
    match args {
        [] => crypto_graph(root, false),
        [flag] if flag == "--bundle" => crypto_graph(root, true),
        _ => Err(format!("usage: crypto-graph [--bundle], not {args:?}")),
    }
}

/// The failing findings and the tracked exceptions of `crypto_graph`.
fn crypto_graph_report(root: &Path, bundle: bool) -> Result<(Vec<String>, Vec<String>), String> {
    let deny = std::fs::read_to_string(root.join("deny.toml")).unwrap_or_default();
    let recorded = recorded_exceptions(&deny);
    let (mut findings, mut tracked) = seam_outside_graph(root, &recorded)?;
    let facade = cargo_tree(root, &["--package", SEAM, "--prune", BACKEND])?;
    findings.extend(backend_only_reached(&facade));
    findings.extend(seam_ring(root)?);
    findings.extend(seam_rng(root)?);
    if bundle {
        let dist = root.join("dist/default");
        let (fail, note) = seam_outside_graph(&dist, &recorded)?;
        findings.extend(fail.into_iter().map(|f| format!("dist/default: {f}")));
        tracked.extend(note.into_iter().map(|n| format!("dist/default: {n}")));
        let dist_all = cargo_tree(&dist, &["--workspace"])?;
        findings.extend(
            seam_ring_in_workspace(&dist_all)
                .into_iter()
                .map(|f| format!("dist/default: {f}")),
        );
        let dist_normal = cargo_tree_edges(&dist, &["--workspace"], "normal")?;
        findings.extend(
            seam_rng_in_workspace(&dist_normal)
                .into_iter()
                .map(|f| format!("dist/default: {f}")),
        );
    }
    Ok((findings, tracked))
}

/// Command arguments for running `cargo deny` against `dist/default` using root `deny.toml`.
fn bundle_deny_args(root: &Path, args: &[String]) -> Vec<std::ffi::OsString> {
    let mut out: Vec<std::ffi::OsString> = vec![
        "deny".into(),
        "--manifest-path".into(),
        root.join("dist/default/Cargo.toml").into_os_string(),
        "--locked".into(),
        "--all-features".into(),
        "--config".into(),
        root.join("deny.toml").into_os_string(),
        "check".into(),
    ];
    if args.is_empty() {
        out.extend(
            ["bans", "licenses", "sources"]
                .into_iter()
                .map(std::ffi::OsString::from),
        );
    } else {
        out.extend(
            args.iter()
                .map(|arg| std::ffi::OsString::from(arg.as_str())),
        );
    }
    out
}

/// Run `cargo deny` against `dist/default/Cargo.toml` using root `deny.toml`.
fn bundle_deny_cli(root: &Path, args: &[String]) -> Outcome {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .current_dir(root)
        .args(bundle_deny_args(root, args))
        .output()
        .map_err(|error| format!("cargo deny: {error}"))?;
    if !output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let mut detail = stdout.trim().to_string();
        if !stderr.trim().is_empty() {
            if !detail.is_empty() {
                detail.push('\n');
            }
            detail.push_str(stderr.trim());
        }
        return Err(format!(
            "cargo deny (dist/default) failed ({}): {detail}",
            output.status
        ));
    }
    Ok(Vec::new())
}

/// A recorded, tracked exception to the seam: the parents `deny.toml` lets build the crate, and
/// the issue that closes the exception.
#[derive(Debug, PartialEq, Eq)]
struct Tracked {
    parents: Vec<String>,
    issue: String,
}

/// The seam's recorded exceptions, read from `deny.toml`'s `[bans] deny` rows: the ONE list (cargo
/// deny enforces the same wrappers). A row counts when it names `wrappers` and a
/// `tracked: <repo>#<n>` marker in its reason; a row without the marker is a ban exception only,
/// never an exception here.
fn recorded_exceptions(deny: &str) -> BTreeMap<String, Tracked> {
    let mut out: BTreeMap<String, Tracked> = BTreeMap::new();
    for line in deny.lines() {
        let line = line.trim_start();
        if line.starts_with('#') {
            continue;
        }
        let mut rest = line;
        while let Some(open) = rest.find('{') {
            let Some(close) = rest[open..].find('}') else {
                break;
            };
            let row = &rest[open + 1..open + close];
            rest = &rest[open + close + 1..];
            let (Some(name), Some(wrappers), Some(reason)) = (
                quoted_after(row, "crate = "),
                row.split_once("wrappers = [")
                    .and_then(|(_, tail)| tail.split_once(']'))
                    .map(|(list, _)| list),
                quoted_after(row, "reason = "),
            ) else {
                continue;
            };
            let Some(issue) = reason
                .split_once("tracked: ")
                .map(|(_, tail)| tail.split(|c: char| c.is_whitespace() || c == ',').next())
                .and_then(|issue| issue.filter(|issue| issue.contains('#')))
            else {
                continue;
            };
            let parents = wrappers
                .split(',')
                .map(|w| w.trim().trim_matches('"').to_string())
                .filter(|w| !w.is_empty());
            out.entry(name.to_string())
                .or_insert_with(|| Tracked {
                    parents: Vec::new(),
                    issue: issue.to_string(),
                })
                .parents
                .extend(parents);
        }
    }
    out
}

/// The text of the quoted string after `key` in an inline-table row.
fn quoted_after<'a>(row: &'a str, key: &str) -> Option<&'a str> {
    let tail = row.split_once(key)?.1.strip_prefix('"')?;
    tail.split_once('"').map(|(text, _)| text)
}

/// Every seam-only crate the workspace reaches outside busbar-crypto (and its backend), plus any
/// `aws-lc-rs` outside the seam not directly beneath [`AWS_LC_TLS_WRAPPERS`]: the failing findings,
/// and the recorded exceptions with their issue.
fn seam_outside_graph(
    root: &Path,
    recorded: &BTreeMap<String, Tracked>,
) -> Result<(Vec<String>, Vec<String>), String> {
    let outside = cargo_tree(
        root,
        &[
            "--workspace",
            "--exclude",
            SEAM,
            "--prune",
            SEAM,
            "--prune",
            BACKEND,
        ],
    )?;
    let (mut findings, tracked) = reached(&outside, &SEAM_ONLY, "outside busbar-crypto*", recorded);
    findings.extend(aws_lc_outside_reached(&outside));
    Ok((findings, tracked))
}

/// Every `aws-lc-rs` reached outside `busbar-crypto*` whose direct parent is not one of the
/// explicit non-first-party TLS wrappers in [`AWS_LC_TLS_WRAPPERS`].
fn aws_lc_outside_reached(tree: &str) -> Vec<String> {
    let mut path: Vec<&str> = Vec::new();
    let mut findings = Vec::new();
    for line in tree.lines() {
        let digits = line.bytes().take_while(u8::is_ascii_digit).count();
        let Ok(depth) = line[..digits].parse::<usize>() else {
            continue;
        };
        let package = &line[digits..];
        let name = package.split(' ').next().unwrap_or_default();
        path.truncate(depth);
        path.push(name);
        if name == "aws-lc-rs" {
            let parent = path.len().checked_sub(2).map(|at| path[at]);
            if parent.is_some_and(|p| AWS_LC_TLS_WRAPPERS.contains(&p)) {
                continue;
            }
            let package = package.strip_suffix(" (*)").unwrap_or(package);
            findings.push(format!(
                "{package} is built outside busbar-crypto* (allowed TLS wrappers: {}): {}",
                AWS_LC_TLS_WRAPPERS.join(", "),
                path.join(" -> ")
            ));
        }
    }
    let mut seen = std::collections::HashSet::new();
    findings.retain(|finding| seen.insert(finding.clone()));
    findings
}

/// Inside-seam check: `busbar-crypto` and `busbar-crypto-backend` must never pull in `ring`.
fn seam_ring(root: &Path) -> Result<Vec<String>, String> {
    let seam = cargo_tree(root, &["--package", SEAM])?;
    Ok(seam_ring_reached(&seam))
}

/// Each forbidden crypto provider (`ring`) in the seam's listing, with the path that reaches it.
fn seam_ring_reached(tree: &str) -> Vec<String> {
    reached(
        tree,
        &SEAM_FORBIDDEN_CRYPTO,
        "beneath busbar-crypto*, where AWS-LC is the sole crypto provider",
        &BTreeMap::new(),
    )
    .0
}

/// Each forbidden crypto provider (`ring`) reachable beneath `busbar-crypto*` in a full-workspace
/// `cargo tree --prefix depth` listing (resolving `(*)` elided subtrees across the graph).
fn seam_ring_in_workspace(tree: &str) -> Vec<String> {
    seam_subgraph_reached(
        tree,
        &SEAM_FORBIDDEN_CRYPTO,
        "beneath busbar-crypto*, where AWS-LC is the sole crypto provider",
    )
}

/// Each third-party random source the facade and its backend link (every feature and target, run-time
/// edges), with the path that reaches it.
fn seam_rng(root: &Path) -> Result<Vec<String>, String> {
    let seam = cargo_tree_edges(root, &["--package", SEAM], "normal")?;
    Ok(seam_rng_reached(&seam))
}

/// Each third-party random source in the seam's listing, with the path that reaches it.
fn seam_rng_reached(tree: &str) -> Vec<String> {
    reached(
        tree,
        &THIRD_PARTY_RNG,
        "beneath busbar-crypto*, a random source outside the backend's DRBG",
        &BTreeMap::new(),
    )
    .0
}

/// Each third-party random source reachable beneath `busbar-crypto*` in a full-workspace
/// `cargo tree --prefix depth` listing (used for `dist/default`, where `busbar-crypto` is a path
/// dependency rather than a workspace member and `(*)` may elide subtrees expanded elsewhere).
fn seam_rng_in_workspace(tree: &str) -> Vec<String> {
    seam_subgraph_reached(
        tree,
        &THIRD_PARTY_RNG,
        "beneath busbar-crypto*, a random source outside the backend's DRBG",
    )
}

/// Reconstructs the directed dependency graph from a `cargo tree --prefix depth` listing and finds
/// every crate in `crates` reachable beneath `busbar-crypto` or `busbar-crypto-backend`.
fn seam_subgraph_reached(tree: &str, crates: &[&str], detail: &str) -> Vec<String> {
    let mut children: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut seam_nodes: Vec<&str> = Vec::new();
    let mut backend_nodes: Vec<&str> = Vec::new();
    let mut stack: Vec<&str> = Vec::new();
    for line in tree.lines() {
        let digits = line.bytes().take_while(u8::is_ascii_digit).count();
        let Ok(depth) = line[..digits].parse::<usize>() else {
            continue;
        };
        let package = line[digits..].trim_end();
        let package = package.strip_suffix(" (*)").unwrap_or(package);
        let name = package.split(' ').next().unwrap_or_default();
        stack.truncate(depth);
        if let Some(&parent) = stack.last() {
            let kids = children.entry(parent).or_default();
            if !kids.contains(&package) {
                kids.push(package);
            }
        }
        if name == SEAM && !seam_nodes.contains(&package) {
            seam_nodes.push(package);
        } else if name == BACKEND && !backend_nodes.contains(&package) {
            backend_nodes.push(package);
        }
        stack.push(package);
    }

    let mut findings = Vec::new();
    let mut seen_findings = std::collections::HashSet::new();
    let mut expanded = std::collections::HashSet::new();
    let mut queue = std::collections::VecDeque::new();

    for seeds in [seam_nodes.as_slice(), backend_nodes.as_slice()] {
        for &seed in seeds {
            if expanded.insert(seed) {
                queue.push_back(vec![seed]);
            }
        }
        while let Some(path) = queue.pop_front() {
            let Some(&node) = path.last() else {
                continue;
            };
            let Some(kids) = children.get(node) else {
                continue;
            };
            for &kid in kids {
                let kid_name = kid.split(' ').next().unwrap_or_default();
                let mut next_path = path.clone();
                next_path.push(kid);
                if crates.contains(&kid_name) {
                    let names: Vec<&str> = next_path
                        .iter()
                        .map(|p| p.split(' ').next().unwrap_or_default())
                        .collect();
                    let line = format!("{kid} is built {detail}: {}", names.join(" -> "));
                    if seen_findings.insert(line.clone()) {
                        findings.push(line);
                    }
                }
                if expanded.insert(kid) {
                    queue.push_back(next_path);
                }
            }
        }
    }
    findings
}

/// `cargo tree` over every feature, target and edge kind, as `--prefix depth` lines of `{p}`.
fn cargo_tree(root: &Path, select: &[&str]) -> Result<String, String> {
    cargo_tree_edges(root, select, "normal,build,dev")
}

/// `cargo tree` over every feature and target and the given edge kinds, as `--prefix depth` lines of `{p}`.
fn cargo_tree_edges(root: &Path, select: &[&str], edges: &str) -> Result<String, String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .current_dir(root)
        .args(["tree", "--locked"])
        .args(select)
        .args([
            "--all-features",
            "--target",
            "all",
            "--edges",
            edges,
            "--prefix",
            "depth",
            "--format",
            "{p}",
        ])
        .output()
        .map_err(|error| format!("cargo tree: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo tree: {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Each backend-only crate in the facade's listing (backend pruned), with the path that reaches it.
fn backend_only_reached(tree: &str) -> Vec<String> {
    reached(
        tree,
        &BACKEND_ONLY,
        "by busbar-crypto outside busbar-crypto-backend, so a swapped-in (FIPS) backend would link it",
        &BTreeMap::new(),
    )
    .0
}

/// Each listed crate with the path that reaches it: `(failures, tracked exceptions)`. A crate whose
/// direct parent is a recorded wrapper of it is a tracked exception, named with its issue.
fn reached(
    tree: &str,
    crates: &[&str],
    outside: &str,
    recorded: &BTreeMap<String, Tracked>,
) -> (Vec<String>, Vec<String>) {
    let mut path: Vec<&str> = Vec::new();
    let mut findings = Vec::new();
    let mut tracked = Vec::new();
    for line in tree.lines() {
        let digits = line.bytes().take_while(u8::is_ascii_digit).count();
        let Ok(depth) = line[..digits].parse::<usize>() else {
            continue;
        };
        let package = &line[digits..];
        let name = package.split(' ').next().unwrap_or_default();
        path.truncate(depth);
        path.push(name);
        // Cargo elides the children of a repeated subtree, but still reports the current edge.
        if crates.contains(&name) {
            let package = package.strip_suffix(" (*)").unwrap_or(package);
            let line = format!("{package} is built {outside}: {}", path.join(" -> "));
            let parent = path.len().checked_sub(2).map(|at| path[at]);
            match recorded.get(name) {
                Some(row) if parent.is_some_and(|p| row.parents.iter().any(|w| w == p)) => {
                    tracked.push(format!("{line} (tracked: {})", row.issue));
                }
                _ => findings.push(line),
            }
        }
    }
    let mut seen = std::collections::HashSet::new();
    findings.retain(|finding| seen.insert(finding.clone()));
    seen.clear();
    tracked.retain(|finding| seen.insert(finding.clone()));
    (findings, tracked)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "corpus_tests.rs"]
mod corpus_tests;

#[cfg(test)]
#[path = "migrate_size_tests.rs"]
mod migrate_size_tests;

#[cfg(test)]
mod checks_tests;

#[cfg(test)]
mod conformance_pristine_tests;

#[cfg(test)]
mod spdx_tests;

#[cfg(test)]
mod known_red_tests;

#[cfg(test)]
mod no_stubs_tests;

#[cfg(test)]
mod record_op_source_tests;

#[cfg(test)]
mod release_targets_tests;

#[cfg(test)]
mod core_scan_tests;

#[cfg(test)]
mod uncompiled_tests_tests;

#[cfg(test)]
mod perf_cap_tests_tests;

#[cfg(test)]
mod lint_weights_tests;

#[cfg(test)]
mod core_lines_tests;

#[cfg(test)]
mod core_bytes_tests;

#[cfg(test)]
mod abi_frozen_tests;
#[cfg(test)]
mod inline_tests_tests;
#[cfg(test)]
mod verdict_tests;
