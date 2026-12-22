// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The per-plugin-repo rules of IF §15, run from a plugin repo's CI as `busbar-ci-checks plugin-rules
//! <repo-dir>` (the job line is in busbar-release's plugin template):
//!
//! - rule 1a (SDK-CRATE-DESIGN §3, §6): the only busbar normal/build dependency is `busbar-plugin-sdk`, taken from
//!   the engine on the forge ([`ENGINE_GIT`]) by its tag `sdk-v<version>` with `version = "=<version>"` (cargo
//!   then checks the tag's manifest), plus a kind-free helper whose only busbar dependency is the sdk with
//!   default features; no other engine crate (`busbar-ffi` reaches a plugin only beneath the sdk, never as its own
//!   edge; `busbar-contract`, `plugin-loader`, `busbar-kernel*`, `busbar-core-*` never), no other plugin crate, and never
//!   the mirror, a rev, a branch, a path or a registry for the sdk;
//! - rule 1b: no direct busbar dev-dependency at all (the repo's own crates aside): conformance is the engine's
//!   CI job (`busbar-plugin-conformance`), a plugin keeps plain unit tests (SDK-CRATE-DESIGN §5);
//! - rule 3: none of the sdk's core or test features on `busbar-plugin-sdk` ([`CORE_ONLY_FEATURES`]: `host`, core's
//!   calling side; `conformance` and `test-support`, the conformance runner's and the engine's tests): no test kit;
//! - rule 8: no `vendor`/`third_party` directory, no `path =` outside the repo, every `[patch]` entry has
//!   an `upstream PR:` comment, no `legacy`/`historical`/`source_interpretation`/`migration` module;
//! - rule 9: `std::fs`, `File`, `OpenOptions`, `tokio::fs` only in a repo whose manifest declares the
//!   filesystem need (S10, CC-64: by capability, never by repo name);
//! - C-TRANSPORT test 11's fleet lint: no `is_loopback`, `reaches_loopback_only` or loopback `http://`.
//!
//! Source scans read every shipped file (a package's `src` and the crate roots its manifest states; Cargo's
//! `tests/`, `benches/`, `examples/` and `build.rs`, and harness directories, aside) and production items only
//! (a `#[cfg(test)]` module, inline or its own file, and a `#[test]` fn are skipped).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use busbar_contract::json;
use proc_macro2::{TokenStream, TokenTree};
use quote::ToTokens;
use syn::visit::{self, Visit};
use syn::{Item, UseTree};

use super::boundary::crate_roots;
use super::{host_link, is_test, item_attrs, rel, supply, Outcome};

pub(crate) const KINDS: [&str; 7] = [
    "auth",
    "export",
    "hook",
    "plane",
    "secret",
    "store",
    "transport",
];
const BANNED_MODULE_WORDS: [&str; 4] =
    ["legacy", "historical", "source_interpretation", "migration"];
const VENDOR_DIRS: [&str; 3] = ["vendor", "third_party", "third-party"];
/// The one busbar crate a plugin names (SDK-CRATE-DESIGN §2).
pub(crate) const SDK: &str = "busbar-plugin-sdk";
/// The engine on the forge, the one spelling plugins, their locks and deny.toml name (the mirror is never a source).
pub(crate) const ENGINE_GIT: &str = "https://github.com/GetBusbar/busbar.git";
/// The sdk's tag prefix: `sdk-v<its manifest version>`.
pub(crate) const SDK_TAG_PREFIX: &str = "sdk-v";
/// The sdk features a plugin never enables (rule 3): core's side and the test-only ones.
pub(crate) const CORE_ONLY_FEATURES: [&str; 3] = ["host", "conformance", "test-support"];

/// `busbar-{auth,export,hook,plane,secret,store,transport}-*`.
pub(crate) fn is_plugin_crate(name: &str) -> bool {
    KINDS.iter().any(|kind| {
        name.strip_prefix("busbar-")
            .is_some_and(|rest| rest.starts_with(&format!("{kind}-")))
    })
}

/// A version an `sdk-v` tag may carry: a semver core with an optional pre-release (`1.6.0`, `1.6.0-rc.2`).
pub(crate) fn sdk_version(version: &str) -> bool {
    let (core, pre) = version.split_once('-').unwrap_or((version, ""));
    let numbers: Vec<&str> = core.split('.').collect();
    numbers.len() == 3
        && numbers.iter().all(|n| {
            !n.is_empty()
                && n.bytes().all(|b| b.is_ascii_digit())
                && (n.len() == 1 || !n.starts_with('0'))
        })
        && ((pre.is_empty() && !version.contains('-'))
            || pre.split('.').all(|p| {
                !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }))
}

/// Rule 1a's source and version of one sdk edge: `git+ENGINE_GIT?tag=sdk-v<v>` and `=<v>`.
fn sdk_edge_findings(pname: &str, dep: &json::Value) -> Vec<String> {
    let source = dep["source"].as_str().unwrap_or("");
    let req = dep["req"].as_str().unwrap_or("");
    let prefix = format!("git+{ENGINE_GIT}?tag={SDK_TAG_PREFIX}");
    match source.strip_prefix(&prefix) {
        Some(version) if sdk_version(version) => {
            if req == format!("={version}") {
                Vec::new()
            } else {
                vec![format!(
                    "{pname}: takes {SDK} at tag {SDK_TAG_PREFIX}{version} with version `{req}`; the row says version = \"={version}\", the tag's own (§15 rule 1a)"
                )]
            }
        }
        _ => vec![format!(
            "{pname}: takes {SDK} from `{source}`; its only source is git = \"{ENGINE_GIT}\", tag = \"{SDK_TAG_PREFIX}<version>\" (never the mirror, a rev, a branch, a path or a registry) (§15 rule 1a)"
        )],
    }
}

/// The declared dependencies of the workspace package `name`.
fn deps_of<'a>(packages: &[&'a json::Value], name: &str) -> Vec<&'a json::Value> {
    packages
        .iter()
        .filter(|p| p["name"].as_str() == Some(name))
        .flat_map(|p| p["dependencies"].as_array().into_iter().flatten())
        .collect()
}

/// The core-only sdk features the package's own `[features]` table turns on through its sdk edge `dep`, as
/// (package feature, sdk feature): `<dep>/<feature>` or `<dep>?/<feature>`, `<dep>` being the edge's rename if any.
fn forwarded_core_features<'a>(
    package: &'a json::Value,
    dep: &'a json::Value,
) -> Vec<(&'a str, &'a str)> {
    let local = dep["rename"].as_str().unwrap_or(SDK);
    let mut out = Vec::new();
    for (name, enables) in package["features"].as_object().into_iter().flatten() {
        for enabled in enables.as_array().into_iter().flatten() {
            let Some((target, feature)) = enabled.as_str().and_then(|e| e.split_once('/')) else {
                continue;
            };
            if target.strip_suffix('?').unwrap_or(target) == local
                && CORE_ONLY_FEATURES.contains(&feature)
            {
                out.push((name.as_str(), feature));
            }
        }
    }
    out
}

/// Rules 1a, 1b and 3 over `cargo metadata --no-deps` of a plugin repo.
pub(crate) fn dep_findings(meta: &json::Value) -> Vec<String> {
    let packages: Vec<&json::Value> = meta["packages"].as_array().into_iter().flatten().collect();
    let members: BTreeSet<&str> = packages.iter().filter_map(|p| p["name"].as_str()).collect();
    let mut findings = Vec::new();
    for package in &packages {
        let pname = package["name"].as_str().unwrap_or("?");
        for dep in package["dependencies"].as_array().into_iter().flatten() {
            let dname = dep["name"].as_str().unwrap_or("");
            if !dname.starts_with("busbar-") && dname != "plugin-loader" {
                continue;
            }
            if members.contains(dname) && dname != SDK {
                // The repo's own crate: a kind-free helper takes nothing busbar but the sdk.
                if !is_plugin_crate(dname) && !matches!(dep["kind"].as_str(), Some("dev")) {
                    for inner in deps_of(&packages, dname) {
                        let iname = inner["name"].as_str().unwrap_or("");
                        let normal = !matches!(inner["kind"].as_str(), Some("dev"));
                        if normal && iname.starts_with("busbar-") {
                            if iname != SDK {
                                findings.push(format!(
                                    "{dname}: helper depends on {iname}; a kind-free helper's only busbar dependency is {SDK} (§15 rule 1a)"
                                ));
                            } else if inner["uses_default_features"] == false {
                                findings.push(format!(
                                    "{dname}: helper takes {SDK} without default features (§15 rule 1a)"
                                ));
                            }
                        }
                    }
                }
                continue;
            }
            if matches!(dep["kind"].as_str(), Some("dev")) {
                findings.push(format!(
                    "{pname}: direct dev-dependency on {dname}; a plugin has no busbar dev-dependency (§15 rule 1b)"
                ));
                continue;
            }
            if dname == SDK {
                findings.extend(sdk_edge_findings(pname, dep));
                for feature in dep["features"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|feature| feature.as_str())
                    .filter(|feature| CORE_ONLY_FEATURES.contains(feature))
                {
                    findings.push(format!(
                        "{pname}: enables {SDK}/{feature} on a normal or build edge; a plugin takes no core or test feature (§15 rule 3)"
                    ));
                }
                for (name, feature) in forwarded_core_features(package, dep) {
                    findings.push(format!(
                        "{pname}: its feature `{name}` enables {SDK}/{feature}; a plugin takes no core or test feature (§15 rule 3)"
                    ));
                }
            } else if is_plugin_crate(dname) {
                findings.push(format!(
                    "{pname}: depends on another plugin crate, {dname} (§15 rule 1a)"
                ));
            } else {
                findings.push(format!(
                    "{pname}: depends on {dname}; a plugin's only busbar dependency is {SDK} (§15 rule 1a)"
                ));
            }
        }
    }
    findings.sort();
    findings.dedup();
    findings
}

/// Rule 8's module-name ban: a path component under `src/` that is, or whose stem is, exactly one of the
/// four words. `tests/`, `benches/` and `examples/` are not under `src/`.
pub(crate) fn banned_module_path(relative: &str) -> Option<String> {
    let parts: Vec<&str> = relative.split('/').collect();
    let src = parts.iter().position(|part| *part == "src")?;
    for part in &parts[src + 1..] {
        let stem = part.strip_suffix(".rs").unwrap_or(part);
        if BANNED_MODULE_WORDS.contains(&stem) {
            return Some(stem.to_string());
        }
    }
    None
}

pub(crate) fn is_vendor_dir(name: &str) -> bool {
    VENDOR_DIRS.contains(&name)
}

/// One lexed token: its line and text (delimiters are dropped so `std::{fs}` reads as `std::fs`).
#[derive(Debug, Clone)]
pub(crate) struct Tok {
    pub line: usize,
    pub text: String,
}

pub(crate) fn flatten(stream: TokenStream, out: &mut Vec<Tok>) {
    for tree in stream {
        match tree {
            TokenTree::Group(group) => flatten(group.stream(), out),
            TokenTree::Ident(ident) => out.push(Tok {
                line: ident.span().start().line,
                text: ident.to_string(),
            }),
            TokenTree::Punct(punct) => out.push(Tok {
                line: punct.span().start().line,
                text: punct.as_char().to_string(),
            }),
            TokenTree::Literal(literal) => out.push(Tok {
                line: literal.span().start().line,
                text: literal.to_string(),
            }),
        }
    }
}

fn production_items(items: &[Item], out: &mut Vec<Tok>) {
    for item in items {
        if is_test(item_attrs(item)) {
            continue;
        }
        if let Item::Mod(module) = item {
            if let Some((_, inner)) = &module.content {
                production_items(inner, out);
                continue;
            }
        }
        flatten(item.to_token_stream(), out);
    }
}

/// The production tokens of a source file. A file syn cannot parse is lexed whole (never skipped).
pub(crate) fn production_tokens(source: &str) -> Vec<Tok> {
    let mut out = Vec::new();
    match syn::parse_file(source) {
        Ok(file) => {
            if !is_test(&file.attrs) {
                production_items(&file.items, &mut out);
            }
        }
        Err(_) => {
            if let Ok(stream) = source.parse::<TokenStream>() {
                flatten(stream, &mut out);
            }
        }
    }
    out
}

/// The lines of the production `use` items that import `std::fs`, `tokio::fs` or `std::os::<target>::fs`.
#[derive(Default)]
struct FsImports(BTreeSet<usize>);

impl<'ast> Visit<'ast> for FsImports {
    fn visit_item(&mut self, item: &'ast Item) {
        if !is_test(item_attrs(item)) {
            visit::visit_item(self, item);
        }
    }

    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        fs_imports(&item.tree, &[], &mut self.0);
    }
}

/// `path` is what encloses `tree`: every member of a group is read under the group's own path.
fn fs_imports(tree: &UseTree, path: &[String], out: &mut BTreeSet<usize>) {
    let ident = match tree {
        UseTree::Path(node) => &node.ident,
        UseTree::Name(node) => &node.ident,
        UseTree::Rename(node) => &node.ident,
        UseTree::Group(group) => {
            for member in &group.items {
                fs_imports(member, path, out);
            }
            return;
        }
        UseTree::Glob(_) => return,
    };
    let enclosing: Vec<&str> = path.iter().map(String::as_str).collect();
    if *ident == "fs" && matches!(enclosing.as_slice(), ["std" | "tokio"] | ["std", "os", _]) {
        out.insert(ident.span().start().line);
    }
    if let UseTree::Path(node) = tree {
        let mut inner = path.to_vec();
        inner.push(ident.to_string());
        fs_imports(&node.tree, &inner, out);
    }
}

/// The lines of a source file's production code that touch the file system (rule 9's sites).
pub(crate) fn fs_lines(source: &str) -> BTreeSet<usize> {
    let toks = production_tokens(source);
    let mut lines = BTreeSet::new();
    for (index, tok) in toks.iter().enumerate() {
        let hit = match tok.text.as_str() {
            "File" | "OpenOptions" => true,
            "fs" => {
                let colons =
                    index >= 3 && toks[index - 1].text == ":" && toks[index - 2].text == ":";
                colons
                    && (matches!(toks[index - 3].text.as_str(), "std" | "tokio")
                        || (index >= 6 && toks[index - 6].text == "os"))
            }
            _ => false,
        };
        if hit {
            lines.insert(tok.line);
        }
    }
    // The tokens lose a group's path after its first member (`std::{io, fs}`): the `use` trees keep it.
    if let Ok(file) = syn::parse_file(source) {
        if !is_test(&file.attrs) {
            let mut imports = FsImports::default();
            imports.visit_file(&file);
            lines.append(&mut imports.0);
        }
    }
    lines
}

/// Rule 9. `allowed` is true in a repo whose manifest declares the filesystem need.
pub(crate) fn fs_findings(source: &str, file: &str, allowed: bool) -> Vec<String> {
    if allowed {
        return Vec::new();
    }
    fs_lines(source)
        .into_iter()
        .map(|line| {
            format!("{file}:{line}: file access without a declared filesystem need (§15 rule 9)")
        })
        .collect()
}

/// C-TRANSPORT test 11's fleet lint.
pub(crate) fn loopback_findings(source: &str, file: &str) -> Vec<String> {
    let mut lines = BTreeSet::new();
    for tok in production_tokens(source) {
        let hit = matches!(
            tok.text.as_str(),
            "is_loopback" | "reaches_loopback_only" | "names_loopback"
        ) || ["http://127.0.0.1", "http://localhost", "http://[::1]"]
            .iter()
            .any(|url| tok.text.contains(url));
        if hit {
            lines.insert(tok.line);
        }
    }
    lines
        .into_iter()
        .map(|line| {
            format!("{file}:{line}: a loopback or plaintext allowance of a plugin's own (TRANSPORT-SECURITY-POLICY §8 test 11)")
        })
        .collect()
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    for path in super::sorted_entries(dir)? {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        // Cargo's own output, not a source module that happens to be named `target`.
        if name == ".git" || super::no_sonic_rs::is_cargo_target_dir(dir, dir, &path)? {
            continue;
        }
        if path.is_dir() {
            out.push(path.clone());
            walk(&path, out)?;
        } else {
            out.push(path);
        }
    }
    Ok(())
}

/// A `Cargo.toml`'s directory, and the directories of the crate roots it states ([`crate_roots`]).
struct Package<'p> {
    dir: &'p Path,
    roots: Vec<PathBuf>,
}

/// Whether the source at `path` ships: seen from its package (the nearest of `packages` above it) it is
/// neither the build script nor in Cargo's `tests/`, `benches/` or `examples/`, and it is under a `src`,
/// beside the manifest, or in the directory of a crate root the manifest states. A module named like one
/// of Cargo's directories inside `src` is production code; a harness directory outside it is not.
fn ships(path: &Path, packages: &[Package<'_>]) -> bool {
    let package = path
        .ancestors()
        .skip(1)
        .find_map(|dir| packages.iter().find(|package| package.dir == dir));
    // No package says what a source outside every package is for, so it is read.
    let Some(package) = package else {
        return true;
    };
    let inside = path.strip_prefix(package.dir).unwrap_or(path);
    let first = inside.iter().next().and_then(|part| part.to_str());
    if inside == Path::new("build.rs") || matches!(first, Some("tests" | "benches" | "examples")) {
        return false;
    }
    inside.iter().count() == 1
        || inside.iter().any(|part| part == "src")
        || package.roots.iter().any(|root| path.starts_with(root))
}

/// The shipped sources among a repo's `paths`, each with its text: every `.rs` file that [`ships`],
/// less the module files declared under test cfg.
pub(crate) fn shipped_sources<'p>(
    root: &Path,
    paths: &'p [PathBuf],
) -> Result<Vec<(&'p Path, String)>, String> {
    let mut packages = Vec::new();
    for manifest in paths.iter().filter(|path| path.ends_with("Cargo.toml")) {
        let Some(dir) = manifest.parent() else {
            continue;
        };
        let text = std::fs::read_to_string(manifest)
            .map_err(|error| format!("{}: {error}", rel(root, manifest)))?;
        let roots = crate_roots(&text)
            .iter()
            .filter_map(|target| {
                super::normalize(&dir.join(target))
                    .parent()
                    .map(Path::to_owned)
            })
            .collect();
        packages.push(Package { dir, roots });
    }
    let mut sources = Vec::new();
    let mut test_modules = Vec::new();
    for path in paths {
        let is_source = path.extension().is_some_and(|ext| ext == "rs") && !path.is_dir();
        if !is_source || !ships(path, &packages) {
            continue;
        }
        let text = std::fs::read_to_string(path)
            .map_err(|error| format!("{}: {error}", rel(root, path)))?;
        test_modules.extend(super::scan_source(path, &text).test_modules);
        sources.push((path.as_path(), text));
    }
    sources.retain(|(path, _)| !test_modules.iter().any(|module| module.covers(path)));
    Ok(sources)
}

/// `plugin-rules <repo-dir>` (rule 1b is always on: `--dev-edges` is gone with busbar-plugin-test).
pub(crate) fn plugin_rules(args: &[String]) -> Outcome {
    let [dir] = args else {
        return Err("plugin-rules <repo-dir>".to_owned());
    };
    let root = std::fs::canonicalize(dir).map_err(|error| format!("{dir}: {error}"))?;
    let metadata = host_link::run_cargo(
        &root,
        &["metadata", "--no-deps", "--format-version", "1", "--locked"],
    )?;
    let metadata: json::Value = json::parse_value(metadata.as_bytes())
        .map_err(|error| format!("cargo metadata: {error}"))?;
    let mut findings = dep_findings(&metadata);
    let mut paths = Vec::new();
    walk(&root, &mut paths)?;
    let mut fs_need = false;
    for path in paths.iter().filter(|p| p.ends_with("Cargo.toml")) {
        let text = std::fs::read_to_string(path)
            .map_err(|error| format!("{}: {error}", rel(&root, path)))?;
        fs_need |= super::boundary::declares_fs_need(&text);
    }
    for (path, text) in shipped_sources(&root, &paths)? {
        let relative = rel(&root, path);
        findings.extend(fs_findings(&text, &relative, fs_need));
        findings.extend(loopback_findings(&text, &relative));
    }
    for path in paths {
        let relative = rel(&root, &path);
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() {
            if is_vendor_dir(name) {
                findings.push(format!(
                    "{relative}: a vendored tree (§15 rule 8: GitLab fork + [patch] + upstream PR)"
                ));
            }
            continue;
        }
        if name == "Cargo.toml" {
            let text =
                std::fs::read_to_string(&path).map_err(|error| format!("{relative}: {error}"))?;
            findings.extend(supply::manifest_findings(&root, &path, &text));
        }
        if path.extension().is_some_and(|ext| ext == "rs") {
            if let Some(word) = banned_module_path(&relative) {
                findings.push(format!("{relative}: a module named `{word}` (§15 rule 8)"));
            }
        }
    }
    Ok(findings)
}
