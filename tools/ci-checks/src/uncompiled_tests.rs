// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `no-uncompiled-tests` (ORPHAN-TESTS): every `.rs` file under `dist/default/tests` and `crates/*/tests`
//! is compiled by some Cargo target. A test file no target compiles passes nothing and says nothing, and
//! it drifts from the product it was written against (`endpoints_cross_plane.rs` once expected the old
//! allow-all catalog while no target ran it). It is wired, with deny-by-default expectations, or deleted.
//!
//! A file counts as compiled when it is:
//! - a Cargo target: `tests/<name>.rs` or `tests/<dir>/main.rs` of a crate that keeps auto-discovery
//!   (no `autotests = false`), or a `[[test]]` entry's `path` (default `tests/<name>.rs`), or a `[[example]]`, `[[bench]]` or `[[bin]]` path;
//! - declared as a module, `mod name;` (`name.rs` or `name/mod.rs` beside the declaring file's module
//!   directory) or `#[path = ".."]`, by a compiled file or by any source file outside a `tests/` tree
//!   (`src/`, `benches/`, `examples/`, `build.rs`: those are compiled by their own targets); or
//! - named by a string literal ending in `.rs"` in a compiled file (`include_str!`, a fixture the test
//!   reads or compiles): the file name is what is matched.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use syn::visit::{self, Visit};
use syn::ItemMod;

use crate::{normalize, path_attr, rel, sorted_entries, Outcome};

/// A file to read declarations from, and whether its `mod name;` children sit beside it (a crate root,
/// `mod.rs` or `#[path]`-loaded file) rather than in a directory named after it.
struct Queued {
    file: PathBuf,
    beside: bool,
}

pub(crate) fn no_uncompiled_tests(root: &Path) -> Outcome {
    let mut crate_dirs = vec![root.join("dist/default")];
    let crates = root.join("crates");
    if crates.is_dir() {
        for dir in sorted_entries(&crates)? {
            if dir.is_dir() {
                crate_dirs.push(dir);
            }
        }
    }
    let mut in_tests: BTreeSet<PathBuf> = BTreeSet::new();
    let mut compiled_elsewhere: Vec<PathBuf> = Vec::new();
    let mut targets: Vec<PathBuf> = Vec::new();
    for dir in &crate_dirs {
        let Ok(manifest) = std::fs::read_to_string(dir.join("Cargo.toml")) else {
            continue;
        };
        let tests = dir.join("tests");
        let mut files = Vec::new();
        walk(dir, &mut files)?;
        for file in files {
            if file.starts_with(&tests) {
                in_tests.insert(file);
            } else {
                compiled_elsewhere.push(file);
            }
        }
        if !auto_discovery_off(&manifest) && tests.is_dir() {
            for path in sorted_entries(&tests)? {
                if path.is_file() && path.extension().is_some_and(|ext| ext == "rs") {
                    targets.push(path);
                } else if path.is_dir() && path.join("main.rs").is_file() {
                    targets.push(path.join("main.rs"));
                }
            }
        }
        for declared in manifest_test_paths(&manifest) {
            targets.push(normalize(&dir.join(declared)));
        }
    }

    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
    let mut named: BTreeSet<String> = BTreeSet::new();
    let mut queue: Vec<Queued> = Vec::new();
    for file in compiled_elsewhere {
        queue.push(Queued {
            beside: is_beside(&file),
            file,
        });
    }
    // A target root is a crate root wherever its path puts it (`tests/fixtures/x_image.rs` as an
    // `[[example]]`): its `mod name;` children sit beside it.
    for file in targets {
        queue.push(Queued { file, beside: true });
    }
    let mut findings = Vec::new();
    loop {
        while let Some(next) = queue.pop() {
            if !seen.insert(next.file.clone()) {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&next.file) else {
                continue;
            };
            named.extend(string_named_rs(&text));
            let Ok(ast) = syn::parse_file(&text) else {
                if in_tests.contains(&next.file) {
                    findings.push(format!(
                        "{}: syn cannot parse this compiled test file, so the modules it declares are unread",
                        rel(root, &next.file)
                    ));
                }
                continue;
            };
            let parent = next.file.parent().unwrap_or(Path::new("")).to_path_buf();
            let mut decls = Decls {
                dir: if next.beside {
                    parent.clone()
                } else {
                    next.file
                        .file_stem()
                        .map_or_else(|| parent.clone(), |stem| parent.join(stem))
                },
                file_dir: parent,
                inline: 0,
                found: Vec::new(),
            };
            decls.visit_file(&ast);
            for (file, beside) in decls.found {
                if file.is_file() {
                    queue.push(Queued { file, beside });
                }
            }
        }
        // A file a compiled file names by string is read too, and may itself declare modules.
        let named_now: Vec<PathBuf> = in_tests
            .iter()
            .filter(|file| !seen.contains(*file))
            .filter(|file| {
                file.file_name()
                    .is_some_and(|name| named.contains(&name.to_string_lossy().into_owned()))
            })
            .cloned()
            .collect();
        if named_now.is_empty() {
            break;
        }
        for file in named_now {
            queue.push(Queued {
                beside: is_beside(&file),
                file,
            });
        }
    }
    for file in &in_tests {
        if !seen.contains(file) {
            findings.push(format!(
                "{}: no Cargo target compiles this test file (not a tests/ target, a [[test]] path, a `mod` or \
                 `#[path]` of a compiled file, nor named by an `include_str!`-style literal); wire it with \
                 deny-by-default expectations or delete it (ORPHAN-TESTS)",
                rel(root, file)
            ));
        }
    }
    findings.sort();
    Ok(findings)
}

/// Whether a file's `mod` children live beside it: a crate root, `mod.rs`, or a target root.
fn is_beside(file: &Path) -> bool {
    matches!(
        file.file_name().and_then(|name| name.to_str()),
        Some("lib.rs" | "main.rs" | "mod.rs" | "build.rs")
    ) || file.parent().is_some_and(|dir| {
        dir.file_name()
            .is_some_and(|name| name == "tests" || name == "benches" || name == "examples")
            && dir
                .parent()
                .is_some_and(|krate| krate.join("Cargo.toml").is_file())
    })
}

/// Every `.rs` file under `dir`, skipping build output.
fn walk(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    for path in sorted_entries(dir)? {
        if path.is_dir() {
            if path.file_name().is_some_and(|name| name == "target") {
                continue;
            }
            walk(&path, out)?;
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

/// `autotests = false` in a manifest's `[package]` table.
fn auto_discovery_off(manifest: &str) -> bool {
    manifest.lines().any(|line| {
        let line: String = line
            .split('#')
            .next()
            .unwrap_or("")
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        line == "autotests=false"
    })
}

/// The `path` of each `[[test]]`, `[[example]]`, `[[bench]]` and `[[bin]]` table in a manifest. A `[[test]]`
/// without one defaults to `tests/<name>.rs`; the others are compiled from the path they name.
fn manifest_test_paths(manifest: &str) -> Vec<String> {
    let mut paths = Vec::new();
    let mut table: Option<&str> = None;
    let (mut name, mut path): (Option<String>, Option<String>) = (None, None);
    let mut finish = |table: Option<&str>, name: &mut Option<String>, path: &mut Option<String>| {
        if let Some(path) = path.take() {
            paths.push(path);
        } else if let (Some("[[test]]"), Some(name)) = (table, name.take()) {
            paths.push(format!("tests/{name}.rs"));
        }
        *name = None;
    };
    for line in manifest.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') {
            finish(table, &mut name, &mut path);
            table = ["[[test]]", "[[example]]", "[[bench]]", "[[bin]]"]
                .into_iter()
                .find(|header| *header == line);
        } else if table.is_some() {
            if let Some((key, value)) = line.split_once('=') {
                let value = value.trim().trim_matches('"').to_string();
                match key.trim() {
                    "name" => name = Some(value),
                    "path" => path = Some(value),
                    _ => {}
                }
            }
        }
    }
    finish(table, &mut name, &mut path);
    paths
}

/// The file names of every `"..*.rs"` string literal in a source text.
fn string_named_rs(text: &str) -> Vec<String> {
    let mut names = Vec::new();
    for (end, _) in text.match_indices(".rs\"") {
        let head = &text[..end + 3];
        let start = head
            .rfind(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | '/')))
            .map_or(0, |at| at + 1);
        let path = &head[start..];
        if let Some(name) = path.rsplit('/').next() {
            names.push(name.to_string());
        }
    }
    names
}

/// The module files one source file declares: `(file, children beside it)`.
struct Decls {
    /// Where a `mod name;` declared at the current point resolves `name`.
    dir: PathBuf,
    /// The declaring file's directory: a `#[path]` outside any inline module resolves against it.
    file_dir: PathBuf,
    inline: usize,
    found: Vec<(PathBuf, bool)>,
}

impl<'ast> Visit<'ast> for Decls {
    fn visit_item_mod(&mut self, module: &'ast ItemMod) {
        let name = module.ident.to_string();
        if module.content.is_some() {
            let outer = self.dir.clone();
            self.dir.push(&name);
            self.inline += 1;
            visit::visit_item_mod(self, module);
            self.inline -= 1;
            self.dir = outer;
        } else {
            match path_attr(&module.attrs) {
                Some(path) => {
                    let base = if self.inline > 0 {
                        &self.dir
                    } else {
                        &self.file_dir
                    };
                    self.found.push((normalize(&base.join(path)), true));
                }
                None => {
                    self.found
                        .push((normalize(&self.dir.join(format!("{name}.rs"))), false));
                    self.found
                        .push((normalize(&self.dir.join(&name).join("mod.rs")), true));
                }
            }
        }
    }
}
