// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The unsafe rule at the manifest level (owner, 2 Dec 2026: "tests only, and 1 ffi crate"): every package in the
//! repository except `busbar-ffi` carries `unsafe_code = "forbid"` in its lint table, either its own
//! `[lints.rust]` row or, with `[lints] workspace = true`, the row of the nearest enclosing `[workspace.lints.rust]`.
//! The source-level half (every package root forbids it) is `arch/escapes.rs`. This check reads manifests only.
//!
//! One excused package: `busbar-crypto-backend` forbids at its crate root today; a manifest row there changes the
//! backend tree, which `busbar-crypto/tests/backend_pin.rs` requires a bump of the pinned `rev` for (two commits), so
//! its row lands with the next backend pin bump and this excuse goes with it.

use std::fs;
use std::path::{Path, PathBuf};

const FFI: &str = "busbar-ffi";
const EXCUSED: [&str; 1] = ["busbar-crypto-backend"];
const SKIP_DIRS: [&str; 5] = ["target", ".git", "node_modules", "third_party", ".cargo"];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn manifests(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if path.is_dir() {
            if !SKIP_DIRS.contains(&name.as_str()) {
                manifests(&path, out);
            }
        } else if name == "Cargo.toml" {
            out.push(path);
        }
    }
}

/// What the manifest says, read line by line (no TOML parser: the rows are one-line `key = value`).
#[derive(Default)]
struct Manifest {
    name: Option<String>,
    is_workspace: bool,
    /// `[lints] workspace = true`.
    inherits: bool,
    /// `unsafe_code = "forbid"` under `[lints.rust]`.
    own_forbid: bool,
    /// `unsafe_code = "forbid"` under `[workspace.lints.rust]`.
    workspace_forbid: bool,
}

fn read(path: &Path) -> Manifest {
    let text = fs::read_to_string(path).unwrap_or_default();
    let mut m = Manifest::default();
    let mut section = String::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            section = line
                .trim_end_matches(|c: char| c.is_whitespace())
                .to_string();
            if section == "[workspace]" {
                m.is_workspace = true;
            }
            continue;
        }
        let squeezed: String = line.split_whitespace().collect();
        match section.as_str() {
            "[package]" if squeezed.starts_with("name=") && m.name.is_none() => {
                m.name = Some(squeezed["name=".len()..].trim_matches('"').to_string());
            }
            "[lints]" if squeezed == "workspace=true" => m.inherits = true,
            "[lints.rust]" if squeezed == "unsafe_code=\"forbid\"" => m.own_forbid = true,
            "[workspace.lints.rust]" if squeezed == "unsafe_code=\"forbid\"" => {
                m.workspace_forbid = true
            }
            _ => {}
        }
    }
    m
}

/// The nearest manifest above `path` that declares a `[workspace]`.
fn workspace_root(path: &Path, top: &Path) -> Option<Manifest> {
    let mut dir = path.parent()?.parent();
    while let Some(d) = dir {
        let candidate = d.join("Cargo.toml");
        if candidate.is_file() {
            let m = read(&candidate);
            if m.is_workspace {
                return Some(m);
            }
        }
        if d == top {
            break;
        }
        dir = d.parent();
    }
    None
}

#[test]
fn every_package_but_busbar_ffi_forbids_unsafe_code_in_its_lint_table() {
    let top = root();
    let mut found = Vec::new();
    manifests(&top, &mut found);
    let mut packages = 0;
    let mut missing = Vec::new();
    for path in &found {
        let m = read(path);
        let Some(name) = m.name.clone() else {
            continue;
        };
        packages += 1;
        if name == FFI || EXCUSED.contains(&name.as_str()) {
            continue;
        }
        let covered = m.own_forbid
            || (m.inherits
                && (m.workspace_forbid
                    || workspace_root(path, &top).is_some_and(|w| w.workspace_forbid)));
        if !covered {
            missing.push(format!(
                "{} ({name})",
                path.strip_prefix(&top).unwrap_or(path).display()
            ));
        }
    }
    assert!(packages > 20, "found only {packages} packages: wrong root?");
    assert!(
        missing.is_empty(),
        "unsafe rule: these packages lack `unsafe_code = \"forbid\"` in their lint table (only busbar-ffi may hold unsafe):\n  {}",
        missing.join("\n  ")
    );
}

#[test]
fn busbar_ffi_does_not_inherit_the_forbid() {
    let top = root();
    let m = read(&top.join("crates/busbar-ffi/Cargo.toml"));
    assert_eq!(m.name.as_deref(), Some(FFI));
    assert!(
        !m.own_forbid && !m.inherits,
        "busbar-ffi is the one crate that may hold unsafe: it must not take the forbid row"
    );
}
