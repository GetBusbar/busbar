// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Where a pinned plane's sources sit on disk: the git checkout Cargo made of the very commit the
//! workspace's `Cargo.lock` resolved the plane to (the revision this binary was built from).
//!
//! Read from the lock file and Cargo's checkout directory, never by running `cargo metadata`: that
//! resolves the whole graph, takes the package-cache lock and downloads every platform's packages,
//! which on a test machine spent more than a minute before the first table row ran.

use std::path::{Path, PathBuf};

const PLANE_PREFIX: &str = "busbar-plane-";

const TWIN_SUFFIX: &str = "-plugin";

/// The git source and commit `Cargo.lock` resolved `name` to, if it comes from git.
fn locked_git(root: &Path, name: &str) -> Option<(String, String)> {
    let lock = std::fs::read_to_string(root.join("Cargo.lock")).unwrap_or_else(|e| {
        panic!(
            "{}: the lock file cannot be read ({e}); the pinned plane `{name}` cannot be found",
            root.join("Cargo.lock").display()
        )
    });
    let wanted = format!("name = \"{name}\"");
    lock.split("[[package]]")
        .filter(|entry| entry.lines().any(|l| l.trim() == wanted))
        .find_map(|entry| {
            let source = entry
                .lines()
                .find_map(|l| l.trim().strip_prefix("source = \""))?
                .strip_suffix('"')?
                .strip_prefix("git+")?;
            let (url, commit) = source.split_once('#')?;
            Some((url.to_string(), commit.to_string()))
        })
}

/// Cargo's home: `CARGO_HOME` as the test runs, else as it was built, else `~/.cargo`.
fn cargo_home() -> PathBuf {
    if let Some(home) = std::env::var_os("CARGO_HOME").filter(|h| !h.is_empty()) {
        return PathBuf::from(home);
    }
    if let Some(home) = option_env!("CARGO_HOME").filter(|h| !h.is_empty()) {
        return PathBuf::from(home);
    }
    let user = std::env::var_os("HOME").expect("HOME is set when CARGO_HOME is not");
    PathBuf::from(user).join(".cargo")
}

/// The checkout of `commit` of the repository at `url`: `git/checkouts/<repo>-<url hash>/<short
/// commit>/` under Cargo's home.
fn checkout_dir(url: &str, commit: &str) -> PathBuf {
    let path = url.split(['?', '#']).next().unwrap_or(url);
    let repo = path
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or(path);
    let repo = repo.strip_suffix(".git").unwrap_or(repo);
    let checkouts = cargo_home().join("git").join("checkouts");
    let hex = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit());
    let mut found: Vec<PathBuf> = std::fs::read_dir(&checkouts)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .and_then(|n| n.strip_prefix(repo))
                .and_then(|n| n.strip_prefix('-'))
                .is_some_and(hex)
        })
        .flat_map(|e| std::fs::read_dir(e.path()).into_iter().flatten().flatten())
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.len() >= 7 && hex(n) && commit.starts_with(n))
        })
        .map(|e| e.path())
        .collect();
    found.sort();
    found.into_iter().next().unwrap_or_else(|| {
        panic!(
            "the pinned plane at {url}#{commit} has no checkout under {}",
            checkouts.display()
        )
    })
}

/// The directory of `package` in a plane checkout: the workspace root or one of its members.
fn package_dir(checkout: &Path, package: &str) -> Option<PathBuf> {
    let named = format!("name = \"{package}\"");
    let names = |d: &Path| {
        std::fs::read_to_string(d.join("Cargo.toml"))
            .is_ok_and(|t| t.lines().any(|l| l.trim() == named))
    };
    if names(checkout) {
        return Some(checkout.to_path_buf());
    }
    std::fs::read_dir(checkout)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .find(|d| names(d))
}

pub fn resolve(root: &Path, rel: &str) -> PathBuf {
    let on_disk = root.join(rel);
    if on_disk.exists() {
        return on_disk;
    }
    let Some(rest) = rel.strip_prefix("crates/") else {
        return on_disk;
    };
    let (package, inner) = rest.split_once('/').unwrap_or((rest, ""));
    if !package.starts_with(PLANE_PREFIX) || root.join("crates").join(package).exists() {
        return on_disk;
    }
    let plane = package.strip_suffix(TWIN_SUFFIX).unwrap_or(package);
    let Some((url, commit)) = locked_git(root, plane) else {
        return on_disk;
    };
    let Some(dir) = package_dir(&checkout_dir(&url, &commit), package) else {
        return on_disk;
    };
    if inner.is_empty() {
        dir
    } else {
        dir.join(inner)
    }
}
