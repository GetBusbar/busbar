// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! One `git fetch` at a time between the pin tests. They are separate processes that run at once
//! against one clone, and git does not wait for its own `shallow.lock`: the second `--depth=1`
//! fetch into a shallow clone fails.

use std::fs::File;
use std::path::Path;
use std::process::Command;

/// Waits for every other holder, then holds the clone's fetch lock until the file is dropped (or
/// the process ends, however it ends).
pub fn hold(root: &Path) -> File {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "--git-common-dir"])
        .output()
        .expect("git runs");
    assert!(out.status.success(), "git rev-parse --git-common-dir fails");
    // Relative to `root` unless git printed an absolute path, which `join` keeps.
    let dir = root.join(String::from_utf8_lossy(&out.stdout).trim());
    let path = dir.join("busbar-test-fetch.lock");
    let file = File::create(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    file.lock()
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    file
}
