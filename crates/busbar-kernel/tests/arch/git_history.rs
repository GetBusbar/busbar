// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Whether the source tree has Git history at all. A check that reads history (a base revision, a
//! pinned rev, the tracked-file list) needs it, and skips, saying so, only in a tree with none (an
//! unpacked source archive). Where history exists, a missing ref or object stays that check's
//! failure. Shared by `#[path]` with the busbar-crypto pin tests and busbar-ci-checks.

use std::path::Path;

/// Whether `root` has Git history: a `.git` there, or `git rev-parse --git-dir` succeeds in it.
/// Without it, prints that `check` needs that history and was skipped.
pub fn present(root: &Path, check: &str) -> bool {
    let present = root.join(".git").exists()
        || std::process::Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["rev-parse", "--git-dir"])
            .output()
            .is_ok_and(|out| out.status.success());
    if !present {
        println!(
            "skipped: {check} needs the source tree's Git history, and {} has none (no .git, \
             `git rev-parse --git-dir` fails)",
            root.display()
        );
    }
    present
}
