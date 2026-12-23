// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies the down-only `ci/check-inline-tests.sh` + `ci/inline-tests.tsv` side-file test ratchet.

use std::process::Command;

use crate::repo_root;

fn run_ratchet_with_base(root: &std::path::Path, base_ref: Option<&str>) -> std::process::Output {
    let mut cmd = Command::new("sh");
    cmd.arg(repo_root().join("ci/check-inline-tests.sh"))
        .arg(root)
        .env_remove("CI_MERGE_REQUEST_DIFF_BASE_SHA")
        .env_remove("INLINE_TESTS_BASE_REF");
    if let Some(base) = base_ref {
        cmd.env("INLINE_TESTS_BASE_REF", base);
    }
    cmd.output().expect("sh runs ci/check-inline-tests.sh")
}

fn run_ratchet(root: &std::path::Path) -> std::process::Output {
    run_ratchet_with_base(root, None)
}

#[test]
fn inline_tests_ratchet_holds_on_the_tree() {
    let out = run_ratchet(&repo_root());
    assert!(
        out.status.success(),
        "ci/check-inline-tests.sh failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn inline_tests_ratchet_rejects_new_growth_and_stale_rows() {
    let dir = std::env::temp_dir().join(format!(
        "busbar-inline-tests-ratchet-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let src = dir.join("crates/demo/src");
    let ci = dir.join("ci");
    std::fs::create_dir_all(&src).expect("create src");
    std::fs::create_dir_all(&ci).expect("create ci");

    // 1. Clean tree: tests only in side file, empty baseline -> PASS.
    std::fs::write(src.join("lib.rs"), "pub fn ok() -> u32 { 1 }\n").expect("write lib");
    std::fs::write(src.join("lib_tests.rs"), "#[test]\nfn side_ok() {}\n").expect("write side");
    std::fs::write(ci.join("inline-tests.tsv"), "# path\tcount\n").expect("write baseline");
    assert!(run_ratchet(&dir).status.success());

    // 2. Adding an inline #[test] to an unlisted prod file -> FAIL.
    std::fs::write(
        src.join("lib.rs"),
        "pub fn ok() -> u32 { 1 }\n#[test]\nfn bad() {}\n",
    )
    .expect("write inline test");
    let bad = run_ratchet(&dir);
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("crates/demo/src/lib.rs"));

    // 3. Matching baseline passes, growing above baseline fails, stale higher baseline fails.
    std::fs::write(
        ci.join("inline-tests.tsv"),
        "# path\tcount\ncrates/demo/src/lib.rs\t1\n",
    )
    .expect("write baseline 1");
    assert!(run_ratchet(&dir).status.success());

    std::fs::write(
        src.join("lib.rs"),
        "#[test]\nfn a() {}\n#[tokio::test]\nasync fn b() {}\n",
    )
    .expect("write 2 inline tests");
    let grew = run_ratchet(&dir);
    assert!(!grew.status.success());
    assert!(String::from_utf8_lossy(&grew.stderr).contains("grew from 1 to 2"));

    std::fs::write(src.join("lib.rs"), "pub fn ok() -> u32 { 1 }\n").expect("remove inline");
    let stale = run_ratchet(&dir);
    assert!(!stale.status.success());
    assert!(String::from_utf8_lossy(&stale.stderr).contains("stale baseline row"));

    // 4. Simultaneous baseline increase against a git merge base is rejected (down-only).
    let git = |args: &[&str]| {
        let st = Command::new("git")
            .current_dir(&dir)
            .args([
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .env("GIT_AUTHOR_NAME", "test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .status()
            .expect("git runs");
        assert!(st.success(), "git {args:?} failed");
    };
    std::fs::write(src.join("lib.rs"), "#[test]\nfn a() {}\n").expect("write 1 inline");
    std::fs::write(
        ci.join("inline-tests.tsv"),
        "# path\tcount\ncrates/demo/src/lib.rs\t1\n",
    )
    .expect("write base tsv");
    git(&["init", "-q"]);
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "base"]);

    // Raising both code and baseline from 1 -> 2 must fail against HEAD.
    std::fs::write(
        src.join("lib.rs"),
        "#[test]\nfn a() {}\n#[test]\nfn b() {}\n",
    )
    .expect("write 2 inline");
    std::fs::write(
        ci.join("inline-tests.tsv"),
        "# path\tcount\ncrates/demo/src/lib.rs\t2\n",
    )
    .expect("raise baseline to 2");
    let raised = run_ratchet_with_base(&dir, Some("HEAD"));
    assert!(!raised.status.success());
    assert!(String::from_utf8_lossy(&raised.stderr).contains("baseline raised"));

    // Adding a brand new baseline row must also fail against HEAD.
    std::fs::write(src.join("lib.rs"), "#[test]\nfn a() {}\n").expect("restore 1 inline");
    std::fs::write(src.join("extra.rs"), "#[test]\nfn e() {}\n").expect("add extra");
    std::fs::write(
        ci.join("inline-tests.tsv"),
        "# path\tcount\ncrates/demo/src/extra.rs\t1\ncrates/demo/src/lib.rs\t1\n",
    )
    .expect("add row");
    let added = run_ratchet_with_base(&dir, Some("HEAD"));
    assert!(!added.status.success());
    assert!(String::from_utf8_lossy(&added.stderr).contains("baseline added new row"));

    let _ = std::fs::remove_dir_all(&dir);
}
