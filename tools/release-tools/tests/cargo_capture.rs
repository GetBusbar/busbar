// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Small real Cargo build witness; no network, dependencies or repository build (the port of the
//! capture parts of `scripts/release/test_cargo_capture.py`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use busbar_release_tools::cargo_capture::capture;

fn fixture(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("busbar-capture-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname=\"capture-fixture\"\nversion=\"1.0.0\"\nedition=\"2021\"\n[features]\nmeasured=[]\n[workspace]\n",
    )
    .unwrap();
    fs::write(
        root.join("src/main.rs"),
        "fn main() { println!(\"captured\"); }\n",
    )
    .unwrap();
    let status = Command::new("cargo")
        .args(["generate-lockfile", "--offline", "--manifest-path"])
        .arg(root.join("Cargo.toml"))
        .status()
        .unwrap();
    assert!(status.success());
    root
}

fn build(root: &Path) -> Vec<String> {
    ["build", "--locked", "--offline", "--manifest-path"]
        .iter()
        .map(|word| (*word).to_owned())
        .chain([
            root.join("Cargo.toml").display().to_string(),
            "--features".to_owned(),
            "measured".to_owned(),
            "--target-dir".to_owned(),
            root.join("target").display().to_string(),
        ])
        .collect()
}

#[test]
fn real_locked_build_is_recorded() {
    let root = fixture("ok");
    let directory = root.join("capture");
    capture(&directory, &build(&root)).unwrap();
    for name in ["cargo-metadata.json", "Cargo.lock", "cargo-messages.jsonl"] {
        assert!(directory.join(name).is_file(), "{name}");
    }
    assert_eq!(
        fs::read(directory.join("Cargo.lock")).unwrap(),
        fs::read(root.join("Cargo.lock")).unwrap()
    );
    let messages = fs::read_to_string(directory.join("cargo-messages.jsonl")).unwrap();
    assert!(messages.contains("compiler-artifact"));
    // The directory must be fresh: a second capture into it is refused and leaves it alone.
    assert!(capture(&directory, &build(&root)).is_err());
    assert!(directory.join("cargo-metadata.json").is_file());
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn failed_compiler_run_discards_the_whole_capture() {
    let root = fixture("failed");
    fs::write(root.join("src/main.rs"), "invalid Rust\n").unwrap();
    let directory = root.join("failed");
    assert!(capture(&directory, &build(&root)).is_err());
    assert!(!directory.exists());
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn only_a_locked_build_with_its_own_message_format_is_captured() {
    let root = fixture("refused");
    let directory = root.join("refused");
    let words = |items: &[&str]| items.iter().map(|w| (*w).to_owned()).collect::<Vec<_>>();
    for command in [
        words(&[]),
        words(&["build"]),
        words(&["check", "--locked"]),
        words(&["build", "--locked", "--message-format=short"]),
        words(&["build", "--locked", "--features", "a", "--features", "b"]),
        words(&["build", "--locked", "--target"]),
    ] {
        assert!(capture(&directory, &command).is_err(), "{command:?}");
        assert!(!directory.exists());
    }
    fs::remove_dir_all(&root).unwrap();
}
