// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Capture locked metadata and JSON messages from the actual final Cargo build (the port of
//! `scripts/release/cargo_capture.py`).
//!
//! Runs wherever the protected controller runs the build (including confinement). It neither signs
//! nor upgrades candidate-generated output to trusted observation.

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use busbar_plugin_sdk::json::Value;

/// The flags that pass through to `cargo metadata` when present, in this order.
const SELECTORS: [&str; 3] = ["--manifest-path", "--features", "--target"];
const SWITCHES: [&str; 4] = [
    "--all-features",
    "--no-default-features",
    "--offline",
    "--frozen",
];

/// The `cargo metadata` options that describe the same build as `command`.
fn metadata_options(command: &[String]) -> Result<Vec<String>, String> {
    require(
        command.first().is_some_and(|word| word == "build")
            && command.iter().any(|w| w == "--locked"),
        "locked Cargo build required",
    )?;
    require(
        !command
            .iter()
            .any(|word| word.starts_with("--message-format")),
        "capture owns Cargo message format",
    )?;
    // Only these short words leave the resolution alone; any other would be missing below.
    require(
        !command.iter().any(|word| {
            word == "--config"
                || word.starts_with("--config=")
                || (word.starts_with('-')
                    && !["--", "-p", "-j"].iter().any(|ok| word.starts_with(ok))
                    && !["-r", "-q", "-v", "-vv"].contains(&word.as_str()))
        }),
        "use the long form of build selections, without --config",
    )?;
    let mut options = Vec::new();
    for key in SELECTORS {
        let mut matches = command.iter().enumerate().filter_map(|(at, word)| {
            if word == key {
                Some(command.get(at + 1).map(String::as_str))
            } else {
                word.strip_prefix(key)
                    .and_then(|rest| rest.strip_prefix('='))
                    .map(Some)
            }
        });
        let Some(first) = matches.next() else {
            continue;
        };
        require(matches.next().is_none(), "duplicate build selection")?;
        let value = first
            .filter(|v| !v.is_empty() && !v.starts_with("--"))
            .ok_or_else(|| format!("missing value for {key}"))?;
        options.push(
            if key == "--target" {
                "--filter-platform"
            } else {
                key
            }
            .to_owned(),
        );
        options.push(value.to_owned());
    }
    for key in SWITCHES {
        if command.iter().any(|word| word == key) {
            options.push(key.to_owned());
        }
    }
    Ok(options)
}

fn require(ok: bool, reason: &str) -> Result<(), String> {
    if ok {
        Ok(())
    } else {
        Err(reason.to_owned())
    }
}

fn metadata(options: &[String]) -> Result<Vec<u8>, String> {
    let output = Command::new("cargo")
        .args(["metadata", "--locked", "--format-version", "1"])
        .args(options)
        .stderr(Stdio::inherit())
        .output()
        .map_err(|error| format!("cargo metadata: {error}"))?;
    require(output.status.success(), "cargo metadata failed")?;
    Ok(output.stdout)
}

/// Refuse a document in which any object repeats a key (a reader that keeps the first and one that
/// keeps the last would see two different documents).
fn no_duplicate_keys(value: &Value) -> Result<(), String> {
    if let Some(items) = value.as_array() {
        return items.iter().try_for_each(no_duplicate_keys);
    }
    let Some(members) = value.as_object() else {
        return Ok(());
    };
    let mut seen = std::collections::HashSet::new();
    for (key, member) in members.iter() {
        require(seen.insert(key), "duplicate JSON key")?;
        no_duplicate_keys(member)?;
    }
    Ok(())
}

fn workspace_lock(metadata: &[u8]) -> Result<PathBuf, String> {
    let document: Value = busbar_plugin_sdk::json::parse(metadata)
        .map_err(|error| format!("metadata JSON: {error}"))?;
    no_duplicate_keys(&document)?;
    let root = document
        .get("workspace_root")
        .and_then(|root| root.as_str())
        .ok_or_else(|| "workspace_root missing".to_owned())?;
    Ok(Path::new(root).join("Cargo.lock"))
}

/// Record `cargo metadata`, `Cargo.lock` and the JSON messages of `cargo <command>` into the fresh
/// `directory`. Any refusal after the directory was made removes the whole capture.
///
/// # Errors
/// The reason the capture was refused: a command that is not a locked build, a failed build, a
/// changed lock or changed resolved metadata, or an existing `directory`.
pub fn capture(directory: &Path, command: &[String]) -> Result<(), String> {
    let options = metadata_options(command)?;
    let before = metadata(&options)?;
    let lock = workspace_lock(&before)?;
    let before_lock = fs::read(&lock).map_err(|error| format!("Cargo.lock: {error}"))?;
    fs::create_dir_all(directory.parent().unwrap_or_else(|| Path::new(".")))
        .map_err(|e| e.to_string())?;
    fs::create_dir(directory).map_err(|error| format!("capture directory: {error}"))?;
    let result = record(directory, command, &options, &lock, &before, &before_lock);
    if result.is_err() {
        let _ = fs::remove_dir_all(directory);
    }
    result
}

fn record(
    directory: &Path,
    command: &[String],
    options: &[String],
    lock: &Path,
    before: &[u8],
    before_lock: &[u8],
) -> Result<(), String> {
    let write = |name: &str, bytes: &[u8]| {
        fs::write(directory.join(name), bytes).map_err(|e| format!("{name}: {e}"))
    };
    write("cargo-metadata.json", before)?;
    write("Cargo.lock", before_lock)?;
    let stream =
        File::create_new(directory.join("cargo-messages.jsonl")).map_err(|e| e.to_string())?;
    let status = Command::new("cargo")
        .args(command)
        .arg("--message-format=json")
        .stdout(stream)
        .status()
        .map_err(|error| format!("cargo: {error}"))?;
    require(status.success(), "Cargo build failed")?;
    require(
        fs::read(lock).map_err(|e| e.to_string())? == before_lock,
        "lock changed during build",
    )?;
    require(
        metadata(options)? == before,
        "resolved Cargo metadata changed during build",
    )
}

#[cfg(test)]
mod tests {
    use super::metadata_options;

    #[test]
    fn equals_form_selectors_match_separate_arguments() {
        let parse = |args: &[&str]| {
            metadata_options(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>())
        };
        let separate = [
            "build",
            "--locked",
            "--features",
            "example",
            "--target",
            "target",
            "--manifest-path",
            "example/Cargo.toml",
        ];
        let equals = [
            "build",
            "--locked",
            "--features=example",
            "--target=target",
            "--manifest-path=example/Cargo.toml",
        ];
        assert_eq!(parse(&equals).unwrap(), parse(&separate).unwrap());
        assert!(parse(&["build", "--locked", "--features=a", "--features", "b"]).is_err());
        assert!(parse(&["build", "--locked", "--target="]).is_err());
    }

    #[test]
    fn fix1_selections_the_metadata_would_miss_are_refused() {
        let parse = |args: &[&str]| {
            metadata_options(
                &["build", "--locked"]
                    .iter()
                    .chain(args)
                    .map(|s| s.to_string())
                    .collect::<Vec<_>>(),
            )
        };
        for refused in [
            &["-F", "extra"][..],
            &["-Fextra"],
            &["-vF", "extra"],
            &["-m", "x/Cargo.toml"],
            &["-Zunstable-options"],
            &["-C", "x"],
            &["--config", "net.offline=true"],
            &["--config=net.offline=true"],
        ] {
            assert!(parse(refused).is_err(), "{refused:?}");
        }
        for kept in [&["-p", "example", "-r", "-j", "4"][..], &["-j4", "-vv"]] {
            assert!(parse(kept).is_ok(), "{kept:?}");
        }
    }
}
