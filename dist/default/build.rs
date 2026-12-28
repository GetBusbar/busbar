// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Writes `$OUT_DIR/linked.rs` and `$OUT_DIR/common_test_sources.rs` from `dist/default/Cargo.toml`,
//! emits the `linked_section_*` and `linked_operator_auth` cfgs and
//! `BUSBAR_SOURCE_SCAN_NEEDLES` / `BUSBAR_LINKED_SECTIONS` / `BUSBAR_CORE_DIR` envs that
//! `dist/default/tests` consumes, and sets the `BUSBAR_BUILD_*` provenance env vars overridden by
//! `scripts/build-provenance-gate.sh` as `RUSTC_WRAPPER` on the final release binary invocation.

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::path::PathBuf;

fn main() {
    let dir = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR");
    let manifest = format!("{dir}/Cargo.toml");
    println!("cargo:rerun-if-changed={manifest}");
    let text = std::fs::read_to_string(&manifest).expect("the dist manifest");

    let mut section = String::new();
    let mut rows = String::new();
    let mut linked_aliases: Vec<String> = Vec::new();
    let mut linked_sections: Vec<(String, String)> = Vec::new();
    let mut linked_names: Vec<(String, String)> = Vec::new();
    let mut operator_auths: Vec<String> = Vec::new();
    let mut retired_header: Option<String> = None;
    let mut secret_crates: Vec<String> = Vec::new();

    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line.to_owned();
            continue;
        }
        if section == "[package.metadata.busbar.rc3]" {
            if let Some(list) = line.strip_prefix("linked = [") {
                for item in list.trim_end_matches(']').split(',').map(str::trim) {
                    let item = item.trim_matches('"');
                    if item.is_empty() {
                        continue;
                    }
                    let (alias, krate) = item.split_once('=').expect("<alias>=<crate>");
                    linked_aliases.push(alias.to_owned());
                    let ident = krate.replace('-', "_");
                    writeln!(
                        rows,
                        "    ::busbar_host::Linked {{ alias: {alias:?}, plugin: &::{ident}::PLUGIN }},"
                    )
                    .expect("write");
                }
            }
        } else if section == "[package.metadata.busbar.test-linked]" {
            if let Some(list) = line.strip_prefix("secrets = [") {
                for item in list.trim_end_matches(']').split(',').map(str::trim) {
                    let item = item.trim_matches('"');
                    if !item.is_empty() {
                        secret_crates.push(item.to_owned());
                    }
                }
            }
        } else if let Some((k, v)) = line.split_once('=') {
            let k = k.trim().trim_matches('"');
            let v = v.trim().trim_matches('"');
            match section.as_str() {
                "[package.metadata.busbar.linked-section]" => {
                    linked_sections.push((k.to_owned(), v.to_owned()));
                }
                "[package.metadata.busbar.linked-name]" => {
                    linked_names.push((k.to_owned(), v.to_owned()));
                }
                "[package.metadata.busbar.operator-auth]" => {
                    if k == "row" {
                        operator_auths.push(v.to_owned());
                    } else if k == "retired_header" {
                        retired_header = Some(v.to_owned());
                    }
                }
                _ => {}
            }
        }
    }

    let out = std::env::var("OUT_DIR").expect("OUT_DIR");
    let out_dir = PathBuf::from(&out);

    // Only Cargo declares features. cargo-auditable passes feature cfgs back to Cargo
    // metadata, which rejects the always-on plugin aliases as unknown features.
    let mut enabled_sections: Vec<&str> = Vec::new();
    for (alias, sec) in &linked_sections {
        let cfg_name = format!("linked_section_{sec}");
        println!("cargo::rustc-check-cfg=cfg({cfg_name})");
        if linked_aliases.iter().any(|a| a == alias) {
            println!("cargo::rustc-cfg={cfg_name}");
            enabled_sections.push(sec.as_str());
        }
    }
    println!(
        "cargo:rustc-env=BUSBAR_LINKED_SECTIONS={}",
        enabled_sections.join(" ")
    );
    let core_dir = std::path::Path::new(&dir).join("../../crates/busbar");
    let core_dir = std::fs::canonicalize(&core_dir).unwrap_or(core_dir);
    println!("cargo:rustc-env=BUSBAR_CORE_DIR={}", core_dir.display());

    // Collect each linked secret source owner's `tests/source_scan_needles.json` via Cargo `links` metadata.
    let test_harness = std::env::var_os("CARGO_FEATURE_TEST_HARNESS").is_some();
    let mut needle_files: Vec<PathBuf> = Vec::new();
    for krate in &secret_crates {
        let var = format!(
            "DEP_BUSBAR_SOURCE_SCAN_{}_SOURCE_SCAN_NEEDLES",
            krate.to_uppercase().replace('-', "_")
        );
        println!("cargo:rerun-if-env-changed={var}");
        match std::env::var(&var) {
            Ok(at) if !at.is_empty() => {
                println!("cargo:rerun-if-changed={at}");
                let kept = out_dir.join(format!("source-scan-needles-{krate}.json"));
                std::fs::copy(&at, &kept)
                    .unwrap_or_else(|e| panic!("{at}: copy to {}: {e}", kept.display()));
                needle_files.push(kept);
            }
            Ok(_) | Err(_) if !test_harness => {}
            Ok(_) => {
                panic!("{krate}: source-scan owner metadata is empty under test-harness ({var})")
            }
            Err(e) => panic!(
                "{krate}: source-scan owner metadata is required under test-harness ({var}): {e}"
            ),
        }
    }
    let joined_needles = std::env::join_paths(&needle_files)
        .expect("join BUSBAR_SOURCE_SCAN_NEEDLES")
        .into_string()
        .expect("UTF-8 BUSBAR_SOURCE_SCAN_NEEDLES");
    println!("cargo:rustc-env=BUSBAR_SOURCE_SCAN_NEEDLES={joined_needles}");

    println!("cargo::rustc-check-cfg=cfg(linked_operator_auth)");
    if operator_auths
        .iter()
        .any(|a| linked_aliases.iter().any(|l| l == a))
    {
        println!("cargo::rustc-cfg=linked_operator_auth");
    }

    // Emit build-provenance env defaults. `scripts/build-provenance-gate.sh` (as RUSTC_WRAPPER)
    // replaces OPT_LEVEL, DEBUG_ASSERTIONS, LTO, CODEGEN_UNITS, RECEIPT, PACKAGE, MANIFEST,
    // SOURCE_COMMIT, SOURCE_CLEAN on the final `busbar` binary compilation invocation after Cargo
    // resolves profiles/config/env.
    let pgo = emit_build_provenance();

    let package = std::env::var("CARGO_PKG_NAME").expect("CARGO_PKG_NAME");
    std::fs::write(
        out_dir.join("common_test_sources.rs"),
        "// @generated from package.metadata.busbar.test-common-sources.\n",
    )
    .expect("write common_test_sources.rs");
    let mut plane_name_rows = String::new();
    for (alias, sec) in &linked_sections {
        if let Some((_, name)) = linked_names.iter().find(|(a, _)| a == alias) {
            writeln!(plane_name_rows, "    ({sec:?}, {name:?}),").expect("write");
        }
    }
    std::fs::write(
        out_dir.join("linked.rs"),
        format!(
            "/// The linked plugins, in manifest order.\n\
             static LINKED: &[::busbar_host::Linked] = &[\n{rows}];\n\
             /// The build facts `--version` and `--build-info` print.\n\
             const BUILD: ::busbar::Build = ::busbar::Build {{\n\
                 info: concat!(\n\
                     \"profile=\", env!(\"BUSBAR_BUILD_PROFILE\"),\n\
                     \" opt-level=\", env!(\"BUSBAR_BUILD_OPT_LEVEL\"),\n\
                     \" lto=\", env!(\"BUSBAR_BUILD_LTO\"),\n\
                     \" debug-assertions=\", env!(\"BUSBAR_BUILD_DEBUG_ASSERTIONS\"),\n\
                     \" pgo={pgo}\",\n\
                     \" target=\", env!(\"BUSBAR_BUILD_TARGET\"),\n\
                     \" target-cpu=\", env!(\"BUSBAR_BUILD_TARGET_CPU\"),\n\
                     \" target-features=\", env!(\"BUSBAR_BUILD_TARGET_FEATURES\"),\n\
                     \" codegen-units=\", env!(\"BUSBAR_BUILD_CODEGEN_UNITS\"),\n\
                     \" receipt=\", env!(\"BUSBAR_BUILD_RECEIPT\"),\n\
                     \" package=\", env!(\"BUSBAR_BUILD_PACKAGE\"),\n\
                     \" manifest=\", env!(\"BUSBAR_BUILD_MANIFEST\"),\n\
                     \" source-commit=\", env!(\"BUSBAR_BUILD_SOURCE_COMMIT\"),\n\
                     \" source-clean=\", env!(\"BUSBAR_BUILD_SOURCE_CLEAN\"),\n\
                 ),\n\
                 package: {package:?},\n\
                 retired_header: {retired_header:?},\n\
                 plane_names: &[\n{plane_name_rows}],\n\
             }};\n"
        ),
    )
    .expect("write linked.rs");
}

fn emit_build_provenance() -> bool {
    println!("cargo:rerun-if-env-changed=CARGO_ENCODED_RUSTFLAGS");
    let env = |name: &str| std::env::var(name).unwrap_or_else(|_| "unknown".into());
    let flags = std::env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_default();
    let mut options = Vec::new();
    let mut words = flags.split('\u{1f}');
    while let Some(word) = words.next() {
        if matches!(word, "-C" | "--codegen") {
            options.extend(words.next());
        } else if let Some(option) = word
            .strip_prefix("--codegen=")
            .or_else(|| word.strip_prefix("-C"))
        {
            options.push(option);
        }
    }
    // rustc reads `_` and `-` as the same character in a codegen option's name.
    let flag = |name: &str| {
        let values: Vec<&str> = options
            .iter()
            .filter_map(|o| {
                let (key, value) = o.split_once('=').map_or((*o, None), |(k, v)| (k, Some(v)));
                match (key.replace('_', "-") == name, value, name) {
                    (true, Some(value), _) => Some(value),
                    (true, None, "lto") => Some("fat"),
                    (true, None, "debug-assertions") => Some("true"),
                    _ => None,
                }
            })
            .collect();
        match (values.last(), name) {
            (None, _) => None,
            (Some(_), "target-feature") => Some(
                values
                    .iter()
                    .filter(|v| !v.is_empty())
                    .copied()
                    .collect::<Vec<_>>()
                    .join(","),
            ),
            (Some(last), _) => Some((*last).to_owned()),
        }
    };
    let or = |value: Option<String>, default: &str| value.unwrap_or_else(|| default.to_owned());
    for key in [
        "CODEGEN_UNITS",
        "RECEIPT",
        "PACKAGE",
        "MANIFEST",
        "SOURCE_COMMIT",
        "SOURCE_CLEAN",
    ] {
        println!("cargo:rustc-env=BUSBAR_BUILD_{key}=unverified");
    }
    let opt_level = flag("opt-level").unwrap_or_else(|| env("OPT_LEVEL"));
    let debug_assertions = match flag("debug-assertions").as_deref() {
        Some("y" | "yes" | "on" | "true") => "true",
        Some("n" | "no" | "off" | "false") => "false",
        Some(_) => "unknown",
        None => {
            if std::env::var_os("CARGO_CFG_DEBUG_ASSERTIONS").is_some() {
                "true"
            } else {
                "false"
            }
        }
    };
    println!("cargo:rustc-env=BUSBAR_BUILD_PROFILE={}", env("PROFILE"));
    println!("cargo:rustc-env=BUSBAR_BUILD_OPT_LEVEL={opt_level}");
    println!("cargo:rustc-env=BUSBAR_BUILD_DEBUG_ASSERTIONS={debug_assertions}");
    println!("cargo:rustc-env=BUSBAR_BUILD_TARGET={}", env("TARGET"));
    println!(
        "cargo:rustc-env=BUSBAR_BUILD_TARGET_CPU={}",
        or(flag("target-cpu"), "default")
    );
    println!(
        "cargo:rustc-env=BUSBAR_BUILD_TARGET_FEATURES={}",
        or(flag("target-feature"), "default")
    );
    println!(
        "cargo:rustc-env=BUSBAR_BUILD_LTO={}",
        or(flag("lto"), "(profile-table)")
    );
    flag("profile-use").is_some()
}
