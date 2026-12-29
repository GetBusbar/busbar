// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Emits `BUSBAR_BUILD_*` provenance defaults and `$OUT_DIR/linked.rs` with an empty linked-plugin
//! table for the unbundled `busbar` binary.

#![forbid(unsafe_code)]

use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=CARGO_ENCODED_RUSTFLAGS");
    let env = |name: &str| std::env::var(name).unwrap_or_else(|_| "unknown".into());
    let flags = std::env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_default();
    let mut options = Vec::new();
    let mut words = flags.split('\u{1f}');
    while let Some(word) = words.next() {
        // rustc takes `-C opt`, `-Copt`, `--codegen opt` and `--codegen=opt` alike.
        let long = word.strip_prefix("--codegen=");
        match long.or_else(|| word.strip_prefix("-C")) {
            Some("") => options.extend(words.next()),
            Some(option) => options.push(option),
            None if word == "--codegen" => options.extend(words.next()),
            None => {}
        }
    }
    let flag = |name: &str| {
        let values: Vec<&str> = options
            .iter()
            .filter_map(|o| match o.split_once('=') {
                Some((key, value)) if key == name => Some(value),
                None if *o == "lto" && name == "lto" => Some("fat"),
                _ => None,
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
    println!("cargo:rustc-env=BUSBAR_BUILD_PROFILE={}", env("PROFILE"));
    println!(
        "cargo:rustc-env=BUSBAR_BUILD_OPT_LEVEL={}",
        env("OPT_LEVEL")
    );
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
    let pgo = flag("profile-use").is_some();
    let package = std::env::var("CARGO_PKG_NAME").expect("CARGO_PKG_NAME");
    let debug_assertions = std::env::var_os("CARGO_CFG_DEBUG_ASSERTIONS").is_some();
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    std::fs::write(
        out_dir.join("linked.rs"),
        format!(
            "static LINKED: &[::busbar_host::Linked] = &[];\n\
             const BUILD: ::busbar::Build = ::busbar::Build {{\n\
                 info: concat!(\n\
                     \"profile=\", env!(\"BUSBAR_BUILD_PROFILE\"),\n\
                     \" opt-level=\", env!(\"BUSBAR_BUILD_OPT_LEVEL\"),\n\
                     \" lto=\", env!(\"BUSBAR_BUILD_LTO\"),\n\
                     \" debug-assertions={debug_assertions}\",\n\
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
                 retired_header: None,\n\
                 plane_names: &[],\n\
             }};\n"
        ),
    )
    .expect("write linked.rs");
}
