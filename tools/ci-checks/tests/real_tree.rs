// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! E18-TURNON: the core boundary scan (rules S1-S11, no allowlist) run over the engine tree itself, with the
//! words taken from `plugins.yaml`. Every finding is printed as rule, file:line, word. It stays red until every
//! ARCH package has landed; a finding is a NEEDS row for the package that owns the file, never an allowlist entry.

use std::process::Command;

#[test]
fn core_tree_has_zero_boundary_findings() {
    let output = Command::new(env!("CARGO_BIN_EXE_busbar-ci-checks"))
        .arg("core-boundary")
        .output()
        .expect("run busbar-ci-checks core-boundary");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "core-boundary found violations in the real tree:\n{stdout}\n{stderr}"
    );
    assert!(
        stdout.contains("core-boundary: clean"),
        "core-boundary did not report clean:\n{stdout}\n{stderr}"
    );
}

/// INTERFACE-MOVE rows 3, 5, 6 and 7 remove four boundary groups whole, so none of their findings is
/// left in the real tree while the rest of the scan is still red:
/// - G05 (row 3): the pinned llm plane's member-key constants leave `busbar-contract` `section.rs`;
/// - G06a (row 5): the two host-side refusal codes leave the plane ABI module (`plane/codes`);
/// - G09b (row 6): the budget-bucket hook wire field is `member_set`, not the plugin word;
/// - G16 (row 7): the `shapes.tsv` first column is `protocol`, not the plugin word.
#[test]
fn the_interface_move_leaves_no_finding_of_its_four_boundary_groups() {
    let output = Command::new(env!("CARGO_BIN_EXE_busbar-ci-checks"))
        .arg("core-boundary")
        .output()
        .expect("run busbar-ci-checks core-boundary");
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    // (group, file or module prefix, rule, the words the group's findings name; empty: any word).
    let groups: [(&str, &str, &str, &[&str]); 6] = [
        (
            "G05",
            "crates/busbar-contract/src/section.rs:",
            "(S2 concept-words)",
            &["`llm`", "`pool`", "`pools`", "`model`", "`models`"],
        ),
        (
            "G06a",
            "crates/busbar-contract/src/plane/codes",
            "(S5 abi-kind-neutral)",
            &[],
        ),
        (
            "G09b",
            "crates/busbar-contract/src/hooks.rs:",
            "(S2 concept-words)",
            &["`pool`"],
        ),
        (
            "G09b",
            "crates/busbar-kernel/src/plane_driver/native_hook_bindings.rs:",
            "(S2 concept-words)",
            &["`pool`"],
        ),
        (
            "G09b",
            "crates/busbar-kernel/src/governance/state.rs:",
            "(S2 concept-words)",
            &["`pool`"],
        ),
        (
            "G16",
            "crates/busbar-plugin-test/src/spec.rs:",
            "(S2 concept-words)",
            &["`dialect`", "`dialects`"],
        ),
    ];
    let mut left: Vec<String> = Vec::new();
    for line in text.lines() {
        for (group, prefix, rule, words) in &groups {
            if line.starts_with(prefix)
                && line.contains(rule)
                && (words.is_empty() || words.iter().any(|word| line.contains(word)))
            {
                left.push(format!("{group}: {line}"));
            }
        }
    }
    assert!(
        left.is_empty(),
        "the interface move's boundary groups still have findings:\n{}",
        left.join("\n")
    );
}

/// Core knows kinds (owner, 23 Nov: "any mention of or behaviour for a specific plugin is a major fail"): the
/// real-tree scan above reads only `plugins.yaml`, so a plugin outside it (the enterprise images, which carry
/// no `vocabulary:` here) is a word core could name unseen. This runs the same scan with their distinctive
/// words as `--words` (the enterprise stamps' slot) and holds core's tree to no S2 or S3 finding of one.
/// The list is the enterprise plugin repositories' own names, less the kind where the rest is a common word
/// (`oracle`, `s3`); it lives here, in test code, never in core's product source.
#[test]
fn core_tree_names_no_enterprise_plugin() {
    const ENTERPRISE: [&str; 14] = [
        "active-directory",
        "entra",
        "google-workspace",
        "scim",
        "export-s3",
        "splunk",
        "aws-secrets-manager",
        "azure-key-vault",
        "cyberark",
        "google-secret-manager",
        "dynamodb",
        "mongodb",
        "mssql",
        "store-oracle",
    ];
    let words = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("enterprise-words.txt");
    std::fs::write(&words, ENTERPRISE.join("\n")).expect("write the enterprise words");
    let output = Command::new(env!("CARGO_BIN_EXE_busbar-ci-checks"))
        .arg("core-boundary")
        .arg("--words")
        .arg(&words)
        .output()
        .expect("run busbar-ci-checks core-boundary --words");
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let named: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("(S2 concept-words)") || line.contains("(S3 "))
        .filter(|line| {
            ENTERPRISE
                .iter()
                .any(|word| line.contains(&format!("`{word}`")))
        })
        .collect();
    assert!(
        named.is_empty(),
        "core names an enterprise plugin:\n{}",
        named.join("\n")
    );
}

/// The root of the engine tree this crate sits in (`tools/ci-checks/../..`).
fn engine_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// `declares` is a retired key: the contract-ABI range comes from the signed image and `pack` refuses
/// `--declares-file` (plugin-loader `pack.rs`). No `plugins.yaml` row and no `scripts/ci-product-pins.json`
/// entry may carry it, or it points at a `declares.json` the plugin repos no longer hold.
#[test]
fn plugins_yaml_declares_names_no_retired_file() {
    let root = engine_root();
    let yaml = std::fs::read_to_string(root.join("plugins.yaml")).expect("read plugins.yaml");
    let pins = std::fs::read_to_string(root.join("scripts/ci-product-pins.json"))
        .expect("read scripts/ci-product-pins.json");
    let mut found: Vec<String> = Vec::new();
    for (n, line) in yaml.lines().enumerate() {
        if line.trim_start().starts_with("declares:") {
            found.push(format!("plugins.yaml:{}: {}", n + 1, line.trim()));
        }
    }
    for (n, line) in pins.lines().enumerate() {
        if line.trim_start().starts_with("\"declares\"") {
            found.push(format!(
                "scripts/ci-product-pins.json:{}: {}",
                n + 1,
                line.trim()
            ));
        }
    }
    assert!(
        found.is_empty(),
        "the retired `declares` key is still carried:\n{}",
        found.join("\n")
    );
}

/// N34 (plugin fleet naming): every first-party plugin is named `busbar-<kind>-<name>`. Each
/// `plugins:` entry's repo is its kind's prefix plus a nonempty name, and no entry states a
/// manifest name other than its repo.
#[test]
fn every_first_party_plugin_is_named_busbar_kind_name() {
    let root = engine_root();
    let yaml = std::fs::read_to_string(root.join("plugins.yaml")).expect("read plugins.yaml");
    let value = |rest: &str| {
        rest.split('#')
            .next()
            .unwrap_or_default()
            .trim()
            .trim_matches('"')
            .to_owned()
    };
    // (repo, kind, manifest_name) per `plugins:` entry.
    let mut entries: Vec<(String, Option<String>, Option<String>)> = Vec::new();
    let mut in_plugins = false;
    for line in yaml.lines() {
        if !line.is_empty() && !line.starts_with(' ') && !line.starts_with('#') {
            in_plugins = line.trim_end() == "plugins:";
            continue;
        }
        if !in_plugins {
            continue;
        }
        if let Some(rest) = line.strip_prefix("  - repo:") {
            entries.push((value(rest), None, None));
        } else if let Some(rest) = line.strip_prefix("    kind:") {
            if let Some(last) = entries.last_mut() {
                last.1 = Some(value(rest));
            }
        } else if let Some(rest) = line.strip_prefix("    manifest_name:") {
            if let Some(last) = entries.last_mut() {
                last.2 = Some(value(rest));
            }
        }
    }
    assert!(!entries.is_empty(), "plugins.yaml lists its plugins");
    let mut wrong: Vec<String> = Vec::new();
    for (repo, kind, manifest) in &entries {
        let named = kind.as_deref().is_some_and(|kind| {
            repo.strip_prefix(&format!("busbar-{kind}-"))
                .is_some_and(|name| !name.is_empty())
        });
        if !named || manifest.as_ref().is_some_and(|name| name != repo) {
            wrong.push(format!("{repo} (kind {kind:?}, manifest {manifest:?})"));
        }
    }
    assert!(
        wrong.is_empty(),
        "not named busbar-<kind>-<name>:\n{}",
        wrong.join("\n")
    );
}

/// CS-C3: the OpenAPI generator is a build-time tool (`tools/openapi-gen`), not product source. The
/// served document is the committed `dist/default/openapi.json`; the product crates carry no module
/// that generates it (only the `openapi-schema` derive hooks on their own types), and the drift test
/// that fails a stale served document runs against the tool crate's generator.
#[test]
fn product_crates_carry_no_openapi_generator_and_the_tool_crate_owns_the_drift_test() {
    let root = engine_root();
    let admin_src = root.join("crates/busbar-core-admin/src");
    let mut found: Vec<String> = Vec::new();
    for gone in [
        "v1/schema.rs",
        "v1/json/kernel_verbs.rs",
        "v1/json/config_forms",
        "v1/json/contract_metadata.rs",
        "v1/json/evolution.rs",
        "v1/json/replay_metadata.rs",
    ] {
        if admin_src.join(gone).exists() {
            found.push(format!("crates/busbar-core-admin/src/{gone} still exists"));
        }
    }
    let handlers = std::fs::read_to_string(admin_src.join("v1/json/handlers.rs"))
        .expect("read core-admin handlers.rs");
    for word in ["fn openapi_doc", "V1_GET_PATHS", "fn reasons_component"] {
        if handlers.contains(word) {
            found.push(format!("core-admin handlers.rs still defines `{word}`"));
        }
    }
    assert!(
        found.is_empty(),
        "the product crates still carry the OpenAPI generator:\n{}",
        found.join("\n")
    );

    let tool = root.join("tools/openapi-gen");
    let manifest =
        std::fs::read_to_string(tool.join("Cargo.toml")).expect("tools/openapi-gen/Cargo.toml");
    assert!(
        manifest.contains("name = \"busbar-openapi-gen\""),
        "{manifest}"
    );
    let lib =
        std::fs::read_to_string(tool.join("src/lib.rs")).expect("tools/openapi-gen/src/lib.rs");
    assert!(
        lib.contains("pub fn openapi_doc"),
        "the tool crate exports the generator"
    );

    // The drift test needs the planes the distribution links seated, so it lives in dist/default and
    // calls the tool crate's generator; the tool crate's own `emit_openapi_artifact` regenerates the file.
    let drift =
        std::fs::read_to_string(root.join("dist/default/tests/product/admin_openapi_document.rs"))
            .expect("read dist/default admin_openapi_document.rs");
    assert!(
        drift.contains("fn served_openapi_equals_committed_file")
            && drift.contains("busbar_openapi_gen::openapi_doc"),
        "the drift test must compare the committed file with busbar_openapi_gen::openapi_doc"
    );

    // schemars stays out of the product graph: optional in both product crates, off by default.
    for krate in ["busbar-core-admin", "busbar-kernel"] {
        let toml = std::fs::read_to_string(root.join(format!("crates/{krate}/Cargo.toml")))
            .expect("read product Cargo.toml");
        assert!(
            toml.lines()
                .any(|l| l.starts_with("schemars") && l.contains("optional = true")),
            "{krate}: schemars must be an optional dependency"
        );
        assert!(
            !toml
                .lines()
                .any(|l| l.starts_with("default") && l.contains("openapi-schema")),
            "{krate}: openapi-schema must not be a default feature"
        );
    }
}

/// CS-C1/C2: the generator is never a dependency of a product crate, not even a dev-dependency (a
/// dev edge from a product crate to the tool is a cycle that builds the product's own tests with
/// `openapi-schema` on, so its shipped feature-off shape is tested nowhere). No manifest under
/// `crates/` names `busbar-openapi-gen`; `dist/default` names it only as an optional dependency that
/// the `openapi-schema` feature alone turns on.
#[test]
fn no_product_manifest_names_the_openapi_generator_and_dist_links_it_only_under_openapi_schema() {
    const TOOL: &str = "busbar-openapi-gen";
    fn manifests(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if path.is_dir() {
                if name != "target" && !name.starts_with('.') {
                    manifests(&path, out);
                }
            } else if name == "Cargo.toml" {
                out.push(path);
            }
        }
    }
    let root = engine_root();
    let mut found: Vec<String> = Vec::new();
    let mut product = Vec::new();
    manifests(&root.join("crates"), &mut product);
    assert!(
        !product.is_empty(),
        "no manifest found under crates/ (the walk is broken)"
    );
    for manifest in &product {
        let text = std::fs::read_to_string(manifest).expect("read a product Cargo.toml");
        for (n, line) in text.lines().enumerate() {
            let code = line.split('#').next().unwrap_or_default();
            if code.contains(TOOL) {
                found.push(format!(
                    "{}:{}: {}",
                    manifest
                        .strip_prefix(&root)
                        .unwrap_or(manifest.as_path())
                        .display(),
                    n + 1,
                    line.trim()
                ));
            }
        }
    }

    let dist = std::fs::read_to_string(root.join("dist/default/Cargo.toml"))
        .expect("read dist/default/Cargo.toml");
    let mut dependency_rows = 0usize;
    let mut feature_rows = 0usize;
    for (n, line) in dist.lines().enumerate() {
        let code = line.split('#').next().unwrap_or_default().trim();
        if code.starts_with(&format!("{TOOL} ")) || code.starts_with(&format!("{TOOL}=")) {
            dependency_rows += 1;
            if !code.contains("optional = true") {
                found.push(format!(
                    "dist/default/Cargo.toml:{}: {TOOL} is not optional: {code}",
                    n + 1
                ));
            }
        } else if code.contains(&format!("dep:{TOOL}")) {
            feature_rows += 1;
            if !code.starts_with("openapi-schema ") && !code.starts_with("openapi-schema=") {
                found.push(format!(
                    "dist/default/Cargo.toml:{}: a feature other than openapi-schema links {TOOL}: {code}",
                    n + 1
                ));
            }
        } else if code.contains(TOOL) {
            found.push(format!(
                "dist/default/Cargo.toml:{}: {TOOL} named outside its optional row and the openapi-schema feature: {code}",
                n + 1
            ));
        }
        if code.starts_with("default ") && code.contains("openapi-schema") {
            found.push(format!(
                "dist/default/Cargo.toml:{}: openapi-schema is a default feature",
                n + 1
            ));
        }
    }
    if dependency_rows != 1 || feature_rows != 1 {
        found.push(format!(
            "dist/default/Cargo.toml names {TOOL} in {dependency_rows} dependency row(s) and {feature_rows} feature row(s); want one of each"
        ));
    }
    assert!(
        found.is_empty(),
        "the OpenAPI generator reaches a product build:\n{}",
        found.join("\n")
    );
}

/// A vendored crate never ships its own `.cargo` directory. Cargo reads `.cargo/config*` from the build's
/// working directory upward, so a nested one only fires when the crate is built standalone, and the
/// FIPS build (which refuses any nested cargo config as a build-config injection vector) has to be
/// able to build the vendored tree exactly as shipped.
#[test]
fn vendored_trees_ship_no_nested_cargo_directory() {
    fn find(dir: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("read vendored directory") {
            let entry = entry.expect("read vendored entry");
            let path = entry.path();
            if !entry.file_type().expect("file type").is_dir() {
                continue;
            }
            if path.file_name().is_some_and(|name| name == ".cargo") {
                found.push(path);
            } else {
                find(&path, found);
            }
        }
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../third_party");
    let mut found = Vec::new();
    // The tree vendors no crate today (forks are GitHub pins); the rule holds for any that arrives.
    if root.is_dir() {
        find(&root, &mut found);
    }
    assert!(
        found.is_empty(),
        "nested .cargo directories under third_party: {found:?}"
    );
}

/// Forks live only on GitHub under the owner's account, never as a vendored copy in this tree (forks rule,
/// 1 Dec). The DTLS crate's Busbar change (every random byte through the provider's `SecureRandom`, upstream
/// algesten/dimpl#219, merged after 0.9.0 and unreleased) is taken from the MattJackson/dimpl fork at an
/// exact revision by every lock root's `[patch.crates-io]`, and no `third_party/dimpl` copy is left.
#[test]
fn the_dtls_crate_is_a_fork_pin_not_a_vendored_copy() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut found = Vec::new();
    if root.join("third_party/dimpl").exists() {
        found.push("third_party/dimpl is still a vendored copy".to_string());
    }
    for manifest in [
        "Cargo.toml",
        "dist/default/Cargo.toml",
        "crates/busbar-crypto-backend/Cargo.toml",
    ] {
        let text = std::fs::read_to_string(root.join(manifest)).expect("read manifest");
        let Some((_, patch)) = text.split_once("\n[patch.crates-io]") else {
            found.push(format!("{manifest}: no [patch.crates-io]"));
            continue;
        };
        let patch = patch.split("\n[").next().unwrap_or_default();
        let rows: Vec<&str> = patch
            .lines()
            .filter(|l| l.trim_start().starts_with("dimpl ="))
            .collect();
        let pinned = |row: &&str| {
            row.contains("git = \"https://github.com/MattJackson/dimpl\"")
                && row.contains("rev = \"")
                && !row.contains("path =")
        };
        if rows.len() != 1 || !rows.iter().all(pinned) {
            found.push(format!("{manifest}: dimpl patch row(s) {rows:?}; want one git row at an exact rev of the MattJackson/dimpl fork"));
        }
    }
    assert!(
        found.is_empty(),
        "the DTLS crate is not a fork pin:\n{}",
        found.join("\n")
    );
}

/// Forks live only on GitHub under the owner's account, never as a vendored copy in this tree (forks rule,
/// 1 Dec). tikv-jemalloc-ctl's Busbar change (its `paste` dependency is the maintained drop-in pastey;
/// upstream removed paste in tikv/jemallocator#189, merged after 0.7.0 and unreleased) is taken from the
/// MattJackson/jemallocator fork at an exact revision by the root `[patch.crates-io]`, and no
/// `third_party/tikv-jemalloc-ctl` copy is left.
#[test]
fn the_jemalloc_ctl_crate_is_a_fork_pin_not_a_vendored_copy() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut found = Vec::new();
    if root.join("third_party/tikv-jemalloc-ctl").exists() {
        found.push("third_party/tikv-jemalloc-ctl is still a vendored copy".to_string());
    }
    let text = std::fs::read_to_string(root.join("Cargo.toml")).expect("read manifest");
    let patch = text
        .split_once("\n[patch.crates-io]")
        .map(|(_, patch)| patch.split("\n[").next().unwrap_or_default())
        .unwrap_or_default();
    let rows: Vec<&str> = patch
        .lines()
        .filter(|l| l.trim_start().starts_with("tikv-jemalloc-ctl ="))
        .collect();
    let pinned = |row: &&str| {
        row.contains("git = \"https://github.com/MattJackson/jemallocator\"")
            && row.contains("rev = \"")
            && !row.contains("path =")
    };
    if rows.len() != 1 || !rows.iter().all(pinned) {
        found.push(format!("Cargo.toml: tikv-jemalloc-ctl patch row(s) {rows:?}; want one git row at an exact rev of the MattJackson/jemallocator fork"));
    }
    assert!(
        found.is_empty(),
        "tikv-jemalloc-ctl is not a fork pin:\n{}",
        found.join("\n")
    );
}

#[test]
fn llm_conformance_has_one_cors_pin_and_registry_alias() {
    use busbar_contract::yaml::{self, ValueExt};

    let cors_aliases = |document: &str, list: &str| {
        let doc: yaml::Value = yaml::from_str(document).expect("the plugin inventory parses");
        doc.at(list)
            .as_sequence()
            .expect("plugin inventory list")
            .iter()
            .filter(|row| row.at("repo").as_str() == Some("busbar-auth-cors"))
            .map(|row| row.at("alias").as_str().expect("CORS alias").to_owned())
            .collect::<Vec<_>>()
    };
    let pins = include_str!("../../../scripts/ci-product-pins.json");
    let registry = include_str!("../../../plugins.yaml");
    assert_eq!(cors_aliases(pins, "products"), ["cors"]);
    assert_eq!(cors_aliases(registry, "plugins"), ["cors"]);
}
