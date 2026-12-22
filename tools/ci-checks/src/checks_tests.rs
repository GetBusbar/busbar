// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! W1-X1's checks: each one has a failing fixture (the check must find it) and a passing one (it must
//! not), and the two checks whose real tree is clean today run over it.

use std::collections::BTreeSet;
use std::path::Path;

use busbar_contract::json;

use super::core_scan::{identity_hits, module_values};
use super::core_src::{
    count_lines, export_stream_findings, licence_header, licence_rust, transport_findings,
};
use super::fleet::{alias_findings, fleet_findings, parse_registry, plugin_words, PORTED_REPOS};
use super::host_link::{banned_symbol, cdylib_packages, graph_findings, scan_object};
use super::plugin_rules::{
    banned_module_path, dep_findings, fs_findings, is_plugin_crate, loopback_findings,
};
use super::repo_root;
use super::sdk_crate;
use super::supply::{
    core_patch_findings, manifest_findings, patch_drift, patch_entries, template_drift,
};

fn words(list: &[&str]) -> BTreeSet<String> {
    list.iter().map(|w| (*w).to_string()).collect()
}

// ---- fleet/deps.toml and plugins.yaml ------------------------------------------------------------------

// SDK-CRATE-DESIGN §6: a plugin names exactly one busbar crate, busbar-plugin-sdk, and no busbar dev-dependency.
const DEPS_OK: &str = r#"
[min3-closure]
plugin_busbar_dependency = "busbar-plugin-sdk"
helper_busbar_dependency = "busbar-plugin-sdk"
forbidden_plugin_dependencies = ["busbar-contract", "plugin-loader", "busbar-kernel", "busbar-core-connector", "busbar-plugin-abi", "busbar-plugin-test"]
"#;

fn yaml_with(ported: usize) -> String {
    let mut text = String::from(
        "excluded_repos:\n  - hindsight-hook # docs\n  - busbar-hook-headroom\nplugins:\n",
    );
    for index in 0..ported {
        text.push_str(&format!(
            "  - repo: busbar-store-p{index}\n    kind: store\n    alias: p{index}\n"
        ));
    }
    text
}

#[test]
fn a_complete_fleet_manifest_is_clean() {
    assert_eq!(
        fleet_findings(DEPS_OK, &yaml_with(PORTED_REPOS)),
        Vec::<String>::new()
    );
}

#[test]
fn the_closure_table_is_required_and_exact() {
    let none = fleet_findings("schema = 1\n", &yaml_with(PORTED_REPOS));
    assert!(
        none.iter().any(|f| f.contains("no [min3-closure]")),
        "{none:?}"
    );
    // The old closure: busbar-plugin-abi as the busbar dependency, busbar-plugin-test as the dev one.
    let old = DEPS_OK.replace("busbar-plugin-sdk", "busbar-plugin-abi");
    let found = fleet_findings(&old, &yaml_with(PORTED_REPOS));
    assert!(
        found.iter().any(|f| f.contains("plugin_busbar_dependency"))
            && found.iter().any(|f| f.contains("helper_busbar_dependency")),
        "{found:?}"
    );
    // A busbar dev-dependency is gone, not renamed: naming one at all is a finding.
    let dev = DEPS_OK.replace(
        "forbidden_plugin_dependencies",
        "plugin_busbar_dev_dependency = \"busbar-plugin-test\"\nforbidden_plugin_dependencies",
    );
    let found = fleet_findings(&dev, &yaml_with(PORTED_REPOS));
    assert!(
        found
            .iter()
            .any(|f| f.contains("plugin_busbar_dev_dependency")),
        "{found:?}"
    );
    for name in ["busbar-plugin-abi", "busbar-plugin-test"] {
        let open = DEPS_OK.replace(&format!(", \"{name}\""), "");
        let found = fleet_findings(&open, &yaml_with(PORTED_REPOS));
        assert!(
            found.iter().any(|f| f.contains(&format!("lacks {name}"))),
            "{name}: {found:?}"
        );
    }
    let open = DEPS_OK.replace("\"busbar-contract\", ", "");
    let found = fleet_findings(&open, &yaml_with(PORTED_REPOS));
    assert!(
        found.iter().any(|f| f.contains("lacks busbar-contract")),
        "{found:?}"
    );
}

#[test]
fn the_repo_list_requires_the_full_fleet_and_no_headroom_entry() {
    let short = PORTED_REPOS - 1;
    let found = fleet_findings(DEPS_OK, &yaml_with(short));
    assert!(
        found
            .iter()
            .any(|f| f.contains(&format!("{short} ported repos"))),
        "{found:?}"
    );
    let headroom = format!(
        "{}  - repo: busbar-hook-headroom\n",
        yaml_with(PORTED_REPOS)
    );
    let found = fleet_findings(DEPS_OK, &headroom);
    assert!(
        found
            .iter()
            .any(|f| f.contains("must have no manifest entry")),
        "{found:?}"
    );
    let unlisted = yaml_with(PORTED_REPOS).replace("  - busbar-hook-headroom\n", "");
    let found = fleet_findings(DEPS_OK, &unlisted);
    assert!(
        found
            .iter()
            .any(|f| f.contains("excluded_repos lacks busbar-hook-headroom")),
        "{found:?}"
    );
}

#[test]
fn the_registry_reads_aliases_and_former_names() {
    let yaml = "plugins:\n  - repo: busbar-secret-vault\n    alias: vault\n    former_names: [busbar-hashicorp-vault, vault2] # c\n    manifest_name: busbar-secret-vault-plugin\n";
    let registry = parse_registry(yaml);
    assert_eq!(registry.entries.len(), 1);
    assert_eq!(registry.entries[0].alias.as_deref(), Some("vault"));
    assert_eq!(
        registry.entries[0].former_names,
        ["busbar-hashicorp-vault", "vault2"]
    );
    let list = plugin_words(yaml, "# enterprise\nbusbar-ent-x\n");
    assert!(list.contains("busbar-secret-vault-plugin") && list.contains("busbar-ent-x"));
}

#[test]
fn c_alias_finds_a_header_missing_an_alias_or_a_former_name() {
    let yaml = "excluded_repos:\n  - busbar-hook-headroom\nplugins:\n  - repo: busbar-secret-vault\n    alias: vault\n    former_names: [busbar-hashicorp-vault]\n  - repo: busbar-hook-complexity\n    alias: complexity\n";
    let full = "busbar-secret-vault: vault, busbar-hashicorp-vault\n";
    assert!(alias_findings(yaml, full).is_empty());
    let missing = "busbar-secret-vault: vault\n";
    let found = alias_findings(yaml, missing);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("busbar-hashicorp-vault"));
    // No shipped image (busbar-hook-complexity): skipped, not a finding.
    let with_excluded = format!("{yaml}  - repo: busbar-hook-headroom\n");
    assert!(alias_findings(&with_excluded, full)
        .iter()
        .any(|f| f.contains("excluded repo must have no manifest entry")));
}

#[test]
fn fix1_c_alias_refuses_malformed_unknown_and_empty_headers() {
    let yaml = "plugins:\n  - repo: busbar-secret-vault\n    alias: vault\n";
    let malformed = alias_findings(yaml, "busbar-secret-vault vault\n");
    assert!(
        malformed.iter().any(|f| f.contains("malformed line")),
        "{malformed:?}"
    );
    let unknown = alias_findings(yaml, "busbar-secret-other: vault\n");
    assert!(
        unknown.iter().any(|f| f.contains("busbar-secret-other")),
        "{unknown:?}"
    );
    let file = std::env::temp_dir().join(format!("busbar-c-alias-empty-{}", std::process::id()));
    std::fs::write(&file, "# repo: a comment is no header line\n").expect("headers file");
    let outcome = super::fleet::c_alias(&repo_root(), &[file.display().to_string()]);
    let _ = std::fs::remove_file(&file);
    assert!(outcome.is_err(), "{outcome:?}");
}

/// The closure and exact inventory of the engine's registered fleet.
#[test]
fn the_real_fleet_manifest_is_the_min3_closure() {
    let root = repo_root();
    let deps = std::fs::read_to_string(root.join("fleet/deps.toml")).expect("fleet/deps.toml");
    let yaml = std::fs::read_to_string(root.join("plugins.yaml")).expect("plugins.yaml");
    let found = fleet_findings(&deps, &yaml);
    assert!(found.is_empty(), "{}", found.join("\n"));
}

/// No plugins.yaml row has a `declares` key (nothing reads it; pack refuses a declares file) and the field
/// legend no longer documents one.
#[test]
fn plugins_yaml_names_no_declares_key() {
    let root = repo_root();
    let yaml = std::fs::read_to_string(root.join("plugins.yaml")).expect("plugins.yaml");
    let rows: Vec<String> = yaml
        .lines()
        .enumerate()
        .filter(|(_, l)| l.trim_start().starts_with("declares:"))
        .map(|(i, l)| format!("plugins.yaml:{}: {}", i + 1, l.trim()))
        .collect();
    assert!(
        rows.is_empty(),
        "rows still carry `declares:`:\n{}",
        rows.join("\n")
    );
    assert!(
        !yaml
            .lines()
            .any(|l| l.starts_with('#') && l.contains("declares  ")),
        "the field legend still documents `declares`"
    );
}

/// CHANGELOG#N34 (Cells boot.refusal/BOOT-135, BOOT-136, BOOT-137a): every first-party plugin
/// repository is `busbar-<kind>-<name>` for the kind its entry declares, and so is every manifest
/// name and release asset prefix an entry sets; the fleet policy publishes that same pattern.
#[test]
fn first_party_repository_manifest_and_asset_names_follow_busbar_kind_name() {
    const KINDS: [&str; 7] = [
        "store",
        "secret",
        "auth",
        "hook",
        "export",
        "plane",
        "transport",
    ];
    // ^busbar-<kind>-[a-z0-9]+(-[a-z0-9]+)*$
    fn follows(name: &str, kind: &str) -> bool {
        let Some(rest) = name.strip_prefix(&format!("busbar-{kind}-")) else {
            return false;
        };
        !rest.is_empty()
            && rest.split('-').all(|part| {
                !part.is_empty()
                    && part
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            })
    }
    assert!(follows("busbar-store-mysql", "store"));
    assert!(follows("busbar-hook-webrequest", "hook"));
    assert!(
        !follows("busbar-store-mysql", "hook"),
        "the kind must match"
    );
    assert!(!follows("busbar-store-", "store"));
    assert!(!follows("busbar-store--x", "store"));
    assert!(!follows("busbar-store-MySQL", "store"));
    assert!(!follows("busbar-store-mysql-plugin-", "store"));

    let root = repo_root();
    let yaml = std::fs::read_to_string(root.join("plugins.yaml")).expect("plugins.yaml");
    assert!(
        yaml.lines().any(|l| l.trim_end()
            == "  name_pattern: \"^busbar-(store|secret|auth|hook|export|plane|transport)-[a-z0-9]+(-[a-z0-9]+)*$\""),
        "the fleet policy publishes the busbar-<kind>-<name> pattern"
    );
    let registry = parse_registry(&yaml);
    assert!(!registry.entries.is_empty());
    let mut wrong = Vec::new();
    for entry in &registry.entries {
        let kind = entry.kind.as_deref().unwrap_or("");
        if !KINDS.contains(&kind) {
            wrong.push(format!(
                "{}: kind `{kind}` is not a plugin kind",
                entry.repo
            ));
            continue;
        }
        if !follows(&entry.repo, kind) {
            wrong.push(format!("{}: repo is not busbar-{kind}-<name>", entry.repo));
        }
        if let Some(manifest) = &entry.manifest_name {
            if !follows(manifest, kind) {
                wrong.push(format!(
                    "{}: manifest name `{manifest}` is not busbar-{kind}-<name>",
                    entry.repo
                ));
            }
        }
    }
    // A release asset prefix an entry sets follows the same scheme (an entry that sets none
    // publishes under its repo name, checked above).
    for (index, line) in yaml.lines().enumerate() {
        let Some(value) = line.trim_start().strip_prefix("asset_prefix:") else {
            continue;
        };
        if line.trim_start().starts_with('#') {
            continue;
        }
        let value = value.trim().trim_matches('"').trim_matches('\'');
        if !KINDS.iter().any(|kind| follows(value, kind)) {
            wrong.push(format!(
                "plugins.yaml:{}: asset prefix `{value}` is not busbar-<kind>-<name>",
                index + 1
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

// ---- template drift and patches ------------------------------------------------------------------------

const TEMPLATE: &str = r#"
[graph]
all-features = false
exclude-dev = true

[bans]
multiple-versions = "deny"
deny = [
    { crate = "openssl" },
]
skip = [
    { crate = "syn@2", reason = "x" },
]

[licenses]
allow = ["MIT"]
"#;

#[test]
fn a_deny_toml_equal_outside_skip_and_licenses_has_no_drift() {
    let plugin = TEMPLATE
        .replace("syn@2", "other@1")
        .replace("allow = [\"MIT\"]", "allow = [\"MIT\", \"ISC\"]");
    assert!(template_drift(TEMPLATE, &plugin, "p").is_empty());
}

#[test]
fn a_deny_toml_drifts_on_a_ban_a_graph_key_or_an_extra_table() {
    let ban = TEMPLATE.replace("{ crate = \"openssl\" },", "");
    assert!(template_drift(TEMPLATE, &ban, "p")
        .iter()
        .any(|f| f.contains("[bans]")));
    let dev = TEMPLATE.replace("exclude-dev = true", "exclude-dev = false");
    assert!(template_drift(TEMPLATE, &dev, "p")
        .iter()
        .any(|f| f.contains("exclude-dev")));
    let extra = format!("{TEMPLATE}\n[advisories]\nignore = []\n");
    assert!(template_drift(TEMPLATE, &extra, "p")
        .iter()
        .any(|f| f.contains("extra section")));
    let bad_template = TEMPLATE.replace("exclude-dev = true", "");
    assert!(template_drift(&bad_template, &bad_template, "t")
        .iter()
        .any(|f| f.contains("template deny.toml")));
}

#[test]
fn patch_entries_are_compared_per_port_crate() {
    let core = "[patch.crates-io]\nmysql_common = { git = \"https://github.com/g/mysql_common\", rev = \"abc\" }\n";
    let same = core.to_string();
    assert!(patch_drift(core, &same, "p").is_empty());
    let moved = core.replace("abc", "def");
    assert!(patch_drift(core, &moved, "p")
        .iter()
        .any(|f| f.contains("mysql_common")));
    assert!(patch_drift(core, "", "p")
        .iter()
        .any(|f| f.contains("core [patch]es mysql_common")));
    assert!(patch_drift("", core, "p")
        .iter()
        .any(|f| f.contains("core's root does not")));
    assert_eq!(patch_entries(core)["mysql_common"].1, "abc");
}

#[test]
fn a_port_crate_patched_in_core_must_be_a_gitlab_fork() {
    let foreign = "[patch.crates-io]\nmysql_common = { git = \"https://api.example.com/x/mysql_common\", rev = \"abc\" }\n";
    assert!(core_patch_findings(foreign)
        .iter()
        .any(|f| f.contains("GitLab")));
    let gitlab = foreign.replace("api.example.com/x", "github.com/GetBusbar");
    assert!(core_patch_findings(&gitlab).is_empty());
}

#[test]
fn a_patch_needs_an_upstream_pr_comment_and_a_path_stays_in_the_repo() {
    let root = Path::new("/r");
    let manifest = Path::new("/r/crates/x/Cargo.toml");
    let bare = "[patch.crates-io]\nfoo = { git = \"https://g/foo\", rev = \"1\" }\n";
    assert!(manifest_findings(root, manifest, bare)
        .iter()
        .any(|f| f.contains("upstream PR")));
    let commented = "[patch.crates-io]\n# upstream PR: https://api.example.com/o/foo/pull/9\nfoo = { git = \"https://g/foo\", rev = \"1\" }\n";
    assert!(manifest_findings(root, manifest, commented).is_empty());
    let outside = "[dependencies]\nfoo = { path = \"../../../vendor/foo\" }\n";
    assert!(manifest_findings(root, manifest, outside)
        .iter()
        .any(|f| f.contains("outside the repo")));
    let inside = "[dependencies]\nfoo = { path = \"../foo\" }\n";
    assert!(manifest_findings(root, manifest, inside).is_empty());
}

// ---- C-NO-HOST-LINK ---------------------------------------------------------------------------------------

#[test]
fn the_graph_check_finds_a_host_crypto_or_tls_package_and_the_host_feature() {
    let tree = "busbar-secret-env-plugin v1.0.0 (/r)|\nbusbar-plugin-sdk v1.6.0-rc.2 (/c)|memio\nzerocopy v0.8.0|simd\n";
    assert!(graph_findings("p", tree).is_empty());
    let host = "busbar-plugin-sdk v1.6.0-rc.2 (/c)|host,memio\n";
    assert!(graph_findings("p", host)
        .iter()
        .any(|f| f.contains("feature `host`")));
    for banned in [
        "busbar-crypto",
        "aws-lc-rs",
        "rustls",
        "busbar-contract",
        "busbar-plugin-loader",
        "busbar-plugin-test",
    ] {
        let tree = format!("{banned} v1.0.0 (/x)|\n");
        assert!(
            graph_findings("p", &tree)
                .iter()
                .any(|f| f.contains(banned)),
            "{banned}"
        );
    }
}

#[test]
fn the_symbol_patterns_catch_aws_lc_busbar_crypto_ring_and_rustls() {
    for name in [
        "aws_lc_0_1_ec_key_new",
        "AWS_LC_FIPS_x",
        "busbar_crypto_fill",
        "ring_core_0_17_8_p256",
        "_ZN7rustls4conn",
        "_ZN12busbar_crypto4fill",
    ] {
        assert!(banned_symbol(name), "{name}");
    }
    for name in ["busbar_plugin", "memcpy", "bb_host_random"] {
        assert!(!banned_symbol(name), "{name}");
    }
    assert!(scan_object(b"not an object file").is_err());
}

#[test]
fn the_cdylib_packages_are_the_ones_with_a_cdylib_target() {
    let meta: json::Value = json::parse_str(
        r#"{"packages":[{"name":"a-plugin","targets":[{"crate_types":["cdylib"]}]},{"name":"a","targets":[{"crate_types":["lib"]}]}]}"#,
    )
    .expect("json");
    assert_eq!(cdylib_packages(&meta), ["a-plugin"]);
}

#[test]
fn fix1_no_host_link_refuses_a_workspace_without_a_cdylib() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/crypto-graph");
    let found = super::host_link::no_host_link(&[root.display().to_string()])
        .expect("cargo reads the fixture workspace");
    assert!(
        found
            .iter()
            .any(|f| f.contains("no package builds a cdylib")),
        "{found:?}"
    );
}

// ---- plugin rules ----------------------------------------------------------------------------------------------

/// The one busbar row a plugin declares (SDK-CRATE-DESIGN §3), as `cargo metadata --no-deps` reports the edge.
const SDK_DEP: &str = r#"{"name":"busbar-plugin-sdk","kind":null,"features":["json"],"uses_default_features":true,"source":"git+https://github.com/GetBusbar/busbar.git?tag=sdk-v1.6.0-rc.2","req":"=1.6.0-rc.2"}"#;

fn meta(deps: &str) -> json::Value {
    json::parse_str(&format!(
        r#"{{"packages":[
 {{"name":"busbar-store-x","dependencies":[{deps}]}},
 {{"name":"busbar-store-x-plugin","dependencies":[{{"name":"busbar-store-x","kind":null}},{SDK_DEP}]}},
 {{"name":"busbar-helper","dependencies":[{SDK_DEP}]}}
]}}"#
    ))
    .expect("json")
}

#[test]
fn plugin_crate_names_are_the_seven_kinds() {
    assert!(is_plugin_crate("busbar-store-memory") && is_plugin_crate("busbar-transport-ws"));
    assert!(
        !is_plugin_crate("busbar-plugin-sdk")
            && !is_plugin_crate("busbar-helper")
            && !is_plugin_crate("storex")
    );
}

#[test]
fn rule_1a_allows_the_sdk_the_repos_own_crates_and_a_kind_free_helper() {
    let ok = meta(&format!(
        r#"{SDK_DEP},{{"name":"busbar-helper","kind":null}}"#
    ));
    assert!(dep_findings(&ok).is_empty(), "{:?}", dep_findings(&ok));
}

#[test]
fn rule_1a_refuses_every_other_busbar_crate_other_plugins_and_a_helper_with_a_second_busbar_edge() {
    for (dep, needle) in [
        ("busbar-plugin-abi", "busbar-plugin-abi"),
        ("busbar-plugin-test", "busbar-plugin-test"),
        ("busbar-crypto-backend", "busbar-crypto-backend"),
        ("busbar-contract", "busbar-contract"),
        ("plugin-loader", "plugin-loader"),
        ("busbar-kernel-identity", "busbar-kernel-identity"),
        ("busbar-core-connector", "busbar-core-connector"),
        ("busbar-ports", "busbar-ports"),
        ("busbar-store-other", "another plugin crate"),
        ("busbar-something", "busbar-something"),
    ] {
        let bad = meta(&format!(
            r#"{{"name":"{dep}","kind":null,"features":[],"uses_default_features":true}}"#
        ));
        let found = dep_findings(&bad);
        assert!(
            found
                .iter()
                .any(|f| f.contains(needle) && f.contains("rule 1a")),
            "{dep}: {found:?}"
        );
    }
    let helper = json::parse_str::<json::Value>(&format!(
        r#"{{"packages":[{{"name":"busbar-store-x-plugin","dependencies":[{{"name":"busbar-helper","kind":null}},{SDK_DEP}]}},{{"name":"busbar-helper","dependencies":[{{"name":"busbar-plugin-abi","kind":null}}]}}]}}"#
    ))
    .expect("json");
    assert!(dep_findings(&helper)
        .iter()
        .any(|f| f.contains("kind-free helper")));
}

#[test]
fn rule_1a_takes_the_sdk_only_from_the_engine_on_the_forge_by_its_sdk_tag_and_exact_version() {
    let tag = "git+https://github.com/GetBusbar/busbar.git?tag=sdk-v1.6.0-rc.2";
    for (source, req) in [
        // GitHub is mirror-only (owner, 27 Nov): never a source.
        (
            "git+https://github.com/GetBusbar/busbar?tag=sdk-v1.6.0-rc.2",
            "=1.6.0-rc.2",
        ),
        (
            "git+https://github.com/GetBusbar/busbar.git?tag=sdk-v1.6.0-rc.2",
            "=1.6.0-rc.2",
        ),
        // The engine, but not by the sdk tag.
        (
            "git+https://github.com/GetBusbar/busbar.git?rev=1111111111111111111111111111111111111111",
            "=1.6.0-rc.2",
        ),
        (
            "git+https://github.com/GetBusbar/busbar.git?branch=green",
            "=1.6.0-rc.2",
        ),
        (
            "git+https://github.com/GetBusbar/busbar.git?tag=v1.6.0-rc.2",
            "=1.6.0-rc.2",
        ),
        ("git+https://github.com/GetBusbar/busbar.git", "=1.6.0-rc.2"),
        // The URL without `.git` is a second spelling of the engine: one spelling, the one deny.toml allows.
        (
            "git+https://github.com/GetBusbar/busbar?tag=sdk-v1.6.0-rc.2",
            "=1.6.0-rc.2",
        ),
        // A path or a registry: never.
        ("", "=1.6.0-rc.2"),
        ("registry+https://github.com/rust-lang/crates.io-index", "=1.6.0-rc.2"),
        // The tag's version, exactly: `version = "=<v>"` makes cargo check the tag's manifest.
        (tag, "=1.6.0-rc.1"),
        (tag, "^1.6.0-rc.2"),
        (tag, "*"),
    ] {
        let dep = SDK_DEP.replace(tag, source).replace("=1.6.0-rc.2", req);
        let dep = if source.is_empty() {
            dep.replace(r#","source":"""#, r#","source":null"#)
        } else {
            dep
        };
        let found = dep_findings(&meta(&dep));
        assert!(
            found.iter().any(|f| f.contains("busbar-plugin-sdk") && f.contains("rule 1a")),
            "{source} {req}: {found:?}"
        );
    }
}

#[test]
fn rule_3_refuses_core_and_test_features_on_the_sdk() {
    // No test kit for plugins (SDK-CRATE-DESIGN §5) and no core side: host, conformance (implies host) and
    // test-support are core's and the conformance runner's, never a plugin's.
    for feature in ["host", "conformance", "test-support"] {
        let bad = meta(&SDK_DEP.replace(r#"["json"]"#, &format!(r#"["json","{feature}"]"#)));
        let found = dep_findings(&bad);
        assert!(
            found
                .iter()
                .any(|f| f.contains("rule 3") && f.contains(feature)),
            "{feature}: {found:?}"
        );
    }
}

#[test]
fn rule_3_refuses_core_and_test_features_forwarded_by_the_packages_own_features() {
    // `[features] x = ["busbar-plugin-sdk/host"]` enables it as surely as the dependency row does, and
    // cargo names the dependency by its rename when it has one.
    let package = |dep: &str, features: &str| {
        json::parse_str::<json::Value>(&format!(
            r#"{{"packages":[{{"name":"busbar-store-x","dependencies":[{dep},{{"name":"other","kind":null}}],"features":{features}}}]}}"#
        ))
        .expect("json")
    };
    let renamed = SDK_DEP.replace(r#""kind":null"#, r#""kind":null,"rename":"sdk""#);
    let build = SDK_DEP.replace(r#""kind":null"#, r#""kind":"build","optional":true"#);
    for feature in ["host", "conformance", "test-support"] {
        for (dep, forward) in [
            (SDK_DEP, "busbar-plugin-sdk/"),
            (build.as_str(), "busbar-plugin-sdk?/"),
            (renamed.as_str(), "sdk/"),
            (renamed.as_str(), "sdk?/"),
        ] {
            let bad = package(
                dep,
                &format!(r#"{{"default":[],"extra":["{forward}{feature}"]}}"#),
            );
            let found = dep_findings(&bad);
            assert!(
                found.len() == 1 && found[0].contains("rule 3") && found[0].contains(feature),
                "{forward}{feature}: {found:?}"
            );
        }
    }
    // A plugin feature of the sdk, another crate's `host` and the package's own `host` are no core feature.
    for (dep, own) in [(SDK_DEP, "busbar-plugin-sdk"), (renamed.as_str(), "sdk")] {
        let ok = package(
            dep,
            &format!(
                r#"{{"default":["host"],"host":["dep:{own}","{own}/json","{own}?/codec","other/host","other?/test-support"]}}"#
            ),
        );
        assert!(
            dep_findings(&ok).is_empty(),
            "{own}: {:?}",
            dep_findings(&ok)
        );
    }
}

#[test]
fn a_kind_free_helper_takes_no_edge_to_the_repos_own_plugin_crate() {
    // The helper check reads every busbar edge of the helper, the repository's own members included.
    let helper = json::parse_str::<json::Value>(&format!(
        r#"{{"packages":[{{"name":"busbar-store-x","dependencies":[{{"name":"busbar-helper","kind":null}},{SDK_DEP}]}},{{"name":"busbar-helper","dependencies":[{{"name":"busbar-store-x","kind":null}},{SDK_DEP}]}}]}}"#
    ))
    .expect("json");
    let found = dep_findings(&helper);
    assert!(
        found
            .iter()
            .any(|f| f.contains("kind-free helper") && f.contains("busbar-store-x")),
        "{found:?}"
    );
}

#[test]
fn rule_1b_refuses_every_busbar_dev_dependency_but_the_repos_own_crates() {
    // C-DEV-EDGES (IF §14): each fails the job on its own. busbar-plugin-test is gone (SDK-CRATE-DESIGN §5:
    // conformance is the CI job, plugins keep plain unit tests), the sdk itself is a normal edge only.
    for crate_name in [
        "busbar-plugin-test",
        "busbar-plugin-abi",
        "busbar-plugin-sdk",
        "busbar-transport-http",
        "busbar-kernel",
        "busbar-core-connector",
        "plugin-loader",
    ] {
        let one = meta(&format!(
            r#"{SDK_DEP},{{"name":"{crate_name}","kind":"dev"}}"#
        ));
        let found = dep_findings(&one);
        assert!(
            found.len() == 1 && found[0].contains(crate_name) && found[0].contains("rule 1b"),
            "{crate_name}: {found:?}"
        );
    }
    let own = meta(&format!(
        r#"{SDK_DEP},{{"name":"busbar-helper","kind":"dev"}}"#
    ));
    assert!(dep_findings(&own).is_empty(), "{:?}", dep_findings(&own));
}

// ---- the sdk crate stays self-contained (SDK-CRATE-DESIGN §2) ----------------------------------------------------

const SDK_MANIFEST: &str = r#"[package]
name = "busbar-plugin-sdk"
version = "1.6.0-rc.2"
edition = "2021"
publish = false

[package.metadata.busbar]
generic_fp = "0123456789abcdef"

[dependencies]
zerocopy = { version = "0.8", features = ["derive"] }
zeroize = "1"
serde_json = { version = "1", optional = true }
sdk-macros = { path = "macros" }

[dev-dependencies]
proptest = "1"

[features]
json = ["dep:serde_json"]
"#;

/// SDK_MANIFEST with `row` under `table`: under its own header when the manifest carries that table already (TOML
/// refuses a table declared twice), else under a new header at the end.
fn with_row(table: &str, row: &str) -> String {
    let header = format!("{table}\n");
    if SDK_MANIFEST.contains(&header) {
        SDK_MANIFEST.replacen(&header, &format!("{header}{row}\n"), 1)
    } else {
        format!("{SDK_MANIFEST}\n{table}\n{row}\n")
    }
}

#[test]
fn the_sdk_manifest_with_only_third_party_and_inner_path_dependencies_is_clean() {
    let found = sdk_crate::manifest_findings(SDK_MANIFEST);
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn the_sdk_manifest_refuses_a_busbar_dependency_an_outside_path_and_workspace_inheritance() {
    for (row, needle) in [
        // A busbar-* crate, by any spelling or table.
        ("busbar-ffi = { path = \"../busbar-ffi\" }", "busbar-ffi"),
        ("busbar-json = \"1\"", "busbar-json"),
        ("json = { package = \"busbar-json\", version = \"1\" }", "busbar-json"),
        (
            "busbar-crypto = { git = \"https://github.com/GetBusbar/busbar.git\", tag = \"v1\" }",
            "busbar-crypto",
        ),
        // A path outside crates/busbar-plugin-sdk.
        ("helper = { path = \"../helper\" }", "../helper"),
        ("helper = { path = \"/abs/helper\" }", "/abs/helper"),
        ("helper = { path = \"inner/../../helper\" }", "inner/../../helper"),
        // Workspace inheritance: a copy of the directory has no workspace to inherit from.
        ("zeroize2 = { workspace = true }", "workspace"),
    ] {
        let manifest = SDK_MANIFEST.replace("zeroize = \"1\"", &format!("zeroize = \"1\"\n{row}"));
        let found = sdk_crate::manifest_findings(&manifest);
        assert!(
            found.iter().any(|f| f.contains(needle)),
            "{row}: {found:?}"
        );
    }
    // The same in dev-, build- and target-specific tables.
    for table in [
        "[dev-dependencies]",
        "[build-dependencies]",
        "[target.'cfg(unix)'.dependencies]",
    ] {
        let manifest = with_row(
            table,
            "busbar-plugin-test = { path = \"../busbar-plugin-test\" }",
        );
        let found = sdk_crate::manifest_findings(&manifest);
        assert!(
            found.iter().any(|f| f.contains("busbar-plugin-test")),
            "{table}: {found:?}"
        );
    }
    let inherited = SDK_MANIFEST.replace("version = \"1.6.0-rc.2\"", "version.workspace = true");
    assert!(sdk_crate::manifest_findings(&inherited)
        .iter()
        .any(|f| f.contains("workspace")));
    let renamed = SDK_MANIFEST.replace(
        "name = \"busbar-plugin-sdk\"",
        "name = \"busbar-plugin-abi\"",
    );
    assert!(sdk_crate::manifest_findings(&renamed)
        .iter()
        .any(|f| f.contains("busbar-plugin-sdk")));
}

/// The one-unsafe-crate ruling (SDK-CRATE-DESIGN §10): busbar-ffi beside the sdk, at the sdk's own version.
const FFI_ROW: &str = "busbar-ffi = { path = \"../busbar-ffi\", version = \"=1.6.0-rc.2\" }";

#[test]
fn the_sdk_takes_exactly_busbar_ffi_beside_it_at_its_own_version() {
    let with_ffi = SDK_MANIFEST.replace("zeroize = \"1\"", &format!("zeroize = \"1\"\n{FFI_ROW}"));
    assert!(
        sdk_crate::manifest_findings(&with_ffi).is_empty(),
        "{:?}",
        sdk_crate::manifest_findings(&with_ffi)
    );
    // A feature forwarded to it is the sdk's business.
    let forwarded = format!("{with_ffi}host = [\"busbar-ffi/host\"]\n");
    assert!(sdk_crate::manifest_findings(&forwarded).is_empty());
    for (row, needle) in [
        ("busbar-ffi = { path = \"../busbar-ffi\" }", "busbar-ffi"),
        ("busbar-ffi = { path = \"../busbar-ffi\", version = \"=1.6.0\" }", "=1.6.0-rc.2"),
        ("busbar-ffi = { path = \"../busbar-ffi\", version = \"1.6.0-rc.2\" }", "=1.6.0-rc.2"),
        ("busbar-ffi = { path = \"../ffi\", version = \"=1.6.0-rc.2\" }", "../busbar-ffi"),
        (
            "busbar-ffi = { git = \"https://github.com/GetBusbar/busbar.git\", version = \"=1.6.0-rc.2\" }",
            "../busbar-ffi",
        ),
        ("busbar-ffi = { workspace = true }", "busbar-ffi"),
        ("ffi = { package = \"busbar-ffi\", path = \"../busbar-ffi\", version = \"=1.6.0-rc.2\" }", "busbar-ffi"),
        // Any other path above the sdk stays refused, and so does any other busbar crate.
        ("busbar-ports = { path = \"../busbar-ports\", version = \"=1.6.0-rc.2\" }", "busbar-ports"),
    ] {
        let manifest = SDK_MANIFEST.replace("zeroize = \"1\"", &format!("zeroize = \"1\"\n{row}"));
        let found = sdk_crate::manifest_findings(&manifest);
        assert!(found.iter().any(|f| f.contains(needle)), "{row}: {found:?}");
    }
    // Only as a normal dependency.
    for table in ["[dev-dependencies]", "[build-dependencies]"] {
        let manifest = with_row(table, FFI_ROW);
        assert!(
            sdk_crate::manifest_findings(&manifest)
                .iter()
                .any(|f| f.contains("busbar-ffi")),
            "{table}"
        );
    }
}

const FFI_MANIFEST: &str = r#"[package]
name = "busbar-ffi"
version = "1.6.0-rc.2"
publish = false

[features]
loader = ["dep:libloading"]

[dependencies]
zerocopy = { version = "0.8", features = ["derive"] }
libloading = { version = "0.9", optional = true }
"#;

#[test]
fn busbar_ffi_is_self_contained_and_at_the_sdks_version() {
    assert!(
        sdk_crate::ffi_findings(FFI_MANIFEST, "1.6.0-rc.2").is_empty(),
        "{:?}",
        sdk_crate::ffi_findings(FFI_MANIFEST, "1.6.0-rc.2")
    );
    for (text, needle) in [
        (
            FFI_MANIFEST.replace("name = \"busbar-ffi\"", "name = \"busbar-sys\""),
            "busbar-ffi",
        ),
        (
            FFI_MANIFEST.replace("version = \"1.6.0-rc.2\"", "version = \"1.6.0\""),
            "1.6.0-rc.2",
        ),
        (
            FFI_MANIFEST.replace("publish = false\n", ""),
            "publish = false",
        ),
        (
            FFI_MANIFEST.replace(
                "zerocopy = {",
                "busbar-plugin-sdk = { path = \"../busbar-plugin-sdk\" }\nzerocopy = {",
            ),
            "busbar-plugin-sdk",
        ),
        (
            FFI_MANIFEST.replace("zerocopy = {", "h = { path = \"../h\" }\nzerocopy = {"),
            "../h",
        ),
        (
            FFI_MANIFEST.replace("zerocopy = {", "w = { workspace = true }\nzerocopy = {"),
            "workspace",
        ),
    ] {
        let found = sdk_crate::ffi_findings(&text, "1.6.0-rc.2");
        assert!(
            found.iter().any(|f| f.contains(needle)),
            "{needle}: {found:?}"
        );
    }
}

/// The real tree: crates/busbar-plugin-sdk (SPLIT moves it there) builds from a copy of its directory.
#[test]
fn the_real_sdk_manifest_is_self_contained() {
    let found = sdk_crate::sdk_self_contained(&repo_root()).expect("the sdk manifest reads");
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn the_sdk_manifest_never_publishes() {
    // Fingerprints in [package.metadata.busbar] are the sdk-v tag job's to require (busbar-release
    // `sdk tag-check`), not this check's: a manifest without them is still self-contained.
    let published = SDK_MANIFEST.replace("publish = false\n", "");
    assert!(sdk_crate::manifest_findings(&published)
        .iter()
        .any(|f| f.contains("publish = false")));
    let unlisted = SDK_MANIFEST.replace("generic_fp = \"0123456789abcdef\"\n", "");
    assert!(
        sdk_crate::manifest_findings(&unlisted).is_empty(),
        "{:?}",
        sdk_crate::manifest_findings(&unlisted)
    );
}

#[test]
fn rule_8_bans_four_module_names_under_src_only() {
    assert_eq!(
        banned_module_path("crates/x/src/legacy.rs").as_deref(),
        Some("legacy")
    );
    assert_eq!(
        banned_module_path("x/src/foo/historical/mod.rs").as_deref(),
        Some("historical")
    );
    assert_eq!(
        banned_module_path("x/src/migration.rs").as_deref(),
        Some("migration")
    );
    assert_eq!(
        banned_module_path("x/src/source_interpretation/a.rs").as_deref(),
        Some("source_interpretation")
    );
    assert_eq!(banned_module_path("x/src/legacy_wire.rs"), None);
    assert_eq!(banned_module_path("x/src/settings_migration.rs"), None);
    assert_eq!(banned_module_path("x/tests/migration.rs"), None);
    assert_eq!(banned_module_path("x/src/migrate.rs"), None);
}

#[test]
fn rule_9_finds_file_access_in_production_code_outside_the_two_repos() {
    let source = "use std::fs;\nfn a() { let _ = std::fs::read(\"x\"); }\nfn b(f: File) {}\nuse std::os::unix::fs::PermissionsExt;\nuse tokio::fs as tf;\n#[cfg(test)]\nmod tests { fn t() { std::fs::read(\"y\"); } }\n";
    let found = fs_findings(source, "src/lib.rs", false);
    let lines: Vec<&str> = found.iter().filter_map(|f| f.split(':').nth(1)).collect();
    assert_eq!(lines, ["1", "2", "3", "4", "5"], "{found:?}");
    assert!(fs_findings(source, "src/lib.rs", true).is_empty());
    assert!(fs_findings("mod fs { }\nfn f() { crate::fs::x(); }\n", "a.rs", false).is_empty());
}

#[test]
fn rule_9_finds_a_grouped_file_system_import_after_another_member() {
    let source = "use std::{io, fs};\nuse tokio::{net, fs as tf};\nuse std::{\n    io::{self, Read},\n    fs::{self as disk, read},\n};\nuse std::os::unix::{ffi::OsStrExt, fs::MetadataExt};\nfn f() { use std::{env, fs}; }\nmod inner { use std::{env, fs}; }\n";
    let found = fs_findings(source, "src/lib.rs", false);
    let lines: Vec<&str> = found.iter().filter_map(|f| f.split(':').nth(1)).collect();
    assert_eq!(lines, ["1", "2", "5", "7", "8", "9"], "{found:?}");
    assert!(fs_findings(source, "src/lib.rs", true).is_empty());
    for clean in [
        // Test-only imports.
        "#[cfg(test)]\nuse std::{io, fs};\n",
        "#[cfg(test)]\nmod tests { use std::{io, fs}; }\n",
        "#[test]\nfn t() { use tokio::{net, fs as tf}; }\n",
        "fn f() { #[cfg(test)] use std::{io, fs}; }\n",
        "#![cfg(test)]\nuse std::{io, fs};\n",
        // The crate's own `fs` module.
        "mod fs { }\nuse crate::{io, fs};\nuse self::{io, fs as own};\n",
        "use crate::std::{io, fs};\n",
        // No file system in the group.
        "use std::{io, fmt as fs};\n",
    ] {
        let found = fs_findings(clean, "src/lib.rs", false);
        assert!(found.is_empty(), "{clean}: {found:?}");
    }
}

#[test]
fn the_fleet_lint_finds_a_plugins_own_loopback_allowance() {
    let source = "fn is_loopback(h: &str) -> bool { true }\nconst U: &str = \"http://127.0.0.1:9\";\nfn reaches_loopback_only() {}\n#[test]\nfn t() { is_loopback(\"\"); }\n";
    let found = loopback_findings(source, "src/lib.rs");
    assert_eq!(found.len(), 3, "{found:?}");
    assert!(loopback_findings("fn ok() { let u = \"https://example.com\"; }", "a.rs").is_empty());
}

// ---- the §15.8 core scan -----------------------------------------------------------------------------------------

fn hits(source: &str) -> Vec<(usize, String)> {
    identity_hits(
        source,
        &words(&["env", "busbar-secret-env", "sigv4", "memory"]),
    )
    .expect("parses")
}

#[test]
fn an_identity_comparison_with_a_plugin_word_is_a_hit() {
    let source = r#"
fn a(spec: &InstanceSpec) -> bool { spec.identity == "env" }
fn b(stamp: &Stamp) -> bool { "busbar-secret-env" != stamp.name }
fn c(caller: &Caller) -> bool { caller.name.eq_ignore_ascii_case("memory") }
fn d(x: &Admitted) -> bool { x.plugin.starts_with("sigv4") }
"#;
    let lines: Vec<usize> = hits(source).iter().map(|(line, _)| *line).collect();
    assert_eq!(lines, [2, 3, 4, 5], "{:?}", hits(source));
}

#[test]
fn identity_constants_are_local_to_their_module_and_block() {
    let source = r#"const LABEL: &str = "env";
fn outer(s: &Stamp) {
    let _ = s.identity == LABEL;
    { const LABEL: &str = "ordinary"; let _ = s.identity == LABEL; }
    let _ = s.identity == LABEL;
}
mod nested {
    const LABEL: &str = "memory";
    fn inner(s: &Stamp) { let _ = s.identity == LABEL; }
}
#[cfg(test)] mod fixture { const LABEL: &str = "ordinary"; }
mod imported { use super::LABEL as TOKEN; fn f(s: &Stamp) { let _ = s.identity == TOKEN; } }
"#;
    let sites: Vec<_> = hits(source).into_iter().map(|(line, _)| line).collect();
    assert_eq!(sites, [3, 5, 9, 12]);
}

#[test]
fn a_match_arm_a_matches_macro_and_a_const_at_an_identity_site_are_hits() {
    let source = r#"
const WORD: &str = "env";
fn a(s: &Stamp) { match s.identity { "memory" | "other" => 1, _ => 2 }; }
fn b(s: &Stamp) -> bool { matches!(s.identity, "sigv4" | "x") }
fn c(s: &Stamp) -> bool { s.identity == WORD }
"#;
    let lines: Vec<usize> = hits(source).iter().map(|(line, _)| *line).collect();
    assert_eq!(lines, [3, 4, 5], "{:?}", hits(source));
}

#[test]
fn a_module_value_an_identity_field_and_outbound_owner_are_hits() {
    let source = r#"
fn a() -> &'static str { "store:\n  module: memory\n" }
fn b() -> Spec { Spec { identity: "env", n: 1 } }
fn c(styles: &S) { outbound_owner(styles, "sigv4"); }
fn d(v: &Value) -> bool { v.get("module") == Some("env") }
"#;
    let found = hits(source);
    let lines: Vec<usize> = found.iter().map(|(line, _)| *line).collect();
    assert!(
        lines.contains(&2) && lines.contains(&3) && lines.contains(&4),
        "{found:?}"
    );
    assert_eq!(module_values("module: env\n"), ["env"]);
    assert_eq!(module_values("{\"module\": \"vault\"}"), ["vault"]);
    assert_eq!(module_values("the module is"), Vec::<String>::new());
}

#[test]
fn a_module_key_in_config_text_is_a_hit_but_prose_naming_one_is_not() {
    // Real config uses: YAML block, list item, flow mapping, JSON key.
    assert_eq!(
        module_values("export:\n  metrics:\n    module: memory\n"),
        ["memory"]
    );
    assert_eq!(module_values("stores:\n  - module: env\n"), ["env"]);
    assert_eq!(module_values("store: {module: memory}"), ["memory"]);
    assert_eq!(module_values("[{\"module\": \"env\"}]"), ["env"]);
    // The verbatim 1.5.5 remedy prose (busbar-migrate legacy markers) names a config line; it is not one.
    assert_eq!(
        module_values("an `export:` instance with `module: memory` and `settings.url`"),
        Vec::<String>::new()
    );
    assert_eq!(
        module_values("a `module: env` / `module: memory` instance"),
        Vec::<String>::new()
    );
    assert_eq!(
        module_values("submodule: env\nfoo-module: env"),
        Vec::<String>::new()
    );
    let source = r#"
fn a() -> &'static str { "export:\n  m:\n    module: memory\n" }
const REMEDY: &str = "the `export:` map, a `module: memory` / `module: env` instance";
fn b() -> &'static str { "store:\n  - module: env\n" }
"#;
    let lines: Vec<usize> = hits(source).iter().map(|(line, _)| *line).collect();
    assert_eq!(lines, [2, 4], "{:?}", hits(source));
}

#[test]
fn a_word_elsewhere_and_test_code_are_not_hits() {
    let source = r#"
/// the env plugin, "memory" in a doc comment
fn a(x: &Other) -> bool { x.kind == "env" }
fn b() -> &'static str { "sigv4" }
fn c(spec: &InstanceSpec) -> bool { spec.identity == "unrelated" }
#[cfg(test)]
mod tests { fn t(s: &Stamp) -> bool { s.identity == "env" } }
#[test]
fn u(s: &Stamp) { assert!(s.identity == "env"); }
"#;
    assert!(hits(source).is_empty(), "{:?}", hits(source));
}

// ---- C-TRANSPORT test 11, C-EXPORT-STREAM, C-NO-LICENCE ----------------------------------------------------

fn one(path: &str, source: &str) -> Vec<(String, String)> {
    vec![(path.to_string(), source.to_string())]
}

#[test]
fn transport_verdict_is_unique_kindless_and_the_only_admission_path() {
    let good = one(
        "crates/busbar-plugin-sdk/src/host_side/caller.rs",
        "pub fn transport_verdict(accept: Accept, tls: u32, dest: &str) -> Verdict { v() }",
    );
    assert!(
        transport_findings(&good).is_empty(),
        "{:?}",
        transport_findings(&good)
    );
    let mut malformed = good.clone();
    malformed.push(("crates/example/src/pending.rs".into(), "fn pending(".into()));
    let findings = transport_findings(&malformed);
    assert_eq!(findings.len(), 1);
    assert!(findings[0].contains("crates/example/src/pending.rs:1: syn could not parse"));
    let kind = one(
        "crates/a/src/x.rs",
        "pub fn transport_verdict(kind: u32, tls: u32) -> u32 { 0 }",
    );
    assert!(transport_findings(&kind)
        .iter()
        .any(|f| f.contains("kind or module parameter")));
    let twice = vec![
        good[0].clone(),
        (
            "crates/b/src/y.rs".to_string(),
            "fn transport_verdict() {}".to_string(),
        ),
    ];
    assert!(transport_findings(&twice)
        .iter()
        .any(|f| f.contains("defined 2 times")));
    assert!(transport_findings(&[])
        .iter()
        .any(|f| f.contains("defined 0 times")));
}

#[test]
fn plaintext_fields_loopback_calls_and_unix_kind_tests_are_findings() {
    let verdict = "fn transport_verdict(accept: Accept) {}\n";
    let field = format!(
        "{verdict}pub struct TlsDestinationCfg {{ pub matches: String, pub plaintext: bool }}"
    );
    assert!(transport_findings(&one("crates/k/src/tls.rs", &field))
        .iter()
        .any(|f| f.contains("TlsDestinationCfg")));
    let limits = format!("{verdict}fn f(c: &Cfg) -> bool {{ c.limits.plaintext }}");
    assert!(transport_findings(&one("crates/k/src/l.rs", &limits))
        .iter()
        .any(|f| f.contains("limits.plaintext")));
    let loopback = format!("{verdict}fn admit(h: &str) -> bool {{ names_loopback(h) }}");
    assert!(transport_findings(&one(
        "crates/busbar-plugin-sdk/src/host_side/a.rs",
        &loopback
    ))
    .iter()
    .any(|f| f.contains("admission path")));
    assert!(
        transport_findings(&one("crates/busbar-core-connector/src/guard.rs", &loopback)).is_empty()
    );
    let unix = format!("{verdict}fn admit_unix(k: Kind) -> bool {{ k == Kind::Store }}");
    assert!(
        transport_findings(&one("crates/busbar-plugin-sdk/src/host_side/u.rs", &unix))
            .iter()
            .any(|f| f.contains("unix admission"))
    );
}

#[test]
fn export_stream_is_defined_exactly_once() {
    let a = (
        "crates/c/src/export_stream.rs".to_string(),
        "pub enum ExportStream { Logs }".to_string(),
    );
    assert!(export_stream_findings(std::slice::from_ref(&a)).is_empty());
    let b = (
        "crates/abi/src/export.rs".to_string(),
        "pub enum ExportStream { Logs }".to_string(),
    );
    assert!(export_stream_findings(&[a.clone(), b])
        .iter()
        .any(|f| f.contains("2 times")));
    assert!(export_stream_findings(&[])
        .iter()
        .any(|f| f.contains("0 times")));
    let near = (
        "crates/c/src/n.rs".to_string(),
        "enum ExportStreams { A }\n// enum ExportStream".to_string(),
    );
    assert!(export_stream_findings(&[a, near]).is_empty());
}

/// The real tree: core defines the enum once.
#[test]
fn the_real_tree_defines_export_stream_once() {
    let found = super::core_src::export_stream(&repo_root()).expect("the tree reads");
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn licence_words_in_identifiers_literals_and_doc_comments_are_hits_but_plain_comments_are_not() {
    let source = "// a plain comment about licence\n/* entitlement */\nfn ok() {}\nfn licence_check() {}\nconst T: &str = \"licensed_to\";\n/// doc about a License\nfn documented() {}\n";
    let lines: Vec<usize> = licence_rust(source)
        .expect("lexes")
        .iter()
        .map(|(l, _)| *l)
        .collect();
    assert_eq!(lines, [4, 5, 6], "{lines:?}");
    assert!(licence_rust("fn clean() { let x = 1; } // licence")
        .expect("lexes")
        .is_empty());
}

#[test]
fn the_c_header_scan_skips_plain_comments_and_reads_doc_comments_and_code() {
    let source = "// SPDX-License-Identifier: Apache-2.0\n/* a licence note */\n#define OK 1\n/** documents the entitlement */\nint licence;\n/*\n multi licence\n*/\nint fine;\n";
    let lines: Vec<usize> = licence_header(source).iter().map(|(l, _)| *l).collect();
    assert_eq!(lines, [4, 5], "{lines:?}");
}

/// A fresh scratch tree for the tree-wide licence scan, removed first if a previous run left it. It
/// holds a clean plugin-facing ABI crate, as every engine tree does: the guard refuses a tree without one.
fn licence_scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("busbar-no-licence-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch tree");
    plant(
        &dir,
        "crates/busbar-plugin-sdk/src/lib.rs",
        "pub fn abi() {}\n",
    );
    dir
}

fn plant(root: &Path, path: &str, text: &str) {
    let file = root.join(path);
    std::fs::create_dir_all(file.parent().expect("a parent")).expect("dirs");
    std::fs::write(file, text).expect("planted");
}

/// LICENCE-DESIGN §4 (G0): the licence concept anywhere in the engine tree, tests included, is a
/// finding; the named exemptions (SPDX manifest field, the guard's own name, the 1.5.5 migration) are
/// not, and `entitlement` outside the plugin-facing scope is the plane grant word.
#[test]
fn the_tree_wide_scan_finds_a_planted_licence_word_and_passes_the_named_exemptions() {
    let root = licence_scratch("tree");
    plant(
        &root,
        "crates/busbar-kernel/src/gate.rs",
        "fn licence_ok() -> bool { true }\n",
    );
    plant(
        &root,
        "dist/default/tests/boot.rs",
        "const KEY: &str = \"license_key\";\n",
    );
    plant(
        &root,
        "crates/plugin-loader/src/manifest.rs",
        "/// SPDX license id.\npub struct M { pub license: String }\nconst K: &str = \"license\";\nconst U: &str = \"[--license <spdx>]\";\n",
    );
    plant(
        &root,
        "crates/busbar-plugin-test/tests/cases.rs",
        "//! C-NO-LICENCE (a) (core_src, no-licence)\n#[path = \"c_no_licence.rs\"]\nmod c_no_licence;\n",
    );
    plant(
        &root,
        "dist/default/tests/store_boots_through_min3.rs",
        "const OBSOLETE: &str = \"license_key\";\n",
    );
    plant(
        &root,
        "crates/busbar-kernel/src/plane_grants.rs",
        "fn entitlement() {}\n",
    );
    let found = super::core_src::no_licence(&root).expect("the tree reads");
    let _ = std::fs::remove_dir_all(&root);
    let files: Vec<&str> = found
        .iter()
        .map(|f| f.split(':').next().unwrap_or_default())
        .collect();
    assert_eq!(
        files,
        [
            "crates/busbar-kernel/src/gate.rs",
            "dist/default/tests/boot.rs"
        ],
        "{}",
        found.join("\n")
    );
}

/// The real engine tree names no licence (LICENCE-DESIGN §4, G0).
#[test]
fn the_real_tree_names_no_licence() {
    let found = super::core_src::no_licence(&repo_root()).expect("the tree reads");
    assert!(found.is_empty(), "{}", found.join("\n"));
}

// ---- the LOC report ------------------------------------------------------------------------------------------------

#[test]
fn production_and_test_lines_are_counted_apart() {
    let source = "// comment\n\nfn a() {\n    1\n}\n#[cfg(test)]\nmod tests {\n    fn t() {\n        2\n    }\n}\nfn b() {}\n";
    assert_eq!(count_lines(source), (4, 6));
}

// ---- the engine conformance suites ---------------------------------------------------------------------------------

/// The release engine job runs every `testing/conformance/suites.tsv` row with `BUSBAR_BIN` and
/// `CONFORMANCE_SUITE` only; the ModernCI driver adds `CONFORMANCE_OUT`. A suite script therefore
/// derives its own output directory and never refuses, or indexes the environment, for the variable.
#[test]
fn engine_suite_scripts_do_not_require_the_drivers_output_directory() {
    let root = repo_root();
    let rows =
        std::fs::read_to_string(root.join("testing/conformance/suites.tsv")).expect("suites.tsv");
    let mut scripts = BTreeSet::new();
    for line in rows
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
    {
        let (_, command) = line.split_once('\t').expect("<suite>\t<command>");
        let script = command
            .split_whitespace()
            .find(|w| w.starts_with("testing/"))
            .expect("the command names a script under testing/");
        scripts.insert(script.to_string());
    }
    let required = ["${CONFORMANCE_OUT:?", "environ[\"CONFORMANCE_OUT\"]"];
    let mut found = Vec::new();
    for script in &scripts {
        let source = std::fs::read_to_string(root.join(script)).expect("the suite script");
        for pattern in required {
            if reads_pattern(&source, pattern) {
                found.push(format!("{script}: requires CONFORMANCE_OUT (`{pattern}`)"));
            }
        }
    }
    assert!(found.is_empty(), "{}", found.join("\n"));
}

/// A not-run verdict is red (owner, 30 Nov: a not-run is a failure, never "success"). The
/// build-attestation release evidence (was `slsa-verifier`, renamed by 11f52d5629) with no supplied
/// subject writes `not-run` and must exit non-zero, so a driver that judges exit codes (busbar-release
/// `core_release`) or a job running it never reads the not-run as green.
#[test]
fn build_attestation_not_run_exits_non_zero() {
    let root = repo_root();
    let out =
        std::env::temp_dir().join(format!("build-attestation-not-run-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);
    let status = std::process::Command::new("bash")
        .arg(root.join("testing/conformance/build-attestation.sh"))
        .current_dir(&root)
        .env_remove("BUSBAR_DEV_PROVENANCE_DIR")
        .env_remove("BUSBAR_BUILDER_PUB")
        .env("CONFORMANCE_SUITE", "build-attestation")
        .env("CONFORMANCE_OUT", &out)
        .env("CONF_HEAD", "0".repeat(40))
        .status()
        .expect("bash runs the suite");
    let verdict = std::fs::read_to_string(out.join("verdict.json")).expect("verdict.json");
    let _ = std::fs::remove_dir_all(&out);
    assert!(verdict.contains("\"not-run\""), "{verdict}");
    assert!(!status.success(), "a not-run verdict exited 0: {verdict}");
}

/// Whether `source` reads `pattern`: an occurrence followed by a plain `=` assigns the variable
/// (the script's own derived directory, exported for its children), which requires nothing.
fn reads_pattern(source: &str, pattern: &str) -> bool {
    source.match_indices(pattern).any(|(at, _)| {
        let rest = source[at + pattern.len()..].trim_start_matches([' ', '\t']);
        !(rest.starts_with('=') && !rest.starts_with("=="))
    })
}

#[test]
fn a_suite_script_assigning_conformance_out_is_not_a_reader() {
    let index = "environ[\"CONFORMANCE_OUT\"]";
    assert!(!reads_pattern(
        "os.environ[\"CONFORMANCE_OUT\"] = out\n",
        index
    ));
    assert!(reads_pattern(
        "out = os.environ[\"CONFORMANCE_OUT\"]\n",
        index
    ));
    assert!(reads_pattern(
        "if os.environ[\"CONFORMANCE_OUT\"] == x:\n",
        index
    ));
    assert!(reads_pattern(
        "os.environ[\"CONFORMANCE_OUT\"] = d\nopen(os.environ[\"CONFORMANCE_OUT\"])\n",
        index
    ));
    assert!(reads_pattern(
        "${CONFORMANCE_OUT:?unset}",
        "${CONFORMANCE_OUT:?"
    ));
}

/// Release evidence (owner ruling #16: sbom, the build provenance and its Sigstore bundles, the audit trail and
/// RBAC are release evidence on the qa build, not conformance) judges the release candidate's own `out/` (the
/// package bytes, their SBOM and signatures) through testing/release-evidence/run.sh, never a build of its own.
/// With nothing to judge, every row is red: the job exits non-zero, the record still says why, and no row
/// falls back to building a subject (no cargo on PATH, so a fallback build would show as a failed command).
/// D7: the SBOM is also held to the binary it describes (`sbom-binary`: the shipped binary's embedded dependency list).
#[test]
fn release_evidence_judges_the_candidate_out_and_red_fails() {
    let root = repo_root();
    let run = root.join("testing/release-evidence/run.sh");
    let work = std::env::temp_dir().join(format!("release-evidence-empty-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    let (out, evidence, bin) = (work.join("out"), work.join("evidence"), work.join("bin"));
    std::fs::create_dir_all(&out).expect("out");
    std::fs::create_dir_all(&bin).expect("bin");
    for tool in ["cargo", "rustc"] {
        let shim = bin.join(tool);
        std::fs::write(
            &shim,
            "#!/bin/sh\necho \"$0 was run: release evidence built a subject\" >&2\nexit 97\n",
        )
        .expect("shim");
        let mode = <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o755);
        std::fs::set_permissions(&shim, mode).expect("chmod");
    }
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let result = std::process::Command::new("bash")
        .arg(&run)
        .arg(&out)
        .arg(&evidence)
        .current_dir(&root)
        .env("PATH", path)
        .env("CI", "true")
        .env("BUSBAR_RELEASE", "false")
        .env("TIER", "qa")
        .env("CI_COMMIT_SHA", "0".repeat(40))
        .output()
        .expect("bash runs testing/release-evidence/run.sh");
    let stderr = String::from_utf8_lossy(&result.stderr).into_owned();
    let record = std::fs::read_to_string(evidence.join("record.json")).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&work);
    assert!(
        !result.status.success(),
        "an empty candidate exited 0: {record}"
    );
    assert!(
        !stderr.contains("was run: release evidence built a subject"),
        "{stderr}"
    );
    for id in [
        "release-provenance",
        "sbom",
        "sbom-binary",
        "evidence-audit-trail",
        "evidence-rbac",
    ] {
        assert!(
            record.contains(&format!("\"id\": \"{id}\"")),
            "{id} missing from {record}"
        );
    }
    assert!(
        record.contains("\"kind\": \"release-evidence\""),
        "{record}"
    );
    assert!(record.contains("\"origin\": \"ours\""), "{record}");
    assert!(record.contains("\"pass\": 0"), "{record}");
    let sbom = std::fs::read_to_string(root.join("testing/sbom/sbom.sh")).expect("sbom.sh");
    assert!(
        sbom.contains("BUSBAR_SBOM_SUBJECT"),
        "sbom.sh judges no release SBOM"
    );
}
