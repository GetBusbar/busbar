// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `test-libs`: the pure halves (the contract patches, the env file, the carrier, the fixture key and
//! configuration) over planted inputs, and the table over the real tree.

use std::path::{Path, PathBuf};

use super::*;

const LOCK: &str = r#"
version = 4

[[package]]
name = "busbar-contract"
version = "1.6.0"
source = "git+https://git.getbusbar.dev/GetBusbar/busbar.git?rev=c7d7883#c7d7883cd987e0611ae46d14ce8242a9f06325e0"

[[package]]
name = "busbar-plugin-abi"
version = "1.6.0"
source = "git+https://github.com/GetBusbar/busbar#c7d7883cd987e0611ae46d14ce8242a9f06325e0"

[[package]]
name = "busbar-contract"
version = "1.6.0"
source = "git+https://git.getbusbar.dev/GetBusbar/busbar.git#c7d7883cd987e0611ae46d14ce8242a9f06325e0"

[[package]]
name = "busbar-store-sqlite-plugin"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "busbar-release-plugin"
version = "0.1.0"
source = "git+https://git.getbusbar.dev/GetBusbar/busbar-release.git#0000000000000000000000000000000000000000"
"#;

fn members() -> Vec<(String, String)> {
    vec![
        ("busbar-contract".into(), "/w/crates/busbar-contract".into()),
        (
            "busbar-plugin-abi".into(),
            "/w/crates/busbar-plugin-abi".into(),
        ),
        ("busbar-kernel".into(), "/w/crates/busbar-kernel".into()),
    ]
}

#[test]
fn every_busbar_crate_the_lock_reaches_is_patched_to_this_tree_under_both_urls() {
    let patches = contract_patches(&members(), LOCK).expect("patches");
    assert_eq!(
        patches,
        vec![
            r#"--config=patch."https://github.com/GetBusbar/busbar".busbar-contract.path="/w/crates/busbar-contract""#,
            r#"--config=patch."https://git.getbusbar.dev/GetBusbar/busbar.git".busbar-contract.path="/w/crates/busbar-contract""#,
            r#"--config=patch."https://github.com/GetBusbar/busbar".busbar-plugin-abi.path="/w/crates/busbar-plugin-abi""#,
            r#"--config=patch."https://git.getbusbar.dev/GetBusbar/busbar.git".busbar-plugin-abi.path="/w/crates/busbar-plugin-abi""#,
        ],
        "one crate once, both source URLs, busbar-release and registry crates untouched"
    );
}

#[test]
fn a_busbar_crate_this_tree_does_not_carry_is_a_failure_not_a_skip() {
    let lock = LOCK.replace("busbar-plugin-abi", "busbar-gone");
    let error = contract_patches(&members(), &lock).expect_err("a missing crate refuses");
    assert!(error.contains("busbar-gone"), "{error}");
    assert!(
        contract_patches(&members(), "version = 4\n").is_err(),
        "a lock that names no busbar crate is not a plugin of this engine"
    );
}

#[test]
fn the_env_file_holds_tree_relative_paths_and_resolves_against_the_run_directory() {
    let root = Path::new("/builds/GetBusbar/busbar");
    let text = env_file(
        root,
        &[
            (
                "BUSBAR_TEST_SQLITE_CDYLIB".into(),
                root.join("target/test-libs/sqlite/debug/libbusbar_store_sqlite_plugin.so"),
            ),
            (
                "BUSBAR_NATIVE_LISTENER_FIXTURE".into(),
                root.join("target/test-libs/native-listener-fixture/fixture"),
            ),
        ],
    )
    .expect("render");
    assert_eq!(
        text,
        "BUSBAR_TEST_SQLITE_CDYLIB=target/test-libs/sqlite/debug/libbusbar_store_sqlite_plugin.so\n\
         BUSBAR_NATIVE_LISTENER_FIXTURE=target/test-libs/native-listener-fixture/fixture\n"
    );
    let read = read_env(&text, Path::new("/elsewhere")).expect("parse");
    assert_eq!(
        read,
        vec![
            (
                "BUSBAR_TEST_SQLITE_CDYLIB".to_string(),
                Path::new(
                    "/elsewhere/target/test-libs/sqlite/debug/libbusbar_store_sqlite_plugin.so"
                )
                .to_path_buf()
            ),
            (
                "BUSBAR_NATIVE_LISTENER_FIXTURE".to_string(),
                Path::new("/elsewhere/target/test-libs/native-listener-fixture/fixture")
                    .to_path_buf()
            ),
        ]
    );
    assert!(read_env("NOT A LINE\n", Path::new("/x")).is_err());
    assert!(
        env_file(root, &[("X".into(), "/outside/lib.so".into())]).is_err(),
        "a library outside the tree cannot travel as an artifact"
    );
}

#[test]
fn the_http_carrier_is_read_from_the_distribution_packaging() {
    let manifest = "[package]\nname = \"busbar-default\"\n\n[package.metadata.busbar.carriers]\nhttp = \"busbar-transport-http\"\nrtc = \"x\"\n";
    assert_eq!(
        http_carrier(manifest).as_deref(),
        Some("busbar-transport-http")
    );
    assert_eq!(http_carrier("[package]\nname = \"x\"\n"), None);
}

#[test]
fn the_fixture_key_public_half_matches_openssl() {
    // openssl pkey -inform DER -pubout over the RFC 8410 wrapping of the 0x5a seed (the shell's derivation).
    assert_eq!(
        fixture_public_key().expect("derive"),
        "0d7550754e0800a5d237eef5826035766b9b3e5a15868a940ab289958788e3b0"
    );
}

#[test]
fn the_native_listener_configuration_trusts_exactly_the_packed_store() {
    let config = native_listener_config(&NativeListener {
        repo: "busbar-store-sqlite",
        db: "/f/application.sqlite",
        plugins: "/f/plugins",
        public_key: "ab",
        sha256: "cd",
    });
    let value =
        json::parse_value(config.as_bytes()).expect("the configuration is JSON (and so YAML)");
    assert_eq!(
        value["store"]["module"].as_str(),
        Some("busbar-store-sqlite")
    );
    assert_eq!(
        value["store"]["settings"]["db_path"].as_str(),
        Some("/f/application.sqlite")
    );
    assert_eq!(value["listen"].as_str(), Some("127.0.0.1:8080"));
    assert_eq!(value["auth"]["chain"][0].as_str(), Some("anonymous"));
    let plugins = &value["plugins"];
    assert_eq!(plugins["enabled"].as_bool(), Some(true));
    assert_eq!(plugins["dir"].as_str(), Some("/f/plugins"));
    assert_eq!(plugins["trust"]["allow_untrusted"].as_bool(), Some(false));
    let publisher = &plugins["trust"]["publishers"][0];
    assert_eq!(publisher["name"].as_str(), Some(FIXTURE_PUBLISHER));
    assert_eq!(
        publisher["plugins"][0].as_str(),
        Some("busbar-store-sqlite")
    );
    assert_eq!(publisher["keys"][0]["public_key"].as_str(), Some("ab"));
    assert_eq!(publisher["keys"][0]["revoked"].as_bool(), Some(false));
    assert_eq!(
        plugins["fetch"][0]["url"].as_str(),
        Some("https://distribution-fixtures.example/busbar-store-sqlite.tar.gz")
    );
    assert_eq!(plugins["fetch"][0]["sha256"].as_str(), Some("cd"));
}

#[test]
fn every_table_row_is_one_row_of_the_product_vector() {
    let root = crate::repo_root();
    let pins = std::fs::read(root.join(PINS)).expect("read the product vector");
    let pins = json::parse_value(&pins).expect("the product vector is JSON");
    for row in PRODUCTS {
        let pin = product_pin(&pins, row.repo).expect(row.repo);
        assert_eq!(pin.repo, row.repo);
        assert!(pin.image.ends_with(".so"), "{}: {}", row.repo, pin.image);
    }
}

#[test]
fn every_variable_a_test_reads_is_provisioned_by_a_row() {
    let provided: Vec<&str> = PRODUCTS
        .iter()
        .map(|row| row.variable)
        .chain(EXAMPLES.iter().map(|set| set.variable))
        .chain([NATIVE_LISTENER_VARIABLE])
        .collect();
    for variable in [
        "BUSBAR_TEST_HOOK_WEBREQUEST_CDYLIB",
        "BUSBAR_TEST_HOOK_REPLACEMENT_CDYLIB",
        "BUSBAR_NATIVE_LISTENER_FIXTURE",
        "BUSBAR_TEST_SQLITE_CDYLIB",
        "BUSBAR_TEST_REF_AUTH_CDYLIB",
        "BUSBAR_TEST_PLANE_RECORDING_CDYLIB",
        "BUSBAR_TEST_PLANE_CREDENTIAL_CDYLIB",
        "BUSBAR_TEST_FIXTURE_VERIFIER_CDYLIB",
        "BUSBAR_TEST_AUTH_OIDC_CDYLIB",
        "BUSBAR_TEST_FIXTURE_STORE_SECOND_CDYLIB",
        "BUSBAR_TEST_PLANE_DELEGATE_SQUAT_CDYLIB",
        "BUSBAR_TEST_EXPORT_OTLP_CDYLIB",
    ] {
        assert!(provided.contains(&variable), "{variable} has no row");
    }
    let mut sorted = provided.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(
        sorted.len(),
        provided.len(),
        "a variable is provisioned twice"
    );
}

/// Every image build shares one cargo target directory, so a crate the twelve product images, the pack
/// tool and the in-tree examples have in common (busbar-ffi, serde, zerocopy, ...) compiles once per
/// job, not once per build: one target directory per build compiled 1145 crates for 331 distinct ones
/// (macos-native job 211615, 889 s of test-libs). Each image keeps its own file: the product images
/// are distinct names (asserted here), the examples land under `examples/`.
#[test]
fn every_image_build_shares_one_cargo_target_dir() {
    let root = Path::new("/tree");
    let builds = PRODUCTS
        .iter()
        .map(|row| row.name)
        .chain(["native-listener-fixture", "recording-plane"]);
    let mut dirs: Vec<PathBuf> = builds.map(|build| build_dir(root, build)).collect();
    dirs.dedup();
    assert_eq!(dirs, vec![root.join("target/test-libs/build")]);
    let pins = std::fs::read(crate::repo_root().join(PINS)).expect("read the product vector");
    let pins = json::parse_value(&pins).expect("the product vector is JSON");
    let mut images: Vec<String> = PRODUCTS
        .iter()
        .map(|row| product_pin(&pins, row.repo).expect(row.repo).image)
        .collect();
    images.sort();
    let count = images.len();
    images.dedup();
    assert_eq!(images.len(), count, "two product images share a file name");
}
