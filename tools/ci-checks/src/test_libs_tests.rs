// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `test-libs`: the pure halves (the contract patches, the env file, the carrier, the fixture key and
//! configuration) over planted inputs, and the table over the real tree.

use std::path::Path;

use super::*;

const LOCK: &str = r#"
version = 4

[[package]]
name = "busbar-contract"
version = "1.6.0"
source = "git+https://github.com/GetBusbar/busbar.git?rev=c7d7883#c7d7883cd987e0611ae46d14ce8242a9f06325e0"

[[package]]
name = "busbar-plugin-abi"
version = "1.6.0"
source = "git+https://github.com/GetBusbar/busbar#c7d7883cd987e0611ae46d14ce8242a9f06325e0"

[[package]]
name = "busbar-contract"
version = "1.6.0"
source = "git+https://github.com/GetBusbar/busbar.git#c7d7883cd987e0611ae46d14ce8242a9f06325e0"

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
source = "git+https://github.com/example-private/busbar-release.git#0000000000000000000000000000000000000000"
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
            r#"--config=patch."https://github.com/GetBusbar/busbar.git".busbar-contract.path="/w/crates/busbar-contract""#,
            r#"--config=patch."https://github.com/GetBusbar/busbar".busbar-plugin-abi.path="/w/crates/busbar-plugin-abi""#,
            r#"--config=patch."https://github.com/GetBusbar/busbar.git".busbar-plugin-abi.path="/w/crates/busbar-plugin-abi""#,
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

/// Every image build shares one cargo target directory, so a crate the thirteen product images, the pack
/// tool and the in-tree examples have in common (busbar-ffi, serde, zerocopy, ...) compiles once per
/// job, not once per build: one target directory per build compiled 1145 crates for 331 distinct ones
/// (macos-native job 211615, 889 s of test-libs). Each image keeps its own file: the product images
/// are distinct names (asserted here), the examples land under `examples/`.
#[test]
fn every_image_build_shares_one_cargo_target_dir() {
    let root = Path::new("/tree");
    assert_eq!(build_dir(root), root.join("target/test-libs/build"));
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

#[test]
fn the_dll_suffix_follows_the_target_not_the_host() {
    assert_eq!(
        target_dll_suffix(Some("x86_64-unknown-linux-gnu")),
        Ok(".so")
    );
    assert_eq!(
        target_dll_suffix(Some("aarch64-unknown-linux-musl")),
        Ok(".so")
    );
    assert_eq!(
        target_dll_suffix(Some("aarch64-apple-darwin")),
        Ok(".dylib")
    );
    assert_eq!(
        target_dll_suffix(Some("x86_64-pc-windows-msvc")),
        Ok(".dll")
    );
    assert_eq!(target_dll_suffix(None), Ok(std::env::consts::DLL_SUFFIX));
    assert!(target_dll_suffix(Some("wasm32-unknown-unknown")).is_err());
}

#[test]
fn images_sit_under_the_target_triple_only_when_one_is_set() {
    let dir = Path::new("target/test-libs/sqlite");
    assert_eq!(image_dir(dir, None), dir.join("debug"));
    assert_eq!(
        image_dir(dir, Some("x86_64-unknown-linux-gnu")),
        dir.join("x86_64-unknown-linux-gnu/debug")
    );
}

#[test]
fn a_pinned_linux_image_is_renamed_for_the_target_and_unset_is_the_host() {
    assert_eq!(
        target_image(
            "libbusbar_store_sqlite.so",
            Some("x86_64-unknown-linux-gnu")
        )
        .as_deref(),
        Ok("libbusbar_store_sqlite.so")
    );
    assert_eq!(
        target_image("libx.so", Some("aarch64-apple-darwin")).as_deref(),
        Ok("libx.dylib")
    );
    assert_eq!(
        target_image("libx.so", None).as_deref(),
        Ok(format!("libx{}", std::env::consts::DLL_SUFFIX).as_str())
    );
    assert_eq!(target_image("other.bin", None).as_deref(), Ok("other.bin"));
}

#[test]
fn every_cargo_build_gets_the_target_flag_only_when_one_is_set() {
    assert!(target_args(None).is_empty());
    assert_eq!(
        target_args(Some("x86_64-unknown-linux-gnu")),
        ["--target", "x86_64-unknown-linux-gnu"]
    );
}

#[test]
fn the_cargo_override_may_be_a_program_or_a_subcommand() {
    assert_eq!(cargo_words(None), ["cargo"]);
    assert_eq!(cargo_words(Some("")), ["cargo"]);
    assert_eq!(cargo_words(Some("cargo-zigbuild")), ["cargo-zigbuild"]);
    assert_eq!(cargo_words(Some("cargo zigbuild")), ["cargo", "zigbuild"]);
}

/// A14 hermetic: test-libs builds each product image from a committed patched lock
/// (`ci/test-libs/<repo>.Cargo.lock`), so a run of one tree resolves nothing against the live
/// crates.io index (it "Locked 128 packages to latest compatible versions" in job 255092).
#[test]
fn every_product_row_has_a_committed_patched_lock() {
    let dir = crate::repo_root().join("ci/test-libs");
    let missing: Vec<&str> = PRODUCTS
        .iter()
        .filter(|row| {
            !dir.join(format!("{}.Cargo.lock", row.repo)).is_file()
                || !dir.join(format!("{}.base", row.repo)).is_file()
        })
        .map(|row| row.repo)
        .collect();
    assert!(
        missing.is_empty(),
        "no committed patched lock (ci/test-libs/<repo>.Cargo.lock and .base) for {missing:?}: \
         commit the ones the test-libs job left in ci-reports/test-libs-locks/"
    );
}

#[test]
fn a_committed_lock_stands_in_only_for_the_pin_it_was_derived_from() {
    let (lock, base) = committed_lock(Path::new("/r"), "busbar-store-sqlite");
    assert_eq!(
        lock,
        Path::new("/r/ci/test-libs/busbar-store-sqlite.Cargo.lock")
    );
    assert_eq!(base, Path::new("/r/ci/test-libs/busbar-store-sqlite.base"));
    assert!(lock_base_matches("ab12\n", "ab12"));
    assert!(
        !lock_base_matches("ab12\n", "cd34"),
        "a repin makes the lock stale"
    );
    assert!(!lock_base_matches("", ""), "no base, no pin: never fresh");
}

/// OWNER R5 (#14, #18): engine-green is the engine solo. An engine dev, MR or train pipeline builds only the in-tree
/// kind fixtures (`busbar-plugin-test` and loader examples); no companion product plugin is fetched or compiled, and
/// no native-listener fixture is packed from one. Only the crate busbar's bin tests and dist/default's tests read the
/// product rows, and both compile only in the release candidate's bundle (`.bundle-tests`: SIGN_ENV and a tag).
#[test]
fn an_engine_pipeline_provisions_no_companion_plugin() {
    let env = |pairs: &'static [(&'static str, &'static str)]| {
        move |name: &str| {
            pairs
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_owned())
        }
    };
    assert!(!provisions_bundle(env(&[])), "a bare run");
    assert!(
        !provisions_bundle(env(&[
            ("CI_PIPELINE_SOURCE", "merge_request_event"),
            ("CI_COMMIT_REF_NAME", "mr/x")
        ])),
        "an MR or train pipeline"
    );
    assert!(
        !provisions_bundle(env(&[
            ("CI_PIPELINE_SOURCE", "push"),
            ("CI_COMMIT_BRANCH", "dev")
        ])),
        "a dev push pipeline"
    );
    assert!(
        !provisions_bundle(env(&[("SIGN_ENV", "rehearsal")])),
        "the dev release rehearsal only builds the bundle; it runs no bundle test"
    );
    assert!(
        !provisions_bundle(env(&[("CI_COMMIT_TAG", "x"), ("SIGN_ENV", "")])),
        "a tag with no signing environment is not a release candidate"
    );
}

#[test]
fn the_release_candidate_provisions_the_bundle_rows() {
    let rc = |name: &str| match name {
        "SIGN_ENV" => Some("qa".to_owned()),
        "CI_COMMIT_TAG" => Some("v1.6.0-rc.3".to_owned()),
        _ => None,
    };
    assert!(
        provisions_bundle(rc),
        "an rc tag runs the bundle's root tests"
    );
    let finals = |name: &str| match name {
        "SIGN_ENV" => Some("prod".to_owned()),
        "CI_COMMIT_TAG" => Some("v1.6.0".to_owned()),
        _ => None,
    };
    assert!(provisions_bundle(finals), "a final tag runs them too");
    let dev_push = |name: &str| match name {
        "CI_PIPELINE_SOURCE" => Some("push".to_owned()),
        "CI_COMMIT_BRANCH" => Some("dev".to_owned()),
        "CI_COMMIT_REF_PROTECTED" => Some("true".to_owned()),
        _ => None,
    };
    assert!(
        provisions_bundle(dev_push),
        "a protected dev push runs macos-root and needs the bundle product rows"
    );
}

#[test]
fn an_explicit_test_libs_bundle_opt_in_provisions_the_bundle_rows() {
    let opt = |value: &'static str| {
        move |name: &str| (name == "TEST_LIBS_BUNDLE").then(|| value.to_owned())
    };
    assert!(provisions_bundle(opt("1")), "TEST_LIBS_BUNDLE=1 opts in");
    for other in ["", "0", "true", "yes", " 1", "1 "] {
        assert!(
            !provisions_bundle(opt(other)),
            "{other:?} is not the opt-in"
        );
    }
    assert!(
        !provisions_bundle(|_| None),
        "unset, with no signing environment and no tag"
    );
}

#[test]
fn a_source_declaring_the_engine_green_tag_matches_the_pin_that_tag_resolves_to() {
    let sha = "64b59aaf6017e67b356160da7e41d9b3e730be80";
    let other = "407f4613352ef2960984e4876fde31ce5a633e15";
    assert!(declared_sdk_matches(&format!("{sha} 1.6.0\n"), sha, None));
    assert!(declared_sdk_matches("candidate 1.6.0", sha, None));
    assert!(declared_sdk_matches("engine-green 1.6.0\n", sha, Some(sha)));
    assert!(
        !declared_sdk_matches("engine-green 1.6.0", other, Some(sha)),
        "engine-green names the tag's commit, not another pin"
    );
    assert!(
        !declared_sdk_matches("engine-green 1.6.0", sha, None),
        "an unresolvable tag matches nothing"
    );
    assert!(!declared_sdk_matches(
        &format!("{other} 1.6.0"),
        sha,
        Some(sha)
    ));
}

#[test]
fn oidc_product_pin_matches_current_engine_green_tag() {
    let pins = std::fs::read(crate::repo_root().join(PINS)).expect("read the product vector");
    let pins = json::parse_value(&pins).expect("the product vector is JSON");
    let pin = product_pin(&pins, "busbar-auth-oidc").expect("busbar-auth-oidc pin");
    assert!(
        declared_sdk_matches(
            "engine-green 1.6.0",
            &pin.sdk,
            Some("45a6613c2874fcf2510793436b05e35e997c4840"),
        ),
        "busbar-auth-oidc tracks engine-green (45a6613c2874fcf2510793436b05e35e997c4840)"
    );
}

#[test]
fn bundle_consumers_require_every_product_and_the_native_listener_fixture() {
    let all: Vec<_> = PRODUCTS
        .iter()
        .map(|row| row.variable)
        .chain(std::iter::once(NATIVE_LISTENER_VARIABLE))
        .map(|name| (name.to_owned(), std::path::PathBuf::from("fixture")))
        .collect();
    assert!(require_bundle_env(&all).is_ok());
    for (missing, _) in &all {
        let partial: Vec<_> = all
            .iter()
            .filter(|(name, _)| name != missing)
            .cloned()
            .collect();
        let err = require_bundle_env(&partial).expect_err("missing required bundle fixture");
        assert!(err.contains(missing), "{err}");
        assert!(err.contains("TEST_LIBS_BUNDLE=1"), "{err}");
    }
    assert!(
        require_bundle_env(&[]).is_err(),
        "an engine-only manifest is not bundle evidence"
    );
}
