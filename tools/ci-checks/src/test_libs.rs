// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `test-libs` and `with-test-libs <command>...`: the plugin images the root and dist/default tests
//! load by variable (owner rule CI-YAML-ONLY: this replaces `scripts/test-libs.sh`; PM TEST-LIBS-TO-RUST).
//!
//! `test-libs` builds every image once, in the debug profile, and writes `target/test-libs/env`, one
//! `VARIABLE=tree-relative path` line each. A miss is a finding (the CI job fails), never a skipped test.
//!
//! - The product rows are each product's own plugin crate at its pin in `scripts/ci-product-pins.json`:
//!   the lock is checked against the pin, the source's `.busbar-ref` against the cohort SDK, and the
//!   crate is built `--features dropped-in` with every busbar crate its lock reaches patched to THIS
//!   tree's crate of the same name (both source URLs a plugin may name busbar by), so the image carries
//!   the engine contract under test. A source that no longer compiles against this tree is a finding
//!   (the plugin needs its repin), never a stale image staged.
//! - The in-tree rows are `busbar-plugin-test` examples and `busbar-plugin-loader`'s examples.
//! - The native-listener fixture: the sqlite image packed and signed with the fixture key, and the
//!   configuration that trusts exactly it.
//!
//! `with-test-libs` reads that file, resolves each path against the current directory and runs the
//! command with the variables set; its exit status is the command's (nextest's 100 stays 100).
//!
//! Reads `TEST_LIBS_GIT` (where the product repositories are; default `$CI_SERVER_URL/GetBusbar`).
//! Writes `ci-reports/house/test-libs.sha256` and `ci-reports/house/source.jsonl` (test fixtures, not
//! shipping evidence).

#![allow(dead_code, unused_imports)] // RED commit only: the port in the next commit uses every item

use std::path::{Path, PathBuf};
use std::process::Command;

use busbar_contract::json::{self, JsonContainerTrait as _, JsonValueTrait as _};

use crate::Outcome;

pub(crate) const PINS: &str = "scripts/ci-product-pins.json";
const OUT: &str = "target/test-libs";
pub(crate) const ENV: &str = "target/test-libs/env";
pub(crate) const FIXTURE_PUBLISHER: &str = "distribution-fixture";
pub(crate) const NATIVE_LISTENER_VARIABLE: &str = "BUSBAR_NATIVE_LISTENER_FIXTURE";
/// The fixture signing seed (test key; not shipping evidence).
const FIXTURE_SEED: [u8; 32] = [0x5a; 32];
const BUSBAR_URLS: [&str; 2] = [
    "https://github.com/GetBusbar/busbar",
    "https://git.getbusbar.dev/GetBusbar/busbar.git",
];

/// A product plugin row: the variable the tests read and the product repository.
pub(crate) struct Product {
    pub(crate) name: &'static str,
    pub(crate) variable: &'static str,
    pub(crate) repo: &'static str,
}

const fn product(name: &'static str, variable: &'static str, repo: &'static str) -> Product {
    Product {
        name,
        variable,
        repo,
    }
}

pub(crate) const PRODUCTS: [Product; 12] = [
    product("sqlite", "BUSBAR_TEST_SQLITE_CDYLIB", "busbar-store-sqlite"),
    product("mysql", "BUSBAR_TEST_MYSQL_CDYLIB", "busbar-store-mysql"),
    product(
        "ws",
        "BUSBAR_TEST_TRANSPORT_WS_CDYLIB",
        "busbar-transport-ws",
    ),
    product(
        "webhook-signature",
        "BUSBAR_TEST_AUTH_WEBHOOK_SIGNATURE_CDYLIB",
        "busbar-auth-webhook-signature",
    ),
    product(
        "webrequest",
        "BUSBAR_TEST_HOOK_WEBREQUEST_CDYLIB",
        "busbar-hook-webrequest",
    ),
    product("oidc", "BUSBAR_TEST_AUTH_OIDC_CDYLIB", "busbar-auth-oidc"),
    product(
        "sigv4",
        "BUSBAR_TEST_AUTH_SIGV4_CDYLIB",
        "busbar-auth-sigv4",
    ),
    product(
        "oauth",
        "BUSBAR_TEST_AUTH_OAUTH_CDYLIB",
        "busbar-auth-oauth",
    ),
    product(
        "export-prometheus",
        "BUSBAR_TEST_EXPORT_PROMETHEUS_CDYLIB",
        "busbar-export-prometheus",
    ),
    product(
        "export-webhook",
        "BUSBAR_TEST_EXPORT_WEBHOOK_CDYLIB",
        "busbar-export-webhook",
    ),
    product(
        "export-file",
        "BUSBAR_TEST_EXPORT_FILE_CDYLIB",
        "busbar-export-file",
    ),
    product(
        "export-otlp",
        "BUSBAR_TEST_EXPORT_OTLP_CDYLIB",
        "busbar-export-otlp",
    ),
];

/// A `busbar-plugin-test` example image and the variable that names it.
pub(crate) struct Example {
    pub(crate) example: &'static str,
    pub(crate) variable: &'static str,
}

const fn example(example: &'static str, variable: &'static str) -> Example {
    Example { example, variable }
}

pub(crate) const EXAMPLES: [Example; 18] = [
    example("recording_plane", "BUSBAR_TEST_PLANE_RECORDING_CDYLIB"),
    example("open_body_plane", "BUSBAR_TEST_OPEN_BODY_PLANE_CDYLIB"),
    example("ref_auth_image", "BUSBAR_TEST_REF_AUTH_CDYLIB"),
    example(
        "fixture_verifier_image",
        "BUSBAR_TEST_FIXTURE_VERIFIER_CDYLIB",
    ),
    example("ref_export_image", "BUSBAR_TEST_REF_EXPORT_CDYLIB"),
    example(
        "ref_export_pull_image",
        "BUSBAR_TEST_REF_EXPORT_PULL_CDYLIB",
    ),
    example(
        "ref_export_dest_image",
        "BUSBAR_TEST_REF_EXPORT_DEST_CDYLIB",
    ),
    example("ref_auth_io_image", "BUSBAR_TEST_REF_AUTH_IO_CDYLIB"),
    example(
        "ref_login_redirect_image",
        "BUSBAR_TEST_REF_LOGIN_REDIRECT_CDYLIB",
    ),
    example(
        "ref_login_credential_image",
        "BUSBAR_TEST_REF_LOGIN_CREDENTIAL_CDYLIB",
    ),
    example("fixture_store_image", "BUSBAR_TEST_FIXTURE_STORE_CDYLIB"),
    example(
        "fixture_store_second_image",
        "BUSBAR_TEST_FIXTURE_STORE_SECOND_CDYLIB",
    ),
    example("witness_plane", "BUSBAR_TEST_WITNESS_PLANE_CDYLIB"),
    example(
        "issuer_squat_plane",
        "BUSBAR_TEST_PLANE_ISSUER_SQUAT_CDYLIB",
    ),
    example(
        "delegate_squat_plane",
        "BUSBAR_TEST_PLANE_DELEGATE_SQUAT_CDYLIB",
    ),
    example("credential_plane", "BUSBAR_TEST_PLANE_CREDENTIAL_CDYLIB"),
    example("widgets_plane", "BUSBAR_TEST_PLANE_WIDGETS_CDYLIB"),
    example("replacement_hook", "BUSBAR_TEST_HOOK_REPLACEMENT_CDYLIB"),
];

/// One product row of the product vector.
pub(crate) struct Pin {
    pub(crate) repo: String,
    pub(crate) commit: String,
    pub(crate) package: String,
    pub(crate) image: String,
    pub(crate) alias: String,
    pub(crate) lock_sha256: String,
    pub(crate) sdk: String,
}

fn hex_of(value: &json::Value, len: usize, what: &str) -> Result<String, String> {
    value
        .as_str()
        .filter(|s| s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .map(str::to_owned)
        .ok_or_else(|| format!("{what} is not {len} lowercase hex digits"))
}

// RED: the tests below land first; the port follows in the next commit.
const NOT_PORTED: &str = "test-libs: not ported yet";

pub(crate) fn product_pin(_pins: &json::Value, _repo: &str) -> Result<Pin, String> {
    Err(NOT_PORTED.to_owned())
}

pub(crate) fn contract_patches(
    _members: &[(String, String)],
    _lock: &str,
) -> Result<Vec<String>, String> {
    Err(NOT_PORTED.to_owned())
}

pub(crate) fn env_file(_root: &Path, _entries: &[(String, PathBuf)]) -> Result<String, String> {
    Err(NOT_PORTED.to_owned())
}

pub(crate) fn read_env(_text: &str, _base: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    Err(NOT_PORTED.to_owned())
}

pub(crate) fn http_carrier(_manifest: &str) -> Option<String> {
    None
}

pub(crate) fn fixture_public_key() -> Result<String, String> {
    Err(NOT_PORTED.to_owned())
}

pub(crate) struct NativeListener<'a> {
    pub(crate) repo: &'a str,
    pub(crate) db: &'a str,
    pub(crate) plugins: &'a str,
    pub(crate) public_key: &'a str,
    pub(crate) sha256: &'a str,
}

pub(crate) fn native_listener_config(_fixture: &NativeListener<'_>) -> String {
    String::new()
}

pub(crate) fn test_libs(_root: &Path) -> Outcome {
    Err(NOT_PORTED.to_owned())
}

pub(crate) fn with_test_libs(_args: &[String]) -> Result<i32, String> {
    Err(NOT_PORTED.to_owned())
}

#[cfg(test)]
#[path = "test_libs_tests.rs"]
mod tests;
