// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-LOGIN-PKCE (ABI-MIN3-INTERFACE §14, E01 phase 2): core mints the nonce and the state key of a login, and no
//! PKCE value; a login plugin mints its own PKCE pair and keeps the verifier in its STATE, which core seals and
//! hands back. The auth plugins' arms run in their repos.
//!
//! W1-K10's arms: for a caller-connection BEGIN, BEGIN carries core's L_NONCE and state key, the plugin's REDIRECT URL
//! carries the challenge it minted, COMPLETE carries the same L_NONCE and the plugin's own STATE back, from which
//! it reads the verifier whose S256 is that challenge; no STATE holds core's nonce; and core's two minting
//! functions have exactly one definition, and no production code in core calls the S256 one or mints a verifier
//! (since a71ebdc5f5 the hosted login drives the native doors and mints only its state and nonce). The hosted
//! REDIRECT login half (BEGIN/COMPLETE through an auth port) lands with the auth switch-over.
//!
//! WBS rule 10: each arm is ignored for the task that lands the last piece it needs; that task writes
//! the arm's body and un-ignores it in its own MR (red first, then green).

use std::path::Path;

use busbar_kernel::connections::{pkce, CallbackAnswer};

use crate::k10_rig::{connect, runtime, Deployment};

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn connect_hands_the_plugin_a_core_nonce_and_no_pkce() {
    let rt = runtime();
    let deployment = rt.block_on(Deployment::new());
    let conns = deployment.connections();
    assert_eq!(
        connect(&rt, &deployment, &conns, "&iss=https://as.example"),
        CallbackAnswer::Connected {
            location: "/".into()
        }
    );
    let seen = deployment.seen();
    let challenge = seen.challenge.expect("the plugin minted its own challenge");
    let nonce = seen.begin_nonce.expect("BEGIN carried L_NONCE");
    let verifier = seen
        .verifier
        .expect("COMPLETE handed the plugin its own STATE, with its verifier");
    assert_eq!(seen.complete_nonce.as_deref(), Some(nonce.as_str()));
    assert_eq!(pkce::code_challenge_s256(&verifier), challenge);
    assert_eq!(verifier.len(), 43, "32 random bytes, base64url");
    assert_eq!(challenge.len(), 43);
    assert!(!seen.states.is_empty());
    for state in &seen.states {
        assert!(
            !contains(state, nonce.as_bytes()),
            "no STATE holds the nonce"
        );
    }
}

fn rust_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    let entries = std::fs::read_dir(dir)
        .unwrap_or_else(|error| panic!("cannot enumerate {}: {error}", dir.display()));
    for entry in entries {
        let entry = entry
            .unwrap_or_else(|error| panic!("cannot read entry under {}: {error}", dir.display()));
        let path = entry.path();
        let metadata = std::fs::metadata(&path)
            .unwrap_or_else(|error| panic!("cannot inspect {}: {error}", path.display()));
        if metadata.is_dir() {
            if path
                .file_name()
                .is_some_and(|n| n == "target" || n == "tests")
            {
                continue;
            }
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn core_mints_pkce_in_exactly_one_place() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/");
    let mut files = Vec::new();
    for krate in std::fs::read_dir(crates).expect("crates/") {
        let krate = krate.expect("read crate directory entry");
        // The conformance runner is not core: a test tool the product never links (busbar-contract's
        // test_seal_is_dev_only keeps it a leaf) that checks a plugin's PKCE pair from outside, so it computes
        // the S256 of the verifier the plugin sent to judge the plugin's challenge.
        if krate.file_name() == "busbar-plugin-conformance" {
            continue;
        }
        if krate.file_type().expect("crate entry type").is_dir() {
            rust_files(&krate.path().join("src"), &mut files);
        }
    }
    let mut definitions: Vec<(String, &str)> = Vec::new();
    let mut callers: Vec<String> = Vec::new();
    let mut verifier_minters: Vec<String> = Vec::new();
    let mut s256_hashers: Vec<String> = Vec::new();
    let mut state_minters: Vec<String> = Vec::new();
    for file in &files {
        let text = std::fs::read_to_string(file)
            .unwrap_or_else(|error| panic!("cannot read {}: {error}", file.display()));
        for name in ["fn random_b64url(", "fn code_challenge_s256("] {
            if text.contains(name) {
                definitions.push((file.display().to_string(), name));
            }
        }
        // A `#[cfg(test)]` module file under src/ (`tests.rs`, `*_tests.rs`) is test code, not a production caller.
        let stem = file.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        if stem == "tests" || stem.ends_with("_tests") {
            continue;
        }
        let shown = file.display().to_string();
        if text
            .replace("fn code_challenge_s256(", "")
            .contains("code_challenge_s256(")
        {
            callers.push(shown.clone());
        }
        if text.contains("VERIFIER_BYTES)") {
            verifier_minters.push(shown.clone());
        }
        if text
            .lines()
            .any(|line| line.contains("sha256(") && line.contains("verifier.as_bytes()"))
        {
            s256_hashers.push(shown.clone());
        }
        if text.contains("pkce::random_b64url(pkce::STATE_BYTES)") {
            state_minters.push(shown);
        }
    }
    assert_eq!(
        definitions.len(),
        2,
        "each minting function is defined once: {definitions:?}"
    );
    assert!(
        definitions
            .iter()
            .all(|(file, _)| file.ends_with("busbar-kernel/src/connections/pkce.rs")),
        "{definitions:?}"
    );
    // The S256 challenge is computed in one place: the only production line hashing a verifier is pkce.rs's.
    assert!(
        s256_hashers.len() == 1
            && s256_hashers[0].ends_with("busbar-kernel/src/connections/pkce.rs"),
        "no second S256 implementation in core: {s256_hashers:?}"
    );
    // a71ebdc5f5 (hosted login drives the native auth doors): "core mints no PKCE for a door". The hosted
    // login still mints through the one module, but only its state key and nonce; no production file in core
    // calls the S256 function or mints a verifier.
    {
        let hosted = "busbar-core-oauth2/src/hosted_login.rs";
        assert!(
            state_minters.iter().any(|f| f.ends_with(hosted)),
            "{hosted} mints its state and nonce through the one module: {state_minters:?}"
        );
    }
    assert!(
        callers.is_empty(),
        "core mints no PKCE challenge (a door or plugin mints its own): {callers:?}"
    );
    assert!(
        verifier_minters.is_empty(),
        "core mints no PKCE verifier (a door or plugin mints its own): {verifier_minters:?}"
    );
    // E01 phase 2: the caller-connection login sends a plugin no PKCE value, so its store mints no challenge.
    assert!(
        !callers
            .iter()
            .any(|f| f.ends_with("busbar-kernel/src/connections/store.rs")),
        "core mints no PKCE challenge for a login plugin: {callers:?}"
    );
}

#[test]
#[ignore = "owner: W2-SW-AUTH hosted login (#275): since a71ebdc5f5 the hosted login drives the native auth doors (begin_redirect and complete_redirect, core mints no PKCE); this arm, a hosted REDIRECT BEGIN and COMPLETE through an auth port, is not written yet"]
fn hosted_redirect_login_arms() {
    todo!("owner: W2-SW-AUTH (C-LOGIN-PKCE hosted login arm)")
}

#[test]
fn source_inventory_refuses_an_unreadable_directory() {
    let regular_file = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    assert!(std::panic::catch_unwind(|| rust_files(&regular_file, &mut Vec::new())).is_err());
}
