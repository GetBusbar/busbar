// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The 1.5.5 hosted-login corpus cases are documents 1.5.5 itself judged as their facts state,
//! read through 1.5.5's own grammar and boot rules ([`v155`], vendored from the v1.5.5 tag), so a
//! case's claim about what 1.5.5 booted is checked, not asserted.

mod v155;

const CORPUS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/corpus/1.5.5");
/// The OIDC plugin's module word in the cases (the alias busbar-auth-oidc v1.0.6 packed).
const OIDC: &str = "oidc";

fn config(case: &str) -> String {
    let path = format!("{CORPUS}/{case}/config.yaml");
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{path}: {error}"))
}

/// `login_hosted` states that it is a document 1.5.5 booted: 1.5.5 parses it and refuses nothing.
#[test]
fn the_login_hosted_case_is_a_document_1_5_5_booted() {
    let refusals = v155::refusals(&config("login_hosted"), &[OIDC]);
    assert!(
        refusals.is_empty(),
        "1.5.5 refuses corpus/1.5.5/login_hosted/config.yaml:\n{}",
        refusals.join("\n")
    );
}

/// `login_client` states that 1.5.5 refused it for its hosted login with no top-level
/// `public_url:` (its facts, v1.5.5 config_validate/mod.rs:1098): 1.5.5 parses it, and that rule
/// refuses it.
#[test]
fn the_login_client_case_is_one_1_5_5_parsed_and_refused_for_its_missing_public_url() {
    let refusals = v155::refusals(&config("login_client"), &[OIDC]);
    let shown = refusals.join("\n");
    assert!(
        !refusals
            .iter()
            .any(|refusal| refusal.starts_with(v155::UNPARSED)),
        "1.5.5 does not parse corpus/1.5.5/login_client/config.yaml:\n{shown}"
    );
    assert!(
        refusals
            .iter()
            .any(|refusal| refusal.contains("`public_url:` is unset")),
        "1.5.5's refusals of corpus/1.5.5/login_client/config.yaml:\n{shown}"
    );
}
