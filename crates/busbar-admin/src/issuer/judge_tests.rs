// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What `--validate` and a reload say of an `issuer:` block: every reason boot would refuse it for.

use super::judge;

const URL: &str = "https://as.example";

/// The refusals of a configuration whose top level also holds `top` and whose issuer block is `block`.
fn refusals(top: &str, block: &str) -> Vec<String> {
    let text = format!(
        "config_version: 1\nstore: {{module: memory}}\n\
         auth: {{chain: [anonymous], signing_key: {{file: /nonexistent}}}}\n{top}{block}"
    );
    judge(&busbar_config::load::read(&text).expect("the configuration settles"))
}

fn with_url(block: &str) -> Vec<String> {
    refusals(&format!("public_url: \"{URL}\"\n"), block)
}

fn says(refusals: &[String], what: &str) -> bool {
    refusals.iter().any(|r| r.contains(what))
}

#[test]
fn an_identity_boot_would_refuse_is_refused_here() {
    let other = "issuer: {issuer: \"https://old.example\"}\n";
    assert!(says(&with_url(other), "differs from public_url"));
    assert!(says(&refusals("", other), "public_url is not"));
    let same = with_url(&format!("issuer: {{issuer: \"{URL}/\"}}\n"));
    assert!(same.is_empty(), "{same:?}");
}

#[test]
fn a_signing_key_boot_would_refuse_is_refused_here() {
    let unset = "issuer: {signing_key: {env: BUSBAR_ISSUER_TEST_KEY_NEVER_SET}}\n";
    assert!(says(&with_url(unset), "was not resolved"));
    assert!(says(
        &with_url("issuer: {signing_key: \"%%%\"}\n"),
        "is not base64"
    ));
    assert!(says(
        &with_url("issuer: {signing_key: \"AAAA\"}\n"),
        "is not a PKCS#8 P-256 private key"
    ));
    let der = super::sign::Es256Key::generate_pkcs8().expect("es256 key");
    let key = busbar_plugin_sdk::codec::base64_encode(&der);
    let good = with_url(&format!("issuer: {{signing_key: \"{key}\"}}\n"));
    assert!(good.is_empty(), "{good:?}");
}

#[test]
fn a_block_whose_approval_pages_no_browser_reaches_is_refused() {
    let on = |admin: &str, block: &str| {
        let top =
            format!("public_url: \"{URL}\"\nadmin_listen: {admin}\nadmin_require_mtls: false\n");
        refusals(&top, block)
    };
    for admin in ["\"0.0.0.0:8081\"", "\"10.0.0.5:8081\"", "none"] {
        assert!(says(&on(admin, "issuer: {}\n"), "BUSBAR-3129"), "{admin}");
        assert!(on(admin, "").is_empty(), "no block asks for no page");
    }
    for admin in ["\"127.0.0.1:8081\"", "\"[::1]:8081\""] {
        let loopback = on(admin, "issuer: {}\n");
        assert!(loopback.is_empty(), "{loopback:?}");
    }
}

#[test]
fn a_field_of_the_wrong_type_is_refused_by_name() {
    let client = |fields: &str, key: &str| {
        let ec = format!("kty: EC, crv: P-256, x: {0}, y: {0}{key}", "A".repeat(43));
        with_url(&format!(
            "issuer: {{clients: [{{client_id: app, {fields}, jwks: {{keys: [{{{ec}}}]}}}}]}}\n"
        ))
    };
    let redirects = "redirect_uris: [\"https://app.example/cb\"]";
    let good = client(&format!("{redirects}, device_authorization: true"), "");
    assert!(good.is_empty(), "{good:?}");
    for (refused, field) in [
        (with_url("issuer: {key_id: 2026}\n"), "issuer.key_id"),
        (with_url("issuer: {issuer: [a]}\n"), "issuer.issuer"),
        (
            client(&format!("{redirects}, device_authorization: \"true\""), ""),
            "device_authorization",
        ),
        (
            client(
                "device_authorization: true, redirect_uris: \"https://app.example/cb\"",
                "",
            ),
            "redirect_uris",
        ),
        (client(redirects, ", kid: 7"), "`kid`"),
    ] {
        assert!(
            refused
                .iter()
                .any(|r| r.contains(field) && r.contains("invalid type")),
            "{field}: {refused:?}"
        );
    }
}
