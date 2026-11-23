// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Operator-facing refusal texts that must tell the operator the truth (card REFUSAL-TEXTS).

use busbar_kernel::guest::{Claimant, GuestList, GuestRefusal, Line, LineAuth, Route};
use busbar_plugin_loader::instance::OpenError;

use super::serving_auth_refusal;

/// A refused auth open names the operator's instance and prints the error's own words, keeps the
/// `serving auth` prefix, and never leaks a Rust Debug struct.
#[test]
fn refusal_text_serving_auth_names_the_instance_and_prints_the_error_text() {
    let error = OpenError::Config {
        code: 5,
        text: "settings: sha256 is the digest of an empty token".into(),
        error: None,
    };
    let text = serving_auth_refusal(8, "admin-tokens", &error);
    assert_eq!(
        text,
        "serving auth 8 (identity-providers.admin-tokens): config 5: settings: sha256 is the \
         digest of an empty token"
    );
    assert!(text.starts_with("serving auth"));
    assert!(!text.contains("Config {"));
}

fn line(claimant: &str) -> Line {
    Line {
        route: Route {
            methods: busbar_contract::route::method_bit("GET"),
            path_form: busbar_contract::route::PATH_EXACT,
            path: "/v1/x".into(),
            fields: Vec::new(),
            rung: 0,
        },
        claimant: Claimant::Plane(claimant.into()),
        dialect: 0,
        auth: LineAuth::None,
        upgrade: None,
        offered: busbar_contract::route::AuthPoints::EMPTY,
    }
}

/// An equal-precedence route conflict offers only the resolution that works: every plane shares
/// the one data socket natively, so no `ingress.listen` advice is given.
#[test]
fn refusal_text_equal_precedence_offers_no_unavailable_socket_remedy() {
    let refusal = GuestList::seal(vec![line("a"), line("b")]).unwrap_err();
    assert!(matches!(refusal, GuestRefusal::EqualPrecedence(_)));
    let text = crate::root::off_path::serve::guest_refusal("data", refusal);
    assert!(text.contains("both match at equal precedence"));
    assert!(text.contains("disable one conflicting plugin"));
    assert!(!text.contains("ingress.listen"));
    assert!(!text.contains("different socket"));
}

/// PLUG-NEEDS-2 r4 (P077, `auth::tag::D_JUDGE_CREDENTIAL`): the auth image's refusal of a resolved credential at
/// `--validate` is BUSBAR config_provider_credential_invalid, naming the provider, the style and the reference as
/// the operator wrote it, with the image's text verbatim; any other judging error keeps the binding's own words.
#[test]
fn refusal_text_a_judged_credential_is_config_provider_credential_invalid_with_the_image_text() {
    let image =
        "credential: service-account JSON is invalid: not a service-account key (no client_email)";
    let error = OpenError::Config {
        code: 5,
        text: image.into(),
        error: None,
    };
    let text = super::judged_credential_refusal(
        "example",
        "jwt-bearer",
        "file:/keys/sa.json",
        "example-outbound",
        &error,
    );
    let code = format!(
        "BUSBAR-{}",
        busbar_kernel::diagnostics::CONFIG_PROVIDER_CREDENTIAL_INVALID.code
    );
    assert!(text.contains(&code), "{text}");
    assert!(
        text.contains(&format!(
            "provider 'example' jwt-bearer credential (from file:/keys/sa.json) is invalid: {image}"
        )),
        "the image's text verbatim: {text}"
    );
    assert!(!text.contains("Config {"));

    let fault =
        OpenError::Unknown("example-outbound: no admitted plugin answers to module x".into());
    let text = super::judged_credential_refusal(
        "example",
        "jwt-bearer",
        "file:/keys/sa.json",
        "example-outbound",
        &fault,
    );
    assert!(
        !text.contains(&code),
        "only the image's refusal is a credential verdict: {text}"
    );
    assert!(text.starts_with(
        "provider 'example' jwt-bearer binding `auth.example-outbound` was refused: "
    ));
}
