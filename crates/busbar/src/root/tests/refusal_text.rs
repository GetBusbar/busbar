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
