// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The provider auth split on the tree: a deployment entry's style and credential keys become the
//! auth instance its style's one owner serves, and the entry names it. No style is special.

use busbar_contract::yaml::{self, Value, ValueExt};

use super::*;

fn doc(text: &str) -> Value {
    yaml::from_str(text).expect("fixture parses")
}

fn styles() -> Vec<(String, Vec<String>)> {
    vec![
        (
            "hdr".to_owned(),
            vec!["api-key".to_owned(), "bearer".to_owned()],
        ),
        (
            "oidc".to_owned(),
            vec!["oauth-client-credentials".to_owned()],
        ),
    ]
}

fn run(
    source: &str,
    styles: &[(String, Vec<String>)],
) -> Result<(Value, Vec<String>, Vec<Mark>), Refusal> {
    let mut after = doc(source);
    let mut report = Vec::new();
    let mut marks = Vec::new();
    split(
        after.as_mapping_mut().unwrap(),
        styles,
        &mut report,
        &mut marks,
    )?;
    Ok((after, report, marks))
}

#[test]
fn every_styled_entry_is_split_the_same_way() {
    let (after, report, marks) = run(
        "providers:\n  a: {protocol: x, auth: api-key, api_key: {env: A}}\n  \
         b: {auth: oauth-client-credentials, api_key: {file: /k}, token_url: https://t, scope: s}\n  \
         c: {protocol: x}\n",
        &styles(),
    )
    .unwrap();
    assert_eq!(
        after.at("providers"),
        &doc("{a: {protocol: x, auth: a-outbound}, b: {auth: b-outbound}, c: {protocol: x}}")
    );
    assert_eq!(
        after.at("identity-providers"),
        &doc(
            "{a-outbound: {module: hdr, settings: {style: api-key, credential: {env: A}}}, \
             b-outbound: {module: oidc, settings: {style: oauth-client-credentials, credential: \
             {file: /k}, settings: {token_url: https://t, scope: s}}}}"
        )
    );
    assert_eq!(
        marks,
        [
            Mark {
                instance: vec!["auth".to_owned(), "a-outbound".to_owned()],
                pointer: "/credential".to_owned(),
            },
            Mark {
                instance: vec!["auth".to_owned(), "b-outbound".to_owned()],
                pointer: "/credential".to_owned(),
            },
        ]
    );
    assert_eq!(report.len(), 2);
    assert!(!report.join("\n").contains("/k"), "no reference reported");
}

#[test]
fn a_style_no_plugin_or_several_declare_refuses() {
    let none = run("providers: {a: {auth: sigv4}}\n", &styles()).unwrap_err();
    assert!(
        none.to_string().contains("no installed auth plugin"),
        "{none}"
    );
    let mut twice = styles();
    twice.push(("other".to_owned(), vec!["api-key".to_owned()]));
    let several = run("providers: {a: {auth: api-key}}\n", &twice).unwrap_err();
    assert!(several.to_string().contains("several"), "{several}");
}

#[test]
fn a_taken_binding_name_refuses() {
    let refusal = run(
        "providers: {a: {auth: api-key}}\nidentity-providers: {a-outbound: {module: m}}\n",
        &styles(),
    )
    .unwrap_err();
    assert!(refusal.to_string().contains("already taken"), "{refusal}");
}

#[test]
fn an_entry_without_a_credential_is_bound_and_not_marked() {
    let (after, _, marks) = run("providers: {a: {auth: bearer}}\n", &styles()).unwrap();
    assert_eq!(
        after.at("identity-providers"),
        &doc("{a-outbound: {module: hdr, settings: {style: bearer}}}")
    );
    assert!(marks.is_empty());
}
